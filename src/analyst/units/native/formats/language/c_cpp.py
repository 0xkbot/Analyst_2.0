# 函数 worker 侧：C/C++ 格式符号、MSVC / Itanium 修饰名与 DWARF 编译单元采集；按声明作用域建立命名空间 → 类层级。
import re

import cxxfilt
from string_semantics import is_member_declaration, read_declaration_scopes

from analyst.units.native.formats.language.symbols import (
    FILE_SYMBOL_KIND_FUNCTION,
    FILE_SYMBOL_KIND_VARIABLE,
    ImageView,
    place_symbols,
)

_C_CPP_DWARF_LANGUAGES = frozenset({0x1, 0x2, 0x4, 0xc, 0x19, 0x1a, 0x1d, 0x21, 0x2a, 0x2b, 0x2c})
_RUST_LEGACY_HASH = re.compile(r"17h[0-9a-f]{16}E$")
# Itanium 特殊名中描述类型元数据的对象：不是语言变量，不登记为符号。
_ITANIUM_METADATA_PREFIXES = ("vtable for ", "typeinfo for ", "typeinfo name for ", "VTT for ",
                              "construction vtable for ", "guard variable for ", "reference temporary ")
# MSVC 存储类码：0—4 为静态成员或全局变量，大写字母为函数类别。
_MSVC_VARIABLE_CODES = frozenset("01234")
# 只有这些结构证据确认类：MSVC 构造 / 析构、虚表、RTTI 类型描述符与类型名，Itanium 的 vtable / typeinfo（解码名），
# 解码名里的构造 / 析构函数，以及修饰名文法上的成员声明（is_member_declaration）。没有证据的作用域按命名空间处理。
_MSVC_CLASS_EVIDENCE_PREFIXES = ("??0", "??1", "??_7", "??_R0", ".?AV", ".?AU")
_ITANIUM_CLASS_EVIDENCE_PREFIXES = ("vtable for ", "typeinfo for ", "typeinfo name for ")


def collect_c_cpp_language(image: ImageView, claimed_offsets: set[int]) -> dict | None:
    units = [unit for unit in image.compile_units if unit["language"] in _C_CPP_DWARF_LANGUAGES]
    confirmed = bool(units)
    symbols = []
    classes: dict[str, list[str]] = {}
    for symbol in image.symbols:
        if symbol["file_offset"] in claimed_offsets:
            continue
        decoded = _decode_name(symbol["name"])
        confirmed = confirmed or decoded["mangled"]
        demangled = decoded.get("demangled_name")
        evidenced_class = _read_evidenced_class(symbol["name"], demangled)
        if evidenced_class is not None:
            classes.setdefault("::".join(evidenced_class), evidenced_class)
        if demangled is not None and demangled.startswith(_ITANIUM_METADATA_PREFIXES):
            continue
        kind = symbol.get("kind") or _locate_kind(image, symbol["file_offset"], decoded.get("kind"))
        if kind is None:
            continue
        record = {key: symbol[key] for key in ("name", "file_offset", "declaration_file_offset") if key in symbol}
        record["kind"] = kind
        if demangled is not None:
            record["demangled_name"] = demangled
        symbols.append(record)
    if not confirmed:
        return None
    # 读不出作用域链的符号未归属；已确认但没有符号的类（如只有虚表的抽象基类）同样成节点，排在后面。
    placements = [{**_locate_scopes(_read_scopes(symbol["name"], symbol.get("demangled_name")), classes), "symbol": symbol}
                  for symbol in symbols]
    placements.extend(_locate_scopes(scopes, classes) for scopes in classes.values())
    placed = place_symbols(placements)
    return {**placed,
            "source_paths": [unit["name"] for unit in units] if units else None, "details": []}


def _read_scopes(name: str, demangled: str | None) -> list[str] | None:
    """修饰名文法读得出就用修饰名（转换运算符等形态读不出），否则读 c++filt 解码名。"""
    scopes = read_declaration_scopes(name)
    return read_declaration_scopes(demangled) if scopes is None and demangled is not None else scopes


def _read_evidenced_class(name: str, demangled: str | None) -> list[str] | None:
    """结构证据所属类的作用域链（含类名本身）；不是证据时为 None。"""
    scopes = _read_scopes(name, demangled)
    if not scopes:
        return None
    last = re.escape(scopes[-1])
    if name.startswith(_MSVC_CLASS_EVIDENCE_PREFIXES) or is_member_declaration(name) or (demangled is not None and (
            demangled.startswith(_ITANIUM_CLASS_EVIDENCE_PREFIXES)
            or re.search(rf"(?:^|\W){last}(?:<.*>)?::~?{last}\(", demangled) is not None)):
        return scopes
    return None


def _locate_scopes(scopes: list[str] | None, classes: dict[str, list[str]]) -> dict:
    """place_symbols 的 {module?, class?}：作用域链从链首起第一个已确认类之前是命名空间（全局为 `::`），到最长的
    已确认类前缀为止是类（嵌套类写作 `Outer::Inner`）。"""
    if scopes is None:
        return {}
    confirmed = [end for end in range(1, len(scopes) + 1) if "::".join(scopes[:end]) in classes]
    start = confirmed[0] - 1 if confirmed else len(scopes)
    module = {"module": ("namespace", "::".join(scopes[:start]) or "::")}
    return {**module, "class": ("class", "::".join(scopes[start:confirmed[-1]]))} if confirmed else module


def _decode_name(name: str) -> dict:
    """{mangled: 是否 C++ 修饰名, demangled_name: Itanium 解码名, kind: 修饰名声明的类别}；解不出的项缺席。"""
    if name.startswith("?"):
        # 模板名与 ??_ 特殊名（虚表、RTTI、析构辅助）需要完整类型文法才能定位存储类码，不判类别。
        if "?$" in name or name.startswith("??_"):
            return {"mangled": True}
        end = name.find("@@")
        code = name[end + 2:end + 3] if end > 0 else ""
        if code in _MSVC_VARIABLE_CODES and code:
            return {"mangled": True, "kind": FILE_SYMBOL_KIND_VARIABLE}
        return {"mangled": True, "kind": FILE_SYMBOL_KIND_FUNCTION} if code.isalpha() and code.isupper() else {"mangled": True}
    mangled = name if name.startswith("_Z") else name[1:] if name.startswith("__Z") else None
    if mangled is None or _RUST_LEGACY_HASH.search(mangled):
        return {"mangled": False}
    try:
        demangled = cxxfilt.demangle(mangled)
    except cxxfilt.InvalidName:
        return {"mangled": False}
    return {"mangled": True, "demangled_name": demangled,
            "kind": FILE_SYMBOL_KIND_FUNCTION if "(" in demangled else FILE_SYMBOL_KIND_VARIABLE}


def _locate_kind(image: ImageView, file_offset: int, mangled_kind: str | None) -> str | None:
    """无类型的格式符号只凭修饰名类别取得资格；函数还须落在可执行正文。"""
    if mangled_kind is None:
        return None
    virtual_address = image.offset_to_va(file_offset)
    if virtual_address is None:
        return None
    if mangled_kind == FILE_SYMBOL_KIND_FUNCTION and image.map_code_offset(virtual_address) is None:
        return None
    return mangled_kind
