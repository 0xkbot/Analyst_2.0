# 函数 worker 侧：语言采集共用的映像视图、DWARF 编译单元读取与 LanguageInfo 装配。
from elftools.dwarf.dwarfinfo import DWARFInfo

FILE_SYMBOL_KIND_FUNCTION = "function"
FILE_SYMBOL_KIND_VARIABLE = "variable"


class ImageView:
    """一份映像的格式无关读面：整文件字节 + 装载段 + 格式符号。

    segments 项为 {name, virtual_address, virtual_size, file_offset, file_size, executable}，file_offset 为整文件偏移；
    symbols 项为格式符号表给出的 {name, file_offset[, kind][, declaration_file_offset]}，kind 只在格式类型声明
    直接给出函数 / 变量时出现；compile_units 为文件内 DWARF 编译单元 {language, name}。
    """

    def __init__(self, data: bytes, segments: list[dict], pointer_size: int, byte_order: str,
                 symbols: list[dict], entry_addresses: list[int], compile_units: list[dict]) -> None:
        self.data = data
        self.segments = [segment for segment in segments if segment["file_size"] > 0]
        self.pointer_size = pointer_size
        self.byte_order = byte_order
        self.symbols = symbols
        self.entry_addresses = entry_addresses
        self.compile_units = compile_units

    def _find_segment(self, virtual_address: int) -> dict | None:
        for segment in self.segments:
            if segment["virtual_address"] <= virtual_address < segment["virtual_address"] + segment["file_size"]:
                return segment
        return None

    def va_to_offset(self, virtual_address: int) -> int | None:
        segment = self._find_segment(virtual_address)
        if segment is None:
            return None
        offset = segment["file_offset"] + virtual_address - segment["virtual_address"]
        return offset if offset < len(self.data) else None

    def map_code_offset(self, virtual_address: int) -> int | None:
        """可执行段内且有文件字节的地址才映射为代码正文偏移。"""
        segment = self._find_segment(virtual_address)
        if segment is None or not segment["executable"]:
            return None
        return self.va_to_offset(virtual_address)

    def offset_to_va(self, offset: int) -> int | None:
        for segment in self.segments:
            if segment["file_offset"] <= offset < segment["file_offset"] + segment["file_size"]:
                return segment["virtual_address"] + offset - segment["file_offset"]
        return None

    def read(self, virtual_address: int, size: int) -> bytes | None:
        segment = self._find_segment(virtual_address)
        if segment is None or virtual_address + size > segment["virtual_address"] + segment["file_size"]:
            return None
        offset = segment["file_offset"] + virtual_address - segment["virtual_address"]
        chunk = self.data[offset:offset + size]
        return chunk if len(chunk) == size else None

    def read_integer(self, virtual_address: int, size: int) -> int | None:
        raw = self.read(virtual_address, size)
        return None if raw is None else int.from_bytes(raw, self.byte_order)

    def read_pointer(self, virtual_address: int) -> int | None:
        return self.read_integer(virtual_address, self.pointer_size)

    def read_c_string(self, virtual_address: int, limit: int) -> bytes | None:
        """读 NUL 结尾字节串（不含 NUL）；limit 字节内或段内没有终止符时为 None。"""
        offset = self.va_to_offset(virtual_address)
        if offset is None:
            return None
        segment = self._find_segment(virtual_address)
        end = min(offset + limit, segment["file_offset"] + segment["file_size"], len(self.data))
        terminator = self.data.find(b"\x00", offset, end)
        return None if terminator < 0 else self.data[offset:terminator]


def list_compile_units(dwarf: DWARFInfo) -> dict:
    """{compile_units: [{language, name}], details}：DWARF 编译单元只读各单元的顶层 DIE；PE 与 ELF 共用。pyelftools 遇到截断或畸形调试节会抛出
    各种内部异常，都是该库的已知失败面：保留已读出的单元并说明未完整读取。"""
    raw_units = []
    details = []
    try:
        for unit in dwarf.iter_CUs():
            attributes = unit.get_top_DIE().attributes
            if "DW_AT_language" in attributes and "DW_AT_name" in attributes:
                raw_units.append((attributes["DW_AT_language"].value, attributes["DW_AT_name"].value))
    except Exception as error:
        details.append(f"DWARF 编译单元未完整读取：{type(error).__name__}: {error}")
    units = []
    for language, name in raw_units:
        try:
            units.append({"language": language, "name": name.decode("utf-8")})
        except UnicodeDecodeError:
            details.append("DWARF 编译单元名不是合法 UTF-8，该源码路径未交付")
    return {"compile_units": units, "details": details}


def build_language_info(modules: list[dict], unowned: list[dict] | None, source_paths: list[str] | None,
                        obfuscated_names: list[str] | None) -> dict:
    """语言采集草稿 → LanguageInfo。

    modules 项 {source, name, symbols, classes: [{source, name, symbols}]}；unowned 为未归属符号，None 表示本次
    没有取得符号集合，此时 symbols 与全部节点范围缺席，节点内 symbols 列表不读。
    """
    symbols: list[dict] = []
    module_nodes = []
    for module in modules:
        node = {"source": module["source"], "name": module["name"]}
        classes = []
        module_start = len(symbols)
        if unowned is not None:
            symbols.extend(module["symbols"])
        for class_draft in module["classes"]:
            class_node = {"source": class_draft["source"], "name": class_draft["name"]}
            if unowned is not None:
                class_node["symbol_start"] = len(symbols)
                symbols.extend(class_draft["symbols"])
                class_node["symbol_end"] = len(symbols)
            classes.append(class_node)
        node["hierarchy"] = classes
        if unowned is not None:
            node["symbol_start"] = module_start
            node["symbol_end"] = len(symbols)
        module_nodes.append(node)
    info: dict = {"modules": module_nodes}
    if unowned is not None:
        info["symbols"] = symbols + unowned
    if source_paths is not None:
        info["source_paths"] = list(dict.fromkeys(source_paths))
    if obfuscated_names is not None:
        info["obfuscated_names"] = obfuscated_names
    return info


def place_symbols(placements: list[dict]) -> dict:
    """{module?, class?, symbol?} 序列 → {modules: 草稿, unowned: 未归属符号}；按首次出现顺序建节点。

    module / class 为节点键 (source, name)，symbol 为 FileSymbol；没有 symbol 的项只声明已确认节点。没有所属
    库/模块的类无处安放，其符号进未归属尾部。
    """
    modules: dict[tuple, dict] = {}
    unowned = []
    for placement in placements:
        if "module" not in placement:
            if "symbol" in placement:
                unowned.append(placement["symbol"])
            continue
        module_key = placement["module"]
        module = modules.setdefault(module_key, {"source": module_key[0], "name": module_key[1],
                                                 "symbols": [], "classes": {}})
        target = module
        if "class" in placement:
            class_key = placement["class"]
            target = module["classes"].setdefault(class_key, {"source": class_key[0], "name": class_key[1],
                                                              "symbols": []})
        if "symbol" in placement:
            target["symbols"].append(placement["symbol"])
    drafts = [{**module, "classes": list(module["classes"].values())} for module in modules.values()]
    return {"modules": drafts, "unowned": unowned}


def build_identity_only(detail: str) -> dict:
    """只确认语言身份的采集草稿：结构未解出，层级与符号未取得。"""
    return {"modules": [], "unowned": None, "source_paths": None, "details": [detail]}
