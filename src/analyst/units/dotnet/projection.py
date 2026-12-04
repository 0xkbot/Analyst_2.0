from pathlib import Path

from string_semantics import project_strings, rank_strings

from analyst.core.llm.prompt import (
    LONG_STRING_REFERENCE_CHARS,
    build_long_string_reference,
    escape_line_breaks,
    escape_line_value,
    measure_text_line,
)
from analyst.units.dotnet.cli_format import (
    DOTNET_ENTRY_POINT_KIND_MANAGED,
    DOTNET_ENTRY_POINT_KIND_NATIVE,
    METADATA_TABLE_FILE,
    METADATA_TABLE_METHODDEF,
    compute_row_offset,
    open_assembly,
)
from analyst.units.dotnet.index import (
    DOTNET_METADATA_ASSEMBLY_REFERENCE,
    DOTNET_METADATA_MEMBER_REFERENCE,
    DOTNET_METADATA_PINVOKE,
    DOTNET_STRING_SOURCE_IDENTIFIER,
)

METHOD_REPRESENTATIVES = 3
# 首轮与预览简要字符串的条数上限，与该节字节上限同比例放大。
_STRING_ITEM_LIMIT = 400
_MODULE_TYPE_NAME = "<Module>"
_MODULE_INITIALIZER_NAME = ".cctor"
_ENTRY_COLUMNS = ["Role", "Declared coordinate", "file_offset", "type_name", "method_name", "signature"]
# 系统程序集的引用组整体不进外部托管 API：BCL / WPF 固定名之外，System* 与 Microsoft.* 前缀整段视为系统程序集。
_SYSTEM_ASSEMBLY_NAMES = frozenset({"mscorlib", "netstandard", "WindowsBase", "PresentationCore", "PresentationFramework",
                                    "Accessibility"})
_UNBOUND_ASSEMBLY_LABEL = "Unknown assembly"
_METHOD_LINE_NOTE = "# Method lines are file_offset and signature"


def describe_gaps(index: dict, areas: frozenset[str]) -> list[str]:
    return [f"index incomplete: {gap['reason']}" for gap in index["incomplete_coverage"] if gap["area"] in areas]


def _build_type_names(index: dict) -> dict[int, str]:
    return {record["file_offset"]: record["type_name"] for record in index["types"]}


def find_entry_method_offset(content_path: Path, file_view: dict) -> int | None:
    entry = file_view.get("managed_entry_point")
    if entry is None or entry["kind"] != DOTNET_ENTRY_POINT_KIND_MANAGED or entry["token"] >> 24 != METADATA_TABLE_METHODDEF:
        return None
    assembly = open_assembly(str(content_path))
    try:
        return compute_row_offset(assembly.net.mdtables.MethodDef, entry["token"] & 0xFFFFFF)
    finally:
        assembly.close()


def project_entries(index: dict | None, file_view: dict, entry_method_offset: int | None) -> dict:  # {entry_table, gaps, entry_offsets}
    """声明入口表（没有条目时为 none）、本小节未取得面与入口绑定的方法偏移。CLI token 与 RVA 是声明坐标，不是索引文件偏移。"""
    rows = []
    gaps = []
    entry_offsets: set[int] = set()
    methods = {record["file_offset"]: record for record in index["methods"]} if index is not None else {}
    type_names = _build_type_names(index) if index is not None else {}
    entry = file_view.get("managed_entry_point")
    if entry is not None and entry["kind"] == DOTNET_ENTRY_POINT_KIND_NATIVE:
        rows.append({"Role": "Assembly native entry", "Declared coordinate": f"RVA:{entry['relative_virtual_address']:#x}"})
    elif entry is not None and entry["kind"] == DOTNET_ENTRY_POINT_KIND_MANAGED and entry["token"] >> 24 == METADATA_TABLE_FILE:
        rows.append({"Role": "Referenced module entry", "Declared coordinate": f"token:{entry['token']:#010x}"})
        gaps.append("The entry declaration is in a module referenced by the File table; the method was not located, and side modules are not read")
    elif entry is not None:
        row = {"Role": "Assembly declared entry", "Declared coordinate": f"token:{entry['token']:#010x}"}
        if entry_method_offset in methods:
            method = methods[entry_method_offset]
            entry_offsets.add(entry_method_offset)
            row.update({"file_offset": f"{entry_method_offset:#x}", "type_name": type_names[method["declaring_type_file_offset"]],
                        "method_name": method["method_name"], "signature": method["signature"]})
        else:
            gaps.append("The entry MethodDef was not located in the managed index; only the declared coordinate is kept")
        rows.append(row)
    elif "managed_resources" not in file_view:
        gaps.append("Basic CLI metadata parsing not obtained; entry declaration unknown")
    for method in methods.values():
        if (method["method_name"] == _MODULE_INITIALIZER_NAME
                and type_names[method["declaring_type_file_offset"]] == _MODULE_TYPE_NAME):
            entry_offsets.add(method["file_offset"])
            rows.append({"Role": "Module initializer", "file_offset": f"{method['file_offset']:#x}", "type_name": _MODULE_TYPE_NAME, "method_name": method["method_name"],
                         "signature": method["signature"]})
    return {"entry_table": {"columns": _ENTRY_COLUMNS, "rows": rows} if rows else "none", "gaps": gaps, "entry_offsets": entry_offsets}


def _split_namespace(type_name: str) -> str:
    namespace, separator, _ = type_name.split("/", 1)[0].rpartition(".")
    return namespace if separator else "<global>"


def _is_generated_type_name(type_name: str) -> bool:
    """编译器生成类型：<Module>、<>c、<>c__DisplayClass*、<PrivateImplementationDetails> 及其嵌套；任一段以 < 开头。"""
    return any(segment.startswith("<") for segment in type_name.split("/"))


def order_types(index: dict, entry_offsets: set[int]) -> list[dict]:
    """入口所在类型排最前，编译器生成类型排末尾；首轮导航不列生成类型（其模块初始化器由声明入口交付），dotnet__list_methods 同序全列。"""
    entry_types = {record["declaring_type_file_offset"] for record in index["methods"] if record["file_offset"] in entry_offsets}
    return sorted(index["types"], key=lambda record: (_is_generated_type_name(record["type_name"]),
                                                      record["file_offset"] not in entry_types))


def order_methods(index: dict, entry_offsets: set[int]) -> list[dict]:
    """按 order_types 的类型次序、类型内入口方法在前。"""
    ranks = {record["file_offset"]: rank for rank, record in enumerate(order_types(index, entry_offsets))}
    return sorted(index["methods"], key=lambda method: (ranks[method["declaring_type_file_offset"]],
                                                        method["file_offset"] not in entry_offsets))


def project_type_navigation(index: dict, entry_offsets: set[int], representatives: int) -> dict:  # {type_navigation, notes}
    """type_navigation 是命名空间 → 类型 → 方法代表的缩进文本，notes 是说明行。每类最多 representatives 个方法代表（签名一行），
    入口方法优先；入口所在类型的命名空间与类型排最前。"""
    methods_by_type: dict[int, list[dict]] = {}
    for record in order_methods(index, entry_offsets):
        methods_by_type.setdefault(record["declaring_type_file_offset"], []).append(record)
    types_by_namespace: dict[str, list[dict]] = {}
    for record in order_types(index, entry_offsets):
        if not _is_generated_type_name(record["type_name"]):
            types_by_namespace.setdefault(_split_namespace(record["type_name"]), []).append(record)
    truncated = False
    lines = []
    for namespace, records in types_by_namespace.items():
        lines.append(escape_line_value(namespace))
        for record in records:
            lines.append("  " + escape_line_value(record["type_name"]))
            members = methods_by_type.get(record["file_offset"], [])
            truncated = truncated or len(members) > representatives
            lines.extend(_render_method_line(method) for method in members[:representatives])
    notes = []
    generated = sum(_is_generated_type_name(record["type_name"]) for record in index["types"])
    if generated:
        notes.append(f"{generated} compiler-generated types are not listed; they hold the bodies of lambdas, iterators and async methods, "
                     "whose original methods only create them; read all types with dotnet__list_methods")
    if index["methods"] and not representatives:
        notes.append("Method representatives are not shown in this first turn; read them back with dotnet__list_methods")
    elif truncated:
        notes.append(f"At most {representatives} method representatives are shown per type; read all methods back with dotnet__list_methods")
    return {"type_navigation": "\n".join(([_METHOD_LINE_NOTE] if representatives and index["methods"] else []) + lines),
            "notes": notes}


def _render_method_line(method: dict) -> str:
    return f"    {method['file_offset']:#x} {escape_line_value(method['signature'])}"


def project_pinvokes(index: dict) -> str:
    """模块 → 所属类型 → “入口名: 签名” 的缩进文本。"""
    methods = {record["file_offset"]: record for record in index["methods"]}
    type_names = _build_type_names(index)
    entries_by_type: dict[str, dict[str, list[str]]] = {}
    for record in index["metadata"][DOTNET_METADATA_PINVOKE]:
        method = methods[record["method_file_offset"]]
        entries_by_type.setdefault(record["module_name"], {}).setdefault(type_names[method["declaring_type_file_offset"]], []).append(
            f"{record['entry_point']}: {method['signature']}")
    lines = []
    for module_name, types in entries_by_type.items():
        lines.append(escape_line_value(module_name))
        for declaring_type, entries in types.items():
            lines.append("  " + escape_line_value(declaring_type))
            lines.extend("    " + escape_line_value(entry) for entry in entries)
    return "\n".join(lines)


def project_external_apis(index: dict) -> dict:  # {text, system_groups}
    """text 是按程序集合并的缩进文本，system_groups 是整组不展示的系统程序集类型组数。
    程序集一行，其下缩进所属类型，再缩进成员（有签名写签名，否则写成员名）；未绑定程序集的类型归入末尾“未绑定程序集”。
    已连回本程序集定义的 MemberRef（本程序集泛型类型实例的成员）不是外部 API，不列。"""
    assembly_names = {record["file_offset"]: record["assembly_name"] for record in index["metadata"][DOTNET_METADATA_ASSEMBLY_REFERENCE]}
    scopes = {scope["member_reference_file_offset"]: assembly_names[scope["assembly_reference_file_offset"]]
              for scope in index["member_scopes"]}
    own_members = {definition["member_reference_file_offset"] for definition in index["member_definitions"]}
    members_by_type: dict[str | None, dict[str, list[str]]] = {}
    for record in index["metadata"][DOTNET_METADATA_MEMBER_REFERENCE]:
        if record["file_offset"] in own_members:
            continue
        members_by_type.setdefault(scopes.get(record["file_offset"]), {}).setdefault(record["declaring_type_name"], []).append(
            record["signature"] if "signature" in record else record["member_name"])
    lines = []
    system_groups = 0
    unbound = members_by_type.pop(None, {})
    for assembly_name, types in [*members_by_type.items(), *([(_UNBOUND_ASSEMBLY_LABEL, unbound)] if unbound else [])]:
        if assembly_name != _UNBOUND_ASSEMBLY_LABEL and (assembly_name in _SYSTEM_ASSEMBLY_NAMES
                                                         or assembly_name.startswith(("System", "Microsoft."))):
            system_groups += len(types)
            continue
        lines.append(escape_line_value(assembly_name))
        for declaring_type, members in types.items():
            lines.append("  " + escape_line_value(declaring_type))
            lines.extend("    " + escape_line_value(member) for member in members)
    return {"text": "\n".join(lines), "system_groups": system_groups}


def project_linked_resources(index: dict) -> dict | str:
    rows = [{"name": record["name"], "linked_file": record["linked_file"]} for record in index["resources"]["linked"]]
    return {"columns": ["name", "linked_file"], "rows": rows} if rows else "none"


def list_source_paths(index: dict) -> list[str]:
    return list(dict.fromkeys(record["source_path"] for record in index["types"] if "source_path" in record))


def select_strings(index: dict, budget_bytes: int) -> dict:  # {selected, unselected}
    """索引字符串按来源顺序交 string_semantics 选择代表。
    字符串身份已由 CLI 结构确认，filter_text=False；#Strings 标识符已由类型 / 方法导航展示，不写 values。"""
    records = index["strings"]
    items = [{"file_offset": record["file_offset"], "value": record["value"], "encoding": record["encoding"]} for record in records]
    values = {position: escape_line_breaks(record["value"]) if len(record["value"]) <= LONG_STRING_REFERENCE_CHARS
              else build_long_string_reference(record["value"], "file_offset", record["file_offset"], record["byte_size"],
                                               record["encoding"], "runtime__read_bytes", True)
              for position, record in enumerate(records) if record["source"] != DOTNET_STRING_SOURCE_IDENTIFIER}
    projected = project_strings(items, values, measure_text_line, budget_bytes, _STRING_ITEM_LIMIT,
                                False, False, frozenset(), lambda item: ())
    return {"selected": [line["value"] for line in projected["lines"]], "unselected": projected["unselected"]}


def order_strings(index: dict) -> list[dict]:
    """完整字符串索引按 select_strings 的同一阅读顺序排列；首轮不展示的 #Strings 标识符排在末尾。"""
    records = index["strings"]
    return [records[position] for position in rank_strings(
        [{"file_offset": record["file_offset"], "value": record["value"], "encoding": record["encoding"]} for record in records],
        {position for position, record in enumerate(records) if record["source"] != DOTNET_STRING_SOURCE_IDENTIFIER},
        False, False, frozenset(), lambda item: ())]

