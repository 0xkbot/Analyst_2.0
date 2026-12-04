import re
from collections.abc import Callable
from pathlib import Path

from dncil.cil.enums import OperandType
from dncil.clr.token import StringToken, Token

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.llm.prompt import LONG_STRING_REFERENCE_CHARS, build_long_string_reference, escape_line_value
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.render import render_tsv
from analyst.units.dotnet.cli_format import (
    METADATA_TABLE_FIELD,
    METADATA_TABLE_MEMBERREF,
    METADATA_TABLE_METHODDEF,
    METADATA_TABLE_METHODSPEC,
    METADATA_TABLE_STANDALONESIG,
    METADATA_TABLE_TYPEDEF,
    METADATA_TABLE_TYPEREF,
    METADATA_TABLE_TYPESPEC,
    RESOURCE_HEAD_BYTES,
    compute_row_offset,
    open_assembly,
    read_blob,
    read_heap_text,
)
from analyst.units.dotnet.index import (
    DOTNET_EXCEPTION_CATCH,
    DOTNET_EXCEPTION_FAULT,
    DOTNET_EXCEPTION_FILTER,
    DOTNET_EXCEPTION_FINALLY,
    DOTNET_INDEX_AREA_METADATA,
    DOTNET_INDEX_AREA_METHODS,
    DOTNET_INDEX_AREA_REFERENCES,
    DOTNET_INDEX_AREA_RESOURCES,
    DOTNET_INDEX_AREA_STRINGS,
    DOTNET_INDEX_AREA_TYPES,
    DOTNET_INDEX_TARGET_METADATA,
    DOTNET_INDEX_TARGET_METHOD,
    DOTNET_INDEX_TARGET_RESOURCE,
    DOTNET_INDEX_TARGET_STRING,
    DOTNET_INDEX_TARGET_TYPE,
    DOTNET_METADATA_ASSEMBLY_REFERENCE,
    DOTNET_METADATA_CUSTOM_ATTRIBUTE,
    DOTNET_METADATA_EVENT,
    DOTNET_METADATA_FIELD,
    DOTNET_METADATA_MEMBER_REFERENCE,
    DOTNET_METADATA_PINVOKE,
    DOTNET_METADATA_PROPERTY,
    DOTNET_METHOD_VIEW_SOURCE,
    DOTNET_XREF_BOTH,
    DOTNET_XREF_FROM,
    DOTNET_XREF_RELATION_CALL,
    DOTNET_XREF_RELATION_READ,
    DOTNET_XREF_RELATION_WRITE,
    DOTNET_XREF_TO,
    IL_TOKEN_OPERAND_TYPES,
    decode_method_body,
)
from analyst.units.dotnet.projection import describe_gaps, order_methods, order_strings, order_types
from analyst.units.dotnet.signature import (
    decode_local_signature,
    decode_method_signature,
    decode_type_signature,
)

# 方法正文（IL 与源码）只按行数切窗，不设字节预算。
_BODY_LINES_PER_WINDOW = 2500
_METADATA_KINDS_IN_ORDER = (DOTNET_METADATA_ASSEMBLY_REFERENCE, DOTNET_METADATA_MEMBER_REFERENCE, DOTNET_METADATA_FIELD,
                           DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT, DOTNET_METADATA_PINVOKE,
                           DOTNET_METADATA_CUSTOM_ATTRIBUTE)
_METADATA_QUERY_FIELDS = {
    DOTNET_METADATA_ASSEMBLY_REFERENCE: ("assembly_name",),
    DOTNET_METADATA_MEMBER_REFERENCE: ("member_name", "declaring_type_name"),
    DOTNET_METADATA_FIELD: ("name",), DOTNET_METADATA_PROPERTY: ("name",), DOTNET_METADATA_EVENT: ("name",),
    DOTNET_METADATA_PINVOKE: ("entry_point", "module_name"),
    DOTNET_METADATA_CUSTOM_ATTRIBUTE: ("attribute_type", "name"),
}
_TARGET_KINDS_IN_ORDER = (DOTNET_INDEX_TARGET_TYPE, DOTNET_INDEX_TARGET_METHOD, DOTNET_INDEX_TARGET_STRING,
                          DOTNET_INDEX_TARGET_METADATA, DOTNET_INDEX_TARGET_RESOURCE)
_AREA_OF_TARGET_KIND = {DOTNET_INDEX_TARGET_TYPE: DOTNET_INDEX_AREA_TYPES,
                        DOTNET_INDEX_TARGET_METHOD: DOTNET_INDEX_AREA_METHODS,
                        DOTNET_INDEX_TARGET_STRING: DOTNET_INDEX_AREA_STRINGS,
                        DOTNET_INDEX_TARGET_METADATA: DOTNET_INDEX_AREA_METADATA,
                        DOTNET_INDEX_TARGET_RESOURCE: DOTNET_INDEX_AREA_RESOURCES}
_CALL_OPCODES = frozenset({"call", "callvirt", "newobj", "calli", "jmp", "ldftn", "ldvirtftn"})
_WRITE_OPCODES = frozenset({"stfld", "stsfld"})
_DATA_REF_KINDS = (DOTNET_METADATA_FIELD, DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT, DOTNET_INDEX_TARGET_METADATA,
                   DOTNET_INDEX_TARGET_RESOURCE)

_EXCEPTION_COLUMNS = ("kind", "try_start", "try_end", "handler_start", "handler_end", "catch_type", "filter_start")

_TABLE_NAMES = {METADATA_TABLE_TYPEREF: "TypeRef", METADATA_TABLE_TYPEDEF: "TypeDef", METADATA_TABLE_FIELD: "Field",
                METADATA_TABLE_METHODDEF: "MethodDef", METADATA_TABLE_MEMBERREF: "MemberRef", METADATA_TABLE_STANDALONESIG: "StandAloneSig",
                METADATA_TABLE_TYPESPEC: "TypeSpec", METADATA_TABLE_METHODSPEC: "MethodSpec"}


def _format_offset(value: int) -> str:
    return f"{value:#x}"


def _derive_relation(opcode: str) -> str:
    if opcode in _CALL_OPCODES:
        return DOTNET_XREF_RELATION_CALL
    if opcode in _WRITE_OPCODES:
        return DOTNET_XREF_RELATION_WRITE
    return DOTNET_XREF_RELATION_READ


def build_failed(detail: str) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": detail})


def _render_string_cell(record: dict) -> str:
    if len(record["value"]) <= LONG_STRING_REFERENCE_CHARS:
        return record["value"]
    return build_long_string_reference(record["value"], "file_offset", record["file_offset"], record["byte_size"],
                                       record["encoding"], "runtime__read_bytes", True)


def _read_coverage_detail(index: dict, areas: frozenset[str]) -> str | None:
    gaps = describe_gaps(index, areas)
    return "; ".join([*gaps, "counts and hits cover only the indexed part"]) if gaps else None


def _build_display_names(index: dict) -> dict[int, str]:
    """已索引对象的绝对文件偏移 → 一行显示名；各类对象的偏移都是程序集内互不相同的真实字节位置。"""
    type_names = {record["file_offset"]: record["type_name"] for record in index["types"]}
    names = dict(type_names)
    for record in index["methods"]:
        names[record["file_offset"]] = f"{type_names[record['declaring_type_file_offset']]}::{record['method_name']}"
    names.update((record["file_offset"], _render_string_cell(record)) for record in index["strings"])
    metadata = index["metadata"]
    names.update((record["file_offset"], record["assembly_name"]) for record in metadata[DOTNET_METADATA_ASSEMBLY_REFERENCE])
    names.update((record["file_offset"], f"{record['declaring_type_name']}::{record['member_name']}")
                 for record in metadata[DOTNET_METADATA_MEMBER_REFERENCE])
    for kind in (DOTNET_METADATA_FIELD, DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT):
        names.update((record["file_offset"], f"{type_names[record['declaring_type_file_offset']]}::{record['name']}")
                     for record in metadata[kind])
    names.update((record["file_offset"], f"{record['module_name']}!{record['entry_point']}")
                 for record in metadata[DOTNET_METADATA_PINVOKE])
    names.update((record["file_offset"], record["attribute_type"]) for record in metadata[DOTNET_METADATA_CUSTOM_ATTRIBUTE])
    names.update((record["file_offset"], record["name"]) for records in index["resources"].values() for record in records)
    return names


# ═══════════════════ 窗口装配 ═══════════════════
# 一个 unit 是一行正文：section 是业务类别标签，block 是同一组说明与表头（或同一正文围栏）下的连续行。
# 续窗重新带上所属类别、组说明与表头；正文围栏在窗口末尾闭合。

def _build_row_units(section_label: str, records: list[dict], columns: tuple[str, ...],
                    read_group_lines: Callable[[dict], tuple[str, ...]]) -> list[dict]:
    header = "\t".join(columns)
    return [{"section": section_label, "section_lines": [section_label] if section_label else [],
             "block": (section_label, read_group_lines(record)), "block_lines": [*read_group_lines(record), header],
             "text": render_tsv([record], columns).partition("\n")[2], "fence": None} for record in records]


def _build_text_unit(section_label: str, text: str) -> dict:
    return {"section": section_label, "section_lines": [], "block": (section_label, text), "block_lines": [],
            "text": text, "fence": None}


def _build_transition(previous: dict | None, unit: dict) -> list[str]:
    lines = []
    if previous is None or previous["block"] != unit["block"]:
        if previous is not None:
            lines.extend([previous["fence"]] if previous["fence"] else [])
            lines.append("")
        if previous is None or previous["section"] != unit["section"]:
            lines.extend(unit["section_lines"])
        lines.extend(unit["block_lines"])
    lines.append(unit["text"])
    return lines


def _measure_lines(lines: list[str]) -> int:
    return sum(len(line.encode("utf-8")) + 1 for line in lines)


def _pack_windows(lead_lines: list[str], first_lines: list[str], units: list[dict], budget_bytes: int | None,
                  body_lines_per_window: int) -> list[str]:
    """方法正文视图同时按正文行数与字节预算切窗，先到者先切；budget_bytes 为 None 时只按行数。"""
    windows = []
    lines = [*lead_lines, *first_lines]
    size = _measure_lines(lines)
    previous = None
    count = 0
    for unit in units:
        added = _build_transition(previous, unit)
        closing = len(unit["fence"].encode("utf-8")) + 1 if unit["fence"] else 0
        if previous is not None and ((unit["fence"] and count == body_lines_per_window)
                                     or (budget_bytes is not None and size + _measure_lines(added) + closing > budget_bytes)):
            windows.append("\n".join([*lines, *([previous["fence"]] if previous["fence"] else [])]))
            lines = list(lead_lines)
            size = _measure_lines(lines)
            count = 0
            previous = None
            added = _build_transition(None, unit)
        lines.extend(added)
        size += _measure_lines(added)
        previous = unit
        count += 1 if unit["fence"] else 0
    windows.append("\n".join([*lines, *([previous["fence"]] if previous is not None and previous["fence"] else [])]))
    return windows


def _build_execution(contents: list[str], detail: str | None) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": detail} if detail is not None else {"status": TOOL_STATUS_OK}, tuple(contents))


def _build_empty(message: str, detail: str | None) -> ToolExecution:
    # 零命中只说明文本；有覆盖缺口时只陈述已索引范围内没有匹配，不推断整个程序集没有。
    if detail is None:
        return _build_execution([message], None)
    return _build_execution([f"{message} within the currently indexed range"], detail)


def _build_list(total: int, first_lines: list[str], units: list[dict], budget_bytes: int,
                detail: str | None) -> ToolExecution:
    return _build_execution(_pack_windows([f"# total: {total}"], first_lines, units, budget_bytes, 0), detail)


def _render_comment_line(key: str, value: str) -> str:
    return f"# {key}: {escape_line_value(value)}"


# ═══════════════════ 清单查询 ═══════════════════

def list_methods(index: dict, entry_offsets: set[int], query: str | None, budget_bytes: int) -> ToolExecution:
    detail = _read_coverage_detail(index, frozenset({DOTNET_INDEX_AREA_TYPES, DOTNET_INDEX_AREA_METHODS}))
    lowered = query.casefold() if query is not None else None
    type_names = {record["file_offset"]: record["type_name"] for record in index["types"]}
    type_rows = [{"file_offset": _format_offset(record["file_offset"]), "type_name": record["type_name"],
                  **({"source_path": record["source_path"]} if "source_path" in record else {})}
                 for record in order_types(index, entry_offsets)
                 if lowered is None or lowered in record["type_name"].casefold()]
    methods = [record for record in order_methods(index, entry_offsets) if lowered is None
               or lowered in record["method_name"].casefold() or lowered in record["signature"].casefold()]
    if not type_rows and not methods:
        return _build_empty("No matching types or methods", detail)

    def read_declaring_type(record: dict) -> tuple[str, ...]:
        offset = record["declaring_type_file_offset"]
        return (f"# declaring_type_file_offset: {_format_offset(offset)}", _render_comment_line("declaring_type_name", type_names[offset]))

    method_rows = [{"file_offset": _format_offset(record["file_offset"]), "method_name": record["method_name"],
                    "signature": record["signature"], "declaring_type_file_offset": record["declaring_type_file_offset"]}
                   for record in methods]
    units = [*_build_row_units("Types:", type_rows, ("file_offset", "type_name", "source_path"), lambda record: ()),
             *_build_row_units("Methods:", method_rows, ("file_offset", "method_name", "signature"), read_declaring_type)]
    return _build_list(len(type_rows) + len(methods), [], units, budget_bytes, detail)


def list_strings(index: dict, query: str | None, budget_bytes: int) -> ToolExecution:
    detail = _read_coverage_detail(index, frozenset({DOTNET_INDEX_AREA_STRINGS, DOTNET_INDEX_AREA_REFERENCES}))
    lowered = query.casefold() if query is not None else None
    xref_counts: dict[int, int] = {}
    for reference in index["references"]:
        if reference["target_kind"] == DOTNET_INDEX_TARGET_STRING:
            xref_counts[reference["target_file_offset"]] = xref_counts.get(reference["target_file_offset"], 0) + 1
    rows = [{"file_offset": _format_offset(record["file_offset"]), "value": _render_string_cell(record),
             "xref_count": xref_counts.get(record["file_offset"], 0)}
            for record in order_strings(index) if lowered is None or lowered in record["value"].casefold()]
    if not rows:
        return _build_empty("No matching strings", detail)
    units = _build_row_units("", rows, ("file_offset", "value", "xref_count"), lambda record: ())
    return _build_list(len(rows), [], units, budget_bytes, detail)


def list_metadata(index: dict, query: str | None, metadata_kind: str | None, budget_bytes: int) -> ToolExecution:
    kinds = _METADATA_KINDS_IN_ORDER if metadata_kind is None else (metadata_kind,)
    areas = {DOTNET_INDEX_AREA_METADATA}
    areas |= {DOTNET_INDEX_AREA_TYPES} if {DOTNET_METADATA_FIELD, DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT} & set(kinds) else set()
    areas |= {DOTNET_INDEX_AREA_METHODS} if DOTNET_METADATA_PINVOKE in kinds else set()
    detail = _read_coverage_detail(index, frozenset(areas))
    lowered = query.casefold() if query is not None else None
    type_names = {record["file_offset"]: record["type_name"] for record in index["types"]}
    method_names = {record["file_offset"]: record["method_name"] for record in index["methods"]}
    first_lines = []
    units = []
    total = 0
    for kind in kinds:
        records = [record for record in index["metadata"][kind] if lowered is None
                   or any(lowered in record[field].casefold() for field in _METADATA_QUERY_FIELDS[kind])]
        total += len(records)
        if not records:
            first_lines.append(f"{kind}: no hits")
            continue
        units += _build_metadata_units(kind, records, type_names, method_names)
    if not total:
        return _build_empty("No matching metadata", detail)
    return _build_list(total, first_lines, units, budget_bytes, detail)


def _build_metadata_units(kind: str, records: list[dict], type_names: dict[int, str],
                          method_names: dict[int, str]) -> list[dict]:
    label = f"{kind}:"
    if kind in (DOTNET_METADATA_FIELD, DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT):
        def read_declaring_type(record: dict) -> tuple[str, ...]:
            offset = record["declaring_type_file_offset"]
            return (f"# declaring_type_file_offset: {_format_offset(offset)}", _render_comment_line("declaring_type_name", type_names[offset]))
        records = sorted(records, key=lambda record: record["declaring_type_file_offset"])
        return _build_row_units(label, [{**record, "file_offset": _format_offset(record["file_offset"])} for record in records],
                               ("file_offset", "name"), read_declaring_type)
    if kind == DOTNET_METADATA_PINVOKE:
        rows = [{"file_offset": _format_offset(record["file_offset"]), "entry_point": record["entry_point"],
                 "method_file_offset": _format_offset(record["method_file_offset"]), "module_name": record["module_name"],
                 "method_name": method_names[record["method_file_offset"]]}
                for record in sorted(records, key=lambda record: record["module_name"])]
        return _build_row_units(label, rows, ("file_offset", "entry_point", "method_file_offset", "method_name"),
                               lambda record: (_render_comment_line("module_name", record["module_name"]),))
    if kind == DOTNET_METADATA_CUSTOM_ATTRIBUTE:
        rows = [{**record, "file_offset": _format_offset(record["file_offset"])}
                for record in sorted(records, key=lambda record: (record["owner_file_offset"], record["owner_kind"]))]
        return _build_row_units(label, rows, ("file_offset", "attribute_type"), lambda record: (
            f"# owner_file_offset: {_format_offset(record['owner_file_offset'])}", _render_comment_line("owner_kind", record["owner_kind"]),
            _render_comment_line("owner_name", record["name"])))
    columns = {DOTNET_METADATA_ASSEMBLY_REFERENCE: ("file_offset", "assembly_name", "version"),
               DOTNET_METADATA_MEMBER_REFERENCE: ("file_offset", "member_name", "declaring_type_name", "signature")}[kind]
    return _build_row_units(label, [{**record, "file_offset": _format_offset(record["file_offset"])} for record in records],
                           columns, lambda record: ())


def list_resources(index: dict, content_path: Path, budget_bytes: int) -> ToolExecution:
    detail = _read_coverage_detail(index, frozenset({DOTNET_INDEX_AREA_RESOURCES}))
    embedded_rows = []
    with content_path.open("rb") as content_file:
        for record in index["resources"]["embedded"]:
            row = {"file_offset": _format_offset(record["file_offset"]), "name": record["name"], "byte_size": record["byte_size"]}
            if record["byte_size"]:
                content_file.seek(record["file_offset"])
                row["head_hex"] = content_file.read(min(record["byte_size"], RESOURCE_HEAD_BYTES)).hex()
            embedded_rows.append(row)
    linked_rows = [{**record, "file_offset": _format_offset(record["file_offset"])} for record in index["resources"]["linked"]]
    if not embedded_rows and not linked_rows:
        return _build_empty("No embedded or linked resources", detail)
    units = (_build_row_units("Embedded resources:", embedded_rows, ("file_offset", "name", "byte_size", "head_hex"), lambda record: ())
             or [_build_text_unit("Embedded resources", "Embedded resources: none")])
    units += (_build_row_units("Linked resources:", linked_rows, ("file_offset", "name", "linked_file"), lambda record: ())
              or [_build_text_unit("Linked resources", "Linked resources: none")])
    return _build_list(len(embedded_rows) + len(linked_rows), [], units, budget_bytes, detail)


# ═══════════════════ 引用关系 ═══════════════════

def get_xrefs(index: dict, file_offset: int, direction: str, budget_bytes: int) -> ToolExecution:
    records_by_kind = {
        DOTNET_INDEX_TARGET_METHOD: index["methods"], DOTNET_INDEX_TARGET_TYPE: index["types"],
        DOTNET_INDEX_TARGET_STRING: index["strings"],
        DOTNET_INDEX_TARGET_METADATA: [record for records in index["metadata"].values() for record in records],
        DOTNET_INDEX_TARGET_RESOURCE: [record for records in index["resources"].values() for record in records],
    }
    target_kind = next((kind for kind, records in records_by_kind.items()
                        if any(record["file_offset"] == file_offset for record in records)), None)
    if target_kind is None:
        return build_failed(
            f"file_offset={_format_offset(file_offset)} does not locate an indexed type, method, string, metadata or resource; "
            "copy the file_offset verbatim from a list tool")
    if target_kind != DOTNET_INDEX_TARGET_METHOD and direction != DOTNET_XREF_TO:
        return build_failed(f"file_offset={_format_offset(file_offset)} resolves to {target_kind}; "
                            "only method targets have outgoing references: direction must be to")
    detail = _read_coverage_detail(index, frozenset({DOTNET_INDEX_AREA_REFERENCES, _AREA_OF_TARGET_KIND[target_kind]}))
    names = _build_display_names(index)
    method_names = {record["file_offset"]: record["method_name"] for record in index["methods"]}
    comments: list[tuple[str, object]] = [("target_kind", target_kind), ("target_file_offset", _format_offset(file_offset)),
                                          ("target_name", escape_line_value(names[file_offset]))]
    first_lines = []
    units = []
    if direction in (DOTNET_XREF_TO, DOTNET_XREF_BOTH):
        incoming = sorted((reference for reference in index["references"] if reference["target_file_offset"] == file_offset
                           and reference["target_kind"] == target_kind),
                          key=lambda reference: (reference["source_method_file_offset"], reference["instruction_file_offset"]))
        comments.append(("total_to", len(incoming)))
        first_lines += [] if incoming else ["Incoming references: none"]
        rows = [{"instruction_file_offset": _format_offset(reference["instruction_file_offset"]),
                 "relation": _derive_relation(reference["opcode"]), "opcode": reference["opcode"],
                 "method_file_offset": reference["source_method_file_offset"]} for reference in incoming]
        units += _build_row_units("Incoming references:", rows, ("instruction_file_offset", "relation", "opcode"), lambda row: (
            f"# method_file_offset: {_format_offset(row['method_file_offset'])}",
            _render_comment_line("method_name", method_names[row["method_file_offset"]])))
    if direction in (DOTNET_XREF_FROM, DOTNET_XREF_BOTH):
        outgoing = sorted((reference for reference in index["references"]
                           if reference["source_method_file_offset"] == file_offset),
                          key=lambda reference: (_TARGET_KINDS_IN_ORDER.index(reference["target_kind"]),
                                                 reference["instruction_file_offset"]))
        comments.append(("total_from", len(outgoing)))
        first_lines += [] if outgoing else ["Outgoing references: none"]
        rows = [{"file_offset": _format_offset(reference["target_file_offset"]), "target_kind": reference["target_kind"],
                 "name": names[reference["target_file_offset"]], "relation": _derive_relation(reference["opcode"]),
                 "instruction_file_offset": _format_offset(reference["instruction_file_offset"]),
                 "opcode": reference["opcode"]} for reference in outgoing]
        units += _build_row_units("Outgoing references:", rows, ("file_offset", "name", "relation", "instruction_file_offset",
                                                    "opcode"), lambda row: (f"# target_kind: {row['target_kind']}",))
    return _build_execution(_pack_windows([f"# {key}: {value}" for key, value in comments], first_lines, units, budget_bytes, 0),
                             detail)


# ═══════════════════ 方法正文 ═══════════════════

class _MethodReader:
    """一次 analyze_method 调用内的 CLI 读面：类型名按实际 token 现读，不预先展开整份元数据名称。"""

    def __init__(self, assembly: object, index_names: dict[int, str]) -> None:
        self.assembly = assembly
        self.tables = assembly.net.mdtables
        self.index_names = index_names
        self.resolving: set[int] = set()

    def read_table(self, table_number: int) -> object | None:
        return getattr(self.tables, _TABLE_NAMES[table_number], None) if table_number in _TABLE_NAMES else None

    def read_row(self, token: int) -> object | None:
        table = self.read_table(token >> 24)
        if table is None or not 1 <= token & 0xFFFFFF <= table.num_rows:
            return None
        return table.rows[(token & 0xFFFFFF) - 1]

    def compute_token_offset(self, token: int) -> int | None:
        table = self.read_table(token >> 24)
        if table is None or not 1 <= token & 0xFFFFFF <= table.num_rows:
            return None
        return compute_row_offset(table, token & 0xFFFFFF)

    def resolve_type_name(self, token: int) -> str | None:
        if token >> 24 == METADATA_TABLE_TYPEDEF:
            return self.index_names.get(self.compute_token_offset(token))
        row = self.read_row(token)
        if row is None or token in self.resolving:
            return None
        self.resolving.add(token)
        try:
            if token >> 24 == METADATA_TABLE_TYPESPEC:
                return decode_type_signature(read_blob(row.Signature), self.resolve_type_name)
            name = read_heap_text(row.TypeName)
            namespace = read_heap_text(row.TypeNamespace)
            scope = row.ResolutionScope
            if name is None or namespace is None:
                return None
            if scope is not None and scope.table is not None and scope.table.number == METADATA_TABLE_TYPEREF:
                outer = self.resolve_type_name((METADATA_TABLE_TYPEREF << 24) | scope.row_index)
                return None if outer is None else f"{outer}/{name}"
            return f"{namespace}.{name}" if namespace else name
        finally:
            self.resolving.discard(token)

    def describe_token(self, token: Token) -> str:
        table_number = token.table
        if table_number in (METADATA_TABLE_TYPEDEF, METADATA_TABLE_TYPEREF, METADATA_TABLE_TYPESPEC):
            name = self.resolve_type_name(token.value)
        elif table_number == METADATA_TABLE_METHODSPEC:
            row = self.read_row(token.value)
            method = row.Method if row is not None else None
            return (self.describe_token(Token((method.table.number << 24) | method.row_index))
                    if method is not None and method.table is not None else f"token:{token.value:#010x}")
        else:
            row_offset = self.compute_token_offset(token.value)
            name = self.index_names.get(row_offset) if row_offset is not None else None
        return escape_line_value(name) if name is not None else f"token:{token.value:#010x}"

    def read_user_string(self, token: StringToken) -> str:
        item = self.assembly.net.user_strings.get(token.rid) if self.assembly.net.user_strings is not None else None
        if item is None or item.value is None:
            return f"token:{token.value:#010x}"
        return f'"{escape_line_value(item.value)}"'

    def render_instruction(self, instruction: object, code_start: int) -> str:
        operand = instruction.operand
        operand_type = instruction.opcode.operand_type
        if operand is None:
            rendered = ""
        elif operand_type in (OperandType.InlineBrTarget, OperandType.ShortInlineBrTarget):
            rendered = f"IL_{operand - code_start:04x}"
        elif operand_type == OperandType.InlineSwitch:
            rendered = "(" + ", ".join(f"IL_{target - code_start:04x}" for target in operand) + ")"
        elif operand_type == OperandType.InlineString:
            rendered = self.read_user_string(operand)
        elif operand_type in IL_TOKEN_OPERAND_TYPES:
            rendered = self.describe_token(operand)
        else:
            rendered = str(operand)
        head = f"IL_{instruction.offset - code_start:04x}: {instruction.mnemonic}"
        return f"{head} {rendered}" if rendered else head


def _render_text_list(label: str, values: list[str], empty_text: str) -> list[str]:
    if not values:
        return [f"{label}: {empty_text}"]
    return [f"{label}:", *(escape_line_value(value) for value in values)]


def analyze_method(index: dict, content_path: Path, content_dir: Path, file_offset: int, view: str,
                   budget_bytes: int | None) -> ToolExecution:
    method = next((record for record in index["methods"] if record["file_offset"] == file_offset), None)
    if method is None:
        return build_failed(f"file_offset={_format_offset(file_offset)} is not the offset of an indexed MethodDef definition record; "
                            "copy a file_offset from the method group of dotnet__list_methods")
    names = _build_display_names(index)
    assembly = open_assembly(str(content_path))
    try:
        reader = _MethodReader(assembly, names)
        method_table = reader.tables.MethodDef
        method_row = method_table.rows[(method["file_offset"] - method_table.file_offset) // method_table.row_size]
        signature = decode_method_signature(read_blob(method_row.Signature), reader.resolve_type_name)
        if not signature["status"]:
            decoded = {"status": False, "detail": "the method signature blob cannot be decoded"}
        elif "il_file_offset" not in method:
            decoded = {"status": False, "detail": "the method has no IL body (abstract, extern, runtime-implemented or a P/Invoke declaration)"}
        elif (body := decode_method_body(reader.assembly.__data__, method["il_file_offset"])) is None:
            decoded = {"status": False, "detail": "the method body IL cannot be decoded"}
        else:
            local_types: list[str] | None = []
            if body.local_var_sig_tok is not None:
                local_row = (reader.read_row(body.local_var_sig_tok.value)
                             if body.local_var_sig_tok.table == METADATA_TABLE_STANDALONESIG else None)
                local_types = None if local_row is None else decode_local_signature(read_blob(local_row.Signature),
                                                                                    reader.resolve_type_name)
            if local_types is None:
                decoded = {"status": False, "detail": "the local variable signature cannot be decoded"}
            else:
                if body.exception_handlers:
                    exception_rows = []
                    for handler in body.exception_handlers:
                        region_kind = (DOTNET_EXCEPTION_FILTER if handler.is_filter() else DOTNET_EXCEPTION_FINALLY if handler.is_finally()
                                else DOTNET_EXCEPTION_FAULT if handler.is_fault() else DOTNET_EXCEPTION_CATCH)
                        exception_row = {"kind": region_kind, "try_start": f"IL_{handler.try_start:04x}", "try_end": f"IL_{handler.try_end:04x}",
                                         "handler_start": f"IL_{handler.handler_start:04x}", "handler_end": f"IL_{handler.handler_end:04x}"}
                        if region_kind == DOTNET_EXCEPTION_CATCH and handler.catch_type is not None:
                            exception_row["catch_type"] = reader.describe_token(handler.catch_type)
                        if region_kind == DOTNET_EXCEPTION_FILTER:
                            exception_row["filter_start"] = f"IL_{handler.filter_start:04x}"
                        exception_rows.append(exception_row)
                    exception_lines = ["exception_regions:", render_tsv(exception_rows, _EXCEPTION_COLUMNS)]
                else:
                    exception_lines = ["exception_regions: none"]
                code_start = body.offset + body.header_size
                decoded = {"status": True, "facts_lines": [
                    f"is_static: {'true' if signature['is_static'] else 'false'}",
                    f"return_type: {escape_line_value(signature['return_type'])}",
                    *_render_text_list("parameter_types", signature["parameter_types"], "none"),
                    *_render_text_list("locals", local_types, "none"),
                    *exception_lines],
                    "il_lines": [reader.render_instruction(instruction, code_start) for instruction in body.instructions]}
    finally:
        assembly.close()
    source_path = None
    if view == DOTNET_METHOD_VIEW_SOURCE:
        # 编译器生成的 async / 迭代器 / lambda 方法按确定的生成关系接回源方法，再取其所属类型的源码。
        source_offset = next((link["source_method_file_offset"] for link in index["source_links"]
                              if link["generated_method_file_offset"] == method["file_offset"]), method["file_offset"])
        source_method = next(record for record in index["methods"] if record["file_offset"] == source_offset)
        declaring_type = next(record for record in index["types"]
                              if record["file_offset"] == source_method["declaring_type_file_offset"])
        source_path = declaring_type.get("source_path")
    source_readable = source_path is not None and (content_dir / source_path).is_file()
    # 请求源码且源码可读时，IL 解码失败不挡住源码；关系表来自索引，与本次解码无关。
    if not decoded["status"] and not source_readable:
        return build_failed(f"the method at file_offset={_format_offset(file_offset)} cannot deliver exact CIL: {decoded['detail']}")
    # 出向关系按分组行交付，同一目标与关系只出一条。
    methods_by_offset = {record["file_offset"]: record for record in index["methods"]}
    type_names_by_offset = {record["file_offset"]: record["type_name"] for record in index["types"]}
    metadata_kinds = {record["file_offset"]: kind for kind, records in index["metadata"].items() for record in records}
    metadata_records = {record["file_offset"]: record for records in index["metadata"].values() for record in records}
    strings_by_offset = {record["file_offset"]: record for record in index["strings"]}
    relations: dict[str, list[dict]] = {}
    seen = set()
    # 连回本程序集定义的 MemberRef 在同一指令上另有定义目标行，关系表只列定义，不把一次调用列成两行。
    resolved_member_references = {definition["member_reference_file_offset"] for definition in index["member_definitions"]}
    for reference in index["references"]:
        if (reference["source_method_file_offset"] != method["file_offset"]
                or reference["target_file_offset"] in resolved_member_references):
            continue
        target_kind, target_offset = reference["target_kind"], reference["target_file_offset"]
        relation = _derive_relation(reference["opcode"])
        if (target_kind, target_offset, relation) in seen or target_kind == DOTNET_INDEX_TARGET_TYPE:
            continue
        seen.add((target_kind, target_offset, relation))
        # 指向 metadata 的引用目标都是已索引的 metadata 记录。
        metadata_kind = metadata_kinds[target_offset] if target_kind == DOTNET_INDEX_TARGET_METADATA else None
        if target_kind == DOTNET_INDEX_TARGET_METHOD:
            target = methods_by_offset[target_offset]
            relations.setdefault("calls", []).append({
                "file_offset": _format_offset(target_offset), "method_name": target["method_name"],
                "declaring_type_name": type_names_by_offset[target["declaring_type_file_offset"]], "relation": relation,
                "signature": target["signature"]})
        elif metadata_kind == DOTNET_METADATA_MEMBER_REFERENCE and relation == DOTNET_XREF_RELATION_CALL:
            metadata_record = metadata_records[target_offset]
            relations.setdefault("calls", []).append({
                "file_offset": _format_offset(target_offset), "method_name": metadata_record["member_name"],
                "declaring_type_name": metadata_record["declaring_type_name"], "relation": relation,
                **({"signature": metadata_record["signature"]} if "signature" in metadata_record else {})})
        elif target_kind == DOTNET_INDEX_TARGET_STRING:
            relations.setdefault("strings", []).append({"file_offset": _format_offset(target_offset),
                                                        "value": _render_string_cell(strings_by_offset[target_offset])})
        else:
            data_kind = metadata_kind if metadata_kind in _DATA_REF_KINDS else target_kind
            relations.setdefault(data_kind, []).append({"file_offset": _format_offset(target_offset),
                                                        "name": names[target_offset]})
    relation_units = [*_build_row_units("calls:", relations.get("calls", []),
                                       ("file_offset", "method_name", "declaring_type_name", "relation", "signature"), lambda row: ()),
                      *_build_row_units("strings:", relations.get("strings", []), ("file_offset", "value"), lambda row: ())]
    relation_units += [] if "calls" in relations else [_build_text_unit("calls", "calls: none")]
    relation_units += [] if "strings" in relations else [_build_text_unit("strings", "strings: none")]
    data_units = [unit for kind in _DATA_REF_KINDS
                  for unit in _build_row_units(f"data_refs.{kind}:", relations.get(kind, []), ("file_offset", "name"),
                                              lambda row: ())]
    relation_units += data_units or [_build_text_unit("data_refs", "data_refs: none")]
    totals = {"calls_total": len(relations.get("calls", [])), "strings_total": len(relations.get("strings", [])),
              "data_refs_total": sum(len(relations.get(kind, [])) for kind in _DATA_REF_KINDS)}
    details = [_read_coverage_detail(index, frozenset({DOTNET_INDEX_AREA_METHODS, DOTNET_INDEX_AREA_REFERENCES,
                                                       DOTNET_INDEX_AREA_STRINGS, DOTNET_INDEX_AREA_METADATA,
                                                       DOTNET_INDEX_AREA_RESOURCES}))]
    body_lines = decoded["il_lines"] if decoded["status"] else []
    source_comment = []
    if source_readable:
        body_lines = (content_dir / source_path).read_text(encoding="utf-8").splitlines()
        source_comment = [("source_path", escape_line_value(source_path))]
        if not decoded["status"]:
            details.append(f"exact CIL cannot be decoded ({decoded['detail']}); only the decompiled source is delivered this time and the method header facts are absent")
    elif view == DOTNET_METHOD_VIEW_SOURCE:
        missing = "the declaring type has no uniquely associated decompiled source file" if source_path is None else f"the associated source {source_path} could not be read"
        details.append(f"{missing}; exact IL is delivered instead")
    detail = "; ".join(item for item in details if item is not None) or None
    declaring_offset = method["declaring_type_file_offset"]
    comments: list[tuple[str, object]] = [
        ("method_file_offset", _format_offset(file_offset)), ("method_name", escape_line_value(method["method_name"])),
        ("signature", escape_line_value(method["signature"])),
        ("declaring_type_file_offset", _format_offset(declaring_offset)),
        ("declaring_type_name", escape_line_value(names[declaring_offset])),
        ("body_total_lines", len(body_lines)), *totals.items(), *source_comment]
    # 正文围栏长于正文中最长的反引号串，围栏按窗口闭合，不切断任何一行。
    fence = "`" * max(3, max((len(run) for line in body_lines for run in re.findall("`+", line)), default=0) + 1)
    body_units = [{"section": "body", "section_lines": [], "block": ("body",),
                   "block_lines": [f"# body_start_line: {position}", "Body:", fence], "text": line, "fence": fence}
                  for position, line in enumerate(body_lines)]
    units = [*body_units, *relation_units]
    contents = _pack_windows([f"# {key}: {value}" for key, value in comments],
                             decoded["facts_lines"] if decoded["status"] else [], units,
                             budget_bytes, _BODY_LINES_PER_WINDOW)
    return _build_execution(contents, detail)
