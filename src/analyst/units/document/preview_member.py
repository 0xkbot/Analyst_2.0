import json
import re

import analyst.core.runtime.state as state
from analyst.core.classify.identification import (
    FAMILY_HWP_DOCUMENT,
    FAMILY_OLE_DOCUMENT,
    FAMILY_OOXML_DOCUMENT,
    FAMILY_PDF,
    FAMILY_RTF,
)
from analyst.core.llm.prompt import escape_line_value, fold_long_strings
from analyst.core.runtime.render import render_file_tree
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information
from analyst.units.contract import VBA_STOMPING_CONSISTENT, VBA_STOMPING_MISMATCH
from analyst.units.document.file_info import FORMAT_KEYS_BY_FAMILY
from analyst.units.document.formats.pdf import (
    PDF_ACTION_OWNER_KIND_ACTION,
    PDF_ACTION_OWNER_KIND_ANNOTATION,
    PDF_ACTION_OWNER_KIND_CATALOG,
    PDF_ACTION_OWNER_KIND_FIELD,
    PDF_ACTION_OWNER_KIND_OUTLINE,
    PDF_ACTION_OWNER_KIND_PAGE,
)

_ENCRYPTION_SCOPES = {
    FAMILY_OLE_DOCUMENT: "OLE native content encryption declaration: {}.",
    FAMILY_HWP_DOCUMENT: "HWP native password encryption declaration: {}.",
    FAMILY_PDF: "PDF content requires a user password: {} (permission restrictions alone are not content encryption).",
    FAMILY_OOXML_DOCUMENT: "ZIP outer encryption declaration: {} (ZIP container layer only).",
}
_OWNER_ROLES = {
    PDF_ACTION_OWNER_KIND_CATALOG: "Catalog", PDF_ACTION_OWNER_KIND_PAGE: "Page",
    PDF_ACTION_OWNER_KIND_ANNOTATION: "Annotation", PDF_ACTION_OWNER_KIND_FIELD: "Form field",
    PDF_ACTION_OWNER_KIND_OUTLINE: "Outline", PDF_ACTION_OWNER_KIND_ACTION: "Previous action",
}
_CODE_UNIT_COLUMNS = ("code_unit_ref", "description", "locator")
_TEXT_SECTION_COLUMNS = ("section", "file_offset", "byte_size")
# 首轮的正文导航：节表行数与开头摘录的上限；全文在正文文件里按节回读。
_TEXT_SECTIONS_SHOWN = 40
_TEXT_EXCERPT_BYTES = 2048
_TRIGGERS_COLUMN = "triggers"
_BINDING_COLUMNS = ("Owner role", "Binding field and event", "Script name")
_PARAMETER_COLUMNS = ("Parameter", "Raw value")
_DECLARATION_COLUMNS = ("Declaration kind", "Raw value")
_DECLARED_CODE_COLUMNS = ("Format role", "Module, stream or part source")
_DECLARED_OBJECT_COLUMNS = ("Original name or part", "Structure source")
_EMBEDDED_TREE_COLUMNS = ("name", "control", "control_type", "family", "file_path", "note")
# 首轮小节上限同时是树的预算；围栏与列表标记留出余量。
EMBEDDED_TREE_MAX_BYTES = 32 * 1024
_EMBEDDED_TREE_FRAME_BYTES = 64
_OLE_LINK_COLUMNS = ("locator", "Target", "Sheet", "Sheet hidden declaration", "Autoload declaration")
_HIDDEN_STATES = {0: "false", 1: "hidden", 2: "very hidden"}
_MACRO_SHEET_TYPE = 1
_HWP_LINK_TYPE = 0
# HWP 超链接目标以 URI scheme 或 UNC 开头的是外部目标，其余是文档内引用。
_EXTERNAL_TARGET_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|\\\\")
_EXTERNAL_TARGET_MODE = "External"
# 承载附件处理结局的声明键；全部缺席时内嵌对象导航不出，缺口由限制说明交代。
_OBJECT_DECLARATION_KEYS = {
    FAMILY_OLE_DOCUMENT: frozenset({"embedded_storages", "presentation_storages"}),
    FAMILY_OOXML_DOCUMENT: frozenset({"embedded_parts"}),
    FAMILY_HWP_DOCUMENT: frozenset({"bin_data"}),
    FAMILY_PDF: frozenset({"embedded_objects"}),
    FAMILY_RTF: frozenset({"objects", "trailing_bytes"}),
}
_NO_EMBEDDED_STREAM = "File specification declares no EF embedded stream"
_MISSING_BINDINGS = "The binding declarations of this action were not obtained."
_MISSING_NAME = "(no declared name)"
_STOMPING_METHOD = "Comparison method: the P-code keyword set of the whole VBA project against the source of all modules; the outcome is per project"
_STOMPING_LABELS = {VBA_STOMPING_CONSISTENT: "No stomping indicators detected",
                    VBA_STOMPING_MISMATCH: ("Stomping indicators detected (suspected difference between source and p-code); "
                                 "the content actually executed is given by the VBA p-code disassembly code unit")}


def _build_table(rows: list[dict], columns: tuple[str, ...]) -> dict:  # 表格值；调用方保证 rows 非空
    return {"columns": list(columns), "rows": rows}


def _render_bool(value: bool) -> str:
    return "true" if value else "false"


def _format_pdf_location(location: dict) -> str:
    # 三键全部相等才是同一实际位置，这段文字同时充当同一 Stage 内的关联键。
    return f"object {location['object_number']} {location['generation']}, path {json.dumps(location['path'], ensure_ascii=False)}"


def _build_directory_paths(directory: list[dict]) -> dict[int, str]:
    """CFB 目录编号 → 不含根项的存储/流路径，只用于展示位置。"""
    entries = {entry["directory_id"]: entry for entry in directory}
    paths: dict[int, str] = {}

    def resolve(directory_id: int) -> str:
        if directory_id not in paths:
            entry = entries[directory_id]
            paths[directory_id] = (f"{resolve(entry['parent_directory_id'])}/{entry['name']}".lstrip("/")
                                   if "parent_directory_id" in entry else "")
        return paths[directory_id]

    for directory_id in entries:
        resolve(directory_id)
    return paths


def _project_code_unit(code_unit: dict) -> dict:
    row = {"code_unit_ref": code_unit["code_unit_ref"], "description": code_unit["description"],
           "locator": code_unit["locator"]}
    # [] 是判定完成且没有触发，写 none；不适用的正文没有这个键，单元格留空。
    if "triggers" in code_unit:
        row[_TRIGGERS_COLUMN] = ", ".join(code_unit["triggers"]) or "none"
    return row


def _render_triggered_code(code_unit: dict) -> str:
    data = (state.g_content_dir / code_unit["file_path"]).read_bytes()
    # 正文里的 file_offset 是代码正文文件内的偏移，回读要用这里给出的 file_path。
    header = [f"# code_unit_ref: {escape_line_value(code_unit['code_unit_ref'])}",
              f"# file_path: {escape_line_value(code_unit['file_path'])}"]
    body = fold_long_strings(data, 0, "file_offset", "runtime__read_bytes").removesuffix("\n") if data else "The code body is empty."
    return "\n".join([*header, body])


def _list_target_parameters(target: dict) -> list[dict]:
    rows = []
    for key, value in target.items():
        # FileSpecification 用 F/UF 这样的固定字段路径表达嵌套归属。
        if type(value) is dict:
            rows.extend({"Parameter": f"{key}/{name}", "Raw value": item} for name, item in value.items())
        else:
            rows.append({"Parameter": key, "Raw value": value})
    return rows


def _render_bindings(bindings: list[dict]) -> str:
    if not bindings:
        return "none"
    rows = []
    for binding in bindings:
        role = _OWNER_ROLES[binding["owner_kind"]]
        if binding["owner_kind"] == PDF_ACTION_OWNER_KIND_ACTION:
            role = f"{role} ({_format_pdf_location(binding['owner_location'])})"
        row = {"Owner role": role, "Binding field and event": " ".join([binding["source"], *([binding["event"]] if "event" in binding else [])])}
        if "name" in binding:
            row["Script name"] = binding["name"]
        elif "name_hex" in binding:
            row["Script name"] = f"not reliably decoded, raw bytes {binding['name_hex']}"
        rows.append(row)
    return _build_table(rows, _BINDING_COLUMNS)


def _build_embedded_leaf(directories: tuple[str, ...], name: str, record: dict, index: int, host: str | None,
                         notes: list[str]) -> dict:
    """record 是承载处理结局的那条声明；notes 是叶子自带的说明（原名、流名等），结局 detail 排在其后。"""
    row = {"name": name}
    if "control" in record:
        # 控件只由宿主装载：写控件名与类型；类型名读不到时用 class_id。
        control = record["control"]
        if "name" in control:
            row["control"] = control["name"]
        if "type_name" in control:
            row["control_type"] = control["type_name"]
        elif "class_id" in control:
            row["control_type"] = control["class_id"]
    if "file_path" in record:
        target = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(record["file_path"]))
        # 控件只由宿主装载，持久化部件的类型不是独立对象身份，不写 family。
        if "control" not in record:
            row["family"] = target["family"]
        # 嵌套复合文件的链接目标由子 Stage 的基础解析声明，这里只引用。
        notes = [*notes, *(f"OLE link target {storage['link_target']} declared in {record['file_path']}"
                           for storage in target["file_view"].get("embedded_storages", []) if "link_target" in storage)]
    elif "family" in record:
        row["family"] = record["family"]
    notes = [*notes, *([record["detail"]] if "detail" in record else [])]
    if notes:
        row["note"] = "; ".join(notes)
    return {"directories": directories, "row": row, "key": (index,), "notes": [], "file_path": record.get("file_path"),
            "shared_note": f"# loaded by {escape_line_value(host)}" if host else None, "pinned": False}


def project_document_stage(stage: dict) -> dict:  # {facts, limitations}
    """文档对象投影与整体限制说明；成员预览把限制交成 details，首轮把它们放进“已知抽取限制”。"""
    family = stage["family"]
    file_view = stage["file_view"]
    paths = _build_directory_paths(file_view.get("directory", []))
    code_units_by_ref = {code_unit["code_unit_ref"]: code_unit for code_unit in file_view.get("code_units", [])}
    facts: dict[str, object] = build_file_information(stage, [])
    if "encrypted" in file_view and family in _ENCRYPTION_SCOPES:
        facts["Encryption declaration"] = _ENCRYPTION_SCOPES[family].format(_render_bool(file_view["encrypted"]))
    node_id = state.g_file_graph.get_node_of_stage(stage["stage_id"])["node_id"]
    origin_lines = []
    # 同一 Node 的成员是 origin 加 advance 链，编号更小的就是当前形态的实际前序。
    for predecessor in state.g_file_graph.list_stages_of_node(node_id):
        if predecessor["stage_id"] == stage["stage_id"]:
            break
        # 只有 OLE 与 PDF 的 encrypted 表示内容加密，也只有它们按默认口令解密推进。
        if predecessor["family"] in (FAMILY_OLE_DOCUMENT, FAMILY_PDF) and predecessor["file_view"].get("encrypted") is True:
            origin_lines.append(f"Source file {predecessor['relative_path']} has encrypted content; the current file is produced from it.")
    if origin_lines:
        facts["Encryption facts of the original carrier"] = "\n".join(origin_lines)
    reading_conditions = [f"{label}: {_render_bool(file_view[key])}"
                          for key, label in (("compressed", "Document-level compressed declaration"), ("distribution_document", "Distribution document declaration"))
                          if key in file_view]
    if family == FAMILY_HWP_DOCUMENT and reading_conditions:
        facts["HWP content reading conditions"] = "\n".join(reading_conditions)
    # 已有抽取产物时代码由 code_units 导航；原始代码声明与它无可靠一一对应，不并列成两份。
    is_extracted = "code_units" in file_view
    if is_extracted:
        declared_code = []
    elif family == FAMILY_PDF:
        declared_code = [{"Format role": f"JavaScript {declaration['object_type']}",
                          "Module, stream or part source": f"{_format_pdf_location(declaration['location'])}; owning action "
                                               f"{_format_pdf_location(declaration['action_location'])}"}
                         for declaration in file_view.get("code_declarations", [])]
    elif family == FAMILY_OOXML_DOCUMENT:
        declared_code = [{"Format role": "VBA project or macro sheet part", "Module, stream or part source": part["member_name"]}
                         for part in file_view.get("code_parts", [])]
    else:
        declared_code = ([{"Format role": f"VBA module {module['name']}", "Module, stream or part source": paths[module["stream_directory_id"]]}
                          for module in file_view.get("vba_modules", [])]
                         + [{"Format role": f"Macro sheet {sheet['name']}", "Module, stream or part source": paths[sheet["stream_directory_id"]]}
                            for sheet in file_view.get("sheets", []) if sheet["sheet_type"] == _MACRO_SHEET_TYPE])
    if declared_code:
        facts["Declared code"] = _build_table(declared_code, _DECLARED_CODE_COLUMNS)
    # 每个基础动作一组：挂载取 bindings，参数取 target，正文导航取 action_location 指向本动作且带 code_unit_ref 的代码声明。
    pdf_groups = []
    if family == FAMILY_PDF:
        for action in file_view.get("actions", []):
            group = {"Action location": _format_pdf_location(action["location"]), "Action type": action["action_type"],
                     "Declared bindings": _render_bindings(action["bindings"]) if "bindings" in action else _MISSING_BINDINGS}
            if "target" in action:
                group["Action parameters"] = _build_table(_list_target_parameters(action["target"]), _PARAMETER_COLUMNS)
            refs = list(dict.fromkeys(declaration["code_unit_ref"] for declaration in file_view.get("code_declarations", [])
                                      if declaration["action_location"] == action["location"] and "code_unit_ref" in declaration))
            if refs:
                group["Code unit navigation"] = _build_table([_project_code_unit(code_units_by_ref[ref]) for ref in refs],
                                                           _CODE_UNIT_COLUMNS)
            pdf_groups.append(group)
    grouped_refs = {declaration["code_unit_ref"] for declaration in file_view.get("code_declarations", [])
                    if "code_unit_ref" in declaration}
    if is_extracted:
        navigable = [_project_code_unit(code_unit) for code_unit in file_view["code_units"]
                     if code_unit["code_unit_ref"] not in grouped_refs]
        columns = _CODE_UNIT_COLUMNS + ((_TRIGGERS_COLUMN,) if any(_TRIGGERS_COLUMN in row for row in navigable) else ())
        if navigable or not file_view["code_units"]:
            facts["Code unit navigation"] = (_build_table(navigable, columns) if navigable
                                             else "This extraction obtained zero code units.")
        triggered = [code_unit for code_unit in file_view["code_units"] if code_unit.get("triggers")]
        if triggered:
            facts["Auto-triggered code"] = [_render_triggered_code(code_unit) for code_unit in triggered]
    if file_view.get("vba_stomping"):
        facts["VBA stomping comparison"] = {**_build_table([
            {"Project": entry["locator"], "Comparison outcome": _STOMPING_LABELS[entry["comparison"]]}
            for entry in file_view["vba_stomping"]], ("Project", "Comparison outcome")), "notes": [_STOMPING_METHOD]}
    if pdf_groups:
        facts["PDF actions and bindings"] = pdf_groups
    # 原始关系与字段声明统一成 {来源, 声明种类, 原值} 再按来源分组；OOXML 外部关系归“外部关系”一节。
    relationship_files = {relationship_file["member_name"]: relationship_file for relationship_file in file_view.get("relationships", [])}
    external_relations, internal_references = [], []
    if family == FAMILY_OOXML_DOCUMENT:
        declarations = [{"Source": field["member_name"], "Declaration kind": field["source"], "Raw value": field["value"]}
                        for field in file_view.get("declared_fields", [])]
        external_relations = [{"Source part": relationship_file.get("source_member_name", relationship_file["member_name"]),
                               "Raw target": entry["target"]}
                              for relationship_file in relationship_files.values() for entry in relationship_file.get("entries", [])
                              if entry.get("target_mode") == _EXTERNAL_TARGET_MODE]
    elif family == FAMILY_HWP_DOCUMENT:
        declarations = [{"Source": f"field control in {paths[field['location']['stream_directory_id']]}",
                         "Declaration kind": field["control_id"], "Raw value": field["instruction"]}
                        for field in file_view.get("declared_fields", [])]
        for field in file_view.get("declared_fields", []):
            if "target" in field:
                reference = {"Source part": f"hyperlink field in {paths[field['location']['stream_directory_id']]}",
                             "Raw target": field["target"]}
                if _EXTERNAL_TARGET_PATTERN.match(field["target"]):
                    external_relations.append(reference)
                else:
                    internal_references.append({"Source part": reference["Source part"], "Target member": field["target"]})
        external_relations += [{"Source part": f"BinData link in {paths[item['location']['stream_directory_id']]}", "Raw target": item[key]}
                               for item in file_view.get("bin_data", []) if item["type"] == _HWP_LINK_TYPE
                               for key in ("link_absolute_path", "link_relative_path") if key in item]
    elif family == FAMILY_OLE_DOCUMENT:
        declarations = [{"Source": paths[field["stream_directory_id"]], "Declaration kind": field["source"], "Raw value": field["value"]}
                        for field in file_view.get("declared_fields", [])]
    elif family == FAMILY_RTF:
        declarations = [{"Source": "RTF field", "Declaration kind": "fldinst", "Raw value": field["instruction"]}
                        for field in file_view.get("fields", [])]
    else:
        declarations = []
    declarations_by_source: dict[str, list[dict]] = {}
    for declaration in declarations:
        declarations_by_source.setdefault(declaration["Source"], []).append(declaration)
    if declarations_by_source:
        facts["Raw relationship and field declarations"] = [{"Source": source, "Declarations": _build_table(rows, _DECLARATION_COLUMNS)}
                                 for source, rows in declarations_by_source.items()]
    if external_relations:
        facts["External relationships"] = _build_table(external_relations, ("Source part", "Raw target"))
    if file_view.get("dde_fields"):
        facts["DDE instructions"] = _build_table([{"locator": field["locator"], "Instruction text": field["instruction"]}
                                      for field in file_view["dde_fields"]], ("locator", "Instruction text"))
    # 链接目标、所属表与自动加载都在同一条对象存储声明上；隐藏状态按表名读同名 BoundSheet8。
    hidden_states = {sheet["name"]: sheet["hidden_state"] for sheet in file_view.get("sheets", [])}
    ole_links = []
    for storage in file_view.get("embedded_storages", []):
        if {"link_target", "sheet_name", "autoload"}.isdisjoint(storage):
            continue
        row = {"locator": paths[storage["directory_id"]] or "(root storage)"}
        if "link_target" in storage:
            row["Target"] = storage["link_target"]
        if "sheet_name" in storage:
            row["Sheet"] = storage["sheet_name"]
            if storage["sheet_name"] in hidden_states:
                row["Sheet hidden declaration"] = _HIDDEN_STATES.get(hidden_states[storage["sheet_name"]],
                                                                     str(hidden_states[storage["sheet_name"]]))
        if "autoload" in storage:
            row["Autoload declaration"] = _render_bool(storage["autoload"])
        ole_links.append(row)
    if ole_links:
        facts["OLE links and autoload"] = _build_table(ole_links, _OLE_LINK_COLUMNS)
    if internal_references:
        facts["Internal references"] = _build_table(internal_references, ("Source part", "Target member"))
    bin_data_by_id = {item["bin_data_id"]: item for item in file_view.get("bin_data", []) if "bin_data_id" in item}
    if family == FAMILY_HWP_DOCUMENT:
        # 抽取后已随 BinData 叶子交付的控件不再重复；只剩引用悬空的控件。
        declared_objects = [{"Original name or part": f"BinData {declared['bin_data_id']} (no BIN_DATA declaration with this ID)"
                             if declared["bin_data_id"] not in bin_data_by_id
                             else paths[bin_data_by_id[declared["bin_data_id"]]["directory_id"]]
                             if "directory_id" in bin_data_by_id[declared["bin_data_id"]]
                             else f"BinData {declared['bin_data_id']} (target stream not uniquely confirmed)",
                             "Structure source": f"OLE object control in {paths[declared['location']['stream_directory_id']]}"}
                            for declared in file_view.get("embedded_objects", [])
                            if not is_extracted or declared["bin_data_id"] not in bin_data_by_id]
    elif is_extracted:
        declared_objects = []
    elif family == FAMILY_OLE_DOCUMENT:
        declared_objects = ([{"Original name or part": storage.get("name", _MISSING_NAME),
                              "Structure source": f"storage {paths[storage['directory_id']] or '(root storage)'}"}
                             for storage in file_view.get("embedded_storages", [])]
                            + [{"Original name or part": _MISSING_NAME,
                                "Structure source": f"PowerPoint Document storage record at offset 0x{storage['record_stream_offset']:x}"}
                               for storage in file_view.get("presentation_storages", [])])
    elif family == FAMILY_OOXML_DOCUMENT:
        declared_objects = [{"Original name or part": part["member_name"],
                             "Structure source": f"relationship {part['relationship_id']} in {part['relationships_member_name']}"}
                            for part in file_view.get("embedded_parts", [])]
    elif family == FAMILY_PDF:
        declared_objects = [{"Original name or part": embedded.get("unicode_name", embedded.get("name", _MISSING_NAME)),
                             "Structure source": f"file specification at {_format_pdf_location(embedded['location'])}"}
                            for embedded in file_view.get("embedded_objects", [])]
    else:
        declared_objects = [{"Original name or part": rtf_object.get("name", rtf_object.get("class_name", _MISSING_NAME)),
                             "Structure source": " ".join(["RTF object group", *([rtf_object["object_type"]] if "object_type" in rtf_object else [])])}
                            for rtf_object in file_view.get("objects", [])]
    if declared_objects:
        facts["Declared embedded objects"] = _build_table(declared_objects, _DECLARED_OBJECT_COLUMNS)
    if is_extracted:
        # 承载处理结局的声明按其结构位置挂成容器文件树；宿主写成同目录共享注释，HWP 每个引用控件一片叶子。
        leaves = []
        if family == FAMILY_OLE_DOCUMENT:
            for storage in file_view.get("embedded_storages", []):
                segments = (paths[storage["directory_id"]] or "(root storage)").split("/")
                leaves.append(_build_embedded_leaf(tuple(segments[:-1]), segments[-1], storage, len(leaves), None,
                                                   [f"original name {storage['name']}"] if "name" in storage else []))
            leaves += [_build_embedded_leaf((), f"PowerPoint Document storage record @0x{storage['record_stream_offset']:x}",
                                            storage, len(leaves) + index, None, [])
                       for index, storage in enumerate(file_view.get("presentation_storages", []))]
        elif family == FAMILY_OOXML_DOCUMENT:
            for part in file_view.get("embedded_parts", []):
                # 控件以其持久化部件的位置出现；没有持久化部件时是声明部件本身。
                segments = part.get("binary_member_name", part["member_name"]).split("/")
                host = relationship_files[part["relationships_member_name"]].get("source_member_name")
                leaves.append(_build_embedded_leaf(tuple(segments[:-1]), segments[-1], part, len(leaves), host, []))
        elif family == FAMILY_HWP_DOCUMENT:
            for item in file_view.get("bin_data", []):
                if item["type"] == _HWP_LINK_TYPE:
                    continue
                segments = (paths[item["directory_id"]] if "directory_id" in item
                            else f"BinData/BIN{item['bin_data_id']:04X}.{item.get('extension', '')}").split("/")
                notes = [f"original name {item['name']}"] if "name" in item else []
                hosts = [f"OLE object control in {paths[declared['location']['stream_directory_id']]}"
                         for declared in file_view.get("embedded_objects", []) if declared["bin_data_id"] == item["bin_data_id"]]
                leaves += [_build_embedded_leaf(tuple(segments[:-1]), segments[-1], item, len(leaves) + index, host, notes)
                           for index, host in enumerate(hosts or [None])]
        elif family == FAMILY_PDF:
            for embedded in file_view.get("embedded_objects", []):
                streams = embedded.get("streams", [])
                # F 与 UF 常指向同一流：叶子取第一条已登记的流，否则取第一条带说明的流。
                record = next((stream for stream in streams if "file_path" in stream), streams[0] if streams else {"detail": _NO_EMBEDDED_STREAM})
                name = embedded.get("unicode_name", embedded.get("name", f"file specification at {_format_pdf_location(embedded['location'])}"))
                leaves.append(_build_embedded_leaf((), name, record, len(leaves), None, []))
        else:
            leaves += [_build_embedded_leaf((), rtf_object.get("name", rtf_object.get("class_name", f"RTF object group @0x{rtf_object['file_offset']:x}")),
                                            rtf_object, index, None, []) for index, rtf_object in enumerate(file_view.get("objects", []))]
            leaves += [_build_embedded_leaf((), f"Bytes appended after the RTF root group @0x{file_range['file_offset']:x}, {file_range['size']} bytes",
                                            file_range, len(leaves) + index, None, [])
                       for index, file_range in enumerate(file_view.get("trailing_bytes", []))]
        base = f"{stage['relative_path']}.extracted"
        for leaf in leaves:
            # 登记在 <base>/<树路径> 的对象由树给出位置，只有路径对不上时才写实际 file_path。
            if leaf["file_path"] is not None and leaf["file_path"] != "/".join([base, *leaf["directories"], leaf["row"]["name"]]):
                leaf["row"]["file_path"] = leaf["file_path"]
        if leaves:
            head = f"# Paths are relative to {escape_line_value(base)}/; file_path is listed only when the registered path differs"
            tail_size = len("# 9999 more embedded objects not shown; list them with runtime__list_files".encode("utf-8"))
            # 没有任何叶子取得值的列不出。
            embedded_columns = tuple(column for column in _EMBEDDED_TREE_COLUMNS if any(column in leaf["row"] for leaf in leaves))
            file_tree = render_file_tree(leaves, embedded_columns, {}, EMBEDDED_TREE_MAX_BYTES - _EMBEDDED_TREE_FRAME_BYTES
                                                - len(head.encode("utf-8")) - tail_size - 2)
            hidden = file_tree["hidden"]
            tail = [f"# {hidden} more embedded objects not shown; list them with runtime__list_files"] if hidden else []
            facts["Embedded object navigation"] = "\n".join([head, *file_tree["lines"], *tail])
        elif not _OBJECT_DECLARATION_KEYS[family].isdisjoint(file_view):
            facts["Embedded object navigation"] = "No embedded objects were declared."
    elif "trailing_bytes" in file_view:
        # 抽取结果缺席时只陈述原始尾随声明，不输出内部范围。
        facts["RTF trailing content"] = (f"Format parsing confirmed {len(file_view['trailing_bytes'])} segments of appended bytes after the root group "
                               "structure; extraction results were not obtained, so their types and file paths are unknown."
                               if file_view["trailing_bytes"] else "none")
    if "document_text" in file_view:
        document_text = file_view["document_text"]
        if not document_text["sections"]:
            facts["Document text"] = "Text extraction found no visible text in this document."
        else:
            text_facts = {}
            if "file_path" in document_text:
                text_facts["file_path"] = document_text["file_path"]
                text_facts["Reading"] = "read one section with runtime__read_bytes view=utf-8, using its file_offset and byte_size as the range"
            sections = document_text["sections"]
            text_facts["Sections"] = _build_table([{"section": section["title"], "file_offset": f"{section['file_offset']:#x}",
                                                    "byte_size": section["byte_size"]} for section in sections[:_TEXT_SECTIONS_SHOWN]],
                                                  _TEXT_SECTION_COLUMNS)
            if len(sections) > _TEXT_SECTIONS_SHOWN:
                text_facts["Sections not shown"] = f"{len(sections) - _TEXT_SECTIONS_SHOWN} more sections; their titles are lines starting with # in the text file"
            if "file_path" in document_text:
                with (state.g_content_dir / document_text["file_path"]).open("rb") as text_file:
                    excerpt = text_file.read(_TEXT_EXCERPT_BYTES + 1)
                # 摘录截到上限内最后一个完整行；首行本身超过上限时才在字节处截断。
                if len(excerpt) > _TEXT_EXCERPT_BYTES:
                    excerpt = excerpt[:_TEXT_EXCERPT_BYTES]
                    line_end = excerpt.rfind(b"\n")
                    excerpt = excerpt[:line_end] if line_end > 0 else excerpt
                text_facts["Beginning of the text"] = excerpt.decode("utf-8", "ignore")
            if "detail" in document_text:
                text_facts["Not obtained"] = document_text["detail"]
            facts["Document text"] = text_facts
    if "code_units" in file_view:
        limitations = list(file_view["extraction_observations"])
    else:
        limitations = ["Document extraction did not complete; code bodies, trigger interpretation and embedded object paths are absent."]
    if not any(key in file_view for key in FORMAT_KEYS_BY_FAMILY[family]):
        limitations.append("Basic parse data for the current format was not obtained; format declarations, code and embedded object declarations are absent.")
    if "parse_observations" in file_view:
        limitations.extend(f"Basic parsing incomplete: {warning}" for warning in file_view["parse_observations"])
    return {"facts": facts, "limitations": limitations}


async def preview_document_member(file_path: str) -> dict:  # {facts, diagnostics}
    projection = project_document_stage(
        state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path)))
    facts = projection["facts"]
    if projection["limitations"]:
        facts[PREVIEW_DETAILS_KEY] = "\n".join(projection["limitations"])
    return {"facts": facts, "diagnostics": []}
