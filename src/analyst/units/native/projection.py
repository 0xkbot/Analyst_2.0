from analyst.core.contract import StageId, read_id_number
from analyst.core.graph.file_graph import FileGraph
from analyst.core.llm.prompt import escape_line_value

PAYLOAD_ORIGIN_RESOURCE = "resource"
PAYLOAD_ORIGIN_OVERLAY = "overlay"
PAYLOAD_ORIGIN_EMBEDDED_PE = "embedded_pe"
PAYLOAD_ORIGIN_MANAGED_RESOURCE = "managed_resource"
PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE = "nativeaot_resource"
# PE 承载的载荷与 .NET 托管嵌入资源分节展示；NativeAOT 资源随 PE 载荷展示。
PE_PAYLOAD_ORIGINS = frozenset({PAYLOAD_ORIGIN_RESOURCE, PAYLOAD_ORIGIN_OVERLAY, PAYLOAD_ORIGIN_EMBEDDED_PE,
                                PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE})
MANAGED_PAYLOAD_ORIGINS = frozenset({PAYLOAD_ORIGIN_MANAGED_RESOURCE})
_ORIGIN_LABELS = {PAYLOAD_ORIGIN_RESOURCE: "Win32 resources", PAYLOAD_ORIGIN_OVERLAY: "Overlay",
                  PAYLOAD_ORIGIN_EMBEDDED_PE: "Embedded PE", PAYLOAD_ORIGIN_MANAGED_RESOURCE: "Managed embedded resources",
                  PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE: "NativeAOT .resources entries"}
# 来源是分组行，不作为列重复；Win32 资源另有 类型/名称/语言 身份列，托管与 NativeAOT 资源另有资源名列。
_PAYLOAD_COLUMNS = ["Resource identity", "Resource name", "file_offset", "Size (bytes)", "Head bytes", "file_path", "family", "Detail"]
# 未发布且声明不大于此值的资源不进首轮表；完整目录由 ida__list_pe_resources 分页读取。
RESOURCE_DISPLAY_MIN_SIZE = 512
# payload_results 在内嵌 PE 扫描走完后才发布，存在即说明声明载荷之外的 MZ 已全部检查。
_EMBEDDED_PE_SCAN_NOTES = ["Every MZ outside the listed payloads was checked for a valid PE structure",
                           "No Embedded PE group means no valid embedded PE was found"]


def _list_chain_stages(file_graph: FileGraph, stage_id: StageId) -> list[dict]:
    # A Node's stages form one advance chain, so ascending StageId up to the target is origin → target.
    stage_number = read_id_number(stage_id)
    node_id = file_graph.get_node_of_stage(stage_id)["node_id"]
    return [stage for stage in file_graph.list_stages_of_node(node_id) if read_id_number(stage["stage_id"]) <= stage_number]


def render_header_defect_lines(file_graph: FileGraph, stage_id: StageId) -> list[str]:
    """同一对象各形态的头部缺陷；没有缺陷不出行，只有一个来源形态时不重复路径。"""
    defects = {stage["relative_path"]: stage["file_view"]["header_defects"]
               for stage in _list_chain_stages(file_graph, stage_id) if stage["file_view"].get("header_defects")}
    return [f"Header defect ({escape_line_value(path)}): {escape_line_value(defect)}" if len(defects) > 1
            else f"Header defect: {escape_line_value(defect)}"
            for path, path_defects in defects.items() for defect in path_defects]


def _is_navigable_payload(payload: dict) -> bool:
    return "file_path" in payload or "resource_identity" not in payload or payload["size"] > RESOURCE_DISPLAY_MIN_SIZE


def _project_payload_row(file_graph: FileGraph, payload: dict) -> dict:
    row = {"origin": payload["origin"], "Size (bytes)": payload["size"]}
    if "resource_identity" in payload:
        identity = payload["resource_identity"]
        row["Resource identity"] = f"{identity['type']}/{identity['name']}/{identity['language']}"
    if "resource_name" in payload:
        row["Resource name"] = payload["resource_name"]
    if "offset" in payload:
        row["file_offset"] = f"0x{payload['offset']:x}"
    if "head_hex" in payload:
        row["Head bytes"] = payload["head_hex"]
    if "file_path" in payload:
        row["file_path"] = payload["file_path"]
        row["family"] = file_graph.get_stage(file_graph.get_stage_id_by_relative_path(payload["file_path"]))["family"]
    elif "family" in payload:
        row["family"] = payload["family"]
    if "detail" in payload:
        row["Detail"] = payload["detail"]
    return row


def project_payload_groups(rows: list[dict]) -> list[dict]:
    """按来源分组的表格值：来源（origin 键）的展示标签是表前注释，每组只含本组实际有值的列；组按首次出现顺序排列。"""
    groups: dict[str, list[dict]] = {}
    for row in rows:
        groups.setdefault(row["origin"], []).append(row)
    return [{"notes": [f"Origin: {_ORIGIN_LABELS[origin]}"],
             "columns": [column for column in _PAYLOAD_COLUMNS if any(column in member for member in members)], "rows": members}
            for origin, members in groups.items()]


def project_payload_results(file_graph: FileGraph, stage_id: StageId, origins: frozenset[str]) -> list[dict] | None:
    """同一 Node 起点至目标 Stage 各源 file_view.payload_results 的导航表组；没有任何源 Stage
    保存 origins 涉及的结果时为 None，结果存在但没有可导航行时为空列表。只投影 origins 内的来源；多个源时每组表前注明源文件，
    已发布目标排在组前。"""
    sources = []
    checked = False
    for stage in _list_chain_stages(file_graph, stage_id):
        file_view = stage["file_view"]
        if "payload_results" not in file_view:
            continue
        checked = True
        payloads = sorted((payload for payload in file_view["payload_results"]
                           if payload["origin"] in origins and _is_navigable_payload(payload)),
                          key=lambda payload: "file_path" not in payload)
        if payloads:
            sources.append((stage["relative_path"],
                            project_payload_groups([_project_payload_row(file_graph, payload) for payload in payloads])))
    if not checked:
        return None
    tables = [{**table, "notes": [f"Source file: {escape_line_value(path)}", *table["notes"]]} if len(sources) > 1 else table
              for path, groups in sources for table in groups]
    if tables and PAYLOAD_ORIGIN_EMBEDDED_PE in origins:
        tables[0]["notes"] = [*_EMBEDDED_PE_SCAN_NOTES, *tables[0]["notes"]]
    return tables
