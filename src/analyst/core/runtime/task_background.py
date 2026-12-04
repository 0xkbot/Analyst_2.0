import analyst.core.runtime.state as state
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TASK_ID_PREFIX,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import (
    TASK_EDGE_KIND_BRANCH,
    TASK_STATUS_CANCEL,
    TASK_STATUS_COMPLETED,
    TASK_STATUS_FAILED,
)

_TASK_INDEX_COLUMNS = ["task_id", "file_path", "status", "reason"]
_ANCESTOR_INDEX_COLUMNS = ["task_id", "file_path", "status", "handed_to", "reason"]
_FILE_SOURCE_COLUMNS = ["source_file_path", "file_path", "kind", "description"]
_OUTCOME_INDEX_COLUMNS = ["task_id", "file_path", "label", "confidence"]
_BLOCKED_REASONS = {
    TASK_STATUS_FAILED: "The downstream task failed; no conclusion was obtained.",
    TASK_STATUS_CANCEL: "The downstream task was cancelled; no conclusion was obtained.",
}


def _project_rows(rows: list[dict], columns: list[str]) -> dict | str:
    return {"columns": columns, "rows": rows} if rows else "none"


def _sort_by_task_number(records: list[dict]) -> list[dict]:
    return sorted(records, key=lambda record: read_id_number(record["task_id"]))


def _read_task_stage_id(task: dict) -> str:
    """任务的唯一定位 Stage：已启动取实际分析输入，未启动取同 Node 的链尾，即启动后将分析的对象。"""
    task_view = task["task_view"]
    if "analysis_stage_id" in task_view:
        return task_view["analysis_stage_id"]
    return state.g_file_graph.get_current_stage(state.g_file_graph.get_node_of_stage(task["stage_id"])["node_id"])["stage_id"]


def read_task_file_path(task: dict) -> str:
    return state.g_file_graph.get_stage(_read_task_stage_id(task))["relative_path"]


def _locate_task(task: dict) -> dict[str, object]:
    stage = state.g_file_graph.get_stage(_read_task_stage_id(task))
    return {"task_id": task["task_id"], "file_path": stage["relative_path"], "family": stage["family"],
            "status": task["status"]}


def read_edge_reason(task_edge: dict) -> str | None:
    """模型点名的边带 reason；自动受理的边只有 file_edge_id，取该文件边由生产方写成来历事实句的 description。"""
    attributes = task_edge["attributes"]
    if "reason" in attributes:
        return attributes["reason"]
    if "file_edge_id" in attributes:
        file_attributes = state.g_file_graph.get_edge(attributes["file_edge_id"])["attributes"]
        if "description" in file_attributes:
            return file_attributes["description"]
    return None


def _build_relation_row(related: dict, task_edge: dict) -> dict:
    row = _locate_task(related)
    reason = read_edge_reason(task_edge)
    if reason is not None:
        row["reason"] = reason
    return row


def _build_relation_rows(related_edges: list[dict], tasks_by_number: dict[int, dict]) -> list[dict]:  # related_edges: [{task_number, task_edge}]
    return [_build_relation_row(tasks_by_number[related["task_number"]], related["task_edge"]) for related in related_edges]


def project_dependency(task_edge: dict, target: dict) -> dict:  # {group, projection}
    """target 已终态：调用方先等待它，再投影成 task_results 或 blocked 一项。"""
    projection = {"edge_id": task_edge["edge_id"], "task_id": target["task_id"]}
    if target["status"] == TASK_STATUS_COMPLETED:
        return {"group": "task_results", "projection": {**projection, "verdict": target["verdict"]}}
    return {"group": "blocked", "projection": {**projection, "reason": _BLOCKED_REASONS[target["status"]]}}


def _build_dependency_context(outcome: dict) -> dict:
    task_edge = state.g_task_graph.get_edge(outcome["edge_id"])
    context = {"requested_by": build_id(TASK_ID_PREFIX, split_edge_id(task_edge["edge_id"])["source_number"])}
    reason = read_edge_reason(task_edge)
    if reason is not None:
        context["reason" if "reason" in task_edge["attributes"] else "file_source"] = reason
    return context


def build_outcome_sections(task_results: list[dict], blocked: list[dict]) -> dict[str, object]:
    task_results = _sort_by_task_number(task_results)
    blocked = _sort_by_task_number(blocked)
    if not task_results and not blocked:
        return {}
    index_rows, details = [], {}
    for task_result in task_results:
        verdict = task_result["verdict"]
        task_id = task_result["task_id"]
        if task_id not in details:
            file_path = read_task_file_path(state.g_task_graph.get_task(task_id))
            index_rows.append({"task_id": task_id, "file_path": file_path, "label": verdict["label"],
                               "confidence": verdict["confidence"]})
            details[task_id] = {"file_path": file_path, "dependencies": [], "report": verdict["report"]}
        details[task_id]["dependencies"].append(_build_dependency_context(task_result))
    blocked_details = {}
    for item in blocked:
        task_id = item["task_id"]
        if task_id not in blocked_details:
            blocked_details[task_id] = {"file_path": read_task_file_path(state.g_task_graph.get_task(task_id)),
                                        "dependencies": [], "reason": item["reason"]}
        blocked_details[task_id]["dependencies"].append(_build_dependency_context(item))
    sections: dict[str, object] = {
        "Downstream outcome index": {"columns": _OUTCOME_INDEX_COLUMNS, "rows": index_rows} if index_rows else []}
    if details:
        sections["Downstream task details"] = details
    sections["Downstream tasks without a conclusion"] = blocked_details if blocked_details else []
    return sections


def _list_relation_edges(task_number: int) -> dict:  # {parent_edges, child_edges, sibling_edges}
    """父边与子边各为 [{task_number: 对端号, task_edge}]，兄弟边为兄弟号 → 共享父的首条边，均来自 TaskGraph 真实边。"""
    task_edges = [{**split_edge_id(task_edge["edge_id"]), "task_edge": task_edge} for task_edge in state.g_task_graph.list_edges()]
    parent_edges = [{"task_number": edge["source_number"], "task_edge": edge["task_edge"]} for edge in task_edges if edge["target_number"] == task_number]
    child_edges = [{"task_number": edge["target_number"], "task_edge": edge["task_edge"]} for edge in task_edges if edge["source_number"] == task_number]
    parent_numbers = {parent["task_number"] for parent in parent_edges}
    sibling_edges: dict[int, dict] = {}
    for edge in task_edges:
        if edge["source_number"] in parent_numbers and edge["target_number"] != task_number:
            sibling_edges.setdefault(edge["target_number"], edge["task_edge"])
    return {"parent_edges": parent_edges, "child_edges": child_edges, "sibling_edges": sibling_edges}


def build_child_task_index(task_id: TaskId) -> dict | None:
    """footer 每轮重投首轮的 Child task index：同一行构造，状态为当轮现读；没有出边时缺席。"""
    child_edges = _list_relation_edges(read_id_number(task_id))["child_edges"]
    if not child_edges:
        return None
    tasks_by_number = {read_id_number(listed["task_id"]): listed for listed in state.g_task_graph.list_tasks()}
    return {"columns": _TASK_INDEX_COLUMNS, "rows": _build_relation_rows(child_edges, tasks_by_number)}


def list_history_task_ids(task_id: TaskId) -> list[TaskId]:
    relation_edges = _list_relation_edges(read_id_number(task_id))
    related_numbers = sorted({*(related["task_number"] for related in [*relation_edges["parent_edges"], *relation_edges["child_edges"]]),
                              *relation_edges["sibling_edges"]})
    related_ids = [build_id(TASK_ID_PREFIX, number) for number in related_numbers]
    return [related_id for related_id in related_ids if state.g_task_graph.get_task(related_id)["status"] == TASK_STATUS_COMPLETED]


def build_task_background(task_id: TaskId) -> dict[str, object]:
    task_graph, file_graph = state.g_task_graph, state.g_file_graph
    task = task_graph.get_task(task_id)
    tasks_by_number = {read_id_number(listed["task_id"]): listed for listed in task_graph.list_tasks()}
    relation_edges = _list_relation_edges(read_id_number(task_id))

    location = _locate_task(task)
    analysis_stage_number = read_id_number(_read_task_stage_id(task))
    file_sources = [{"source_file_path": file_graph.get_stage(build_id(STAGE_ID_PREFIX, edge_numbers['source_number']))["relative_path"],
                     "file_path": location["file_path"], "kind": file_edge["kind"],
                     **({"description": file_edge["attributes"]["description"]} if "description" in file_edge["attributes"] else {})}
                    for file_edge in file_graph.list_edges()
                    for edge_numbers in [split_edge_id(file_edge["edge_id"])]
                    if edge_numbers["target_number"] == analysis_stage_number]

    background: dict[str, object] = {}
    if "initial_command" in state.g_settings:
        background["User input"] = state.g_settings["initial_command"]
    background["Current location"] = location
    # 祖先：直接入边按 TaskId 序在前，之后沿 branch 入边逐层上溯；link 父任务只说明谁在等待，不上溯。
    task_number = read_id_number(task_id)
    incoming: dict[int, list[dict]] = {}  # 目标号 → [{source_number, target_number, relationship_number, task_edge}]
    for task_edge in task_graph.list_edges():
        edge_numbers = split_edge_id(task_edge["edge_id"])
        incoming.setdefault(edge_numbers["target_number"], []).append({**edge_numbers, "task_edge": task_edge})
    hops = sorted(incoming.get(task_number, []), key=lambda hop: hop["source_number"])
    current = task_number
    while branch_parents := [hop for hop in incoming.get(current, []) if hop["task_edge"]["kind"] == TASK_EDGE_KIND_BRANCH]:
        if current != task_number:
            hops.append(branch_parents[0])
        current = branch_parents[0]["source_number"]
    ancestor_rows = [{**_build_relation_row(tasks_by_number[hop["source_number"]], hop["task_edge"]),
                      "handed_to": tasks_by_number[hop["target_number"]]["task_id"]} for hop in hops]
    relation_tables = {
        "Ancestor task index": _project_rows(ancestor_rows, _ANCESTOR_INDEX_COLUMNS),
        "Child task index": _project_rows(_build_relation_rows(relation_edges["child_edges"], tasks_by_number), _TASK_INDEX_COLUMNS),
        "Sibling task index": _project_rows(_build_relation_rows(
            [{"task_number": number, "task_edge": relation_edges["sibling_edges"][number]} for number in sorted(relation_edges["sibling_edges"])],
            tasks_by_number), _TASK_INDEX_COLUMNS),
    }
    background["Task relations"] = relation_tables if any(table != "none" for table in relation_tables.values()) else "none"
    background["File sources"] = _project_rows(file_sources, _FILE_SOURCE_COLUMNS)

    history = {history_id: {"Full report": tasks_by_number[read_id_number(history_id)]["verdict"]["report"]}
               for history_id in list_history_task_ids(task_id)}
    projection: dict[str, object] = {"Task background": background}
    if history:
        projection["History task details"] = history
    return projection
