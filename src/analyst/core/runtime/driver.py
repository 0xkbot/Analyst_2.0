import asyncio
import json
import os
import shutil
import tempfile
from contextlib import suppress
from pathlib import Path

import analyst.core.runtime.state as state
import analyst.core.runtime.task_background as task_background
from analyst.core.classify.contract import AUTO_ANALYSIS_FAMILIES, CONTAINER_FAMILIES
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    AUTHENTICODE_STATUS_VALID,
    ISSUE_KIND_ERROR,
    ISSUE_KIND_WARN,
    ROOT_NODE_ID,
    ROOT_TASK_ID,
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_OK,
    EdgeId,
    NodeId,
    StageId,
    TaskId,
    build_id,
    build_utc_timestamp,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import (
    ANALYSIS_STATUS_RUNNING,
    EDGE_KIND_ADVANCE,
    EDGE_KIND_BRANCH,
    TASK_STATUS_CANCEL,
    TASK_STATUS_COMPLETED,
    TASK_STATUS_FAILED,
    TASK_STATUS_QUEUED,
    TASK_STATUS_RUNNING,
)
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.runtime.contract import (
    ANALYSIS_INVESTIGATE_UNIT_ID,
    UNIT_STATUS_CANCEL,
    UNIT_STATUS_FAILED,
    UNIT_STATUS_SUCCESS,
)
from analyst.core.store.analysis_log import build_exception_detail
from analyst.core.store.content import build_analysis_data_path, ensure_preparation_workspace_dir, ensure_workspace_dir

# SQLite cancellation lives outside the TaskGraph Condition; the claim wait wakes on this period to re-read it.
_CLAIM_WAIT_S = 1.0

_TASK_STATUS_BY_UNIT_STATUS = {
    UNIT_STATUS_SUCCESS: TASK_STATUS_COMPLETED,
    UNIT_STATUS_FAILED: TASK_STATUS_FAILED,
    UNIT_STATUS_CANCEL: TASK_STATUS_CANCEL,
}


# ═══════════════════ analysis lifecycle ═══════════════════

async def run_analysis() -> None:
    if state.g_user_input_queue is not None:
        await _run_interaction()
        return
    try:
        if state.read_work_status() == ANALYSIS_STATUS_RUNNING:
            root_stage_id = state.g_file_graph.get_root()["origin_stage_id"]
            await prepare_object(root_stage_id, None)
            async with state.g_task_admission_lock:
                is_root_submitted = state.read_work_status() == ANALYSIS_STATUS_RUNNING
                if is_root_submitted:
                    await state.g_task_graph.submit_tasks(None, ({"stage_id": root_stage_id, "edge_attributes": {}},))
            if is_root_submitted:
                for edge in state.g_file_graph.list_branch_edges_of_node(ROOT_NODE_ID):
                    await _settle_branch(edge, ROOT_TASK_ID)
        async with asyncio.TaskGroup() as task_group:
            while state.read_work_status() == ANALYSIS_STATUS_RUNNING:
                try:
                    async with asyncio.timeout(_CLAIM_WAIT_S):
                        claim = await state.g_task_graph.get_task_for_execution()
                except TimeoutError:
                    continue
                if not claim["status"]:
                    break
                task_group.create_task(_run_task(claim["task"]))
            # Running Tasks may be waiting on queued dependencies; ending those lets them reach a safe point.
            await _cancel_queued_tasks()
        await _cancel_queued_tasks()
    finally:
        await _close_analysis_resources()
        _save_analysis_data()
    if state.read_work_status() == ANALYSIS_STATUS_RUNNING:
        root_task = state.g_task_graph.get_node_entry_task(ROOT_NODE_ID)
        if root_task is not None and root_task["status"] == TASK_STATUS_COMPLETED:
            state.g_database.analyses.mark_completed(state.g_analysis_id, build_utc_timestamp(),
                                                     root_task["verdict"]["label"])
        else:
            state.g_database.analyses.mark_failed(state.g_analysis_id, build_utc_timestamp())


async def _run_interaction() -> None:
    root = state.g_task_graph.get_task(ROOT_TASK_ID)
    unit_id = root["task_view"]["analysis_unit_id"]
    unit_type = (state.g_registry.AnalysisInvestigateUnit if unit_id == ANALYSIS_INVESTIGATE_UNIT_ID
                 else state.g_registry.REACT_ANALYSIS_UNITS_BY_ID[unit_id])
    state.g_user_input_reader = asyncio.create_task(state.read_user_inputs())
    try:
        async with asyncio.TaskGroup() as group:
            execution = group.create_task(unit_type(ROOT_TASK_ID).run_unit())
            while True:
                tasks = state.g_task_graph.list_tasks()
                if execution.done() and not any(task["status"] in (TASK_STATUS_QUEUED, TASK_STATUS_RUNNING) for task in tasks):
                    break
                if any(task["status"] == TASK_STATUS_QUEUED for task in tasks):
                    claim = await state.g_task_graph.get_task_for_execution()
                    group.create_task(_run_task(claim["task"]))
                else:
                    await asyncio.sleep(0.05)
    finally:
        state.g_user_input_reader.cancel()
        try:
            with suppress(asyncio.CancelledError):
                await state.g_user_input_reader
        finally:
            await _close_analysis_resources()
            _save_analysis_data()


async def _cancel_queued_tasks() -> None:
    if state.read_work_status() == ANALYSIS_STATUS_RUNNING:
        return
    for task in state.g_task_graph.list_tasks():
        if task["status"] == TASK_STATUS_QUEUED:
            await state.g_task_graph.set_task_status(task["task_id"], TASK_STATUS_CANCEL)


async def _close_analysis_resources() -> None:
    log_task_id = ROOT_TASK_ID if state.g_task_graph.get_node_entry_task(ROOT_NODE_ID) is not None else None
    try:
        diagnostics = await state.g_analysis_session_manager.close_sessions()
    except Exception as exception:
        message = f"分析结束时释放长会话发生未预期异常：{type(exception).__name__}: {exception}"
        state.add_debug_line(log_task_id, _build_exception_line(message, exception), None)
        _add_issue(None, ISSUE_KIND_WARN, [message, "已取得的分析结果保留；完整异常现场见诊断日志。"], build_utc_timestamp())
    else:
        state.add_diagnostic_lines(log_task_id, diagnostics, None)
        for diagnostic in diagnostics:
            _add_issue(None, ISSUE_KIND_WARN, [
                f"分析结束时关闭长会话未正常完成：{diagnostic['message']}",
                "已取得的分析结果保留；完整执行现场见诊断日志。"], build_utc_timestamp())
    try:
        await state.g_process_pool.close_process_pool()
    except Exception as exception:
        message = f"分析结束时关闭受限进程池发生未预期异常：{type(exception).__name__}: {exception}"
        state.add_debug_line(log_task_id, _build_exception_line(message, exception), None)
        _add_issue(None, ISSUE_KIND_WARN, [message, "已取得的分析结果保留；完整异常现场见诊断日志。"], build_utc_timestamp())


def _save_analysis_data() -> None:
    file_graph = state.g_file_graph
    nodes = file_graph.list_nodes()
    stages = [stage for node in nodes for stage in file_graph.list_stages_of_node(node["node_id"])]
    analysis_data = {
        "nodes": nodes,
        "stages": sorted(stages, key=lambda stage: read_id_number(stage["stage_id"])),
        "file_edges": list(file_graph.list_edges()),
        "tasks": list(state.g_task_graph.list_tasks()),
        "task_edges": list(state.g_task_graph.list_edges()),
    }
    analysis_data_path = build_analysis_data_path(state.g_analysis_dir)
    descriptor, temporary_path = tempfile.mkstemp(suffix=".tmp", dir=analysis_data_path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as analysis_data_file:
            json.dump(analysis_data, analysis_data_file, ensure_ascii=False)
            analysis_data_file.flush()
            os.fsync(analysis_data_file.fileno())
        os.replace(temporary_path, analysis_data_path)
    except BaseException:
        os.unlink(temporary_path)
        raise


# ═══════════════════ analysis Task ═══════════════════

async def _run_task(task: dict) -> None:  # Task
    task_id = task["task_id"]
    if task_id != ROOT_TASK_ID:
        state.g_budget_ledger.set_complex_budget()
        if state.g_budget_ledger.is_budget_exhausted():
            _add_issue(task_id, ISSUE_KIND_WARN, [
                f"Analysis-level budget exhausted ({state.g_budget_ledger.describe_remaining()}); "
                f"analysis of {task_background.read_task_file_path(task)} was not started; the task ends as cancel."], build_utc_timestamp())
            await state.g_task_graph.set_task_status(task_id, TASK_STATUS_CANCEL)
            return
    try:
        workspace_dir = ensure_workspace_dir(state.g_analysis_dir, task_id)
        try:
            await wait_object_preparation(task["stage_id"])
            stage = state.g_file_graph.get_current_stage(state.g_file_graph.get_node_of_stage(task["stage_id"])["node_id"])
            if state.read_work_status() != ANALYSIS_STATUS_RUNNING:
                task_status = TASK_STATUS_CANCEL
            else:
                route = state.g_registry.ROUTE_REGISTRY[stage["family"]]
                if route and route[-1] not in state.g_registry.DETERMINISTIC_UNITS_BY_ID:
                    unit_id = route[-1]
                else:
                    unit_id = ANALYSIS_INVESTIGATE_UNIT_ID
                await state.g_task_graph.replace_task_view(task_id, {"analysis_stage_id": stage["stage_id"], "analysis_unit_id": unit_id})
                if unit_id == ANALYSIS_INVESTIGATE_UNIT_ID:
                    unit_result = await state.g_registry.AnalysisInvestigateUnit(task_id).run_unit()
                else:
                    unit_result = await state.g_registry.REACT_ANALYSIS_UNITS_BY_ID[unit_id](task_id).run_unit()
                task_status = _TASK_STATUS_BY_UNIT_STATUS[unit_result["status"]]
        finally:
            _remove_workspace_dir(workspace_dir, task_id, task_background.read_task_file_path(task))
    except Exception as exception:
        message = f"Unexpected exception while analyzing {task_background.read_task_file_path(task)}: {type(exception).__name__}: {exception}"
        state.add_debug_line(task_id, _build_exception_line(message, exception), None)
        _add_issue(task_id, ISSUE_KIND_ERROR, [
            message, "This task ends as failed; published file facts, submitted conclusions and other tasks are kept; see the diagnostic log for full details."],
            build_utc_timestamp())
        task_status = TASK_STATUS_FAILED
    await state.g_task_graph.set_task_status(task_id, task_status)
    if task_id == ROOT_TASK_ID and task_status == TASK_STATUS_FAILED:
        state.g_database.analyses.mark_failed(state.g_analysis_id, build_utc_timestamp())


# ═══════════════════ object preparation ═══════════════════

async def prepare_object(stage_id: StageId, source_task_id: TaskId | None) -> None:
    node_id = state.g_file_graph.get_node_of_stage(stage_id)["node_id"]
    file_path = state.g_file_graph.get_stage(stage_id)["relative_path"]
    preparation_future = asyncio.get_running_loop().create_future()
    state.g_preparation_futures[node_id] = preparation_future
    try:
        try:
            await _prepare_object_in_workspace(stage_id, node_id, source_task_id, file_path)
        except Exception as exception:
            message = f"Unexpected exception during object preparation of {file_path}: {type(exception).__name__}: {exception}"
            state.add_debug_line(source_task_id, _build_exception_line(message, exception), file_path)
            _add_issue(source_task_id, ISSUE_KIND_WARN, [
                message, "The remaining deterministic steps of this object were skipped; analysis continues on the facts already obtained; see the diagnostic log for full details."],
                build_utc_timestamp())
    except BaseException as exception:
        preparation_future.set_exception(exception)
        # Marks the exception retrieved: with no waiter, asyncio would otherwise log it again at garbage collection.
        preparation_future.exception()
        raise
    else:
        preparation_future.set_result(None)
    finally:
        del state.g_preparation_futures[node_id]


async def _prepare_object_in_workspace(stage_id: StageId, node_id: NodeId,
                                       source_task_id: TaskId | None, file_path: str) -> None:
    workspace_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, node_id)
    try:
        if node_id != ROOT_NODE_ID:
            state.g_budget_ledger.set_complex_budget()
        if state.read_work_status() == ANALYSIS_STATUS_RUNNING:
            await _collect_basic_info(stage_id, source_task_id)
            stage = state.g_file_graph.get_stage(stage_id)
            route = state.g_registry.ROUTE_REGISTRY[stage["family"]]
            route_index = 0
            while route_index < len(route) and route[route_index] in state.g_registry.DETERMINISTIC_UNITS_BY_ID:
                if state.read_work_status() != ANALYSIS_STATUS_RUNNING:
                    break
                if state.g_budget_ledger.is_time_exhausted():
                    record_problem(source_task_id, stage["relative_path"], "analysis-level time budget exhausted; the remaining deterministic units of this object were skipped",
                                   f"Deterministic units not run: {', '.join(route[route_index:])}")
                    break
                await state.g_registry.DETERMINISTIC_UNITS_BY_ID[route[route_index]].run_preprocess(source_task_id, stage["stage_id"])
                current_stage = state.g_file_graph.get_current_stage(node_id)
                is_advanced = current_stage["stage_id"] != stage["stage_id"]
                if is_advanced and _find_advance_edge(current_stage["stage_id"])["attributes"]["restart_route"]:
                    route = state.g_registry.ROUTE_REGISTRY[current_stage["family"]]
                    route_index = 0
                else:
                    route_index += 1
                stage = current_stage
    finally:
        _remove_workspace_dir(workspace_dir, source_task_id, file_path)


async def wait_object_preparation(stage_id: StageId) -> None:
    preparation_future = state.g_preparation_futures.get(state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
    if preparation_future is not None:
        # shield: a cancelled waiter must not cancel the Future that other waiters and the owner share.
        await asyncio.shield(preparation_future)


async def redeclare_object(stage_id: StageId, declared_family: str, source_task_id: TaskId | None) -> None:
    """把 unknown 对象声明为新类型，并按新类型从头准备；family 未变化时保留既有事实。
    调用方已确认对象为 unknown 或已是 declared_family，在锁外调用，之后自行受理该对象。"""
    await wait_object_preparation(stage_id)
    async with state.g_task_admission_lock:
        if state.g_file_graph.get_stage(stage_id)["family"] == declared_family:
            return
        await state.g_file_graph.declare_stage_family(stage_id, declared_family)
    # Discarding after the declaration: a session opened in between already sees the new family and is discarded too.
    await state.g_analysis_session_manager.discard_object_sessions(stage_id)
    await prepare_object(stage_id, source_task_id)


async def settle_object_branches(stage_id: StageId, owner_task_id: TaskId) -> list[dict]:
    """受理对象准备交出的分支及其后代；已有任务的对象不重复受理。返回本次实际受理的 {task_id, file_path}。"""
    node_id = state.g_file_graph.get_node_of_stage(stage_id)["node_id"]
    submitted_tasks = []
    for edge in state.g_file_graph.list_branch_edges_of_node(node_id):
        submitted_tasks += await _settle_branch(edge, owner_task_id)
    return submitted_tasks


async def submit_dependency_task(caller_task_id: TaskId, stage_id: StageId, reason: str) -> dict[str, object]:  # Result
    """显式点名一个已物化对象，以 caller 的依赖受理或复用其分析 Task。True → {task_id, edge_id}；False → {detail}（未受理）。
    不等待目标任务执行结果。"""
    await wait_object_preparation(stage_id)
    # 点名的是对象：受理与签名检查都看该对象当前链尾。
    stage_id = state.g_file_graph.get_current_stage(state.g_file_graph.get_node_of_stage(stage_id)["node_id"])["stage_id"]
    async with state.g_task_admission_lock:
        admission = check_task_admission(stage_id)
        if not admission["status"]:
            return admission
        (submission,) = await state.g_task_graph.submit_tasks(
            caller_task_id, ({"stage_id": stage_id, "edge_attributes": {"reason": reason}},))
    if submission["status"]:
        return {"status": True, "task_id": submission["task_id"], "edge_id": submission["edge_id"]}
    return {"status": False, "detail": submission["detail"]}


def check_task_admission(stage_id: StageId) -> dict[str, object]:  # Result
    if state.read_work_status() != ANALYSIS_STATUS_RUNNING:
        return {"status": False, "detail": "the analysis has ended or been cancelled; no new analysis tasks are accepted"}
    if not state.g_settings["deep_analyze_signed"] and _has_valid_signature(stage_id):
        return {"status": False, "detail": "the file has a verified Authenticode signature; per settings it is let through without deep analysis"}
    return {"status": True}


def _has_valid_signature(stage_id: StageId) -> bool:
    # 受理只看目标 Node 原始 Stage 的签名事实；修复、脱壳等后续形态按新字节另行验签，不继承字段。
    origin_stage_id = state.g_file_graph.get_node_of_stage(stage_id)["origin_stage_id"]
    file_view = state.g_file_graph.get_stage(origin_stage_id)["file_view"]
    return file_view.get("authenticode_status") == AUTHENTICODE_STATUS_VALID


async def _collect_basic_info(stage_id: StageId, source_task_id: TaskId | None) -> None:
    stage = state.g_file_graph.get_stage(stage_id)
    parse_file_info = state.g_registry.BASIC_INFO_PARSERS_BY_FAMILY.get(stage["family"])
    if parse_file_info is not None:
        state.add_diagnostic_lines(source_task_id, await parse_file_info(stage_id), stage["relative_path"])


# ═══════════════════ materialization and automatic admission ═══════════════════

async def materialize_outputs(requests: tuple[dict, ...]) -> dict:  # {stage_results, submitted_tasks}
    digests = await asyncio.gather(*(state.g_file_graph.compute_digests(request["content_path"]) for request in requests))
    positions_by_sha256: dict[str, list[int]] = {}
    for position, request_digests in enumerate(digests):
        positions_by_sha256.setdefault(request_digests["sha256"], []).append(position)
    # One pipeline per distinct content: an object's identification and deterministic chain run back to back while
    # different objects run side by side. The graph's locks keep writes atomic and the ProcessPool bounds the processes.
    # Every pipeline is let finish before the first failure is raised: the other objects' preparations are independent
    # atomic units and are not cut off half-way.
    position_groups = list(positions_by_sha256.values())
    group_outputs = await asyncio.gather(*(
        _materialize_content([requests[position] for position in positions], digests[positions[0]]) for positions in position_groups),
        return_exceptions=True)
    for group_output in group_outputs:
        if isinstance(group_output, BaseException):
            raise group_output
    outputs_by_position = {position: output for positions, outputs in zip(position_groups, group_outputs, strict=True)
                           for position, output in zip(positions, outputs, strict=True)}
    outputs = [outputs_by_position[position] for position in range(len(requests))]
    submitted_tasks_by_id = {submitted_task["task_id"]: submitted_task for output in outputs for submitted_task in output["submitted_tasks"]}
    return {"stage_results": tuple(output["stage_result"] for output in outputs), "submitted_tasks": list(submitted_tasks_by_id.values())}


async def _materialize_content(requests: list[dict], digests: dict) -> list[dict]:  # per request {stage_result, submitted_tasks}
    """Requests carrying the same bytes. Producer receipts are reused, content already in the graph takes its canonical
    Stage's type facts, otherwise the bytes are identified once; the requests are written in order so the later ones
    land as links."""
    file_graph = state.g_file_graph
    content_identification = None
    outputs = []
    for request in requests:
        if "file_identification" in request:
            outputs.append(await _materialize_output(request, digests, request["file_identification"]))
            continue
        if content_identification is None:
            existing_stage_id = file_graph.get_stage_id_by_sha256(digests["sha256"])
            if existing_stage_id is not None:
                stage = file_graph.get_stage(existing_stage_id)
                content_identification = {"status": TOOL_STATUS_OK, "family": stage["family"],
                                          **({"diec_report": stage["diec_report"]} if "diec_report" in stage else {})}
            else:
                content_identification = (await identify_files([str(request["content_path"])], state.g_settings["format_parse_wall_s"],
                                                               state.g_process_pool))[0]
                state.add_diagnostic_lines(request["source_task_id"], content_identification["diagnostics"], request["file_path"])
                if content_identification["status"] == TOOL_STATUS_FAILED:
                    record_problem(request["source_task_id"], request["file_path"], "file type could not be identified; saved as unknown",
                                   content_identification["detail"])
        outputs.append(await _materialize_output(request, digests, content_identification))
    return outputs


async def _materialize_output(request: dict, digests: dict,
                              file_identification: dict) -> dict:  # MaterializeRequest → {stage_result: StageWriteResult, submitted_tasks}
    file_graph = state.g_file_graph
    source_task_id = request["source_task_id"]
    write_stage = file_graph.advance_stage if request["edge_kind"] == EDGE_KIND_ADVANCE else file_graph.add_child_stage
    source_stage_id = file_graph.get_stage_id_by_relative_path(request["source_file_path"])
    stage_result = await write_stage(request["content_path"], digests, source_stage_id, request["edge_attributes"],
                                     request["file_path"], request["identification"], source_task_id, request["producer"],
                                     file_identification)
    if stage_result["disposition"] != STAGE_WRITE_DISPOSITION_EDGE:
        return {"stage_result": stage_result, "submitted_tasks": []}
    edge = stage_result["edge"]
    target_stage_id = _build_target_stage_id(edge["edge_id"])
    source_node_id = file_graph.get_node_of_stage(source_stage_id)["node_id"]
    if edge["kind"] == EDGE_KIND_ADVANCE:
        if source_node_id in state.g_preparation_futures:
            # The object's own preparation coroutine carries on from this new form.
            await _collect_basic_info(target_stage_id, source_task_id)
            return {"stage_result": stage_result, "submitted_tasks": []}
        # A tool advanced an already prepared object: the new tail is prepared from the start of its own Route.
        await prepare_object(target_stage_id, source_task_id)
        return {"stage_result": stage_result, "submitted_tasks": await settle_object_branches(target_stage_id, _find_dependency_owner(source_node_id))}
    if edge["kind"] != EDGE_KIND_BRANCH:
        return {"stage_result": stage_result, "submitted_tasks": []}
    # A branch target is always a new Node, so it is prepared here exactly once.
    await prepare_object(target_stage_id, source_task_id)
    if source_node_id in state.g_preparation_futures:
        # Product of an unfinished preparation: admitted by whoever settles that object's branches,
        # so an admitted parent owns its descendants' dependencies.
        return {"stage_result": stage_result, "submitted_tasks": []}
    return {"stage_result": stage_result, "submitted_tasks": await _settle_branch(edge, _find_dependency_owner(source_node_id))}


async def _settle_branch(edge: dict, owner_task_id: TaskId | None) -> list[dict]:
    target_stage_id = _build_target_stage_id(edge["edge_id"])
    node_id = state.g_file_graph.get_node_of_stage(target_stage_id)["node_id"]
    submitted_tasks = []
    if owner_task_id is not None and state.g_task_graph.get_node_entry_task(node_id) is None:
        async with state.g_task_admission_lock:
            is_admissible = state.g_file_graph.get_current_stage(node_id)["family"] in AUTO_ANALYSIS_FAMILIES
            # 容器交出的成员及其全部嵌套产物都在容器 Task 的全图调查范围内，不自动受理，控制脚本同样由容器 Task 读取。
            ancestor_node_id = node_id
            while is_admissible and ancestor_node_id != ROOT_NODE_ID:
                ancestor_node_id = _find_parent_node_id(ancestor_node_id)
                is_admissible = state.g_file_graph.get_current_stage(ancestor_node_id)["family"] not in CONTAINER_FAMILIES
            # 有效签名的文件不自动提交，不看 deep_analyze_signed；该设置只管显式提交。
            is_admissible = (is_admissible and edge["attributes"]["request_analysis"] and not _has_valid_signature(target_stage_id)
                             and check_task_admission(target_stage_id)["status"])
            if is_admissible:
                submission = {"stage_id": target_stage_id, "edge_attributes": {"file_edge_id": edge["edge_id"]}}
                submission_result = (await state.g_task_graph.submit_tasks(owner_task_id, (submission,)))[0]
        if is_admissible and submission_result["status"]:
            submitted_tasks.append({"task_id": submission_result["task_id"],
                                    "file_path": state.g_file_graph.get_stage(submission_result["stage_id"])["relative_path"]})
            owner_task_id = submission_result["task_id"]
    for child_edge in state.g_file_graph.list_branch_edges_of_node(node_id):
        submitted_tasks += await _settle_branch(child_edge, owner_task_id)
    return submitted_tasks


def _find_parent_node_id(node_id: NodeId) -> NodeId:
    parent_edge = state.g_file_graph.get_branch_edge_of_node(node_id)
    return state.g_file_graph.get_node_of_stage(build_id(STAGE_ID_PREFIX, split_edge_id(parent_edge['edge_id'])["source_number"]))["node_id"]


def _find_dependency_owner(node_id: NodeId) -> TaskId | None:
    while True:
        task = state.g_task_graph.get_node_entry_task(node_id)
        if task is not None and task["status"] in (TASK_STATUS_QUEUED, TASK_STATUS_RUNNING):
            return task["task_id"]
        if node_id == ROOT_NODE_ID:
            return ROOT_TASK_ID if state.g_user_input_queue is not None else None
        node_id = _find_parent_node_id(node_id)


def _find_advance_edge(stage_id: StageId) -> dict:
    stage_number = read_id_number(stage_id)
    return next(edge for edge in state.g_file_graph.list_edges()
                if edge["kind"] == EDGE_KIND_ADVANCE and split_edge_id(edge["edge_id"])["target_number"] == stage_number)


def _build_target_stage_id(edge_id: EdgeId) -> StageId:
    return build_id(STAGE_ID_PREFIX, split_edge_id(edge_id)["target_number"])


# ═══════════════════ logging ═══════════════════

_LOG_SOURCE = "runtime.driver"

def _remove_workspace_dir(workspace_dir: Path, task_id: TaskId | None, file_path: str) -> None:
    try:
        shutil.rmtree(workspace_dir)
    except Exception as exception:
        message = f"文件 {file_path} 的工作区清理失败：{type(exception).__name__}: {exception}"
        state.add_debug_line(task_id, _build_exception_line(message, exception), file_path)
        _add_issue(task_id, ISSUE_KIND_WARN, [
            message, "已取得的分析结果保留；残留文件由删除分析回收，完整异常现场见诊断日志。"], build_utc_timestamp())


def record_problem(task_id: TaskId | None, file_path: str, message: str, detail: str) -> None:
    _add_issue(task_id, ISSUE_KIND_WARN, [f"File {file_path}: {message}.", detail], build_utc_timestamp())


def _build_exception_line(message: str, exception: Exception) -> dict:
    return {"source": _LOG_SOURCE, "message": message, "detail": build_exception_detail(exception)}


def _add_issue(task_id: TaskId | None, kind: str, messages: list[str], occurred_at: str) -> None:
    state.g_analysis_log.add_issue_line({"occurred_at": occurred_at, "kind": kind, "messages": messages,
                                       **({"task_id": task_id} if task_id is not None else {})})
