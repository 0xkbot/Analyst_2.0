from typing import Annotated

from pydantic import Field

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
import analyst.core.runtime.task_background as task_background
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TASK_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_LIMITED,
    TOOL_STATUS_OK,
    TaskId,
    build_id,
    normalize_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import TASK_EDGE_KIND_LINK, TASK_TERMINAL_STATUSES
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.contract import HAS_MORE_LINE
from analyst.core.runtime.render import render_tsv_windows
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES

_TASK_COLUMNS = ("task_id", "file_path", "status", "label")
def describe_hand_off(task_id: TaskId, file_path: str) -> str:
    """显式提交、Shellcode 声明与工具自动受理共用的交接句，使每次受理都以同一事件出现在回执里。"""
    return f"{task_id} accepted {file_path}"


# 中文译文：读取任务状态、结论、上下游任务和已登记文件；本工具从不等待。
# 不能读取当前任务的上游任务；上游交给当前任务的内容位于首轮 Task background 的 Ancestor task index 的 reason 列。
# 未完成的下游任务返回 limited 和进度；用 runtime__wait_downstream 等待结论。
# 此处读到的已完成任务结论，在提交时不再重复投递。
# 其它未完成任务只返回 limited 和状态；要使用其结论，先用 runtime__analyze_targets 建立本任务对它的依赖，
# 再用 runtime__wait_downstream 等待。
@tool(description=("Read a task's status, conclusion, upstream and downstream tasks and registered files; it never waits.\n"
                   "Upstream tasks of the current task cannot be read; what upstream tasks handed to the current task is the reason column of the Ancestor task index in the first-turn Task background.\n"
                   "A downstream task that has not finished returns limited with its progress; wait for its conclusion with runtime__wait_downstream. A finished task's conclusion read here is not delivered again at submission.\n"
                   "Any other unfinished task returns limited with its status only; to use its conclusion, make this task depend on it with runtime__analyze_targets, then wait with runtime__wait_downstream"),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__read_task_info(
    # 中文译文：任务号，写成 task_id:n。
    task_id: Annotated[str, Field(description="Task ID, written as task_id:n")],
) -> ToolExecution: ...


# 中文译文：列出本次分析的全部任务，以及文件路径、状态和判定标签。
@tool(description="List all tasks of this analysis with their file paths, status and verdict labels", is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__list_tasks() -> ToolExecution: ...


# 中文译文：把已登记文件交给下游任务，不等待结果。文件已有任务时复用该任务并建立依赖。
# 复用不向已有会话追加追问；收到结论后检查它是否回答当前问题。重复已有依赖保留最初的 reason。
# 回执说明是否有任务受理；已登记文件在任务受理前没有任务。
@tool(description=("Hand off a registered file to a downstream task without waiting for the result. "
                   "If the file already has a task, reuse it and establish a dependency. "
                   "Reuse does not send a follow-up question to its conversation; check whether its conclusion answers your question. "
                   "Repeating an existing dependency preserves its original reason. "
                   "The receipt shows whether a task was accepted. Registered files get no task until a task accepts them."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__analyze_targets(
    # 中文译文：待分析文件的相对路径。
    file_path: Annotated[str, Field(description="Relative path of the file to analyze")],
    # 中文译文：说明已确认的格式或入口、来源位置、必要背景和调查问题；下游任务不继承本任务对话。
    reason: Annotated[str, Field(description="State the established format or entry, source location, necessary context and investigation question. The downstream task does not inherit this task's conversation.")],
) -> ToolExecution: ...


def _project_related_task(task_number: int, task_edge: dict) -> dict:
    related_task_id = build_id(TASK_ID_PREFIX, task_number)
    related = {"task_id": related_task_id,
               "file_path": task_background.read_task_file_path(state.g_task_graph.get_task(related_task_id))}
    reason = task_background.read_edge_reason(task_edge)
    if reason is not None:
        related["reason"] = reason
    return related


async def handle_read_task_info(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    task_id = normalize_id(arguments["task_id"], TASK_ID_PREFIX)
    task = state.g_task_graph.get_task(task_id)  # 不成形的号归一为 None，同样查无此任务
    if task is None:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"{arguments['task_id']} is not a task of this analysis; write task_id:n, copying the task number from runtime__list_tasks"})
    is_self = task_id == caller_task_id
    # 上游在等本任务，本任务提交前它不会有结论；能交的只有交接事实，已在祖先索引的 reason。
    if not is_self and state.g_task_graph.reaches_task(task_id, caller_task_id):
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": (
            f"{task_id} is an upstream task of the current task; it waits for the current task and has no conclusion before the current task submits. "
            "What upstream tasks handed to the current task is the reason column of the Ancestor task index in the first-turn Task background")})
    downstream = not is_self and state.g_task_graph.reaches_task(caller_task_id, task_id)
    task_info = {"task_id": task_id, "file_path": task_background.read_task_file_path(task), "status": task["status"]}
    if not is_self and not downstream and task["status"] not in TASK_TERMINAL_STATUSES:
        return ToolExecution({"status": TOOL_STATUS_LIMITED, "task": task_info, "detail": (
            f"{task_id} has not finished and has no conclusion yet; to use its conclusion, make the current task depend on it "
            "with runtime__analyze_targets, then wait with runtime__wait_downstream")})
    # 以下图读取都是同步调用，中间没有 await，看到的是同一份图状态。
    task_number = read_id_number(task_id)
    # 任务边 source → target 表示 source 等待 target 的结局：入边的 source 是上游，出边的 target 是下游。
    upstream_tasks = []
    downstream_tasks = []
    for task_edge in state.g_task_graph.list_edges():
        edge_numbers = split_edge_id(task_edge["edge_id"])
        source_number, target_number = edge_numbers["source_number"], edge_numbers["target_number"]
        if target_number == task_number:
            upstream_tasks.append(_project_related_task(source_number, task_edge))
        if source_number == task_number:
            downstream_tasks.append(_project_related_task(target_number, task_edge))
    registered_files = []
    for edge in state.g_file_graph.list_edges():
        if edge["task_id"] != task_id:
            continue
        edge_numbers = split_edge_id(edge["edge_id"])
        source_number, target_number = edge_numbers["source_number"], edge_numbers["target_number"]
        target_stage = state.g_file_graph.get_stage(build_id(STAGE_ID_PREFIX, target_number))
        registered_files.append({
            "file_path": target_stage["relative_path"], "size": target_stage["size"], "family": target_stage["family"],
            "relation": {"kind": edge["kind"], "source_file_path": state.g_file_graph.get_stage(build_id(STAGE_ID_PREFIX, source_number))["relative_path"],
                         "attributes": {key: value for key, value in edge["attributes"].items() if key != "request_analysis"}}})
    if "verdict" in task:
        task_info["verdict"] = task["verdict"]
    fields = {"task": task_info, "upstream_tasks": upstream_tasks, "downstream_tasks": downstream_tasks,
              "registered_files": registered_files}
    if downstream and task["status"] not in TASK_TERMINAL_STATUSES:
        fields["detail"] = f"{task_id} is a downstream task of the current task and has not finished; this receipt delivers its current progress"
        return ToolExecution({"status": TOOL_STATUS_LIMITED, **fields})
    return ToolExecution({"status": TOOL_STATUS_OK, **fields})


async def handle_list_tasks(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    tasks = state.g_task_graph.list_tasks()
    rows = []
    for task in tasks:
        row = {"task_id": task["task_id"], "file_path": task_background.read_task_file_path(task), "status": task["status"]}
        if "verdict" in task:
            row["label"] = task["verdict"]["label"]
        rows.append(row)
    prefix = f"# task_count: {len(tasks)}\n"
    budget_bytes = (TOOL_WINDOW_MAX_BYTES
                    - len((prefix + HAS_MORE_LINE + "\n").encode("utf-8")))
    return ToolExecution({"status": TOOL_STATUS_OK}, tuple(prefix + window
                                               for window in render_tsv_windows(rows, _TASK_COLUMNS, len(rows), budget_bytes)))


async def handle_analyze_targets(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(arguments["file_path"])
    if stage_id is None:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"{arguments['file_path']} is not a registered file of this analysis; copy the path verbatim from runtime__list_files"})
    submission = await driver.submit_dependency_task(caller_task_id, stage_id, arguments["reason"])
    # 依赖边由受理新任务建成 branch，由复用已有任务建成 link。
    if submission["status"] and state.g_task_graph.get_edge(submission["edge_id"])["kind"] == TASK_EDGE_KIND_LINK:
        # 中文译文：文件已有任务，本次未新建，当前任务依赖它；本次 reason 不作为追问发送到已有会话，需检查结论是否回答当前问题。
        return ToolExecution({"status": TOOL_STATUS_OK, "depends_on_task_id": submission["task_id"], "detail": (
            f"{arguments['file_path']} already has {submission['task_id']}, so none was created and the current task depends on it. "
            "This reason is not sent as a follow-up to its conversation; check whether its conclusion answers your question.")})
    if submission["status"]:
        return ToolExecution({"status": TOOL_STATUS_OK, "accepted": True, "accepted_task_id": submission["task_id"], "detail": describe_hand_off(submission["task_id"], arguments["file_path"])})
    return ToolExecution({"status": TOOL_STATUS_OK, "accepted": False, "detail": submission["detail"]})
