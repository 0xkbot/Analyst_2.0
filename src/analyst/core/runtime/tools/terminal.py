import json
from typing import Annotated, Literal

from pydantic import Field

import analyst.core.runtime.state as state
import analyst.core.runtime.task_background as task_background
from analyst.core.contract import (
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
from analyst.core.graph.attck import has_technique
from analyst.core.graph.contract import (
    CONFIDENCE_CONFIRMED,
    CONFIDENCE_DESCRIPTION,
    CONFIDENCE_LIKELY,
    CONFIDENCE_POSSIBLE,
    CONFIDENCES,
    IOC_TYPES,
    IOCS_DESCRIPTION,
    TASK_STATUS_CANCEL,
    TASK_STATUS_FAILED,
    TECHNIQUE_IDS_DESCRIPTION,
    VERDICT_BENIGN,
    VERDICT_LABEL_DESCRIPTION,
    VERDICT_MALICIOUS,
    VERDICT_SUSPICIOUS,
    VERDICTS,
    Ioc,
)
from analyst.core.llm.contract import TOOL_RESULT_KIND_CONTROL
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.tools.tasks import runtime__read_task_info
from analyst.core.store.content import build_tools_log_path

# 中文译文：用中文 Markdown 报告正在分析的文件，以及它运行或向其传递数据、移交执行的组件。
# 文件用相对路径称呼。IOC 和 ATT&CK 清单只写在各自字段中。
# 描述样本行为，省略内部任务调度与分析交接的叙述。
# 按顺序使用以下小节：
# - ### 概述：样本身份、目的、投递或触发方式，以及组件作用。
# - ### 技术分析：组件能力、机制，以及配置来源、值和作用；
#   给出检测或关联样本，或复现解码、数据格式和协议所需的精确值。
# - ### 结论：判定及支持证据、有依据的推断、未确认事项及其对判定的影响。
_TERMINAL_REPORT_DESCRIPTION = (
    "Markdown report in Chinese on the file under analysis and the components it runs or passes data or execution to.\n"
    "Refer to files by relative path. IOC and ATT&CK lists go only in their own fields.\n"
    "Describe sample behavior; omit internal task scheduling and analysis hand-off narration.\n"
    "Use these sections in order:\n"
    "- `### 概述`: sample identity, purpose, delivery or trigger, and component roles.\n"
    "- `### 技术分析`: component capabilities, mechanisms and configuration sources, values and effects; "
    "include the exact values needed to detect or relate the sample or reproduce a decoding, data format or protocol.\n"
    "- `### 结论`: verdict and supporting evidence, inferences with their basis, and unconfirmed matters and their effect on the verdict."
)

_VERDICT_KEYS = ("label", "confidence", "report", "technique_ids", "iocs")


# 中文译文：提交本任务结论。提交时先等待本任务全部下游任务结束：若有尚未投递的下游结局，返回 limited，
# 不提交任何内容，并在回执中交付这些结局；否则写入结论，结束本任务。
@tool(
    description=("Submit this task's conclusion. Submission first waits for all downstream tasks of this task to finish: if there are downstream outcomes not yet delivered it returns limited, "
                 "nothing is submitted and the receipt carries those outcomes; otherwise the conclusion is written and this task ends."),
    is_terminal=True,
    result_kind=TOOL_RESULT_KIND_CONTROL
)
async def runtime__terminal_analysis(
    report: Annotated[str, Field(min_length=1, description=_TERMINAL_REPORT_DESCRIPTION)],
    iocs: Annotated[list[Ioc], Field(description=IOCS_DESCRIPTION)],
    technique_ids: Annotated[list[str], Field(description=TECHNIQUE_IDS_DESCRIPTION)],
    confidence: Annotated[Literal[CONFIDENCE_CONFIRMED, CONFIDENCE_LIKELY, CONFIDENCE_POSSIBLE],
                          Field(description=CONFIDENCE_DESCRIPTION)],
    label: Annotated[Literal[VERDICT_MALICIOUS, VERDICT_SUSPICIOUS, VERDICT_BENIGN],
                     Field(description=VERDICT_LABEL_DESCRIPTION)],
) -> ToolExecution: ...


# 中文译文：等待本任务的下游任务结束并交付结论，不提交本任务结论。
# 下一步所需信息来自交接后的工作时使用；等待不消耗 token。
# 不给 task_id 时等待全部直接下游任务，以及其中无结论结束的任务的下游任务；给出 task_id 时只等待该直接下游任务。
# 此处已经交付的结论，在提交时不再重复投递。
@tool(description=("Wait for downstream tasks of this task to finish and deliver their conclusions without submitting. "
                   "Use it when what you need next comes after a hand-off; waiting costs no tokens. "
                   "Without task_id it waits for every direct downstream task, and for the downstream tasks of one that ended without a conclusion; with task_id it waits for that direct downstream task only. "
                   "Conclusions delivered here are not delivered again at submission"),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_CONTROL)
async def runtime__wait_downstream(
    # 中文译文：直接下游任务的任务号，写成 task_id:n；省略或给空字符串时等待全部直接下游任务。
    task_id: Annotated[str | None, Field(description="Task ID of a direct downstream task, written as task_id:n; omit it or give an empty string to wait for every direct downstream task")],
) -> ToolExecution: ...


_LIMITED_DETAIL = "Not submitted: downstream tasks have new outcomes, shown above."
_WAIT_DETAIL = "Downstream conclusions delivered above."
_NO_NEW_OUTCOMES = "No new downstream outcomes: {scope} has no conclusion that was not already delivered to this task."


async def handle_terminal_analysis(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    await _wait_owned_downstream(caller_task_id)
    outcomes = _list_undelivered_outcomes(caller_task_id, None)
    if outcomes["task_results"] or outcomes["blocked"]:
        return ToolExecution({"status": TOOL_STATUS_LIMITED, "task_results": outcomes["task_results"], "blocked": outcomes["blocked"], "detail": _LIMITED_DETAIL})
    verdict = {key: arguments[key] for key in _VERDICT_KEYS}
    violations = [f"{name}={verdict[name]} is not in the closed set; allowed: {', '.join(sorted(members))}"
                  for name, members in (("label", VERDICTS), ("confidence", CONFIDENCES))
                  if verdict[name] not in members]
    violations.extend(f"{technique_id}: not in the ATT&CK technique catalog" for technique_id in verdict["technique_ids"]
                      if not has_technique(technique_id))
    violations.extend(f"iocs[{index}].type={ioc['type']} is not in the closed set; allowed: {', '.join(IOC_TYPES)}"
                      for index, ioc in enumerate(verdict["iocs"]) if ioc["type"] not in IOC_TYPES)
    if not verdict["report"].strip():
        violations.append("report must not be empty")
    if violations:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": "\n".join(violations)})
    await state.g_task_graph.set_task_verdict(caller_task_id, verdict)
    return ToolExecution({"status": TOOL_STATUS_OK})


async def handle_wait_downstream(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    if arguments["task_id"] is None or arguments["task_id"] == "":
        await _wait_owned_downstream(caller_task_id)
        return _build_delivery(_list_undelivered_outcomes(caller_task_id, None), "the downstream of this task")
    task_id = normalize_id(arguments["task_id"], TASK_ID_PREFIX)
    task_number = read_id_number(caller_task_id)
    direct_numbers = sorted({edge["target_number"] for edge in map(_split_task_edge, state.g_task_graph.list_edges())
                             if edge["source_number"] == task_number})
    if task_id is None or read_id_number(task_id) not in direct_numbers:
        direct = ", ".join(build_id(TASK_ID_PREFIX, number) for number in direct_numbers) or "none"
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": (
            f"{arguments['task_id']} is not a direct downstream task of this task; a deeper task's conclusion reaches this task through the direct downstream task above it, "
            f"and an upstream task waits for this task. Direct downstream tasks: {direct}")})
    await state.g_task_graph.wait_task_outcome(task_id)
    return _build_delivery(_list_undelivered_outcomes(caller_task_id, read_id_number(task_id)), task_id)


def _split_task_edge(task_edge: dict) -> dict:  # {source_number, target_number, task_edge}
    edge_numbers = split_edge_id(task_edge["edge_id"])
    return {"source_number": edge_numbers["source_number"], "target_number": edge_numbers["target_number"], "task_edge": task_edge}


def _build_delivery(outcomes: dict[str, list[dict]], scope: str) -> ToolExecution:
    if outcomes["task_results"] or outcomes["blocked"]:
        return ToolExecution({"status": TOOL_STATUS_OK, "task_results": outcomes["task_results"], "blocked": outcomes["blocked"], "detail": _WAIT_DETAIL})
    return ToolExecution({"status": TOOL_STATUS_OK}, (_NO_NEW_OUTCOMES.format(scope=scope),))


def _list_owned_edges(caller_task_id: TaskId) -> list[dict]:  # 每项 {source_number, target_number, task_edge}
    """本任务负责的依赖边：自己的出边，以及没有结论（failed / cancel）的下游留下的出边。

    下游正常收口前自己等完并整合了它的下游，所以级联到此为止；没有结论的下游无法继续，它的下游由上方任务接手。"""
    edges = [_split_task_edge(task_edge) for task_edge in state.g_task_graph.list_edges()]
    owner_numbers = {read_id_number(caller_task_id)}
    frontier = list(owner_numbers)
    while frontier:
        source = frontier.pop()
        for edge in edges:
            target_number = edge["target_number"]
            if (edge["source_number"] == source and target_number not in owner_numbers
                    and state.g_task_graph.get_task(build_id(TASK_ID_PREFIX, target_number))["status"] in (TASK_STATUS_FAILED, TASK_STATUS_CANCEL)):
                owner_numbers.add(target_number)
                frontier.append(target_number)
    # list_edges is in EdgeId numeric order, so one source's targets come in TaskId order.
    return [edge for edge in edges if edge["source_number"] in owner_numbers]


async def _wait_owned_downstream(caller_task_id: TaskId) -> None:
    # 一个下游等到 failed / cancel 后它的出边才归本任务，所以每轮重算负责的边，直到没有未等的目标。
    waited: set[int] = set()
    while True:
        pending = sorted({edge["target_number"] for edge in _list_owned_edges(caller_task_id)} - waited)
        if not pending:
            return
        for target_number in pending:
            await state.g_task_graph.wait_task_outcome(build_id(TASK_ID_PREFIX, target_number))
            waited.add(target_number)


def _list_undelivered_outcomes(caller_task_id: TaskId, target_number: int | None) -> dict[str, list[dict]]:
    """投影本任务负责的依赖边上尚未投递的结局；target_number 给出时只看这一个直接下游。已投递的结局以本任务已归档的交付回执为准，
    本任务用 read_task_info 读到的已结束任务也算已投递。"""
    task_number = read_id_number(caller_task_id)
    tools_log_path = build_tools_log_path(state.g_analysis_dir)
    caller_lines = []
    if tools_log_path.exists():
        with tools_log_path.open(encoding="utf-8") as tools_log:
            caller_lines = [line for line in map(json.loads, tools_log) if line["task_id"] == caller_task_id]
    delivered = {outcome["edge_id"] for line in caller_lines if "task_results" in line
                 for outcome in [*line["task_results"], *line["blocked"]]}
    # read_task_info 只对自身或已结束的任务交 ok；结论已在本任务上下文里，提交时再交一遍只会让模型重发报告。
    read_task_ids = {line["task"]["task_id"] for line in caller_lines
                     if line["source"] == runtime__read_task_info.name and line["status"] == TOOL_STATUS_OK}
    outcomes: dict[str, list[dict]] = {"task_results": [], "blocked": []}
    for owned_edge in _list_owned_edges(caller_task_id):
        edge_target = owned_edge["target_number"]
        if (owned_edge["task_edge"]["edge_id"] not in delivered
                and build_id(TASK_ID_PREFIX, edge_target) not in read_task_ids
                and (target_number is None or (owned_edge["source_number"] == task_number and edge_target == target_number))):
            target = state.g_task_graph.get_task(build_id(TASK_ID_PREFIX, edge_target))
            dependency = task_background.project_dependency(owned_edge["task_edge"], target)
            outcomes[dependency["group"]].append(dependency["projection"])
    return outcomes
