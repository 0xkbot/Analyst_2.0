import itertools
import re
from typing import Annotated

from pydantic import Field

import analyst.core.runtime.state as state
from analyst.core.classify.contract import (
    CONTAINER_FAMILIES,
    DOCUMENT_FAMILIES,
    FAMILY_INSTALLER_SCRIPT,
    FAMILY_SHELLCODE,
    PE_CODE_FAMILIES,
    UNIX_CODE_FAMILIES,
)
from analyst.core.classify.identification import (
    FAMILY_BATCH_SCRIPT,
    FAMILY_DEX,
    FAMILY_JVM_CLASS,
    FAMILY_LNK,
    FAMILY_MIME,
    FAMILY_POWERSHELL_SCRIPT,
    FAMILY_PYTHON_PYC,
    FAMILY_UNKNOWN,
)
from analyst.core.contract import (
    AUTHENTICODE_STATUS_VALID,
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_OK,
    TaskId,
    build_id,
    split_edge_id,
)
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.prompt import escape_line_value, render_markdown
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.contract import HAS_MORE_LINE
from analyst.core.runtime.render import render_text_record, render_tsv
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES, split_item_windows

_FILE_GROUP_OVERVIEW = "overview"
_FILE_GROUP_FORMS = "forms"
_FILE_GROUP_SOURCES = "sources"
# 调查顺序档位：当前对象 → 可执行与脚本 → 内容未取得（容器声明了却没交付正文的成员）→ 未识别（unknown）→ 名单外 → 有效签名；
# 只表达阅读顺序，不代表风险。本工具、首轮全图文件树与容器成员说明共用这一份档位。
RANK_CURRENT, RANK_EXECUTABLE, RANK_UNOBTAINED, RANK_UNIDENTIFIED, RANK_UNLISTED, RANK_SIGNED = range(6)
# RANK_EXECUTABLE 档的类型名单：可执行对象、容器、文档、脚本与快捷方式；名单外的 plaintext、java_source、图片与字体归 RANK_UNLISTED。
_PRIORITY_FAMILIES = (PE_CODE_FAMILIES | UNIX_CODE_FAMILIES | CONTAINER_FAMILIES | DOCUMENT_FAMILIES
                     | frozenset({FAMILY_SHELLCODE, FAMILY_INSTALLER_SCRIPT, FAMILY_POWERSHELL_SCRIPT, FAMILY_BATCH_SCRIPT,
                                  FAMILY_LNK, FAMILY_MIME, FAMILY_PYTHON_PYC, FAMILY_JVM_CLASS, FAMILY_DEX}))

_GROUP_COLUMNS = {
    _FILE_GROUP_OVERVIEW: ("file_path", "size", "family", "task_id", "task_status", "source_count"),
    _FILE_GROUP_FORMS: ("file_path", "family", "size"),
    _FILE_GROUP_SOURCES: ("kind", "source_file_path", "target_file_path"),
}


# 中文译文：列出本次分析的文件及其各形态、文件来源和任务；完整图可能跨多个窗口，已知文件名时用 path_pattern 直接定位。
@tool(description="List the files of this analysis with their forms, file sources and tasks; the full graph may span several windows, so use path_pattern to locate a known file name directly", is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__list_files(
    # 中文译文：path_pattern 是忽略大小写的 Python 正则，用 search 匹配文件各形态的 file_path；
    # 任一形态命中，就列出该文件的全部形态和文件来源。
    path_pattern: Annotated[str | None, Field(description="Python regex, case-insensitive, applied with search to the file_path of every form of a file; "
                                                          "a hit on any form lists all forms and file sources of that file")],
) -> ToolExecution: ...


def rank_object(is_current: bool, family: str, origin_stage: dict) -> int:
    if is_current:
        return RANK_CURRENT
    if origin_stage["file_view"].get("authenticode_status") == AUTHENTICODE_STATUS_VALID:
        return RANK_SIGNED
    if family == FAMILY_UNKNOWN:
        return RANK_UNIDENTIFIED
    return RANK_EXECUTABLE if family in _PRIORITY_FAMILIES else RANK_UNLISTED


def _render_group(group: str, parent_path: str, records: list[dict]) -> str:
    columns = _GROUP_COLUMNS[group]
    if group == _FILE_GROUP_OVERVIEW:
        return f"{group}:\n{render_tsv(records, columns)}"
    lines = [f"{group}:", f"# file_path: {escape_line_value(parent_path)}"]
    if group == _FILE_GROUP_SOURCES:
        for relation in records:
            lines += [render_text_record(relation, columns), "attributes:", render_markdown(relation["attributes"])]
    else:
        lines.append(render_tsv(records, columns))
    return "\n".join(lines)


def _render_window(entries: list[dict]) -> str:  # entries: [{group, parent_path, record}]
    return "\n".join(_render_group(group, parent_path, [entry["record"] for entry in grouped])
                     for (group, parent_path), grouped in itertools.groupby(entries, key=lambda entry: (entry["group"], entry["parent_path"])))


async def handle_list_files(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_graph = state.g_file_graph
    path_pattern = arguments["path_pattern"]
    try:
        matcher = None if path_pattern is None else re.compile(path_pattern, re.IGNORECASE)
    except re.error as error:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"path_pattern is not a valid Python regular expression: {error}"})
    nodes = file_graph.list_nodes()
    stages_by_node_id = {node["node_id"]: file_graph.list_stages_of_node(node["node_id"]) for node in nodes}
    if matcher is not None:
        nodes = [node for node in nodes
                 if any(matcher.search(stage["relative_path"]) for stage in stages_by_node_id[node["node_id"]])]
        if not nodes:
            return ToolExecution({"status": TOOL_STATUS_OK}, ("# file_count: 0\nNo file_path matches path_pattern.",))
    current_node_id = file_graph.get_node_of_stage(
        state.g_task_graph.get_task(caller_task_id)["task_view"]["analysis_stage_id"])["node_id"]
    # 档内与共享文件树同序：先目录段、再文件名，不沿图节点创建顺序。
    nodes.sort(key=lambda node: (rank_object(
        node["node_id"] == current_node_id, stages_by_node_id[node["node_id"]][-1]["family"],
        next(stage for stage in stages_by_node_id[node["node_id"]] if stage["stage_id"] == node["origin_stage_id"])),
        tuple(stages_by_node_id[node["node_id"]][-1]["relative_path"].split("/")[:-1]),
        stages_by_node_id[node["node_id"]][-1]["relative_path"].rsplit("/", 1)[-1]))
    relations_by_node_id: dict[str, list[dict]] = {}
    for edge in file_graph.list_edges():
        edge_numbers = split_edge_id(edge["edge_id"])
        source_number, target_number = edge_numbers["source_number"], edge_numbers["target_number"]
        target_node_id = file_graph.get_node_of_stage(build_id(STAGE_ID_PREFIX, target_number))["node_id"]
        relation = {"kind": edge["kind"], "source_file_path": file_graph.get_stage(build_id(STAGE_ID_PREFIX, source_number))["relative_path"]}
        # 单形态文件的关系终点就是组说明里的父路径，只有多形态时才需要指明落到哪个形态。
        if len(stages_by_node_id[target_node_id]) > 1:
            relation["target_file_path"] = file_graph.get_stage(build_id(STAGE_ID_PREFIX, target_number))["relative_path"]
        # request_analysis 只是生产方意图，实际受理看概览的 task_id。
        relation["attributes"] = {key: value for key, value in edge["attributes"].items() if key != "request_analysis"}
        relations_by_node_id.setdefault(target_node_id, []).append(relation)
    overview_entries = []
    detail_entries = []
    for node in nodes:
        current_stage = stages_by_node_id[node["node_id"]][-1]
        file_path = current_stage["relative_path"]
        entry_task = state.g_task_graph.get_node_entry_task(node["node_id"])
        relations = relations_by_node_id.get(node["node_id"], [])
        overview = {"file_path": file_path, "size": current_stage["size"], "family": current_stage["family"],
                    "source_count": len(relations)}
        if entry_task is not None:
            overview.update({"task_id": entry_task["task_id"], "task_status": entry_task["status"]})
        overview_entries.append({"group": _FILE_GROUP_OVERVIEW, "parent_path": "", "record": overview})
        # 单形态文件的形态就是概览那一行，只有多形态时才列 forms。
        stages = stages_by_node_id[node["node_id"]]
        if len(stages) > 1:
            detail_entries += [{"group": _FILE_GROUP_FORMS, "parent_path": file_path, "record": {
                "file_path": stage["relative_path"], "family": stage["family"], "size": stage["size"]}}
                for stage in stages]
        detail_entries += [{"group": _FILE_GROUP_SOURCES, "parent_path": file_path, "record": relation} for relation in relations]
    entries = overview_entries + detail_entries
    prefix = f"# file_count: {len(nodes)}\n"
    budget_bytes = (TOOL_WINDOW_MAX_BYTES
                    - len((prefix + HAS_MORE_LINE + "\n").encode("utf-8")))
    # 每条按「独占一组」计费（含组标签、组说明与表头），保证窗口实际字节不超过预算。
    entry_sizes = [len(_render_window([entry]).encode("utf-8")) + 1 for entry in entries]
    return ToolExecution({"status": TOOL_STATUS_OK}, tuple(prefix + _render_window(window)
                                               for window in split_item_windows(entries, entry_sizes, len(entries), budget_bytes)))
