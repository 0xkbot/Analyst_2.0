from typing import Annotated

from pydantic import Field
from string_semantics import project_strings

import analyst.core.runtime.state as state
from analyst.core.classify.contract import ASSET_FAMILIES
from analyst.core.classify.identification import (
    DIEC_IDENTIFIED_FAMILIES,
    DIEC_UNKNOWN_VALUE_TYPE,
    FAMILY_PYTHON_PYC,
    FAMILY_UNKNOWN,
    list_subject_detects,
)
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_LIMITED,
    TOOL_STATUS_OK,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_ADVANCE
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.prompt import (
    LONG_STRING_REFERENCE_CHARS,
    build_long_string_reference,
    escape_line_breaks,
    escape_line_value,
    is_table_value,
    measure_text_line,
    render_markdown,
)
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.contract import HAS_MORE_LINE
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES, split_item_windows

# 预览事实 dict 的结局说明键：领域写方按业务结局与整体观察组成，Tool 把它交付为 limited 的顶级 details。
PREVIEW_DETAILS_KEY = "details"

_HEADER_BYTE_COUNT = 64
_STRINGS_KEY = "Brief strings"
FILE_INFORMATION_KEY = "File information"


# 中文译文：按文件的实际类型预览其身份、格式要点和可读取的入口。
@tool(description="Preview a file's identity, format highlights and readable entry points according to its actual type",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__preview_member(
    # 中文译文：待预览文件的相对路径。
    file_path: Annotated[str, Field(description="Relative path of the file to preview")],
) -> ToolExecution: ...


def _measure_bytes(text: str) -> int:
    return len(text.encode("utf-8"))


def _split_section(key: str, value: object, budget_bytes: int) -> list[dict]:
    """语义单位：表格值的一条记录、列表的一项、多行文本的一行；其它标量与嵌套记录整体是一个单位。每块都带本节标签，
    表格块带表头与表前后说明，多行文本的续块带其首行之前缩进更浅的祖先行（缩进文本的父项）。"""
    if is_table_value(value):
        items = value["rows"]
        rebuild = lambda rows: {**value, "rows": rows}  # noqa: E731
    elif type(value) is list:
        items = value
        rebuild = list
    elif type(value) is str and "\n" in value:
        # 短行会被 render_markdown 内联，不能拿单行渲染量当行成本。
        overhead = _measure_bytes(render_markdown({key: "\n"}))
        lines = value.split("\n")
        windows: list[list[str]] = []
        window: list[str] = []
        window_bytes = 0
        for index, line in enumerate(lines):
            size = measure_text_line(line)
            if window and window_bytes + size > budget_bytes - overhead:
                windows.append(window)
                window = _list_ancestor_lines(lines, index)
                window_bytes = sum(measure_text_line(ancestor) for ancestor in window)
            window.append(line)
            window_bytes += size
        windows.append(window)
        return [{key: "\n".join(window)} for window in windows]
    else:
        return [{key: value}]
    overhead = _measure_bytes(render_markdown({key: rebuild([])}))
    sizes = [_measure_bytes(render_markdown({key: rebuild([item])})) - overhead for item in items]
    return [{key: rebuild(window)} for window in split_item_windows(items, sizes, len(items), budget_bytes - overhead)]


def _list_ancestor_lines(lines: list[str], index: int) -> list[str]:
    ancestors = []
    indent = len(lines[index]) - len(lines[index].lstrip(" "))
    for line in reversed(lines[:index]):
        line_indent = len(line) - len(line.lstrip(" "))
        if line.strip() and line_indent < indent:
            ancestors.append(line)
            indent = line_indent
            if indent == 0:
                break
    return ancestors[::-1]


def _build_content_windows(facts: dict, budget_bytes: int) -> list[str]:
    body = {key: value for key, value in facts.items() if key != PREVIEW_DETAILS_KEY}
    # 节内按语义单位切块后，块再按预算装窗；每窗留出 has_more 注释。续窗不重复 File information，调用参数已给出 file_path。
    window_budget = budget_bytes - _measure_bytes("\n" + HAS_MORE_LINE + "\n")
    chunks = [chunk for key, value in body.items() for chunk in _split_section(key, value, window_budget)]
    rendered = [render_markdown(chunk) for chunk in chunks]
    windows = split_item_windows(rendered, [_measure_bytes(text) + 1 for text in rendered], len(rendered), window_budget)
    return ["\n".join(window) for window in windows]


def build_file_information(stage: dict, lines: list[str]) -> dict:
    """所有对象投影的首节：身份三行、识别行，再接调用方给出的文件级声明行，整节是 key: value 逐行文本；调用方的值已转义。"""
    identity = [f"file_path: {escape_line_value(stage['relative_path'])}", f"family: {stage['family']}",
                f"size (bytes): {stage['size']}"]
    if "diec_report" in stage:
        detected = [f"  {escape_line_value(value['type'])}: "
                    + escape_line_value(value["name"] + (f"({value['version']})" if value["version"] else "")
                                        + (f"[{value['info']}]" if value["info"] else ""))
                    for detect in list_subject_detects(stage["diec_report"]) for value in detect["values"]
                    if value["type"] != DIEC_UNKNOWN_VALUE_TYPE]
        identity += ["Identification:", *detected] if detected else ["Identification: none"]
    elif stage["family"] in DIEC_IDENTIFIED_FAMILIES:
        identity.append("Identification: DIEC identification report not obtained")
    return {FILE_INFORMATION_KEY: "\n".join([*identity, *lines])}


def build_binary_preview(stage: dict) -> dict:
    facts = build_file_information(stage, [])
    with (state.g_content_dir / stage["relative_path"]).open("rb") as content_file:
        facts["Header bytes"] = content_file.read(_HEADER_BYTE_COUNT).hex(" ") or "none"
    file_view = stage["file_view"]
    if "strings" not in file_view:
        if stage["family"] not in ASSET_FAMILIES:
            facts[PREVIEW_DETAILS_KEY] = "String candidates not obtained; file identity and header are kept; this does not mean the file has no strings."
    elif not file_view["strings"]:
        facts[_STRINGS_KEY] = "none"
    else:
        # 身份、文件头、小节标题与 has_more 注释先扣除，剩余预算交给字符串选择；选中项再按完整字符串分窗。
        reserved = _build_content_windows(facts, TOOL_WINDOW_MAX_BYTES)[0] + f"\n\n{_STRINGS_KEY}:\n\n{HAS_MORE_LINE}\n"
        strings_budget_bytes = max(TOOL_WINDOW_MAX_BYTES - _measure_bytes(reserved), 0)
        # 展示范围只收窄 values，排序与分组仍看完整候选；全部未入选只说明判为噪声，不推断文件没有字符串。
        strings = file_view["strings"]
        items = [{"file_offset": candidate["coordinate"], "value": candidate["value"], "encoding": candidate["encoding"]}
                 for candidate in strings]
        window_bytes = TOOL_WINDOW_MAX_BYTES
        values = {}
        for position, candidate in enumerate(strings):
            offset, byte_length = candidate["coordinate"], candidate["byte_length"]
            if offset + byte_length <= window_bytes or offset >= stage["size"] - window_bytes:
                values[position] = (escape_line_breaks(candidate["value"]) if len(candidate["value"]) <= LONG_STRING_REFERENCE_CHARS
                                    else build_long_string_reference(candidate["value"], "file_offset", offset, byte_length,
                                                                     candidate["encoding"], "runtime__read_bytes", True))
        outside = len(strings) - len(values)
        if not values:
            facts[_STRINGS_KEY] = (f"no string candidates within the head and tail read windows; {outside} more candidates outside the windows are not shown"
                                   if outside else "no string candidates within the head and tail read windows")
        else:
            projected = project_strings(items, values, measure_text_line, strings_budget_bytes, len(values), True, False,
                                        frozenset(), lambda item: ())
            unselected = projected["unselected"]
            selected = [line["value"] for line in projected["lines"]]
            omitted = [f"{unselected + outside} more string candidates not shown this time"
                       + (f" ({outside} of them outside the head and tail read windows)" if outside else "")] if unselected + outside else []
            facts[_STRINGS_KEY] = ("\n".join([*selected, *omitted]) if selected or unselected
                                   else "\n".join(["none (all candidates judged to be runtime boilerplate, symbol names or unreadable content)", *omitted]))
    return facts


def _project_pyc(stage: dict) -> dict:
    file_view = stage["file_view"]
    facts = build_file_information(stage, [f"Python version magic: {file_view['python_version_magic']}"]
                                   if "python_version_magic" in file_view else [])
    stage_number = read_id_number(stage["stage_id"])
    source_paths = [state.g_file_graph.get_stage(build_id(STAGE_ID_PREFIX, split_edge_id(edge['edge_id'])["target_number"]))["relative_path"]
                    for edge in state.g_file_graph.list_edges()
                    if edge["kind"] == EDGE_KIND_ADVANCE and split_edge_id(edge["edge_id"])["source_number"] == stage_number]
    if source_paths:
        facts["Recovered source"] = source_paths
    if "decompile_observations" in file_view and file_view["decompile_observations"]:
        facts[PREVIEW_DETAILS_KEY] = "\n".join(file_view["decompile_observations"])
    return facts


async def preview_member(file_path: str) -> dict:  # {facts, diagnostics}
    stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
    if stage["family"] == FAMILY_UNKNOWN or stage["family"] in ASSET_FAMILIES:
        return {"facts": build_binary_preview(stage), "diagnostics": []}
    if stage["family"] == FAMILY_PYTHON_PYC:
        return {"facts": _project_pyc(stage), "diagnostics": []}
    return await state.g_registry.PREVIEW_MEMBERS_BY_FAMILY[stage["family"]](file_path)


async def handle_preview_member(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_path = arguments["file_path"]
    if state.g_file_graph.get_stage_id_by_relative_path(file_path) is None:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files"})
    preview = await preview_member(file_path)
    facts = preview["facts"]
    contents = _build_content_windows(facts, TOOL_WINDOW_MAX_BYTES)
    if PREVIEW_DETAILS_KEY not in facts:
        return ToolExecution({"status": TOOL_STATUS_OK}, tuple(contents), tuple(preview["diagnostics"]))
    return ToolExecution({"status": TOOL_STATUS_LIMITED, "details": facts[PREVIEW_DETAILS_KEY]}, tuple(contents), tuple(preview["diagnostics"]))
