from typing import Annotated

from pydantic import Field

import analyst.core.runtime.state as state
from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_OK, TaskId
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.prompt import escape_line_value, fold_long_strings, render_text_block
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.render import render_tsv_windows
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES, split_item_windows

_CODE_UNIT_COLUMNS = ("code_unit_ref", "file_path", "name", "locator", "description", "triggers", "byte_size")
# 正文标签与外层围栏的预留；围栏随正文反引号加长，这里只按常见长度留余量。
_BODY_FRAME_BYTES = 64


# 中文译文：
# 列出文档抽取取得的完整代码单元集合，以及各自正文的文件路径。
# 参数 file_path：待查询文档的相对路径。
@tool(description="List the complete set of code units obtained by document extraction, with the file paths of their bodies",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def document__list_code_units(
    file_path: Annotated[str, Field(description="Relative path of the document to query")],
) -> ToolExecution: ...


# 中文译文：
# 按 code_unit_ref 读取代码正文；正文中 string_ref 的 file_offset 是代码正文文件内的偏移，因此按回执中的 file_path 读取。
# 参数 file_path：宿主文档的 file_path，不是代码正文文件的路径。
# 参数 code_unit_ref：从首轮、预览或 document__list_code_units 原样复制的 code_unit_ref。
@tool(description="Read a code body by code_unit_ref; the file_offset of a string_ref in the body is an offset within the code body file, so read it via the file_path in the receipt",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def document__read_code_unit(
    file_path: Annotated[str, Field(description="file_path of the host document, not the path of the code body file")],
    code_unit_ref: Annotated[str, Field(description="code_unit_ref copied verbatim from the first turn, a preview or document__list_code_units")],
) -> ToolExecution: ...


DOCUMENT_TOOLS = (document__list_code_units, document__read_code_unit)


def _build_failed(detail: str) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": detail})


def _read_code_units(file_path: str) -> dict[str, object]:
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(file_path)
    if stage_id is None:
        return {"status": False, "detail": f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files"}
    file_view = state.g_file_graph.get_stage(stage_id)["file_view"]
    # 读取只依据 code_units 是否已取得；extraction_observations 与它同批写入。
    if "code_units" not in file_view:
        return {"status": False, "detail": f"{file_path} has no code unit list: document extraction did not complete or it is not a document"}
    return {"status": True, "code_units": file_view["code_units"],
            "extraction_observations": file_view["extraction_observations"]}


async def handle_list_code_units(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    lookup = _read_code_units(arguments["file_path"])
    if not lookup["status"]:
        return _build_failed(lookup["detail"])
    observation_lines = [f"# observation_detail: {escape_line_value(observation)}"
                         for observation in lookup["extraction_observations"]]
    code_units = lookup["code_units"]
    if not code_units:
        return ToolExecution({"status": TOOL_STATUS_OK}, ("\n".join(
            [*observation_lines, "This extraction of the current document obtained zero code units."]),))
    records = []
    for code_unit in code_units:
        record = {**code_unit, "byte_size": (state.g_content_dir / code_unit["file_path"]).stat().st_size}
        # [] 是判定完成且没有触发，写 none；不适用的正文没有这个键，单元格留空。
        if "triggers" in code_unit:
            record["triggers"] = ", ".join(code_unit["triggers"]) or "none"
        records.append(record)
    head = "\n".join([f"# total_count: {len(code_units)}", *observation_lines])
    windows = render_tsv_windows(records, _CODE_UNIT_COLUMNS, len(records), TOOL_WINDOW_MAX_BYTES - len(head.encode("utf-8")) - 1)
    return ToolExecution({"status": TOOL_STATUS_OK}, tuple(
        f"{head}\n{window}" if index == 0 else window for index, window in enumerate(windows)))


def _split_line(start: int, line: bytes, budget_bytes: int) -> list[tuple[int, bytes]]:
    # 单行超预算时按字节切，切点退到 UTF-8 字符边界，每片保留自己在正文里的字节坐标。
    pieces = []
    offset = 0
    while offset < len(line):
        end = min(offset + budget_bytes, len(line))
        while offset + 1 < end < len(line) and line[end] & 0xC0 == 0x80:
            end -= 1
        pieces.append((start + offset, line[offset:end]))
        offset = end
    return pieces


async def handle_read_code_unit(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    lookup = _read_code_units(arguments["file_path"])
    if not lookup["status"]:
        return _build_failed(lookup["detail"])
    selected = [code_unit for code_unit in lookup["code_units"] if code_unit["code_unit_ref"] == arguments["code_unit_ref"]]
    if not selected:
        return _build_failed(f"{arguments['file_path']} has no code unit {arguments['code_unit_ref']}; "
                             "read the document's code_unit_ref values back with document__list_code_units")
    code_unit = selected[0]
    data = (state.g_content_dir / code_unit["file_path"]).read_bytes()
    path_line = f"# file_path: {escape_line_value(code_unit['file_path'])}"
    identity_lines = [f"# {key}: {escape_line_value(code_unit[key])}" for key in ("name", "locator", "description")]
    size_line = f"# size: {len(data)}"
    if not data:
        return ToolExecution({"status": TOOL_STATUS_OK}, ("\n".join(
            [path_line, *identity_lines, size_line, "The code body is empty."]),))
    frame_bytes = len("\n".join([path_line, *identity_lines, size_line, f"# file_offset: {len(data):#x}"]).encode("utf-8"))
    budget_bytes = TOOL_WINDOW_MAX_BYTES - frame_bytes - _BODY_FRAME_BYTES
    folded = []
    cursor = 0
    for line in data.splitlines(keepends=True):
        folded.extend((start, fold_long_strings(piece, start, "file_offset", "runtime__read_bytes"))
                      for start, piece in _split_line(cursor, line, budget_bytes))
        cursor += len(line)
    windows = [(window[0][0], "".join(text for _, text in window))
               for window in split_item_windows(folded, [len(text.encode("utf-8")) for _, text in folded], len(folded), budget_bytes)]
    return ToolExecution({"status": TOOL_STATUS_OK}, tuple("\n".join([
        path_line, *(identity_lines if index == 0 else []), size_line, f"# file_offset: {start:#x}",
        "Body:", render_text_block(text.removesuffix("\n"))])
        for index, (start, text) in enumerate(windows)))


DOCUMENT_HOST_TOOL_HANDLERS = {
    document__list_code_units.name: handle_list_code_units,
    document__read_code_unit.name: handle_read_code_unit,
}
