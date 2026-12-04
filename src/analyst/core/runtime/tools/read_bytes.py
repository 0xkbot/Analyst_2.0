from typing import Annotated, Literal, TypedDict

from pydantic import ConfigDict, Field

import analyst.core.runtime.state as state
from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_OK, TaskId
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.tool import HexInt, ToolExecution, tool
from analyst.core.runtime.read_view import (
    READ_STRING_SCAN_MAX_BYTES,
    READ_VIEW_ASCII,
    READ_VIEW_HEX,
    READ_VIEW_UTF8,
    READ_VIEW_UTF16BE,
    READ_VIEW_UTF16LE,
    READ_VIEW_UTF32LE,
    READ_WINDOW_BUDGET_BYTES,
    check_read_ranges,
    pack_read_windows,
    render_string_blocks,
)
from analyst.core.runtime.render import render_hex_dump, split_hex_dump_windows


class FileReadRange(TypedDict):
    __pydantic_config__ = ConfigDict(extra="forbid")

    # 中文译文：文件偏移，即回执中给出的 file_offset。
    file_offset: Annotated[HexInt, Field(description="File offset, the file_offset given in receipts")]
    # 中文译文：读取字节数；view=hex 时必填；字符串视图中省略时读取到终止符。
    length: Annotated[HexInt | None, Field(description="Number of bytes to read; required for view=hex; in a string view omit it to read up to the terminator")]


# 中文译文：按文件偏移读取文件中存储的字节，按请求顺序为每个范围返回一个块；这里不反映代码运行时写入的数据。
# view=hex 返回 offset、hex、ASCII 三列；ASCII 列把不可打印字节显示为点，因此应从 hex 列取值。
# 其它 view 用对应编码把各范围解码为文本；省略 length 时读取到首个零码元，最多读取 READ_STRING_SCAN_MAX_BYTES 字节。
# 无法解码的字节及制表符、换行以外的控制字符写成 \xNN。
@tool(description=("Read the bytes stored in a file by file offset, one block per range in request order; data the code writes at run time is not reflected here.\n"
                   "view=hex delivers three columns: offset, hex and ASCII; the ASCII column shows non-printable bytes as dots, so take values from the hex column.\n"
                   "Any other view decodes each range as text in that encoding; without length it reads up to the first zero code unit, "
                   f"at most {READ_STRING_SCAN_MAX_BYTES:#x} bytes; bytes that do not decode and control characters other than tab and line breaks are written as \\xNN"),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__read_bytes(
    # 中文译文：待读文件的相对路径。
    file_path: Annotated[str, Field(description="Relative path of the file to read")],
    # 中文译文：hex，或字符串视图的文本编码，例如 string_ref 给出的编码。
    view: Annotated[Literal[READ_VIEW_HEX, READ_VIEW_ASCII, READ_VIEW_UTF8, READ_VIEW_UTF16LE, READ_VIEW_UTF16BE, READ_VIEW_UTF32LE],
                    Field(description="hex, or the text encoding of a string view, such as the encoding a string_ref gives")],
    # 中文译文：待读范围，至少一个。
    ranges: Annotated[list[FileReadRange], Field(description="Ranges to read, at least one")],
) -> ToolExecution: ...


# 双栏块的 file_offset 说明行上界，从每块预算中扣除。
_LEAD_LINE_MAX_BYTES = 32


def _build_failed(detail: str) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": detail})


async def handle_read_bytes(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_path = arguments["file_path"]
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(file_path)
    if stage_id is None:
        return _build_failed(f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files")
    stage = state.g_file_graph.get_stage(stage_id)
    view, ranges = arguments["view"], arguments["ranges"]
    problems = check_read_ranges(view, ranges, "file_offset")
    if problems:
        return _build_failed("; ".join(problems) + "; nothing was read")
    blocks = []
    unreadable = []
    with (state.g_content_dir / stage["relative_path"]).open("rb") as content_file:
        for item in ranges:
            offset = int(item["file_offset"], 16)
            if offset >= stage["size"]:
                reason = f"file_offset={offset:#x} is at or past the end of the file; file size {stage['size']:#x}"
                unreadable.append(reason)
                blocks.append(f"# file_offset: {offset:#x}\n# stop_reason: {reason}")
                continue
            requested = READ_STRING_SCAN_MAX_BYTES if item["length"] is None else int(item["length"], 16)
            length = min(requested, stage["size"] - offset)
            if view == READ_VIEW_HEX:
                for window_start, window_length in split_hex_dump_windows(offset, length, READ_WINDOW_BUDGET_BYTES - _LEAD_LINE_MAX_BYTES):
                    content_file.seek(window_start)
                    blocks.append(f"# file_offset: {window_start:#x}\n" + render_hex_dump(content_file.read(window_length), window_start))
                continue
            content_file.seek(offset)
            blocks += render_string_blocks(content_file.read(length), offset, view, item["length"] is None,
                                           f"the file ends at {stage['size']:#x}" if length < requested else None,
                                           lambda start: [f"# file_offset: {start:#x}"])
    if len(unreadable) == len(ranges):
        return _build_failed("; ".join(unreadable))
    return ToolExecution({"status": TOOL_STATUS_OK}, tuple(f"# size: {stage['size']}\n{window}" for window in pack_read_windows(blocks)))
