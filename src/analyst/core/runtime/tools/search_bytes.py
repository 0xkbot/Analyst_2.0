import asyncio
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

import analyst.core.runtime.state as state
from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK, TaskId
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.contract import HAS_MORE_LINE
from analyst.core.runtime.render import render_tsv_windows
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES

_PATTERN_KIND_HEX = "hex"
_PATTERN_KIND_UTF8 = "utf-8"
_PATTERN_KIND_UTF16 = "utf-16"
_PATTERN_KIND_ALL = "all"
_PATTERN_KINDS = frozenset({_PATTERN_KIND_HEX, _PATTERN_KIND_UTF8, _PATTERN_KIND_UTF16, _PATTERN_KIND_ALL})

_HIT_LIMIT = 512
_CONTEXT_BYTES = 16
_HIT_COLUMNS = ("file_offset", "matched_as", "context_hex")
_HEX_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}|\?\?)+")
_TEXT_ENCODINGS = {_PATTERN_KIND_UTF8: "utf-8", _PATTERN_KIND_UTF16: "utf-16-le"}


# 中文译文：在文件全部字节中搜索十六进制字节模式或文本字面量；文本区分大小写，不作为正则表达式。
@tool(description="Search all bytes of a file for a hex byte pattern or a text literal; text is matched case-sensitively and is not a regex",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__search_bytes(
    # 中文译文：待搜索文件的相对路径。
    file_path: Annotated[str, Field(description="Relative path of the file to search")],
    # 中文译文：十六进制字节或文本字面量，由 pattern_kind 指定。
    pattern: Annotated[str, Field(description="Hex bytes or a text literal, as pattern_kind says")],
    # 中文译文：hex 每字节用两位十六进制数，?? 匹配任意单字节，允许空白；
    # utf-8 / utf-16（无 BOM 的 UTF-16LE）使用文本字面量；all 同时搜索 UTF-8 和 UTF-16LE。
    pattern_kind: Annotated[Literal[_PATTERN_KIND_HEX, _PATTERN_KIND_UTF8, _PATTERN_KIND_UTF16, _PATTERN_KIND_ALL],
                            Field(description="hex: two hex digits per byte, ?? matches any single byte, whitespace allowed; utf-8 / utf-16 (UTF-16LE without BOM): text literal; all: search UTF-8 and UTF-16LE together")],
) -> ToolExecution: ...


def _scan_hits(content_path: Path, needles: list[tuple[str, re.Pattern]]) -> dict:  # {hits, data_size, stop_offset?}
    data = content_path.read_bytes()
    # 零宽前瞻在每个起点都命中，重叠出现也逐个取得；再在该起点逐个试各编码。
    starts = re.compile(b"(?=" + b"|".join(needle.pattern for _, needle in needles) + b")", re.DOTALL)
    hits = []
    for start_match in starts.finditer(data):
        start = start_match.start()
        start_hits = [(matched_as, matched.end()) for matched_as, needle in needles
                      if (matched := needle.match(data, start)) is not None]
        if len(hits) + len(start_hits) > _HIT_LIMIT:
            # stop_offset 只在达到命中上限时出现：其前的起点已全部交付，其后未扫描。
            return {"hits": hits, "data_size": len(data), "stop_offset": start}
        hits.extend({"file_offset": f"{start:#x}", "matched_as": matched_as,
                     "context_hex": data[max(0, start - _CONTEXT_BYTES):end + _CONTEXT_BYTES].hex()}
                    for matched_as, end in start_hits)
    return {"hits": hits, "data_size": len(data)}


async def handle_search_bytes(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_path, pattern, pattern_kind = arguments["file_path"], arguments["pattern"], arguments["pattern_kind"]
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(file_path)
    if stage_id is None:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files"})
    stage = state.g_file_graph.get_stage(stage_id)
    if pattern_kind not in _PATTERN_KINDS:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"pattern_kind={pattern_kind} is not in the closed set; allowed: {', '.join(sorted(_PATTERN_KINDS))}"})
    if pattern_kind == _PATTERN_KIND_HEX:
        compact = "".join(pattern.split())
        if _HEX_PATTERN.fullmatch(compact) is None:
            return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": (
                "malformed hex pattern: write each byte as two hex digits or the whole-byte wildcard ??, optionally separated by spaces; "
                "to search text use pattern_kind utf-8 or all")})
        tokens = [compact[start:start + 2] for start in range(0, len(compact), 2)]
        needles = [(_PATTERN_KIND_HEX, re.compile(b"".join(b"." if token == "??" else re.escape(bytes.fromhex(token))
                                                          for token in tokens), re.DOTALL))]
    elif not pattern:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": "text pattern is empty"})
    else:
        matched_as_values = (_PATTERN_KIND_UTF8, _PATTERN_KIND_UTF16) if pattern_kind == _PATTERN_KIND_ALL else (pattern_kind,)
        needles = [(matched_as, re.compile(re.escape(pattern.encode(_TEXT_ENCODINGS[matched_as]))))
                   for matched_as in matched_as_values]
    # 整份扫描放到线程里，不阻塞同一事件循环上的其它任务。
    scan = await asyncio.to_thread(_scan_hits, state.g_content_dir / stage["relative_path"], needles)
    hits = scan["hits"]
    if "stop_offset" not in scan and not hits:
        return ToolExecution({"status": TOOL_STATUS_OK}, ("No matching bytes found.",))
    if "stop_offset" not in scan:
        result, prefix = {"status": TOOL_STATUS_OK}, f"# total: {len(hits)}\n"
    else:
        stop_offset = scan["stop_offset"]
        result, prefix = {"status": TOOL_STATUS_LIMITED, "detail": (
            f"stopped after reaching the limit of {_HIT_LIMIT} hits: all hits starting before {stop_offset:#x} are delivered, "
            f"{stop_offset:#x}–{scan['data_size']:#x} was not scanned; lengthen or narrow the pattern, or use runtime__read_bytes by file_offset to check the unscanned range")}, ""
    budget_bytes = (TOOL_WINDOW_MAX_BYTES
                    - len((prefix + HAS_MORE_LINE + "\n").encode("utf-8")))
    return ToolExecution(result, tuple(prefix + window for window in render_tsv_windows(hits, _HIT_COLUMNS, _HIT_LIMIT, budget_bytes)))
