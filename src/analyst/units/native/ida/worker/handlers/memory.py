import re

from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.llm.prompt import escape_line_value, render_tsv_rows
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.read_view import (
    READ_STRING_SCAN_MAX_BYTES,
    READ_VIEW_HEX,
    READ_VIEWS,
    READ_WINDOW_BUDGET_BYTES,
    check_read_range,
    pack_read_windows,
    render_string_blocks,
)
from analyst.core.runtime.render import render_hex_dump, split_hex_dump_windows
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.units.native.ida.worker.handlers.common import (
    build_exception_execution,
    build_failed_execution,
    build_file_offset_lines,
    build_windows,
    resolve_target_address,
)
from analyst.units.native.ida.worker.idalib import ida_bytes, ida_idaapi, ida_segment

_SEARCH_MAX_HITS = 512
_CONTEXT_BYTES = 8
_SEARCH_COLUMNS = ("address", "content_hex")
_PATTERN_TOKEN = re.compile(r"[0-9a-fA-F]{2}|\?\?")
# 每块开头 address / file_offset / total_available / stop_reason 四行的上界，从双栏正文预算里扣除。
_READ_LEAD_BYTES = 160


# ── ida__read_bytes ───────────────────────────────────────────────────────────────────────────

def count_readable(start: int, length: int) -> dict:
    """{loaded: 从 start 起连续已装载的字节数, stop_reason: 短于 length 时的停止原因（读满时缺席）}，可跨相邻段；
    未初始化空洞（如 .bss 尾部）没有值，不拿填充字节冒充内容。"""
    count = 0
    while count < length:
        segment = ida_segment.getseg(start + count)
        if segment is None:
            return {"loaded": count, "stop_reason": f"{start + count:#x} is not inside any segment"}
        chunk = min(length - count, segment.end_ea - (start + count))
        _content, mask = ida_bytes.get_bytes_and_mask(start + count, chunk)
        full_bytes = len(mask) - len(mask.lstrip(b"\xff"))
        loaded = full_bytes * 8
        while loaded < chunk and mask[loaded >> 3] & (1 << (loaded & 7)):
            loaded += 1
        count += min(loaded, chunk)
        if loaded < chunk:
            return {"loaded": count, "stop_reason": f"bytes from {start + count:#x} are unloaded within the segment (no values)"}
    return {"loaded": count}


async def read_bytes(state, view: str, address: str, length: str | None) -> ToolExecution:
    try:
        if view not in READ_VIEWS:
            return build_failed_execution(f"view={view} is not one of {', '.join(sorted(READ_VIEWS))}; nothing was read")
        resolved = resolve_target_address(address)
        if not resolved["status"]:
            return build_failed_execution(resolved["detail"] + "; nothing was read")
        start = resolved["value"]
        # address 已解析成 EA，这里只剩 length 的形状与必填条件要查。
        problems = check_read_range(view, {"address": f"{start:#x}", "length": length}, "address", "")
        if problems:
            return build_failed_execution("; ".join(problems) + "; nothing was read")
        requested = READ_STRING_SCAN_MAX_BYTES if length is None else int(length, 16)
        readable = count_readable(start, requested)
        total = readable["loaded"]
        if total == 0:
            return build_failed_execution(
                f"{start:#x} is not inside a loaded segment or has no loaded bytes: pick an EA inside a loaded segment, "
                "or read the original file by file offset with runtime__read_bytes")
        if view == READ_VIEW_HEX:
            blocks = ["\n".join([
                f"# address: {window_start:#x}", *build_file_offset_lines(window_start),
                *([f"# total_available: {total}"] if window_start == start else []),
                *([f"# stop_reason: {readable['stop_reason']}"] if window_start == start and "stop_reason" in readable else []),
                render_hex_dump(ida_bytes.get_bytes(window_start, window_length), window_start)])
                for window_start, window_length in split_hex_dump_windows(start, total, READ_WINDOW_BUDGET_BYTES - _READ_LEAD_BYTES)]
        else:
            blocks = render_string_blocks(ida_bytes.get_bytes(start, total), start, view, length is None,
                                          readable.get("stop_reason"),
                                          lambda block_address: [f"# address: {block_address:#x}", *build_file_offset_lines(block_address)])
        return ToolExecution({"status": TOOL_STATUS_OK}, tuple(pack_read_windows(blocks)))
    except Exception as exception:
        return build_exception_execution(exception)


# ── ida__search_bytes ─────────────────────────────────────────────────────────────────────────

def _count_loaded_run(addresses: range) -> int:
    """沿给定方向数连续已装载字节，遇到不可读地址即停，不跨缺口、不补零。"""
    count = 0
    for address in addresses:
        if not ida_bytes.is_loaded(address):
            break
        count += 1
    return count


async def search_bytes(state, hex_pattern: str) -> ToolExecution:
    try:
        # `4d 5a ?? 00` → (值, 掩码)；?? 是单字节通配，空白随意、不区分大小写。
        compact = "".join(hex_pattern.split())
        tokens = [compact[position:position + 2] for position in range(0, len(compact), 2)]
        if not tokens or len(compact) % 2 or not all(_PATTERN_TOKEN.fullmatch(token) for token in tokens):
            return build_failed_execution(
                f"{escape_line_value(hex_pattern)} is not a hex byte pattern: write each byte as two hex digits, ?? matches any single byte, whitespace is free")
        values = bytes(0 if token == "??" else int(token, 16) for token in tokens)
        # find_bytes 的掩码每字节一项：0xFF 表示须相等，0 表示通配。
        mask = bytes(0 if token == "??" else 0xFF for token in tokens)
        hits: list[int] = []
        limit_reason = None
        for index in range(ida_segment.get_segm_qty()):
            segment = ida_segment.getnseg(index)
            cursor = segment.start_ea
            while limit_reason is None:
                hit = ida_bytes.find_bytes(values, cursor, range_end=segment.end_ea, mask=mask)
                if hit == ida_idaapi.BADADDR:
                    break
                if len(hits) == _SEARCH_MAX_HITS:
                    limit_reason = f"hits reached the per-call limit of {_SEARCH_MAX_HITS}; the address space from {hit:#x} was not scanned; narrow the pattern or use a longer one"
                    break
                hits.append(hit)
                cursor = hit + 1
        if not hits:
            return ToolExecution({"status": TOOL_STATUS_OK}, ("No matching bytes found.",))
        rows = []
        # 行下标 → 边界说明；说明须与对应记录同窗，按窗口实际交付的记录补在窗尾。
        notes: dict[int, str] = {}
        for hit in hits:
            before = _count_loaded_run(range(hit - 1, hit - 1 - _CONTEXT_BYTES, -1))
            after = _count_loaded_run(range(hit + len(values), hit + len(values) + _CONTEXT_BYTES))
            record = {"address": f"{hit:#x}",
                      "content_hex": ida_bytes.get_bytes(hit - before, before + len(values) + after).hex()}
            rows.append(record)
            if before < _CONTEXT_BYTES or after < _CONTEXT_BYTES:
                notes[len(rows) - 1] = f"Hit address {hit:#x}: {before} bytes before, {after} bytes after."
        contents = []
        for window in build_windows([f"# total: {len(hits)}"], [], [{"header": "\t".join(_SEARCH_COLUMNS),
                                    "items": render_tsv_rows(rows, _SEARCH_COLUMNS)}], TOOL_WINDOW_MAX_BYTES, None):
            window_notes = [notes[index] for index in window["item_indices"][0] if index in notes]
            contents.append("\n\n".join([window["content"], "\n".join(["Boundary context notes:", *window_notes])])
                            if window_notes else window["content"])
        if limit_reason is None:
            return ToolExecution({"status": TOOL_STATUS_OK}, tuple(contents))
        return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": limit_reason}, tuple(contents))
    except Exception as exception:
        return build_exception_execution(exception)
