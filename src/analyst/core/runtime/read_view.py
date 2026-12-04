# runtime__read_bytes 与 ida__read_bytes 共用的读取协议。两件工具分处 engine 与 IDA worker 进程，
# 前者的行为 owner 带运行时状态，worker 不能导入，所以 view 闭集、参数检查与字符串块的装配单独放在这份低依赖模块里。
import re
from collections.abc import Callable

from analyst.core.llm.prompt import render_text_block
from analyst.core.llm.tool import HEX_INTEGER_PATTERN
from analyst.core.runtime.contract import HAS_MORE_LINE
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES, split_item_windows

# 字符串 view 的值即 string_ref 写出的编码名，映射到码元字节数。
READ_VIEW_HEX = "hex"
READ_VIEW_ASCII = "ascii"
READ_VIEW_UTF8 = "utf-8"
READ_VIEW_UTF16LE = "utf-16le"
READ_VIEW_UTF16BE = "utf-16be"
READ_VIEW_UTF32LE = "utf-32le"
_READ_STRING_CODE_UNIT_BYTES = {READ_VIEW_ASCII: 1, READ_VIEW_UTF8: 1, READ_VIEW_UTF16LE: 2, READ_VIEW_UTF16BE: 2,
                               READ_VIEW_UTF32LE: 4}
READ_VIEWS = frozenset({READ_VIEW_HEX, *_READ_STRING_CODE_UNIT_BYTES})
# 字符串 view 不给 length 时找终止符的最远字节数；更长的文本由模型显式给 length，或经脚本解密。
READ_STRING_SCAN_MAX_BYTES = 0x50
_READ_STRING_SCAN_LIMIT_REASON = (f"no terminator within {READ_STRING_SCAN_MAX_BYTES:#x} bytes; to read further, call again with an explicit length, "
                                 "or decrypt with runtime__run_script")
# 每窗留给块的字节：扣除窗首说明行（runtime 的 size 行）与 Page 写在末行的续窗说明。
READ_WINDOW_BUDGET_BYTES = TOOL_WINDOW_MAX_BYTES - 32 - len((HAS_MORE_LINE + "\n").encode("utf-8"))

# 字符串块的坐标、byte_length、stop_reason 说明行与文本块围栏的上界。
_STRING_LEAD_BYTES = 384
# 显式 length 常跨过终止符与填充零字节：解出的 C0 控制字符（制表、换行、回车除外）与 DEL 原样交出是不可见字符，同样写成 \xNN。
_STRING_CONTROL_ESCAPES = {code: f"\\x{code:02x}" for code in (*range(0x20), 0x7F) if code not in (0x09, 0x0A, 0x0D)}


def check_read_ranges(view: str, ranges: list[dict], coordinate_name: str) -> list[str]:
    """本次请求的全部参数问题，逐项按 ranges[<i>].<字段> 定位；没有问题时为空列表。"""
    if view not in READ_VIEWS:
        return [f"view={view} is not one of {', '.join(sorted(READ_VIEWS))}"]
    if not ranges:
        return ["ranges must contain at least one range"]
    return [problem for index, item in enumerate(ranges)
            for problem in check_read_range(view, item, coordinate_name, f"ranges[{index}].")]


def check_read_range(view: str, item: dict, coordinate_name: str, path_prefix: str) -> list[str]:
    """一个范围的参数问题，字段按 path_prefix + 字段名定位；单范围工具传空前缀并自行先查 view。"""
    malformed = [name for name in (coordinate_name, "length")
                 if item[name] is not None and re.fullmatch(HEX_INTEGER_PATTERN, item[name]) is None]
    problems = [f"{path_prefix}{name}={item[name]} is not a 0x-prefixed hexadecimal number" for name in malformed]
    if item["length"] is None and view == READ_VIEW_HEX:
        problems.append(f"{path_prefix}length is required for view=hex")
    elif item["length"] is not None and "length" not in malformed and int(item["length"], 16) == 0:
        problems.append(f"{path_prefix}length must be greater than 0")
    return problems


def render_string_blocks(data: bytes, start: int, view: str, find_terminator: bool, short_reason: str | None,
                         build_lead_lines: Callable[[int], list[str]]) -> list[str]:
    """一个范围的字符串块。data 是从 start 起实际读到的字节，short_reason 是它短于请求时的原因（读满时为 None）；
    find_terminator 即请求省略了 length。空串也交一块：byte_length 0 与没有可读字节由 stop_reason 区分。"""
    width = _READ_STRING_CODE_UNIT_BYTES[view]
    stop_reason = short_reason
    if find_terminator:
        terminator = next((position for position in range(0, len(data) - width + 1, width)
                           if not any(data[position:position + width])), None)
        if terminator is not None:
            data, stop_reason = data[:terminator], None
        elif short_reason is None:
            stop_reason = _READ_STRING_SCAN_LIMIT_REASON
    first_lines = [f"# byte_length: {len(data)}", *([f"# stop_reason: {stop_reason}"] if stop_reason is not None else [])]
    # 解不出的字节与控制字符都写成 4 字节的 \xNN，是每个输入字节的最大输出，按此保守取每块的原始字节数。
    piece_bytes = max((READ_WINDOW_BUDGET_BYTES - _STRING_LEAD_BYTES) // 4 // width * width, width)
    blocks = []
    cursor = 0
    while cursor < len(data) or not blocks:
        end = min(cursor + piece_bytes, len(data))
        # 切点不落进一个字符中间：UTF-8 退出续字节，UTF-16 不拆代理对。
        if view == READ_VIEW_UTF8:
            while cursor + 1 < end < len(data) and data[end] & 0xC0 == 0x80:
                end -= 1
        elif view in (READ_VIEW_UTF16LE, READ_VIEW_UTF16BE) and end < len(data) and end - cursor > 2:
            if 0xD8 <= data[end - 1 if view == READ_VIEW_UTF16LE else end - 2] <= 0xDB:
                end -= 2
        text = data[cursor:end].decode(view, "backslashreplace").translate(_STRING_CONTROL_ESCAPES)
        blocks.append("\n".join([*build_lead_lines(start + cursor), *([] if blocks else first_lines), render_text_block(text)]))
        cursor = end
    return blocks


def pack_read_windows(blocks: list[str]) -> list[str]:
    """各范围的块按请求顺序装窗，块间空一行。"""
    return ["\n\n".join(window) for window in split_item_windows(
        blocks, [len(block.encode("utf-8")) + 2 for block in blocks], len(blocks), READ_WINDOW_BUDGET_BYTES)]
