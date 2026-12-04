import re

from string_semantics import is_library_symbol_name

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.core.llm.prompt import LONG_STRING_REFERENCE_CHARS, build_long_string_reference, escape_line_value
from analyst.core.llm.tool import HEX_INTEGER_PATTERN, ToolExecution
from analyst.core.runtime.windows import split_item_windows
from analyst.core.store.analysis_log import build_exception_detail
from analyst.units.native.ida.contract import (
    IDA_XREF_TYPE_CALL,
    IDA_XREF_TYPE_CODE,
    IDA_XREF_TYPE_DATA,
    IDA_XREF_TYPE_JUMP,
    IDA_XREF_TYPE_READ,
    IDA_XREF_TYPE_WRITE,
)
from analyst.units.native.ida.worker.idalib import ida_bytes, ida_funcs, ida_idaapi, ida_loader, ida_name, ida_xref

UNCONFIGURED_RAW_CODE_DETAIL = (
    "This shellcode has no CPU architecture and entry configured; the IDB holds only the raw bytes, so no code was created and no code relations were read; "
    "ida__install_entry configures them; "
    "ida__read_bytes / ida__search_bytes read the raw bytes.")
# 中文译文：无法确认当前 IDB 的保存点，因此未作修改。
CHECKPOINT_FAILED_DETAIL = "The current IDB could not be confirmed as a checkpoint, so nothing was modified."

# IDA 引用类型码 → 模型面闭集；普通顺序流在枚举处用 XREF_NOFLOW 排除。
_CODE_XREF_TYPES = {
    ida_xref.fl_CF: IDA_XREF_TYPE_CALL, ida_xref.fl_CN: IDA_XREF_TYPE_CALL,
    ida_xref.fl_JF: IDA_XREF_TYPE_JUMP, ida_xref.fl_JN: IDA_XREF_TYPE_JUMP,
}
_DATA_XREF_TYPES = {ida_xref.dr_R: IDA_XREF_TYPE_READ, ida_xref.dr_W: IDA_XREF_TYPE_WRITE}
_XREF_TYPE_ORDER = (IDA_XREF_TYPE_CALL, IDA_XREF_TYPE_JUMP, IDA_XREF_TYPE_CODE,
                    IDA_XREF_TYPE_READ, IDA_XREF_TYPE_WRITE, IDA_XREF_TYPE_DATA)


def resolve_target_address(target: str) -> dict:  # Result：True → {value: EA}，False → {detail}
    """0x 前缀的十六进制串按 EA 解析，其余按 IDA 名字解析；不带 0x 的十进制串按名字查，模型最常把十进制当十六进制写。"""
    stripped = target.strip()
    if re.fullmatch(HEX_INTEGER_PATTERN, stripped):
        return {"status": True, "value": int(stripped, 16)}
    address = ida_name.get_name_ea(ida_idaapi.BADADDR, stripped)
    if address == ida_idaapi.BADADDR:
        return {"status": False, "detail": (
            f"{escape_line_value(target)} is neither a 0x-prefixed hex EA nor a name in the current IDB; spell a name exactly as in IDA "
            "(static variable, local variable and parameter names are not accepted); "
            "find the exact spelling with ida__list_functions / ida__list_imports / ida__list_exports first")}
    return {"status": True, "value": address}


def build_failed_execution(detail: str) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": detail})


def build_exception_execution(exception: Exception) -> ToolExecution:
    summary = f"{type(exception).__name__}: {exception}"
    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"Execution error ({summary}); no trustworthy result was produced"},
                         diagnostics=({"source": "ida.worker", "message": summary, "detail": build_exception_detail(exception)},))


def is_unconfigured_raw_code(state) -> bool:
    return state.is_raw_code and "architecture" not in state.record


def build_file_offset_lines(address: int) -> list[str]:
    """回执头的 `# file_offset:` 行：EA 落在 loader 登记的文件区域内时给出对应文件偏移，未映射时整行缺席。"""
    file_offset = ida_loader.get_fileregion_offset(address)
    return [] if file_offset == -1 else [f"# file_offset: {file_offset:#x}"]


def build_windows(first_lines: list[str], window_lines: list[str], sections: list[dict],
                  budget_bytes: int | None, items_per_window: int | None) -> list[dict]:
    """把 {header: 组说明, items: 完整条目} 序列切窗；组跨窗时每窗重附组说明，保持窗口独立可读。
    budget_bytes 为 None 时只按条数切，不设字节界；函数正文视图同时传行数与字节预算，先到者先切。
    返回每窗 {content, item_indices}：item_indices 与 sections 对齐，列出该窗交付的各组条目下标，
    调用方据此给窗内条目补说明，不从渲染后的文本反查条目。

    window_lines 是每窗开头都带的窗口作用域身份；first_lines 是随后只在第一窗交付一次的整组事实；没有条目的组是
    只交一次的说明文本（如「已确认为空」），放进第一窗。条目按首次出现计组说明的字节；续窗重附的那一份说明
    只可能出现在窗首，预先从预算中扣掉最长说明即可保证不超窗。
    """
    entries = [{"section": index, "position": position}
               for index, section in enumerate(sections) for position in range(len(section["items"]))]
    sizes = [len(sections[entry["section"]]["items"][entry["position"]].encode("utf-8")) + 1
             + (len(sections[entry["section"]]["header"].encode("utf-8")) + 2 if entry["position"] == 0 else 0)
             for entry in entries]
    reserved = sum(len(text.encode("utf-8")) + 2 for text in [*first_lines, *window_lines]) + sum(
        len(section["header"].encode("utf-8")) + 2 for section in sections if not section["items"]) + max(
        (len(section["header"].encode("utf-8")) + 2 for section in sections if section["items"]), default=0)
    windows = split_item_windows(entries, sizes, items_per_window if items_per_window is not None else len(entries) + 1,
                                 sum(sizes) + 1 if budget_bytes is None else budget_bytes - reserved)
    results = []
    for window_index, window in enumerate(windows):
        item_indices: list[list[int]] = [[] for _ in sections]
        for entry in window:
            item_indices[entry["section"]].append(entry["position"])
        # 组按原顺序排列；没有条目的说明组只进第一窗。
        rendered = ["\n".join([section["header"], *(section["items"][position] for position in item_indices[index])])
                    for index, section in enumerate(sections)
                    if item_indices[index] or (window_index == 0 and not section["items"])]
        results.append({"content": "\n".join([*window_lines, *(first_lines if window_index == 0 else []), "\n\n".join(rendered)]),
                        "item_indices": item_indices})
    return results


def build_string_value(value: str, address: int, byte_length: int, encoding: str) -> str:
    """超长的 IDB 字符串换成带 EA 回读坐标的引用；value 必须是 address 处按 encoding 存放的 byte_length 字节。"""
    if len(value) <= LONG_STRING_REFERENCE_CHARS:
        return value
    return build_long_string_reference(value, "address", address, byte_length, encoding, "ida__read_bytes", False)


def is_library_function(function) -> bool:
    """IDA 识别的 FUNC_LIB 库函数，或名字属于 C/C++ 运行库与登记应用框架的函数。"""
    return bool(function.flags & ida_funcs.FUNC_LIB) or is_library_symbol_name(ida_funcs.get_func_name(function.start_ea))


def list_data_references_to(address: int) -> list[int]:
    references = []
    reference = ida_xref.get_first_dref_to(address)
    while reference != ida_idaapi.BADADDR:
        references.append(reference)
        reference = ida_xref.get_next_dref_to(address, reference)
    return references


def read_semantic_name(address: int) -> str | None:
    """sub_ / loc_ / byte_ 这类自动地址名不算名称：交出去下游就分不出「有名字」与「只有地址」。"""
    if ida_bytes.has_dummy_name(ida_bytes.get_flags(address)):
        return None
    return ida_name.get_name(address) or None


def resolve_xref_type(xref_type: int, is_code: bool) -> str:
    if is_code:
        return _CODE_XREF_TYPES[xref_type] if xref_type in _CODE_XREF_TYPES else IDA_XREF_TYPE_CODE
    return _DATA_XREF_TYPES[xref_type] if xref_type in _DATA_XREF_TYPES else IDA_XREF_TYPE_DATA


def join_xref_types(types: set[str]) -> str:
    return ",".join(xref_type for xref_type in _XREF_TYPE_ORDER if xref_type in types)
