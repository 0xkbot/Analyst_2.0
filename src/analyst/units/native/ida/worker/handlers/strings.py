from string_semantics import rank_strings

from analyst.core.classify.identification import FAMILY_ELF, FAMILY_MACH_O
from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.llm.prompt import render_tsv_rows
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.units.native.formats import elf, mach_o, pe
from analyst.units.native.formats.string_order import (
    list_file_dependencies,
    list_known_names,
    order_by_references,
    repeats_known_name,
)
from analyst.units.native.ida.worker.handlers.common import (
    build_exception_execution,
    build_string_value,
    build_windows,
    is_library_function,
    list_data_references_to,
)
from analyst.units.native.ida.worker.handlers.symbols import select_mach_o_slice
from analyst.units.native.ida.worker.idalib import ida_bytes, ida_funcs, ida_loader, ida_nalt, ida_strlist

_STRING_COLUMNS = ("address", "value", "xrefs")
# strtype 宽度位 → 长串引用里写的编码名；get_strlit_contents 已按该宽度转成 UTF-8 交回。
_ENCODINGS_BY_WIDTH = {
    ida_nalt.STRWIDTH_1B: "ascii",
    ida_nalt.STRWIDTH_2B: "utf-16le",
    ida_nalt.STRWIDTH_4B: "utf-32le",
}


def read_string_index(state) -> list[dict]:
    """按地址排序的 {address, value, encoding, byte_length, references}；IDA 已有条目原样保留，不推定字面量边界。
    references 是 {code: 非库函数引用数, library: 库函数引用数}，函数外的数据引用计入 code。
    IDA 字符串表里取不到条目或正文的项不进索引，条数与可知地址记在 indexes["unread_strings"]；
    PE 导入模块名与 Hint/Name 项、ELF 导入符号名与 DT_NEEDED 库名、Mach-O 依赖库装载命令里的库名是导入结构，
    起点落在其中的条目不进索引。"""
    if "strings" not in state.indexes:
        # IDA 默认只枚举单字节 C 串，UTF-16LE 路径、注册表键与命令行会整批缺席；这是进程级全局设置，每次枚举前都设。
        ida_strlist.get_strlist_options().strtypes = [ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16]
        ida_strlist.build_strlist()
        file_view = state.stage["file_view"]
        if state.stage["family"] == FAMILY_ELF:
            import_names = elf.list_import_name_ranges(file_view.get("imports", []), file_view.get("dependencies", []))
        elif state.stage["family"] == FAMILY_MACH_O:
            selected = select_mach_o_slice(state)
            import_names = [] if selected is None else mach_o.list_library_name_ranges(selected.get("libraries", []))
        else:
            # 裸码与基础解析失败的对象没有 imports，其余顶层 imports 都是 PE 记录。
            import_names = pe.list_import_name_ranges(file_view.get("imports", []))
        items = []
        unread = {"count": 0, "addresses": []}
        info = ida_strlist.string_info_t()
        for index in range(ida_strlist.get_strlist_qty()):
            if not ida_strlist.get_strlist_item(info, index):
                unread["count"] += 1
                continue
            file_offset = ida_loader.get_fileregion_offset(info.ea)
            if any(start <= file_offset < end for start, end in import_names):
                continue
            content = ida_bytes.get_strlit_contents(info.ea, info.length, info.type)
            if content is None:
                unread["count"] += 1
                unread["addresses"].append(info.ea)
                continue
            references = {"code": 0, "library": 0}
            for reference in list_data_references_to(info.ea):
                function = ida_funcs.get_func(reference)
                references["library" if function is not None and is_library_function(function) else "code"] += 1
            items.append({"address": info.ea, "value": content.decode("utf-8", "backslashreplace"),
                          "encoding": _ENCODINGS_BY_WIDTH[ida_nalt.get_str_type_code(info.type) & ida_nalt.STRWIDTH_MASK],
                          "byte_length": info.length, "references": references})
        state.indexes["strings"] = sorted(items, key=lambda item: item["address"])
        state.indexes["unread_strings"] = unread
    return state.indexes["strings"]


def build_string_record(item: dict) -> dict:
    return {"address": f"{item['address']:#x}",
            "value": build_string_value(item["value"], item["address"], item["byte_length"], item["encoding"]),
            "xrefs": sum(item["references"].values())}


async def list_strings(state, query: str | None) -> ToolExecution:
    try:
        # 完整索引按首轮简要字符串的同一规则排序：首轮不展示的（与导入、导出或语言符号同名、样板、符号残片、无可读内容）排在末尾。
        if "ranked_strings" not in state.indexes:
            index = read_string_index(state)
            known_names = list_known_names(state.stage["file_view"])
            references = {item["address"]: item["references"] for item in index}
            # file_offset 位只用于去重与稳定排序：脚本新建的段没有文件映射，用 EA。
            ranked = rank_strings([{"file_offset": item["address"], "value": item["value"], "encoding": item["encoding"]}
                                   for item in index],
                                  {position for position, item in enumerate(index) if not repeats_known_name(item["value"], known_names)},
                                  True, True, list_file_dependencies(state.stage["file_view"]),
                                  lambda item: order_by_references(references[item["file_offset"]]))
            state.indexes["ranked_strings"] = [index[position] for position in ranked]
        selected = state.indexes["ranked_strings"]
        unread = state.indexes["unread_strings"]
        if not unread["count"]:
            result = {"status": TOOL_STATUS_OK}
        else:
            detail = f"the contents of {unread['count']} IDA string table entries could not be read; they are not in this table or the counts"
            if unread["addresses"]:
                detail += f"; unread addresses: {', '.join(f'{address:#x}' for address in unread['addresses'])}"
            result = {"status": TOOL_STATUS_LIMITED, "detail": detail}
        if query is not None:
            lowered = query.casefold()
            selected = [item for item in selected if lowered in item["value"].casefold()]
        if not selected:
            return ToolExecution(result, ("No matching strings.",))
        rows = render_tsv_rows([build_string_record(item) for item in selected], _STRING_COLUMNS)
        windows = build_windows([f"# total: {len(selected)}"], [],
                                [{"header": "\t".join(_STRING_COLUMNS), "items": rows}], TOOL_WINDOW_MAX_BYTES, None)
        return ToolExecution(result, tuple(window["content"] for window in windows))
    except Exception as exception:
        return build_exception_execution(exception)
