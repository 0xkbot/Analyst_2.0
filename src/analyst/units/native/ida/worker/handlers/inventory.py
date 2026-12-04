from analyst.core.contract import (
    RAW_CODE_ARCHITECTURE_ARM,
    RAW_CODE_ARCHITECTURE_ARM64,
    RAW_CODE_ARCHITECTURE_X64,
    RAW_CODE_ARCHITECTURE_X86,
    RAW_CODE_ARCHITECTURE_X86_16,
    TOOL_STATUS_OK,
)
from analyst.core.llm.tool import ToolExecution
from analyst.units.native.ida.algorithms.crypto_constants import scan_crypto_constants
from analyst.units.native.ida.worker.handlers.common import (
    build_exception_execution,
    build_failed_execution,
    resolve_target_address,
)
from analyst.units.native.ida.worker.handlers.functions import list_entry_points, read_function_index
from analyst.units.native.ida.worker.handlers.strings import read_string_index
from analyst.units.native.ida.worker.handlers.symbols import read_import_index
from analyst.units.native.ida.worker.idalib import (
    ida_bytes,
    ida_ida,
    ida_loader,
    ida_nalt,
    ida_segment,
)

# (IDA 处理器名, 应用位宽) → 裸码架构闭集；表外组合原样交出处理器名。
_ARCHITECTURES = {
    ("metapc", 32): RAW_CODE_ARCHITECTURE_X86, ("metapc", 64): RAW_CODE_ARCHITECTURE_X64,
    ("arm", 32): RAW_CODE_ARCHITECTURE_ARM, ("arm", 64): RAW_CODE_ARCHITECTURE_ARM64,
    ("metapc", 16): RAW_CODE_ARCHITECTURE_X86_16,
}


def _read_file_offset(address: int) -> dict[str, str]:
    """首轮按文件偏移把函数挂到解析符号的库/类节点上；没有 loader 映射时键缺席。"""
    file_offset = ida_loader.get_fileregion_offset(address)
    return {} if file_offset == -1 else {"file_offset": f"{file_offset:#x}"}


async def resolve_target(state, target: str) -> ToolExecution:
    """engine 侧工具的地址参数按当前 IDB 解析成 EA：ok → {address: HexInt}，failed → detail 与 worker 工具同文。"""
    try:
        resolved = resolve_target_address(target)
        if not resolved["status"]:
            return build_failed_execution(resolved["detail"])
        return ToolExecution({"status": TOOL_STATUS_OK, "address": f"{resolved['value']:#x}"})
    except Exception as exception:
        return build_exception_execution(exception)


async def read_inventory(state) -> ToolExecution:
    try:
        entry_points = list_entry_points(state)
        # 各段字节中的已知密码常量表命中（EA 与文件偏移）及超出上限的说明；缓存随 IDB 修改清空。
        if "crypto_constants" not in state.indexes:
            hits = []
            omitted = []
            for segment in map(ida_segment.getnseg, range(ida_segment.get_segm_qty())):
                segment_scan = scan_crypto_constants(
                    ida_bytes.get_bytes(segment.start_ea, segment.size()) or b"")
                for hit in segment_scan["hits"]:
                    address = segment.start_ea + hit.pop("offset")
                    file_offset = ida_loader.get_fileregion_offset(address)
                    hits.append({"address": f"{address:#x}",
                                 **({"file_offset": f"{file_offset:#x}"} if file_offset != -1 else {}), **hit})
                omitted.extend(f"{ida_segment.get_segm_name(segment)}: {note}" for note in segment_scan["omitted"])
            state.indexes["crypto_constants"] = {"hits": hits, "omitted": omitted}
        crypto_constants = state.indexes["crypto_constants"]
        functions_by_address = {function["address"]: function for function in read_function_index(state)}
        # IDA 字符串表中有文件映射的全部条目（含零引用）：文件偏移（0x）→ 索引的 references；首轮排序与 xrefs 列和
        # ida__list_strings 读同一份计数。
        string_references = {}
        for item in read_string_index(state):
            string_offset = ida_loader.get_fileregion_offset(item["address"])
            if string_offset != -1:
                string_references[f"{string_offset:#x}"] = item["references"]
        result: dict[str, object] = {
            "image_base": f"{ida_nalt.get_imagebase():#x}",
            "entry_points": [{**entry, "address": f"{entry['address']:#x}", **_read_file_offset(entry["address"]),
                              **({"size": functions_by_address[entry["address"]]["size"],
                                  "xref_count": functions_by_address[entry["address"]]["xref_count"]}
                                 if entry["address"] in functions_by_address else {})}
                             for entry in entry_points],
            "navigation_functions": [
                {"address": f"{function['address']:#x}", "name": function["name"], "size": function["size"],
                 "xref_count": function["xref_count"], **_read_file_offset(function["address"])}
                for function in read_function_index(state) if function["navigable"]],
            "segments": [{"name": ida_segment.get_segm_name(segment), "start_address": f"{segment.start_ea:#x}",
                          "end_address": f"{segment.end_ea:#x}"}
                         for segment in map(ida_segment.getnseg, range(ida_segment.get_segm_qty()))],
            "crypto_constants": crypto_constants["hits"],
            **({"crypto_constants_omitted": crypto_constants["omitted"]} if crypto_constants["omitted"] else {}),
            "string_references": string_references,
            # IDA 按自带序号库给序号导入解析出的名字；IDA 也没有名字的序号项不列。
            "ordinal_import_names": [{"module": module["name"], "ordinal": row["ordinal"], "name": row["name"].removeprefix("__imp_")}
                                     for module in read_import_index(state)["modules"] for row in module["rows"]
                                     if "ordinal" in row and not row["name"].startswith("ordinal:")],
        }
        if not state.is_raw_code or "architecture" in state.record:
            processor = (ida_ida.inf_get_procname(), ida_ida.inf_get_app_bitness())
            result["architecture"] = state.record["architecture"] if state.is_raw_code else (
                _ARCHITECTURES[processor] if processor in _ARCHITECTURES else processor[0])
        return ToolExecution({"status": TOOL_STATUS_OK, **result})
    except Exception as exception:
        return build_exception_execution(exception)
