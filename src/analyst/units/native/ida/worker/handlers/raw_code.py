from analyst.core.contract import RAW_CODE_ARCHITECTURES, TOOL_STATUS_OK
from analyst.core.llm.prompt import escape_line_value
from analyst.core.llm.tool import ToolExecution
from analyst.units.native.ida.contract import parse_hex_argument
from analyst.units.native.ida.worker.handlers.common import (
    CHECKPOINT_FAILED_DETAIL,
    build_exception_execution,
    build_failed_execution,
)
from analyst.units.native.ida.worker.handlers.emulation import apply_emulation_write_back
from analyst.units.native.ida.worker.idalib import ida_bytes, ida_funcs, ida_segment, idautils
from analyst.units.native.ida.worker.state import add_raw_entry

_NAMES_UNCONFIRMED_DETAIL = ("API pointer slots are named in the current database, but its checkpoint could not be confirmed; "
                             "the names may be lost when the session is reopened")
_FORMATTED_OBJECT_DETAIL = "This is a formatted object (PE / ELF / Mach-O, etc.); its address space is built by the loader from the file structure and does not use raw code entry configuration"


def _count_raw_segment_instructions() -> int:
    segment = ida_segment.getnseg(0)
    return sum(1 for head in idautils.Heads(segment.start_ea, segment.end_ea) if ida_bytes.is_code(ida_bytes.get_flags(head)))


def _configure_raw_code(state, architecture: str, base_address: int, entry_offset: int) -> dict[str, object]:
    """bool Result：同架构追加入口；换架构（含首次配置）从原始字节旁路重建，失败时库保持原状。
    换掉过的架构不再接受，免得在几种架构间来回重建；替换已有架构时 detail 说明旧库内容已丢弃。"""
    if entry_offset >= state.stage["size"]:
        return {"status": False, "detail": f"entry_offset={entry_offset:#x} exceeds the length {state.stage['size']:#x} of these bytes; nothing was configured"}
    if not state.save_checkpoint():
        return {"status": False, "detail": CHECKPOINT_FAILED_DETAIL}
    if "architecture" in state.record and state.record["architecture"] == architecture:
        add_raw_entry(base_address + entry_offset)
        state.indexes.clear()
        return {"status": True}
    if architecture in state.record.get("replaced_architectures", []):
        return {"status": False, "detail": (
            f"This raw code was already built as {architecture} and that architecture was replaced, so it is not set again; "
            f"the database stays {state.record['architecture']} and its entries are unchanged; entries can be added under {state.record['architecture']}")}
    previous_architecture = state.record.get("architecture")
    if not state.rebuild_raw_database(architecture, base_address, entry_offset):
        return {"status": False, "detail": f"IDA could not build an address space from the raw bytes as {architecture}; the database and entries are unchanged"}
    if previous_architecture is None:
        return {"status": True}
    return {"status": True, "detail": (f"Rebuilt from the raw bytes as {architecture}; functions, types, references and byte patches "
                                       f"made under {previous_architecture} were discarded")}


async def install_entry(state, entry_offset: str, architecture: str, base_address: int,
                        api_pointers: list[dict]) -> ToolExecution:
    """base_address 与 api_pointers 取自仿真边（无仿真来源时为 0 与空表），只在首次配置时采用；已有装载基址保持不变。"""
    try:
        if not state.is_raw_code:
            return build_failed_execution(_FORMATTED_OBJECT_DETAIL)
        if architecture not in RAW_CODE_ARCHITECTURES:
            return build_failed_execution(
                f"architecture={escape_line_value(architecture)} is not one of {' / '.join(sorted(RAW_CODE_ARCHITECTURES))}")
        parsed_offset = parse_hex_argument("entry_offset", entry_offset)
        if not parsed_offset["status"]:
            return build_failed_execution(parsed_offset["detail"])
        offset = parsed_offset["value"]
        is_first_configuration = "architecture" not in state.record
        if not is_first_configuration:
            base_address = state.record["base_address"]
        entry_address = base_address + offset
        # 换架构与首次配置都从原始字节重建，此前没有代码；同架构追加入口才有调用前的代码可比。
        instructions_before = _count_raw_segment_instructions() if state.record.get("architecture") == architecture else 0
        configured = _configure_raw_code(state, architecture, base_address, offset)
        if not configured["status"]:
            return build_failed_execution(configured["detail"])
        # 地址空间已经配置；命名后的保存点未确认只影响名字能否随保存点保留，不撤销配置结果。
        details = [configured["detail"]] if "detail" in configured else []
        if is_first_configuration and not _name_api_pointers(state, base_address, api_pointers):
            details.append(_NAMES_UNCONFIRMED_DETAIL)
        function = ida_funcs.get_func(entry_address)
        return ToolExecution({
            "status": TOOL_STATUS_OK, "entry_address": f"{entry_address:#x}",
            "created_instructions": _count_raw_segment_instructions() - instructions_before,
            **({"function_address": f"{function.start_ea:#x}"} if function is not None else {}),
            **({"detail": "; ".join(details)} if details else {})})
    except Exception as exception:
        return build_exception_execution(exception)


async def initialize_raw_code(state, architecture: str, base_address: int, entry_offset: int,
                              api_pointers: list[dict]) -> ToolExecution:
    """交出的仿真快照首建：按仿真边配置地址空间并命名 API 指针槽；已有相同配置时只复用，不追加入口。"""
    try:
        if "architecture" in state.record:
            if (state.record["architecture"], state.record["base_address"]) != (architecture, base_address):
                return build_failed_execution(
                    f"The target already has an address space built as {state.record['architecture']} with base address {state.record['base_address']:#x}, "
                    f"which differs from this call's {architecture} with base address {base_address:#x}; the address space is unchanged")
            # 重复提交只复用已有地址空间，不重置入口。
            return ToolExecution({"status": TOOL_STATUS_OK})
        configured = _configure_raw_code(state, architecture, base_address, entry_offset)
        if not configured["status"]:
            return build_failed_execution(configured["detail"])
        # 地址空间已经配置；命名后的保存点未确认不撤销配置，首轮从 IDB 读取实际状态。
        _name_api_pointers(state, base_address, api_pointers)
        return ToolExecution({"status": TOOL_STATUS_OK})
    except Exception as exception:
        return build_exception_execution(exception)


def _name_api_pointers(state, base_address: int, api_pointers: list[dict]) -> bool:
    """首建时把仿真快照里认出的 API 指针槽（{offset, module_file, export}）按导出名命名；返回保存点是否确认。"""
    if api_pointers and apply_emulation_write_back(
            state, {base_address + pointer["offset"]: pointer for pointer in api_pointers}):
        state.indexes.clear()
        return state.save_checkpoint()
    return True
