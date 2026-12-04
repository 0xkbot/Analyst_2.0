import os
from pathlib import PurePosixPath

from analyst.core.contract import TOOL_STATUS_OK
from analyst.core.llm.tool import ToolExecution
from analyst.units.native.ida.worker.handlers.common import (
    CHECKPOINT_FAILED_DETAIL,
    build_exception_execution,
    build_failed_execution,
    is_unconfigured_raw_code,
)
from analyst.units.native.ida.worker.idalib import (
    ida_bytes,
    ida_ida,
    ida_nalt,
    ida_name,
    ida_segment,
    ida_typeinf,
)

# 与 IDA 给导入表命名相同：重名时 IDA 自己加后缀。
_API_RENAME_FLAGS = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_FORCE
_WINDOWS_TYPE_LIBRARIES = {8: "mssdk64_win10", 4: "mssdk"}


def apply_emulation_write_back(state, api_pointers: dict[int, dict]) -> int:
    """仿真观测写进当前 IDB：API 指针槽（地址 → {module_file, export}）按导出名命名并套函数指针原型。只改无名、自动名或本分析写过的地址；
    调用方负责保存点与索引失效。交回实际新命名的指针槽数。"""
    named = sum(_name_api_pointer(state, address, pointer) for address, pointer in sorted(api_pointers.items()))
    if named:
        state.write_record()
    return named


def _name_api_pointer(state, address: int, pointer: dict) -> bool:
    # .bss 一类没有文件字节的段同样可以命名与设类型。
    if ida_segment.getseg(address) is None:
        return False
    pointer_size = 8 if ida_ida.inf_is_64bit() else 4
    flags = ida_bytes.get_flags(address)
    named_addresses = state.record.setdefault("analysis_named_addresses", [])
    if ida_bytes.is_code(flags) or (ida_bytes.has_user_name(flags) and address not in named_addresses):
        return False
    head = ida_bytes.get_item_head(address)
    if head != address or ida_bytes.get_item_size(address) != pointer_size:
        # 只改未定义字节或一个指针宽度的数据项，不拆样本里更大的数据结构。
        if not ida_bytes.is_unknown(ida_bytes.get_flags(head)):
            return False
        ida_bytes.del_items(address, ida_bytes.DELIT_SIMPLE, pointer_size)
        created = ida_bytes.create_qword(address, 8) if pointer_size == 8 else ida_bytes.create_dword(address, 4)
        if not created:
            return False
    # 只按序号导出的 API 没有名字，取「模块_序号」，模块名是去掉扩展名的小写文件名。
    export = pointer["export"]
    name = f"{PurePosixPath(pointer['module_file']).stem.lower()}_{export[1:]}" if export.startswith("#") else export
    if not ida_name.set_name(address, name, _API_RENAME_FLAGS):
        return False
    if address not in named_addresses:
        named_addresses.append(address)
    prototype = ida_typeinf.tinfo_t()
    has_type = prototype.get_named_type(None, name)
    if not has_type:
        # 裸码库没有装 Windows 类型库；按位宽补装一次再查。
        ida_typeinf.add_til(_WINDOWS_TYPE_LIBRARIES[pointer_size], ida_typeinf.ADDTIL_DEFAULT)
        has_type = prototype.get_named_type(None, name)
    if has_type and prototype.is_func():
        pointer = ida_typeinf.tinfo_t()
        pointer.create_ptr(prototype)
        ida_typeinf.apply_tinfo(address, pointer, ida_typeinf.TINFO_DEFINITE)
    return True


def apply_session_observations(state, observations: list[dict]) -> None:
    """run_script 期间 WindowsUc 的观测：只收按当前 IDB 的文件与基址装载的实例，guest 地址即 EA。"""
    # 未配置的裸码库还没有代码段与装载基址，没有可写回的位置。
    if is_unconfigured_raw_code(state):
        return
    main_path = os.path.realpath(state.content_path)
    load_base = state.record["base_address"] if state.is_raw_code else ida_nalt.get_imagebase()
    for observation in observations:
        if (observation["main_path"], observation["main_address"]) == (main_path, load_base):
            apply_emulation_write_back(state, observation["api_pointers"])


async def write_emulation_facts(state, api_pointers: list[dict]) -> ToolExecution:
    try:
        if not state.save_checkpoint():
            return build_failed_execution(CHECKPOINT_FAILED_DETAIL)
        apply_emulation_write_back(state, {int(pointer["address"], 16): pointer for pointer in api_pointers})
        state.indexes.clear()
        return ToolExecution({"status": TOOL_STATUS_OK})
    except Exception as exception:
        return build_exception_execution(exception)
