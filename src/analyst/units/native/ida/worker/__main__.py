import argparse
import asyncio
import functools
import gc
import json
from pathlib import Path

from emulate import library as emulate_library

from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.llm.tool import ToolExecution
from analyst.units.native.ida.contract import (
    IDA_EMULATION_WRITE_BACK_HANDLER,
    IDA_INVENTORY_HANDLER,
    IDA_RAW_CODE_INITIALIZE_HANDLER,
    IDA_RESOLVE_TARGET_HANDLER,
)
from analyst.units.native.ida.worker import idalib
from analyst.units.native.ida.worker.handlers import (
    emulation,
    functions,
    inventory,
    memory,
    raw_code,
    strings,
    symbols,
    xrefs,
)
from analyst.units.native.ida.worker.handlers.common import (
    CHECKPOINT_FAILED_DETAIL,
    build_exception_execution,
    build_failed_execution,
)
from analyst.units.native.ida.worker.state import IdaState
from analyst.workers.kernel import run_session_server
from analyst.workers.script.runtime import execute_model_script

_SCRIPT_HANDLER = "runtime__run_script"
# 模型脚本反复漏 import 这些模块；预先放进命名空间。
_SCRIPT_MODULES = {name: getattr(idalib, name) for name in (
    "ida_bytes", "ida_funcs", "ida_hexrays", "ida_loader", "ida_nalt", "ida_name", "ida_segment", "ida_typeinf", "ida_ua",
    "ida_xref", "idaapi", "idautils", "idc")}


async def run_script(state: IdaState, content_dir: Path, script_wall_s: float,
                     source: str, script_call_paths: dict) -> ToolExecution:
    """源码已由 host 发布到 source_path，source 只随内部阶段参数到达；脚本可改 IDB，执行前先确认保存点。"""
    try:
        if not state.save_checkpoint():
            return build_failed_execution(CHECKPOINT_FAILED_DETAIL)
        # 脚本里按当前 IDB 装主文件的 WindowsUc 观测由这里写回，不依赖脚本自己写。
        emulate_library.begin_observation_session()
        try:
            completed = execute_model_script(script_call_paths, content_dir, script_wall_s, {"state": state, **_SCRIPT_MODULES})
        finally:
            observations = emulate_library.end_observation_session()
        emulation.apply_session_observations(state, observations)
        # WindowsUc 的内核钩子与 Uc 实例互相引用，引用计数收不回；每个实例预留 32 MiB 翻译缓冲并持有一个副本目录，
        # 长会话里累积到 RLIMIT_AS 上限时 unicorn 分配翻译缓冲失败并直接结束进程。脚本命名空间丢弃后当场回收循环引用，
        # 仿真实例只活到所在脚本结束。
        gc.collect()
        state.indexes.clear()
        if not completed:
            return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": "The script raised an unhandled exception or exited with a non-zero status; see the end of stderr for the reason"})
        return ToolExecution({"status": TOOL_STATUS_OK})
    except Exception as exception:
        return build_exception_execution(exception)


# worker 工具、共享脚本内部阶段与内部 handler；名字与 engine Tool 一致属于编码约定，不做装配审计。
# 脚本 handler 需要的固定目录与看门狗设置由 main 按命令行绑定。
_IDA_HANDLERS = {
    "ida__list_functions": functions.list_functions,
    "ida__list_strings": strings.list_strings,
    "ida__list_imports": symbols.list_imports,
    "ida__list_exports": symbols.list_exports,
    "ida__decompile": functions.decompile,
    "ida__get_xrefs": xrefs.get_xrefs,
    "ida__read_bytes": memory.read_bytes,
    "ida__search_bytes": memory.search_bytes,
    "ida__install_entry": raw_code.install_entry,
    "ida__set_symbol": functions.set_symbol,
    "ida__add_xref": xrefs.add_xref,
    _SCRIPT_HANDLER: run_script,
    IDA_RAW_CODE_INITIALIZE_HANDLER: raw_code.initialize_raw_code,
    IDA_INVENTORY_HANDLER: inventory.read_inventory,
    IDA_RESOLVE_TARGET_HANDLER: inventory.resolve_target,
    IDA_EMULATION_WRITE_BACK_HANDLER: emulation.write_emulation_facts,
}


async def close_node_state(state: IdaState, save: bool) -> None:
    # save=False 丢弃散件里未确认的修改，磁盘上的 .i64 保存点原样保留。
    idalib.idapro.close_database(save)


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in ("--stage-path", "--content-path", "--work-dir", "--content-dir",
                 "--frame-directory"):
        parser.add_argument(name, required=True)
    parser.add_argument("--script-wall-s", type=float, required=True)
    parser.add_argument("--frame-fd", type=int, required=True)
    arguments = parser.parse_args()
    state = IdaState(json.loads(Path(arguments.stage_path).read_text(encoding="utf-8")), Path(arguments.content_path), Path(arguments.work_dir))

    async def open_node_state() -> dict:  # Result：True → {state, diagnostics}，False → {detail}
        opened = state.open_database()
        return {**opened, "state": state} if opened["status"] else opened

    handler_table = {**_IDA_HANDLERS, _SCRIPT_HANDLER: functools.partial(
        run_script, content_dir=Path(arguments.content_dir), script_wall_s=arguments.script_wall_s)}
    asyncio.run(run_session_server(handler_table, arguments.frame_fd, Path(arguments.frame_directory),
                                   open_node_state, close_node_state))


if __name__ == "__main__":
    main()
