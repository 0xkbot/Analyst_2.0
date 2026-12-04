import argparse
import asyncio
import importlib.util
import os
import signal
import socket
import sys
from pathlib import Path

import uvicorn

from analyst.core.contract import build_utc_timestamp
from analyst.core.graph.sqlite import Database
from analyst.core.store.analysis_log import add_system_line, build_exception_detail
from analyst.core.store.content import DIEC_CUSTOM_SIGNATURE_PATHS, EXTERNAL_TOOL_PATHS, ensure_database_path
from analyst.units.native.ida.contract import (
    FUNCTION_SIGNATURE_DIR,
    FUNCTION_SIGNATURE_FAMILIES,
    FUNCTION_SIGNATURE_LIBRARIES,
    FUNCTION_SIGNATURE_PLUGIN_PATH,
    select_function_signature_names,
)
from analyst.web.composition import build_app
from analyst.web.recovery import recover_running_analyses

_EXIT_OK = 0
_EXIT_CRASHED = 1
_EXIT_UNAVAILABLE = 3
_GRACEFUL_SHUTDOWN_S = 5


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m analyst.web")
    parser.add_argument("--data-root", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--serve", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--max-concurrent-analyses", type=int, default=5)
    arguments = parser.parse_args()
    if arguments.max_concurrent_analyses < 1:
        parser.error("--max-concurrent-analyses 必须是正整数")
    data_root = arguments.data_root.resolve()
    try:
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "startup",
                                    "data_root": str(data_root), "pid": os.getpid()})
        if not check_external_dependencies(data_root):
            return _EXIT_UNAVAILABLE
        return asyncio.run(_run_service(data_root, arguments.serve, arguments.host, arguments.port,
                                        arguments.max_concurrent_analyses))
    except Exception as exception:
        detail = build_exception_detail(exception)
        print(detail, file=sys.stderr, end="")
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "exception",
                                    "detail": detail})
        return _EXIT_CRASHED


def check_external_dependencies(data_root: Path) -> bool:
    missing_lines = [{"kind": "external_tool_missing", "path": path}
                     for path in sorted(EXTERNAL_TOOL_PATHS) if not os.access(path, os.X_OK)]
    missing_lines += [{"kind": "diec_signature_missing", "path": path}
                      for path in sorted(DIEC_CUSTOM_SIGNATURE_PATHS) if not os.path.isfile(path)]
    # 把表里的每个识别项都当作命中，选出的就是全部签名库
    identifications = {(value_type, value_name) for value_type, value_name, *_rest in (*FUNCTION_SIGNATURE_FAMILIES, *FUNCTION_SIGNATURE_LIBRARIES)}
    signature_paths = {FUNCTION_SIGNATURE_DIR / f"{name}.fsig" for bitness in (32, 64)
                       for name in select_function_signature_names(identifications, bitness)}
    missing_lines += [{"kind": "function_signature_missing", "path": str(path)}
                      for path in sorted(signature_paths) if not path.is_file()]
    if not FUNCTION_SIGNATURE_PLUGIN_PATH.is_file():
        missing_lines.append({"kind": "funcsig_plugin_missing", "path": str(FUNCTION_SIGNATURE_PLUGIN_PATH)})
    if importlib.util.find_spec("idapro") is None:
        missing_lines.append({"kind": "python_module_missing", "module": "idapro"})
    for missing_line in missing_lines:
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), **missing_line})
    return not missing_lines


async def _run_service(data_root: Path, serve: bool, host: str, port: int, max_concurrent_analyses: int) -> int:
    if not serve:
        await build_app(data_root, max_concurrent_analyses)
        return _EXIT_OK
    # 先占端口：绑定失败在领取任何分析前以异常结束，而不是 uvicorn 在任务里 sys.exit。
    with socket.create_server((host, port)) as listen_socket:
        recover_running_analyses(data_root, Database(ensure_database_path(data_root)))
        asgi = await build_app(data_root, max_concurrent_analyses)
        analysis_loop = asgi.state.analysis_loop
        server = uvicorn.Server(uvicorn.Config(asgi, log_config=None, access_log=False,
                                               timeout_graceful_shutdown=_GRACEFUL_SHUTDOWN_S))
        # uvicorn 在 serve() 结束时恢复原处理器并重放收到的信号；默认 SIGTERM 会在 engine 收场前杀死总控。
        for handled_signal in (signal.SIGINT, signal.SIGTERM):
            signal.signal(handled_signal, lambda signal_number, frame: setattr(server, "should_exit", True))
        serve_task = asyncio.create_task(server.serve(sockets=[listen_socket]))
        loop_task = asyncio.create_task(analysis_loop.run())
        await asyncio.wait({serve_task, loop_task}, return_when=asyncio.FIRST_COMPLETED)
        server.should_exit = True
        await analysis_loop.stop()
        await asyncio.wait({serve_task, loop_task})
        serve_task.result()
        loop_task.result()
    return _EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
