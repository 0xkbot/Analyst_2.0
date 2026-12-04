import itertools
import os
import stat
import sys
from pathlib import Path
from typing import Annotated

from pydantic import Field

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_LIMITED,
    TOOL_STATUS_OK,
    TaskId,
    build_id,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH, EDGE_KIND_LINK
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.prompt import render_text_block
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.render import render_tsv
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES, split_item_windows
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.settings import SCRIPT_WATCHDOG_MARGIN_S
from analyst.core.store.content import SOURCE_ROOT_PATH, ensure_script_call_paths

_STREAM_NAMES = ("stdout", "stderr")
_WRITTEN_COLUMNS = ("written_path", "outcome", "file_path", "family", "task_id")
WRITTEN_NEW = "new file"
WRITTEN_DUPLICATE = "same content as an existing file, not registered again"
_WRITTEN_CONFLICT = "not registered"


# 中文译文：运行 Python 完成专用工具没有提供的计算和批处理；单项查询和导航使用专用工具。
# 从 CONTENT_DIR（pathlib.Path）下读取已登记文件；独立的临时工作目录跨调用保留。
# /tmp 和 /var/tmp 在本轮 engine 内共享，执行结束即清理；需要后续使用的临时文件应发布到 CONTENT_DIR。
# 用 shutil.move 把产物移到 CONTENT_DIR 下未使用的路径以发布；不得覆盖、移动或删除已登记文件。
# 执行后登记新文件，以 Written files.file_path 回读；stdout 无法交给其它任务。
# IDA 9.3：IDB 的 EA 读取包含会话补丁和写回；原始文件字节用 runtime__read_bytes 读取。
# ida_loader.get_fileregion_offset(ea) 转为 file_offset（未映射时为 -1）；
# ida_loader.get_fileregion_ea(offset) 转为 EA（未装载时为 idaapi.BADADDR）。
# IDB 改动在会话内保留；超时丢弃本次调用的 IDB 改动。
# 可用库：pycryptodome、malduck、unicorn、pefile、lief、dnfile、olefile、oletools、msoffcrypto、pikepdf、
# lxml、py7zr、python_calamine（包括隐藏工作表在内的单元格值）。
# IDA 中的 Windows x86/x64 使用 WindowsUc：from emulate.library import WindowsUc;
# from unicorn import UC_MODE_32, UC_MODE_64, UcError; uc = WindowsUc(UC_MODE_32) 或 WindowsUc(UC_MODE_64)。
# uc.map_file(str(CONTENT_DIR / file_path), idb_base)：无返回值；shellcode 使用段起点。
# 首次映射为进程主文件，后续映射为模块；不装载 IDB 补丁。
# uc.emu_start(routine_ea, 0, timeout=timeout_us, count=0)：timeout_us 为正数、单位微秒；
# 返回时停止，内存跨调用保留；异常停止抛出 UcError 并向 stderr 输出状态。
# uc.last_outcome：停止情况；uc.api_calls：API 观察；uc.coverage_gaps：覆盖缺口。
# signature_fallback 不提供真实数据；结果取决于输入的寄存器、内存、hook 和控制流改动。
# 首次映射为本会话文件且位于其 IDB 基址时，脚本结束后将样本内存留下的 API 指针写回 IDB。
@tool(description=("Run Python for computation and batch processing beyond dedicated tools; use dedicated tools for individual lookups and navigation.\n"
                   "Read registered files under CONTENT_DIR (pathlib.Path); the separate scratch working directory persists across calls. "
                   "Private /tmp and /var/tmp are shared within this engine execution and cleared when it ends; publish temporary files needed later. "
                   "Publish with shutil.move to an unused CONTENT_DIR path; never overwrite, move or delete registered files. "
                   "New files are registered after execution; read them via Written files.file_path. Stdout cannot be handed off.\n"
                   "IDA 9.3: IDB EA reads include session patches and write-backs; use runtime__read_bytes for original bytes. "
                   "ida_loader.get_fileregion_offset(ea) converts to file_offset (-1 if unmapped); ida_loader.get_fileregion_ea(offset) converts to EA (idaapi.BADADDR if unloaded). "
                   "IDB changes persist in the session; timeout discards this call's IDB changes.\n"
                   "Libraries: pycryptodome, malduck, unicorn, pefile, lief, dnfile, olefile, oletools, msoffcrypto, pikepdf, lxml, py7zr, python_calamine (worksheet values, including hidden sheets).\n"
                   "Windows x86/x64 in IDA: use WindowsUc. from emulate.library import WindowsUc; from unicorn import UC_MODE_32, UC_MODE_64, UcError; "
                   "uc = WindowsUc(UC_MODE_32) or WindowsUc(UC_MODE_64). "
                   "uc.map_file(str(CONTENT_DIR / file_path), idb_base): no return; shellcode uses its segment start. First mapping is the process's primary file; later mappings are modules. No IDB patches are loaded.\n"
                   "uc.emu_start(routine_ea, 0, timeout=timeout_us, count=0): positive timeout_us in microseconds; stops on return; memory persists across calls. "
                   "Abnormal stops raise UcError and print state to stderr. "
                   "uc.last_outcome: stop; uc.api_calls: API observations; uc.coverage_gaps: missing coverage. "
                   "signature_fallback supplies no real data; results depend on supplied registers, memory, hooks and control-flow changes.\n"
                   "When the first mapping is this session's file at its IDB base, API pointers left in sample memory are written back to the IDB after the script."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__run_script(
    # 中文译文：待处理文件，相对于 CONTENT_DIR。PE（不含 .NET）、ELF、Mach-O 和 shellcode 在各自 IDA 会话中运行；
    # 其它文件或省略该参数时，在没有 IDA 的独立 Python 进程中运行。
    file_path: Annotated[str | None, Field(description=(
        "File to work on, relative to CONTENT_DIR. PE (except .NET), ELF, Mach-O and shellcode run in their IDA session; "
        "other files or omission run in an isolated Python process without IDA"))],
    # 中文译文：待运行脚本的 Python 源码。
    source: Annotated[str, Field(description="Python source of the script to run")],
) -> ToolExecution: ...


async def handle_run_script(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_graph = state.g_file_graph
    file_path = arguments["file_path"]
    react_type = None
    if file_path is None:
        source_stage_id = state.g_task_graph.get_task(caller_task_id)["task_view"]["analysis_stage_id"]
    else:
        source_stage_id = file_graph.get_stage_id_by_relative_path(file_path)
        if source_stage_id is None:
            return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files"})
        route = state.g_registry.ROUTE_REGISTRY[file_graph.get_stage(source_stage_id)["family"]]
        if route and route[-1] in state.g_registry.REACT_ANALYSIS_UNITS_BY_ID:
            unit_type = state.g_registry.REACT_ANALYSIS_UNITS_BY_ID[route[-1]]
            if unit_type.worker_definition is not None:
                react_type = unit_type.react_type
    settings = state.g_settings
    content_dir = state.g_content_dir
    script_call_paths = ensure_script_call_paths(state.g_work_dir)
    source = arguments["source"]
    execution_problem = None
    async with state.g_script_call_lock:
        for name in _STREAM_NAMES:
            Path(script_call_paths[f"{name}_path"]).unlink(missing_ok=True)
        Path(script_call_paths["source_path"]).write_text(source, encoding="utf-8")
        existing_paths = set(_list_content_files(content_dir))
        if react_type is not None:
            execution = await state.g_analysis_session_manager.execute_tool(
                react_type, source_stage_id, runtime__run_script.name,
                {"source": source, "script_call_paths": script_call_paths})
            diagnostics = execution.diagnostics
            if execution.result["status"] != TOOL_STATUS_OK:
                execution_problem = f"the IDA session did not fully execute the script: {execution.result['detail']}"
        else:
            child_result = await state.g_process_pool.run_child({
                "argv": [sys.executable, "-m", "analyst.workers.script.once",
                         "--work-dir", str(state.g_work_dir.absolute()), "--content-dir", str(content_dir.absolute()),
                         "--script-wall-s", str(settings["script_wall_s"])],
                "cwd": script_call_paths["data_dir"],
                "env": {"PYTHONPATH": SOURCE_ROOT_PATH, "PATH": os.environ["PATH"]},
                "limits": {"wall_s": settings["script_wall_s"] + SCRIPT_WATCHDOG_MARGIN_S, "cpu_s": 180.0,
                           "memory_bytes": 8 * 1024 ** 3, "file_size_bytes": 1024 ** 3, "fence": FENCE_DENY_NETWORK},
            })
            diagnostics = tuple(child_result["diagnostics"])
            if not child_result["status"]:
                execution_problem = f"the script process did not finish within script_wall_s={settings['script_wall_s']} seconds plus the watchdog margin and was killed"
            elif child_result["exit_code"] != 0:
                execution_problem = (f"the script process ended with exit_code={child_result['exit_code']}: an unhandled exception, a non-zero exit "
                                     f"or a watchdog kill after exceeding script_wall_s={settings['script_wall_s']} seconds; see the end of stderr for the cause")
        outputs = {name: _read_output(Path(script_call_paths[f"{name}_path"])) for name in _STREAM_NAMES}
        candidate_paths = sorted(relative_path for relative_path, is_regular in _list_content_files(content_dir).items()
                                 if is_regular and relative_path not in existing_paths
                                 and state.g_file_graph.get_stage_id_by_relative_path(relative_path) is None)
        problems = [] if execution_problem is None else [execution_problem]
        written_rows = []
        derived_tasks = []
        if candidate_paths:
            source_file_path = file_graph.get_stage(source_stage_id)["relative_path"]
            materialized = await driver.materialize_outputs(tuple(
                {"content_path": content_dir / relative_path, "file_path": relative_path,
                 "producer": runtime__run_script.name, "source_file_path": source_file_path,
                 "source_task_id": caller_task_id, "edge_kind": EDGE_KIND_BRANCH,
                 "edge_attributes": {"request_analysis": False},
                 "identification": {"kind": IDENTIFICATION_KIND_CONTENT}}
                for relative_path in candidate_paths))
            stage_results = materialized["stage_results"]
            submitted_tasks = materialized["submitted_tasks"]
            problems.extend(f"{stage_result['relative_path']} not registered: {stage_result['detail']}; the candidate stays in place, not overwritten or renamed"
                            for stage_result in stage_results
                            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT)
            task_ids = {task["file_path"]: task["task_id"] for task in submitted_tasks}
            written_rows = [_build_written_row(relative_path, stage_result, task_ids)
                            for relative_path, stage_result in zip(candidate_paths, stage_results, strict=True)]
            written_paths = {row["file_path"] for row in written_rows if "file_path" in row}
            derived_tasks = [task for task in submitted_tasks if task["file_path"] not in written_paths]
    missing = [name for name in _STREAM_NAMES if outputs[name] is None]
    if execution_problem is not None and len(missing) == len(_STREAM_NAMES) and not candidate_paths:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"{execution_problem}; neither stdout nor stderr was obtained, and CONTENT_DIR has no new files"}, diagnostics=diagnostics)
    if missing:
        problems.append(f"{' and '.join(missing)} not obtained")
    header_lines = []
    if written_rows:
        header_lines.append(f"Written files:\n{render_tsv(written_rows, _WRITTEN_COLUMNS)}")
        if derived_tasks:
            header_lines.append(f"Tasks accepted for derived files:\n{render_tsv(derived_tasks, ('task_id', 'file_path'))}")
    else:
        header_lines.append("Written files: no new files")
    # Items are {stream, text: raw line} or {text: finished block}; the whole-call header rides the first window only.
    items: list[dict] = [{"text": "\n".join(header_lines)}]
    for name in _STREAM_NAMES:
        if outputs[name] == "":
            items.append({"text": f"{name}: (empty)"})
        elif outputs[name] is not None:
            items.extend({"stream": name, "text": line} for line in outputs[name].splitlines(keepends=True))
    windows = split_item_windows(items, [len(item["text"].encode("utf-8")) for item in items], len(items), TOOL_WINDOW_MAX_BYTES)
    result = {"status": TOOL_STATUS_LIMITED, "detail": "; ".join(problems)} if problems else {"status": TOOL_STATUS_OK}
    return ToolExecution(result, tuple(_render_window(window) for window in windows), diagnostics)


def _build_written_row(relative_path: str, stage_result: dict, task_ids: dict[str, TaskId]) -> dict[str, str]:
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
        return {"written_path": relative_path, "outcome": _WRITTEN_CONFLICT}
    edge = stage_result["edge"]
    stage = state.g_file_graph.get_stage(build_id(STAGE_ID_PREFIX, split_edge_id(edge['edge_id'])["target_number"]))
    row = {"written_path": relative_path, "outcome": WRITTEN_DUPLICATE if edge["kind"] == EDGE_KIND_LINK else WRITTEN_NEW,
           "file_path": stage["relative_path"], "family": stage["family"]}
    if edge["kind"] == EDGE_KIND_LINK:
        # 内容相同的已有文件不再受理，任务列给它原有的入口任务。
        entry_task = state.g_task_graph.get_node_entry_task(state.g_file_graph.get_node_of_stage(stage["stage_id"])["node_id"])
        if entry_task is not None:
            row["task_id"] = entry_task["task_id"]
    elif stage["relative_path"] in task_ids:
        row["task_id"] = task_ids[stage["relative_path"]]
    return row


def _list_content_files(content_dir: Path) -> dict[str, bool]:
    # os.walk does not descend symlinked directories; file entries are lstat-ed so symlinks count as non-regular.
    files = {}
    for directory, _, file_names in os.walk(content_dir):
        for name in file_names:
            path = Path(directory, name)
            files[path.relative_to(content_dir).as_posix()] = stat.S_ISREG(path.lstat().st_mode)
    return files




def _read_output(path: Path) -> str | None:
    try:
        return path.read_bytes().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return None


def _render_window(window: list[dict]) -> str:  # window: [{stream?, text}]
    blocks = []
    for name, group in itertools.groupby(window, key=lambda item: item.get("stream")):
        texts = [item["text"] for item in group]
        if name is None:
            blocks.extend(texts)
        else:
            blocks.append(f"{name}:\n{render_text_block(''.join(texts).removesuffix("\n"))}")
    return "\n\n".join(blocks)
