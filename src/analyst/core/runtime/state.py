import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import analyst.core.runtime.sessions as sessions
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    ISSUE_KIND_WARN,
    ROOT_TASK_ID,
    AnalysisId,
    Diagnostic,
    NodeId,
    TaskId,
    build_utc_timestamp,
    read_id_number,
)
from analyst.core.graph.contract import ANALYSIS_STATUS_RUNNING
from analyst.core.graph.file_graph import FileGraph
from analyst.core.graph.sqlite import Database
from analyst.core.graph.task_graph import TaskGraph
from analyst.core.runtime.budget import BudgetLedger
from analyst.core.runtime.contract import USER_MESSAGES_LINE_KIND
from analyst.core.sandbox.pool import ProcessPool
from analyst.core.store.analysis_log import AnalysisLog, add_system_line
from analyst.core.store.content import (
    build_analysis_data_path,
    build_analysis_dir,
    build_content_dir,
    build_tools_log_path,
    build_upload_path,
    build_work_dir,
    ensure_database_path,
)

g_data_root: Path
g_analysis_id: AnalysisId
g_analysis_dir: Path
g_work_dir: Path
g_content_dir: Path
g_database: Database
g_analysis_log: AnalysisLog
g_file_graph: FileGraph
g_task_graph: TaskGraph
g_task_admission_lock: asyncio.Lock
g_script_call_lock: asyncio.Lock
g_budget_ledger: BudgetLedger
g_process_pool: ProcessPool
g_analysis_session_manager: sessions.AnalysisSessionManager
g_next_call_number: int
g_settings: dict[str, object]
g_preparation_futures: dict[NodeId, asyncio.Future[None]]
# L4 的静态表（analyst.units.registry）；L3 不导入 L4，由 engine 入口传入，只读。
g_registry: ModuleType
g_user_input_queue: asyncio.Queue[dict | None] | None = None
g_user_answer_future: asyncio.Future[dict] | None = None
g_user_input_reader: asyncio.Task[None] | None = None


async def initialize_analysis_state(data_root: Path, analysis_id: AnalysisId, settings: dict[str, object],
                                    child_process_limit: int, registry: ModuleType, interaction: bool = False) -> None:
    global g_data_root, g_analysis_id, g_analysis_dir, g_work_dir, g_content_dir, g_database, g_analysis_log
    global g_file_graph, g_task_graph, g_task_admission_lock, g_script_call_lock, g_budget_ledger
    global g_process_pool, g_analysis_session_manager, g_next_call_number, g_settings, g_preparation_futures, g_registry
    global g_user_input_queue, g_user_answer_future, g_user_input_reader
    database = Database(ensure_database_path(data_root))
    analysis = database.query_rows("SELECT sample_file_name FROM analyses WHERE analysis_id = ?", (analysis_id,))[0]
    sample_file_name = analysis["sample_file_name"]
    analysis_dir = build_analysis_dir(data_root, analysis_id)
    work_dir = build_work_dir(analysis_dir)
    content_dir = build_content_dir(analysis_dir)
    analysis_log = AnalysisLog(analysis_dir)
    if interaction:
        with build_analysis_data_path(analysis_dir).open(encoding="utf-8") as source:
            data = json.load(source)
        file_graph = FileGraph(analysis_dir, data["nodes"], data["stages"], data["file_edges"])
        task_graph = TaskGraph(file_graph, data["tasks"], data["task_edges"])
        user_input_queue = asyncio.Queue()
    else:
        file_graph = FileGraph(analysis_dir, [], [], [])
        task_graph = TaskGraph(file_graph, [], [])
        user_input_queue = None
    next_call_number = 1
    if user_input_queue is not None:
        try:
            with build_tools_log_path(analysis_dir).open(encoding="utf-8") as source:
                next_call_number = max((read_id_number(json.loads(line)["call_id"]) for line in source), default=0) + 1
        except FileNotFoundError:
            pass
    process_pool = ProcessPool(data_root, analysis_id, child_process_limit)
    try:
        if user_input_queue is None:
            upload_path = build_upload_path(analysis_dir)
            identification = (await identify_files([str(upload_path)], settings["format_parse_wall_s"], process_pool))[0]
            diagnostics = identification["diagnostics"]
            if "detail" in identification:
                diagnostics = [*diagnostics, {"source": "runtime.state", "message": "根文件类型识别未完整取得",
                                              "detail": identification["detail"]}]
                analysis_log.add_issue_line({"occurred_at": build_utc_timestamp(), "kind": ISSUE_KIND_WARN,
                                             "messages": [f"根文件 {sample_file_name} 的类型识别未完整取得：{identification['detail']}",
                                                          "分析继续使用已经取得的识别事实。"]})
            for diagnostic in diagnostics:
                _add_system_debug_line(data_root, analysis_id, diagnostic, sample_file_name)
            if "family" in identification:
                database.analyses.set_root_type(analysis_id, identification["family"])
            root_stage = await file_graph.add_root(upload_path, sample_file_name, identification)
        else:
            root_stage = file_graph.get_stage(file_graph.get_root()["origin_stage_id"])
        budget_ledger = BudgetLedger(root_stage["family"], settings)
        analysis_session_manager = sessions.AnalysisSessionManager(registry.REACT_ANALYSIS_UNITS_BY_ID, settings, process_pool, analysis_dir)
    except BaseException:
        await process_pool.close_process_pool()
        raise
    g_data_root = data_root
    g_analysis_id = analysis_id
    g_analysis_dir = analysis_dir
    g_work_dir = work_dir
    g_content_dir = content_dir
    g_database = database
    g_analysis_log = analysis_log
    g_file_graph = file_graph
    g_task_graph = task_graph
    g_task_admission_lock = asyncio.Lock()
    g_script_call_lock = asyncio.Lock()
    g_budget_ledger = budget_ledger
    g_process_pool = process_pool
    g_analysis_session_manager = analysis_session_manager
    g_next_call_number = next_call_number
    g_settings = settings
    g_preparation_futures = {}
    g_registry = registry
    g_user_input_queue = user_input_queue
    g_user_answer_future = None
    g_user_input_reader = None


def read_work_status() -> str:
    if g_user_input_queue is not None:
        return ANALYSIS_STATUS_RUNNING
    return g_database.query_rows("SELECT status FROM analyses WHERE analysis_id = ?", (g_analysis_id,))[0]["status"]


async def read_user_inputs() -> None:
    """本次临时 engine 的唯一输入读取协程。"""
    global g_user_answer_future
    reader = asyncio.StreamReader()
    loop = asyncio.get_running_loop()
    transport, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    try:
        while line := await reader.readline():
            message = json.loads(line)
            if g_user_answer_future is None:
                g_user_input_queue.put_nowait(message)
            else:
                future = g_user_answer_future
                g_user_answer_future = None
                archive_user_messages([message])
                future.set_result(message)
    finally:
        transport.close()
        g_user_input_queue.put_nowait(None)
        if g_user_answer_future is not None:
            g_user_answer_future.set_exception(EOFError("The user input channel closed before an answer was received"))
            g_user_answer_future = None


def archive_user_messages(messages: list[dict]) -> None:
    g_analysis_log.add_llm_line(ROOT_TASK_ID, {"occurred_at": build_utc_timestamp(), "kind": USER_MESSAGES_LINE_KIND,
                                               "detail": {"messages": messages}})


def add_diagnostic_lines(task_id: TaskId | None, diagnostics: Sequence[Diagnostic], file_path: str | None) -> None:
    """归档外部进程交回的现场。"""
    for diagnostic in diagnostics:
        add_debug_line(task_id, diagnostic, file_path)


def add_debug_line(task_id: TaskId | None, line: dict, file_path: str | None) -> None:
    """本进程直接写一行调试现场 {source, message, detail}：有 Task 写任务调试日志，无 Task 写系统日志。"""
    if task_id is None:
        _add_system_debug_line(g_data_root, g_analysis_id, line, file_path)
        return
    g_analysis_log.add_diagnostic_line(task_id, {"occurred_at": build_utc_timestamp(), **line})


def _add_system_debug_line(data_root: Path, analysis_id: AnalysisId, line: dict, file_path: str | None) -> None:
    add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "analysis_diagnostic", "analysis_id": analysis_id,
                                **line, **({} if file_path is None else {"file_path": file_path})})
