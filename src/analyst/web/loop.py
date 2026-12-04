import asyncio
import json
import os
import sys
from pathlib import Path

from analyst.core.contract import ISSUE_KIND_ERROR, ISSUE_KIND_WARN, AnalysisId, build_utc_timestamp
from analyst.core.graph.contract import ANALYSIS_STATUS_QUEUED, ANALYSIS_STATUS_RUNNING
from analyst.core.graph.sqlite import Database
from analyst.core.runtime.contract import ENGINE_EXIT_REPORTED_FAILURE
from analyst.core.sandbox.bubblewrap import SandboxProcess, prepare_sandbox_temp, remove_sandbox_temp, start_engine
from analyst.core.settings import SECRET_SETTING_KEYS, build_settings
from analyst.core.store.analysis_log import AnalysisLog, add_system_line, build_exception_detail
from analyst.core.store.content import SOURCE_ROOT_PATH, build_analysis_dir, remove_analysis_files
from analyst.web.contract import SERVICE_STATUS_OK, build_not_found_result

# queued 行由 HTTP handler 写进 SQLite，不唤醒本循环；真源只在库里，领取只能轮询。
_CLAIM_POLL_INTERVAL_S = 1.0
_SETTING_SOURCES_SQL = (
    "SELECT analyses.custom_parameters_json, settings_user.overrides_json FROM analyses"
    " LEFT JOIN users ON users.user_id = analyses.owner_id"
    " LEFT JOIN settings_user ON settings_user.username = users.username"
    " WHERE analyses.analysis_id = ?")


class AnalysisExecutionLoop:
    def __init__(self, data_root: Path, database: Database, max_concurrent_analyses: int) -> None:
        self._data_root = data_root
        self._database = database
        self._max_concurrent_analyses = max_concurrent_analyses
        # 并发的 engine 均分本进程可用的 CPU：每个 engine 同时存活的一次性子进程数。
        self._child_process_limit = max(1, len(os.sched_getaffinity(0)) // max_concurrent_analyses)
        self._work_lock = asyncio.Lock()
        self._work_changed = asyncio.Condition(self._work_lock)
        # 每项登记工作：{process: Process | None, deleting: bool, finished: asyncio.Event}
        self._works: dict[AnalysisId, dict[str, object]] = {}
        self._work_group: asyncio.TaskGroup
        self._next_llm_key_index = 0
        self._stopping = False
        self._stopped = asyncio.Event()

    async def run(self) -> None:
        try:
            # 工作协程挂在同一组里：其边界自身的异常经组传给 run 的监督方。
            async with asyncio.TaskGroup() as work_group:
                self._work_group = work_group
                while not self._stopping:
                    if not await self._claim_analysis_work(work_group):
                        await asyncio.sleep(_CLAIM_POLL_INTERVAL_S)
        finally:
            self._stopped.set()

    async def stop(self) -> None:
        self._stopping = True
        await self._stopped.wait()

    async def has_active_work(self, analysis_id: AnalysisId) -> bool:
        async with self._work_lock:
            return analysis_id in self._works

    async def post_message(self, analysis_id: AnalysisId, message: dict) -> dict[str, object]:  # Result
        try:
            async with self._work_changed:
                while True:
                    work = self._works.get(analysis_id)
                    if work is not None:
                        process = work["process"]
                        # 普通分析的 DEVNULL 与正在退出的进程不能接收交互输入。
                        if work["deleting"] or process is None or process.stdin is None or process.returncode is not None:
                            await self._work_changed.wait()
                            continue
                        break
                    status = self._read_analysis_status(analysis_id)
                    if status is None:
                        return build_not_found_result([f"分析 {analysis_id} 不存在。"])
                    if status in (ANALYSIS_STATUS_QUEUED, ANALYSIS_STATUS_RUNNING):
                        # 首次分析仍由领取循环拥有；用户消息等待同一生命周期结束。
                        await self._work_changed.wait()
                        continue
                    if len(self._works) >= self._max_concurrent_analyses:
                        await self._work_changed.wait()
                        continue
                    settings = self._resolve_settings(analysis_id)
                    if settings is None:
                        return build_not_found_result([f"分析 {analysis_id} 不存在。"])
                    process = await self._start_engine(analysis_id, settings, interaction=True)
                    work = {"process": process, "deleting": False, "finished": asyncio.Event()}
                    self._works[analysis_id] = work
                    self._work_group.create_task(self._run_interactive_work(analysis_id, work, settings))
                    break
                process.stdin.write((json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8"))
            await process.stdin.drain()
        except Exception as exception:
            self._add_work_issue(analysis_id, ISSUE_KIND_ERROR, [
                f"本次消息投递失败：{type(exception).__name__}: {exception}",
                "本次消息未确认交付；原分析结果保留。"])
            raise
        return {"status": SERVICE_STATUS_OK}

    async def delete_analysis(self, analysis_id: AnalysisId) -> dict[str, object]:  # Result
        async with self._work_changed:
            work = self._works.get(analysis_id)
            if work is None:
                # 无登记工作时在锁内删行：queued 行不能在删行前被领取。
                deleted = self._database.analyses.delete_analysis(analysis_id)
                self._work_changed.notify_all()
            else:
                work["deleting"] = True
                if work["process"] is not None:
                    work["process"].stop()
        if work is not None:
            await work["finished"].wait()
            async with self._work_changed:
                deleted = self._database.analyses.delete_analysis(analysis_id)
                self._works.pop(analysis_id, None)
                self._work_changed.notify_all()
        if not deleted:
            return build_not_found_result([f"分析 {analysis_id} 不存在。"])
        # 整个分析目录可达数百 MB，递归删除放线程，不阻塞事件循环。
        await asyncio.to_thread(remove_analysis_files, self._data_root, analysis_id)
        return {"status": SERVICE_STATUS_OK}

    async def _claim_analysis_work(self, work_group: asyncio.TaskGroup) -> bool:
        async with self._work_changed:
            # SQLite 的取消等状态变更不持本锁；沿既有领取 tick 唤醒等待消息。
            self._work_changed.notify_all()
            if self._stopping or len(self._works) >= self._max_concurrent_analyses:
                return False
            claim = self._database.analyses.claim_next_queued_analysis()
            if not claim["status"]:
                return False
            analysis_id = claim["analysis_id"]
            work = {"process": None, "deleting": False, "finished": asyncio.Event()}
            self._works[analysis_id] = work
            work_group.create_task(self._run_analysis_work(analysis_id, work))
            return True

    async def _run_analysis_work(self, analysis_id: AnalysisId, work: dict[str, object]) -> None:
        failure_kind = "work_failed"
        try:
            settings = self._resolve_settings(analysis_id)
            if settings is None:
                return
            failure_kind = "engine_failed"
            async with self._work_lock:
                if work["deleting"] or self._read_analysis_status(analysis_id) != ANALYSIS_STATUS_RUNNING:
                    return
                work["process"] = await self._start_engine(analysis_id, settings, interaction=False)
            execution = await _wait_engine(work["process"], settings["engine_timeout_s"])
            failure_kind = "work_failed"
            self._add_work_line("engine_exited", analysis_id, execution)
            if not work["deleting"]:
                status = self._read_analysis_status(analysis_id)
                if execution["timed_out"]:
                    self._add_work_issue(analysis_id, ISSUE_KIND_ERROR if status == ANALYSIS_STATUS_RUNNING else ISSUE_KIND_WARN, [
                        f"分析执行超过配置时限 {settings['engine_timeout_s']} 秒，总控已终止进程组（退出码 {execution['exit_code']}）。",
                        "本次执行已停止；已有材料和已提交的结果保留。"])
                elif status == ANALYSIS_STATUS_RUNNING:
                    self._add_work_issue(analysis_id, ISSUE_KIND_ERROR, [
                        f"分析进程已退出，但没有提交分析终态（退出码 {execution['exit_code']}）。",
                        "分析标记为失败；已有材料保留。"])
                if status == ANALYSIS_STATUS_RUNNING:
                    self._database.analyses.mark_failed(analysis_id, build_utc_timestamp())
        except Exception as exception:
            self._add_work_line(failure_kind, analysis_id, {"detail": build_exception_detail(exception)})
            if not work["deleting"]:
                self._add_work_issue(analysis_id, ISSUE_KIND_ERROR, [
                    f"总控执行分析时发生异常：{type(exception).__name__}: {exception}",
                    "本次执行已停止；已有材料和已提交的结果保留。"])
                self._database.analyses.mark_failed(analysis_id, build_utc_timestamp())
        finally:
            await self._finish_work(analysis_id, work)

    async def _run_interactive_work(self, analysis_id: AnalysisId, work: dict[str, object], settings: dict) -> None:
        process = work["process"]
        try:
            execution = await _wait_engine(process, settings["engine_timeout_s"])
            self._add_work_line("engine_exited", analysis_id, execution)
            if not work["deleting"]:
                if execution["timed_out"]:
                    self._add_work_issue(analysis_id, ISSUE_KIND_ERROR, [
                        f"本次问答执行超过配置时限 {settings['engine_timeout_s']} 秒，总控已终止本次执行（退出码 {execution['exit_code']}）。",
                        "本次问答执行已停止；原分析结果保留。"])
                elif execution["exit_code"] not in (0, ENGINE_EXIT_REPORTED_FAILURE):
                    self._add_work_issue(analysis_id, ISSUE_KIND_ERROR, [
                        f"本次问答进程异常退出（退出码 {execution['exit_code']}）。",
                        "本次问答执行已停止；原分析结果保留。"])
        except Exception as exception:
            self._add_work_line("engine_failed", analysis_id, {"detail": build_exception_detail(exception)})
            if not work["deleting"]:
                self._add_work_issue(analysis_id, ISSUE_KIND_ERROR, [
                    f"总控执行本次问答时发生异常：{type(exception).__name__}: {exception}",
                    "本次问答执行已停止；原分析结果保留。"])
        finally:
            process.stdin.close()
            await self._finish_work(analysis_id, work)

    async def _finish_work(self, analysis_id: AnalysisId, work: dict[str, object]) -> None:
        try:
            process = work["process"]
            if process is not None:
                # 终止命名空间 init，让 wrapper 等内核收走后代；收尸后再删除绑定目录。
                try:
                    process.stop()
                    await process.wait()
                finally:
                    process.close()
                if not work["deleting"]:
                    await self._remove_sandbox_temp(analysis_id)
            async with self._work_changed:
                if not work["deleting"]:
                    del self._works[analysis_id]
                work["finished"].set()
                self._work_changed.notify_all()
        except Exception as exception:
            if not work["deleting"]:
                self._add_work_issue(analysis_id, ISSUE_KIND_WARN, [
                    f"总控释放分析执行资源失败：{type(exception).__name__}: {exception}",
                    "已提交的分析结果保留；总控停止服务并交由应用边界记录完整异常现场。"])
            raise

    async def _remove_sandbox_temp(self, analysis_id: AnalysisId) -> None:
        try:
            await asyncio.to_thread(remove_sandbox_temp, build_analysis_dir(self._data_root, analysis_id))
        except Exception as exception:
            self._add_work_line("work_failed", analysis_id, {"detail": build_exception_detail(exception)})
            self._add_work_issue(analysis_id, ISSUE_KIND_WARN, [
                f"分析隔离临时目录清理失败：{type(exception).__name__}: {exception}",
                "分析结果保留，残留临时文件在服务启动恢复或删除分析时回收。"])

    def _resolve_settings(self, analysis_id: AnalysisId) -> dict | None:
        rows = self._database.query_rows(_SETTING_SOURCES_SQL, (analysis_id,))
        if not rows:
            return None
        setting_sources = rows[0]
        settings = build_settings(json.loads(setting_sources["overrides_json"]),
                                  json.loads(setting_sources["custom_parameters_json"]))
        self._add_work_line("settings_resolved", analysis_id, {"settings": {
            key: {"configured": True} if key in SECRET_SETTING_KEYS else value for key, value in settings.items()}})
        return settings

    async def _start_engine(self, analysis_id: AnalysisId, settings: dict, interaction: bool) -> SandboxProcess:
        # 两种 engine 入口都持有工作锁；每次启动共用一个轮询计数。
        keys = [key for value in settings["api_key"].split(",") if (key := value.strip())]
        selected_key = keys[self._next_llm_key_index % len(keys)]
        self._next_llm_key_index += 1
        engine_settings = {**settings, "api_key": selected_key}
        analysis_dir = build_analysis_dir(self._data_root, analysis_id)
        engine_argv = [
            sys.executable, "src/analyst/run_analysis.py", "--data-root", str(self._data_root),
            "--analysis-id", analysis_id, "--settings-json", json.dumps(engine_settings),
            "--child-process-limit", str(self._child_process_limit),
            *(["--interaction"] if interaction else []),
        ]
        try:
            prepare_sandbox_temp(analysis_dir)
            return await start_engine(
                analysis_dir, engine_argv, cwd=Path(SOURCE_ROOT_PATH).parent,
                stdin=asyncio.subprocess.PIPE if interaction else asyncio.subprocess.DEVNULL)
        except BaseException:
            await self._remove_sandbox_temp(analysis_id)
            raise

    def _read_analysis_status(self, analysis_id: AnalysisId) -> str | None:
        rows = self._database.query_rows("SELECT status FROM analyses WHERE analysis_id = ?", (analysis_id,))
        return rows[0]["status"] if rows else None

    def _add_work_line(self, kind: str, analysis_id: AnalysisId, fields: dict[str, object]) -> None:
        add_system_line(self._data_root, {"occurred_at": build_utc_timestamp(), "kind": kind,
                                          "analysis_id": analysis_id, **fields})

    def _add_work_issue(self, analysis_id: AnalysisId, kind: str, messages: list[str]) -> None:
        AnalysisLog(build_analysis_dir(self._data_root, analysis_id)).add_issue_line({
            "occurred_at": build_utc_timestamp(), "kind": kind, "messages": messages})


async def _wait_engine(process: SandboxProcess, engine_timeout_s: int) -> dict:
    try:
        async with asyncio.timeout(engine_timeout_s):
            return {"exit_code": await process.wait(), "timed_out": False}
    except TimeoutError:
        process.stop()
        return {"exit_code": await process.wait(), "timed_out": True}
