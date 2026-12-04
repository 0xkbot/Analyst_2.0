import asyncio
import dataclasses
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from analyst.core.contract import TOOL_STATUS_FAILED, Diagnostic, StageId
from analyst.core.llm.tool import ToolExecution
from analyst.core.sandbox.pool import ProcessPool
from analyst.core.store.content import ensure_frame_message_root
from analyst.workers.session_client import LongSessionClient


@dataclass(frozen=True)
class WorkerDefinition(ABC):
    worker_module: str
    process_limits: dict  # ProcessLimits

    @abstractmethod
    async def build_process_launch(self, stage_id: StageId) -> dict: ...  # ProcessLaunch

    @abstractmethod
    def discard_save_points(self, stage_id: StageId) -> None: ...


class AnalysisSessionManager:
    def __init__(self, react_analysis_units_by_id: Mapping[str, type], settings: dict[str, object],
                 process_pool: ProcessPool, analysis_dir: Path) -> None:
        self._settings = settings
        self._process_pool = process_pool
        self._analysis_dir = analysis_dir
        self._worker_definitions: dict[str, WorkerDefinition] = {
            unit_type.react_type: unit_type.worker_definition
            for unit_type in react_analysis_units_by_id.values() if unit_type.worker_definition is not None}
        # A record exists while its worker may still be alive; "client" is present only once the worker reported ready.
        # A record without "client" outside the lock is a worker whose stop raised; the next open on that key stops it first.
        # "is_discarded" marks a record whose save points go once its stop is confirmed.
        self._sessions: dict[tuple[str, StageId], dict] = {}  # {process_id, client?, is_discarded?}
        self._session_locks: dict[tuple[str, StageId], asyncio.Lock] = {}

    async def execute_tool(self, react_type: str, stage_id: StageId, tool_name: str,
                           arguments: dict[str, object]) -> ToolExecution:
        session_key = (react_type, stage_id)
        deadline_s = self._settings["session_operation_deadline_s"]
        async with self._session_locks.setdefault(session_key, asyncio.Lock()):
            try:
                diagnostics: list[Diagnostic] = []
                if session_key not in self._sessions or "client" not in self._sessions[session_key]:
                    opened = await self._open_session(session_key, self._settings["session_open_deadline_s"])
                    diagnostics = opened["diagnostics"]
                    if not opened["status"]:
                        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": opened["detail"]}, diagnostics=tuple(diagnostics))
                result = await self._sessions[session_key]["client"].call_tool(tool_name, arguments, deadline_s)
                if not result["status"]:
                    await self._stop_session(session_key)
                    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": (
                        f"{tool_name} on the {react_type} session returned no result ({result['diagnostics'][0]['message']}); the session is invalidated, "
                        "this call is not replayed automatically and its outcome is unknown; the next call rebuilds the session from the latest save point.")}, diagnostics=(*diagnostics, *result["diagnostics"]))
            except BaseException:
                # Cancellation or an unknown error may leave a response in flight; the channel is never reused.
                if session_key in self._sessions:
                    await self._stop_session(session_key)
                raise
        execution = result["execution"]
        if not diagnostics:
            return execution
        return dataclasses.replace(execution, diagnostics=(*diagnostics, *execution.diagnostics))

    async def close_sessions(self) -> list[Diagnostic]:
        diagnostics: list[Diagnostic] = []
        deadline_s = self._settings["session_operation_deadline_s"]
        for session_key, session_lock in list(self._session_locks.items()):
            async with session_lock:
                if session_key not in self._sessions:
                    continue
                if "client" in self._sessions[session_key]:
                    diagnostics += (await self._sessions[session_key]["client"].close_session(deadline_s))["diagnostics"]
                await self._stop_session(session_key)
        return diagnostics

    async def discard_object_sessions(self, stage_id: StageId) -> None:
        for react_type, worker_definition in self._worker_definitions.items():
            session_key = (react_type, stage_id)
            async with self._session_locks.setdefault(session_key, asyncio.Lock()):
                if session_key in self._sessions:
                    self._sessions[session_key]["is_discarded"] = True
                    await self._stop_session(session_key)
                else:
                    worker_definition.discard_save_points(stage_id)

    async def _open_session(self, session_key: tuple[str, StageId], deadline_s: float) -> dict:  # bool Result，含 diagnostics；False 带 detail
        react_type, stage_id = session_key
        if session_key in self._sessions:
            await self._stop_session(session_key)
        process_launch = await self._worker_definitions[react_type].build_process_launch(stage_id)
        started = await self._process_pool.start_worker(process_launch)
        if not started["status"]:
            return {"status": False, "detail": f"the {react_type} worker failed to start ({started['diagnostics'][0]['message']}).",
                    "diagnostics": started["diagnostics"]}
        self._sessions[session_key] = {"process_id": started["process_id"]}
        taken = await LongSessionClient.build_session_client(
            started["frame_fd"], {"react_type": react_type, "stage_id": stage_id}, ensure_frame_message_root(self._analysis_dir))
        diagnostics = [*started["diagnostics"], *taken["diagnostics"]]
        if taken["status"]:
            self._sessions[session_key]["client"] = taken["client"]
            opened = await taken["client"].wait_session_ready(deadline_s)
            diagnostics += opened["diagnostics"]
            if opened["status"]:
                return {"status": True, "diagnostics": diagnostics}
            detail = f"the {react_type} session readiness handshake failed ({opened['diagnostics'][0]['message']})."
        else:
            detail = f"{react_type} could not take over the worker frame channel ({taken['diagnostics'][0]['message']})."
        await self._stop_session(session_key)
        return {"status": False, "detail": detail, "diagnostics": diagnostics}

    async def _stop_session(self, session_key: tuple[str, StageId]) -> None:
        session = self._sessions[session_key]
        if "client" in session:
            session.pop("client").abort_session()
        await self._process_pool.stop_worker(session["process_id"])
        if self._sessions.pop(session_key).get("is_discarded"):
            self._worker_definitions[session_key[0]].discard_save_points(session_key[1])
