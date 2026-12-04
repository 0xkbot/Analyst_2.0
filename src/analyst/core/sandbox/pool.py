import asyncio
import json
import math
import os
import shutil
import signal
import socket
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from analyst.core.contract import AnalysisId, build_utc_timestamp
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.analysis_log import add_system_line, build_exception_detail
from analyst.core.store.content import (
    SOURCE_ROOT_PATH,
    build_analysis_dir,
    build_worker_log_path,
    ensure_frame_message_root,
)
from analyst.workers.contract import FUNCTION_FRAME_CALL, FUNCTION_FRAME_RETURN
from analyst.workers.kernel import read_frame, write_frame

_FUNCTION_WORKER_MODULE = "analyst.workers.function_worker"
_LAUNCHER_MODULE = "analyst.core.sandbox.launcher"
_CHILD_CAPTURE_GRACE_S = 1.0
_POOL_PROCESS_READY_TIMEOUT_S = 10.0
_POOL_PROCESS_TERMINATE_GRACE_S = 10.0
_POOL_PROCESS_LIMITS = {
    "wall_s": math.inf, "cpu_s": 86_400.0, "memory_bytes": 8_589_934_592,
    "file_size_bytes": 1_073_741_824, "fence": FENCE_DENY_NETWORK,
}

_CAPTURED_STREAM_NAMES = ("stdout", "stderr")


class ProcessPool:
    def __init__(self, data_root: Path, analysis_id: AnalysisId, child_process_limit: int) -> None:
        self._data_root = data_root
        self._analysis_id = analysis_id
        self._analysis_dir = build_analysis_dir(data_root, analysis_id)
        self._message_root = ensure_frame_message_root(self._analysis_dir)
        self._child_slots = asyncio.Semaphore(child_process_limit)
        self._closing = False
        self._child_processes: set[asyncio.subprocess.Process] = set()
        self._function_lock = asyncio.Lock()
        # {process_id, process, frame_socket, frame_directory, worker_log_path, reader, writer} while one is started
        self._function_worker: dict | None = None
        # process_id → {process, frame_directory, worker_log_path, argv, started_at}
        self._worker_processes: dict[str, dict] = {}
        self._process_count = 0

    async def run_child(self, process_launch: dict) -> dict[str, object]:  # ProcessLaunch / Result，含 diagnostics
        argv = process_launch["argv"]
        wall_s = process_launch["limits"]["wall_s"]
        async with self._child_slots:
            # close kills every running child, so queued callers wake on the released slots and land here.
            if self._closing:
                return _build_failure("sandbox.pool:run_child", "child process was not started", f"process pool closed; argv: {argv}")
            process = None
            reading_tasks = {}
            try:
                process = await _spawn_process(process_launch, argv, asyncio.subprocess.PIPE, ())
                self._child_processes.add(process)
                # Not communicate(): it never returns while a descendant still holds a write end of the pipes.
                reading_tasks = {name: asyncio.ensure_future(getattr(process, name).read()) for name in _CAPTURED_STREAM_NAMES}
                _, pending = await asyncio.wait({asyncio.ensure_future(process.wait()), *reading_tasks.values()}, timeout=wall_s)
                if pending:
                    _signal_process(process, signal.SIGKILL)
                    await asyncio.wait(reading_tasks.values(), timeout=_CHILD_CAPTURE_GRACE_S)
            finally:
                for reading_task in reading_tasks.values():
                    reading_task.cancel()
                if process is not None:
                    _signal_process(process, signal.SIGKILL)
                    await process.wait()
                    # Stops reading pipes a descendant still holds; asyncio.subprocess.Process exposes no public close.
                    process._transport.close()
                    self._child_processes.discard(process)
        result = {"status": not pending, "exit_code": process.returncode, "diagnostics": []}
        result.update((name, task.result()) for name, task in reading_tasks.items() if task.done() and not task.cancelled())
        if not pending:
            return result
        stderr_text = result["stderr"].decode("utf-8", errors="replace") if "stderr" in result else "(not read to EOF)"
        result["diagnostics"].append({"source": "sandbox.pool:run_child", "message": f"child process did not complete within wall_s {wall_s}",
                                      "detail": f"argv: {argv}\nexit_code {process.returncode}\nstderr:\n{stderr_text}"})
        return result

    async def run_function(self, function_reference: str, arguments: list[object],
                           wall_s: float) -> dict[str, object]:  # Result，含 diagnostics
        async with self._function_lock:
            if self._closing:
                return _build_failure("sandbox.pool:run_function", f"{function_reference} was not called", "process pool closed")
            exchange = {"status": True}
            returned = False
            try:
                if self._function_worker is None:
                    process_launch = {"argv": [sys.executable, "-m", _FUNCTION_WORKER_MODULE], "limits": _POOL_PROCESS_LIMITS,
                                    "cwd": str(self._analysis_dir), "env": {"PYTHONPATH": SOURCE_ROOT_PATH, "PATH": os.environ["PATH"]}}
                    process_id = self._build_process_id("function-worker")
                    # Assigned before the channel and ready handshake, so the finally below stops a half-started worker.
                    self._function_worker = {"process_id": process_id, **await self._spawn_worker(process_launch, process_id)}
                    self._function_worker["reader"], self._function_worker["writer"] = await asyncio.open_connection(
                        sock=self._function_worker["frame_socket"])
                    exchange = await _exchange_function_frame(self._function_worker, None, _POOL_PROCESS_READY_TIMEOUT_S)
                if exchange["status"]:
                    exchange = await _exchange_function_frame(self._function_worker, {"frame_kind": FUNCTION_FRAME_CALL, "payload": {
                        "function_reference": function_reference, "arguments": arguments}}, wall_s)
                returned = exchange["status"] and exchange["frame"]["frame_kind"] == FUNCTION_FRAME_RETURN
            finally:
                # A worker that did not return may still be running the old call: it never serves another one.
                if not returned and self._function_worker is not None:
                    function_worker = await self._stop_function_worker()
        if returned:
            return {"status": True, "value": exchange["frame"]["payload"]["value"], "diagnostics": []}
        reason = exchange["frame"]["payload"]["detail"] if exchange["status"] else exchange["detail"]
        detail = (f"{function_worker['process_id']} calling {function_reference}: {reason}\n"
                  f"exit_code: {function_worker['process'].returncode}; log: {function_worker['worker_log_path']}")
        return _build_failure("sandbox.pool:run_function", f"{function_reference} did not return", detail)

    async def start_worker(self, process_launch: dict) -> dict[str, object]:  # ProcessLaunch / Result，含 diagnostics
        if self._closing:
            return _build_failure("sandbox.pool:start_worker", "worker was not started",
                                  f"process pool closed; argv: {process_launch['argv']}")
        process_id = self._build_process_id("worker")
        spawned = await self._spawn_worker(process_launch, process_id)
        frame_socket = spawned.pop("frame_socket")
        self._worker_processes[process_id] = {**spawned, "argv": process_launch["argv"], "started_at": time.monotonic()}
        return {"status": True, "process_id": process_id, "frame_fd": frame_socket.detach(), "diagnostics": []}

    async def stop_worker(self, process_id: str) -> None:
        if process_id in self._worker_processes:
            worker = self._worker_processes[process_id]
            process = worker["process"]
            # 调用方已确认关闭或已关掉帧通道，worker 会自行退出；每级宽限内未退才升级为 SIGTERM、SIGKILL，退出码因此区分正常收场与强停。
            with suppress(TimeoutError):
                await asyncio.wait_for(process.wait(), _POOL_PROCESS_TERMINATE_GRACE_S)
            _signal_process(process, signal.SIGTERM)
            with suppress(TimeoutError):
                await asyncio.wait_for(process.wait(), _POOL_PROCESS_TERMINATE_GRACE_S)
            _signal_process(process, signal.SIGKILL)
            await process.wait()
            # close_process_pool may stop the same worker concurrently; whoever resumes first finishes the record.
            if self._worker_processes.pop(process_id, None) is worker:
                shutil.rmtree(worker["frame_directory"])
                add_system_line(self._data_root, {
                    "occurred_at": build_utc_timestamp(), "kind": "worker_exited", "analysis_id": self._analysis_id,
                    "argv": worker["argv"], "process_id": process_id, "exit_code": process.returncode,
                    "duration_ms": int((time.monotonic() - worker["started_at"]) * 1000), "worker_log_path": worker["worker_log_path"]})

    async def close_process_pool(self) -> None:
        self._closing = True
        child_processes = list(self._child_processes)
        for process in [*child_processes, *(worker["process"] for worker in self._worker_processes.values())]:
            _signal_process(process, signal.SIGKILL)
        if self._function_worker is not None:
            _signal_process(self._function_worker["process"], signal.SIGKILL)
        # Every cleanup runs to its end even when one fails; the first failure then surfaces through Task.result().
        cleanup_tasks = [asyncio.ensure_future(cleanup) for cleanup in (
            *(process.wait() for process in child_processes),
            *(self.stop_worker(process_id) for process_id in list(self._worker_processes)),
            self._close_function_worker())]
        await asyncio.wait(cleanup_tasks)
        shutil.rmtree(self._message_root)
        for cleanup_task in cleanup_tasks:
            cleanup_task.result()

    async def _close_function_worker(self) -> None:
        # Taking the lock lets an in-flight call observe the kill and finish its own cleanup first.
        async with self._function_lock:
            if self._function_worker is not None:
                await self._stop_function_worker()

    async def _stop_function_worker(self) -> dict:
        function_worker = self._function_worker
        self._function_worker = None
        function_worker.get("writer", function_worker["frame_socket"]).close()
        _signal_process(function_worker["process"], signal.SIGKILL)
        await function_worker["process"].wait()
        shutil.rmtree(function_worker["frame_directory"])
        return function_worker

    async def _spawn_worker(self, process_launch: dict, process_id: str) -> dict:  # {process, frame_socket, frame_directory, worker_log_path}
        # Both ends of one channel belong to this pool, so engine and worker share its message directory.
        frame_directory = Path(tempfile.mkdtemp(dir=self._message_root))
        worker_log_path = str(build_worker_log_path(self._analysis_dir, process_id))
        frame_socket, worker_socket = socket.socketpair()
        process = None
        try:
            with open(worker_log_path, "ab") as log_file:
                process = await _spawn_process(process_launch, [
                    *process_launch["argv"], "--frame-fd", str(worker_socket.fileno()), "--frame-directory", str(frame_directory)],
                    log_file, (worker_socket.fileno(),))
        finally:
            worker_socket.close()
            if process is None:
                frame_socket.close()
                shutil.rmtree(frame_directory)
        return {"process": process, "frame_socket": frame_socket, "frame_directory": frame_directory,
                "worker_log_path": worker_log_path}

    def _build_process_id(self, prefix: str) -> str:
        self._process_count += 1
        return f"{prefix}-{self._process_count}"


def _build_failure(source: str, message: str, detail: str) -> dict[str, object]:  # Result，含 diagnostics
    return {"status": False, "diagnostics": [{"source": source, "message": message, "detail": detail}]}


async def _exchange_function_frame(function_worker: dict, call_frame: dict | None, timeout_s: float) -> dict:  # Result：True → {frame}，False → {detail}
    try:
        async with asyncio.timeout(timeout_s):
            if call_frame is not None:
                await write_frame(function_worker["writer"], call_frame, function_worker["frame_directory"])
            response = await read_frame(function_worker["reader"])
    except TimeoutError:
        return {"status": False, "detail": f"no frame within {timeout_s} s"}
    except OSError as exception:
        return {"status": False, "detail": build_exception_detail(exception)}
    if response is None:
        return {"status": False, "detail": "function worker closed its frame channel"}
    return {"status": True, "frame": response}


def _signal_process(process: asyncio.subprocess.Process, signal_number: int) -> None:
    # Not process.send_signal(): Popen polls first and may reap the pid before asyncio's watcher, which then reports 255.
    # The watcher reaps before it schedules the returncode update, so a None returncode can still meet ESRCH.
    if process.returncode is None:
        with suppress(ProcessLookupError):
            os.kill(process.pid, signal_number)


async def _spawn_process(process_launch: dict, argv: list[str], output: object,
                         pass_fds: tuple[int, ...]) -> asyncio.subprocess.Process:
    # No start_new_session: every restricted process stays in the engine's process group for the final killpg.
    return await asyncio.create_subprocess_exec(
        sys.executable, "-m", _LAUNCHER_MODULE, json.dumps(process_launch["limits"]), "--", *argv,
        cwd=process_launch["cwd"], env=process_launch["env"], stdin=asyncio.subprocess.DEVNULL, stdout=output, stderr=output,
        pass_fds=pass_fds)
