import asyncio
import json
import shutil
import socket
import tempfile
from pathlib import Path

from analyst.core.llm.tool import ToolExecution
from analyst.core.store.analysis_log import build_exception_detail
from analyst.workers.contract import (
    SESSION_REQUEST_CLOSE,
    SESSION_REQUEST_TOOL_CALL,
    SESSION_RESPONSE_FATAL,
)
from analyst.workers.kernel import read_frame, write_frame


class LongSessionClient:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, session_key: dict,
                 frame_directory: Path) -> None:
        self._reader = reader
        self._writer = writer
        self._session_key = session_key
        self._frame_directory = frame_directory
        # One complete send-and-receive at a time: two coroutines must never read the same connection.
        self._exchange_lock = asyncio.Lock()

    @classmethod
    async def build_session_client(cls, frame_fd: int, session_key: dict, frame_directory: Path) -> dict[str, object]:  # Result，含 diagnostics
        frame_socket = socket.socket(fileno=frame_fd)
        sender_directory = Path(tempfile.mkdtemp(dir=frame_directory))
        client = None
        try:
            reader, writer = await asyncio.open_connection(sock=frame_socket)
            client = cls(reader, writer, session_key, sender_directory)
            return {"status": True, "client": client, "diagnostics": []}
        except OSError as exception:
            return {"status": False, "diagnostics": [{"source": "workers.session_client:build_session_client",
                                                      "message": "session frame channel could not be taken over",
                                                      "detail": f"session_key {json.dumps(session_key)}\n{build_exception_detail(exception)}"}]}
        finally:
            if client is None:
                frame_socket.close()
                shutil.rmtree(sender_directory)

    async def wait_session_ready(self, deadline_s: float) -> dict[str, object]:  # Result，含 diagnostics
        exchanged = await self._exchange_frame("session_ready", None, deadline_s)
        # opened 帧带着 worker 初始化中的现场。
        return {"status": exchanged["status"],
                "diagnostics": exchanged["response"]["diagnostics"] if exchanged["status"] else exchanged["diagnostics"]}

    async def call_tool(self, tool_name: str, arguments: dict[str, object], deadline_s: float) -> dict[str, object]:  # Result，含 diagnostics
        exchanged = await self._exchange_frame(
            SESSION_REQUEST_TOOL_CALL, {"kind": SESSION_REQUEST_TOOL_CALL, "tool_name": tool_name, "arguments": arguments},
            deadline_s)
        if not exchanged["status"]:
            return exchanged
        execution = exchanged["response"]["execution"]
        return {"status": True, "execution": ToolExecution(execution["result"], tuple(execution["content_windows"]), tuple(execution["diagnostics"])),
                "diagnostics": []}

    async def close_session(self, deadline_s: float) -> dict[str, object]:  # Result，含 diagnostics
        exchanged = await self._exchange_frame(SESSION_REQUEST_CLOSE, {"kind": SESSION_REQUEST_CLOSE}, deadline_s)
        self.abort_session()
        return {"status": exchanged["status"], "diagnostics": exchanged["diagnostics"]}

    def abort_session(self) -> None:
        if not self._writer.is_closing():
            self._writer.close()
            shutil.rmtree(self._frame_directory)

    async def _exchange_frame(self, request_kind: str, request: dict | None, deadline_s: float) -> dict:
        """Result：True → {response, diagnostics: []}，False → {diagnostics}；失败后通道作废。
        request 缺席时只等 worker 初始化后主动发来的就绪帧。"""
        async with self._exchange_lock:
            if self._writer.is_closing():
                return self._build_exchange_failure(request_kind, "session channel was already closed",
                                                    "an earlier failure or close invalidated this client")
            try:
                async with asyncio.timeout(deadline_s):
                    if request is not None:
                        await write_frame(self._writer, request, self._frame_directory)
                    response = await read_frame(self._reader)
                if response is None:
                    # EOF alone does not prove the worker crashed.
                    message, detail = "session frame channel closed before a response", "EOF or half frame"
                elif response["kind"] == SESSION_RESPONSE_FATAL:
                    # 首条 worker 现场的 message 是可读原因，随本次失败交给调用方的回执。
                    message = f"worker reported fatal: {response['diagnostics'][0]['message']}"
                    detail = json.dumps(response["diagnostics"], ensure_ascii=False)
                else:
                    return {"status": True, "response": response, "diagnostics": []}
            except TimeoutError:
                message, detail = f"no session response within {deadline_s}s", f"request {request_kind} timed out"
            except OSError as exception:
                message, detail = "session frame channel error", build_exception_detail(exception)
            except BaseException:
                # Cancellation mid-exchange leaves the channel unusable as well.
                self.abort_session()
                raise
            self.abort_session()
            return self._build_exchange_failure(request_kind, message, detail)

    def _build_exchange_failure(self, request_kind: str, message: str, detail: str) -> dict:
        return {"status": False, "diagnostics": [{"source": f"workers.session_client:{request_kind}", "message": message,
                                                  "detail": f"session_key {json.dumps(self._session_key)}\n{detail}"}]}
