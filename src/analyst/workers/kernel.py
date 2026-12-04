import asyncio
import json
import os
import socket
import sys
import tempfile
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

from analyst.core.llm.tool import ToolExecution
from analyst.core.store.analysis_log import build_exception_detail
from analyst.workers.contract import (
    FRAME_INLINE_MAX_BYTES,
    SESSION_REQUEST_CLOSE,
    SESSION_REQUEST_TOOL_CALL,
    SESSION_RESPONSE_CLOSED,
    SESSION_RESPONSE_FATAL,
    SESSION_RESPONSE_OPENED,
    SESSION_RESPONSE_TOOL_RESULT,
)

_FRAME_LENGTH_BYTES = 8

_SessionToolHandler = Callable[..., Awaitable[ToolExecution]]


def _encode_frame(frame: dict, frame_directory: Path) -> dict:  # {frame: bytes, message_file_path?: Path}
    body = json.dumps(frame, ensure_ascii=False).encode("utf-8")
    if len(body) <= FRAME_INLINE_MAX_BYTES:
        return {"frame": len(body).to_bytes(_FRAME_LENGTH_BYTES, "big") + body}
    message_file = tempfile.NamedTemporaryFile(dir=frame_directory, delete=False)
    try:
        with message_file:
            message_file.write(body)
    except BaseException:
        os.unlink(message_file.name)
        raise
    body = json.dumps({"frame_file_path": message_file.name}, ensure_ascii=False).encode("utf-8")
    return {"frame": len(body).to_bytes(_FRAME_LENGTH_BYTES, "big") + body, "message_file_path": Path(message_file.name)}


def _decode_frame(payload: bytes) -> dict:
    message = json.loads(payload)
    if "frame_file_path" not in message:
        return message
    frame_file_path = Path(message["frame_file_path"])
    try:
        return json.loads(frame_file_path.read_bytes())
    finally:
        frame_file_path.unlink(missing_ok=True)


async def read_frame(reader: asyncio.StreamReader) -> dict | None:
    # readexactly 在干净 EOF 与半帧断开时都抛 IncompleteReadError，两者是同一种收场。
    try:
        header = await reader.readexactly(_FRAME_LENGTH_BYTES)
        payload = await reader.readexactly(int.from_bytes(header, "big"))
    except asyncio.IncompleteReadError:
        return None
    return _decode_frame(payload)


async def write_frame(writer: asyncio.StreamWriter, frame: dict, frame_directory: Path) -> None:
    encoded = _encode_frame(frame, frame_directory)
    try:
        writer.write(encoded["frame"])
        await writer.drain()
    except BaseException:
        if "message_file_path" in encoded:
            encoded["message_file_path"].unlink(missing_ok=True)
        raise


async def run_session_server(
    handler_table: Mapping[str, _SessionToolHandler],
    frame_fd: int,
    frame_directory: Path,
    open_node_state: Callable[[], Awaitable[dict]],  # 初始化 Result：True → {state, diagnostics}，False → {detail}
    close_node_state: Callable[[object, bool], Awaitable[None]],
) -> None:
    reader, writer = await asyncio.open_connection(sock=socket.socket(fileno=frame_fd))
    # 至多一个元素；关闭前先 pop，同一状态只调用一次关闭回调，关闭自身失败也不会再关第二次。
    open_states: list[object] = []
    request_kind = "startup"
    try:
        opened = await open_node_state()
        if not opened["status"]:
            # 初始化失败是领域已知结局：原因随 fatal 交回就绪等待，engine 据此告诉模型，不另抛异常。
            await write_frame(writer, {"kind": SESSION_RESPONSE_FATAL, "diagnostics": [{
                "source": "workers.kernel:startup", "message": opened["detail"], "detail": opened["detail"]}]}, frame_directory)
            return
        open_states.append(opened["state"])
        # 初始化中的现场由 worker 随 opened 主动交出。
        await write_frame(writer, {"kind": SESSION_RESPONSE_OPENED, "diagnostics": opened["diagnostics"]}, frame_directory)
        response_kinds = {SESSION_REQUEST_TOOL_CALL: SESSION_RESPONSE_TOOL_RESULT, SESSION_REQUEST_CLOSE: SESSION_RESPONSE_CLOSED}
        while (frame := await read_frame(reader)) is not None:
            request_kind = frame["kind"]
            # 阶段外的 kind 在这里、表外工具名在 handler_table 处自然 KeyError，非对象帧在下标处 TypeError，都走下方 fatal。
            response = {"kind": response_kinds[request_kind]}
            if request_kind == SESSION_REQUEST_TOOL_CALL:
                execution = await handler_table[frame["tool_name"]](open_states[0], **frame["arguments"])
                response["execution"] = {"result": execution.result, "content_windows": list(execution.content_windows),
                                         "diagnostics": list(execution.diagnostics)}
            elif request_kind == SESSION_REQUEST_CLOSE:
                await close_node_state(open_states.pop(), True)
            await write_frame(writer, response, frame_directory)
            if request_kind == SESSION_REQUEST_CLOSE:
                return
        print("workers.kernel: session channel reached EOF; releasing state without save", file=sys.stderr, flush=True)
    except Exception as exception:
        # 先释放再回 fatal：engine 收到 fatal 即终止进程，回帧在前会让强杀打断领域释放。
        # 释放或回帧自身失败时异常带着原请求异常链上行，进入 worker 调试日志。
        if open_states:
            await close_node_state(open_states.pop(), False)
        await write_frame(writer, {"kind": SESSION_RESPONSE_FATAL, "diagnostics": [{
            "source": f"workers.kernel:{request_kind}",
            "message": f"{type(exception).__name__}: {exception}",
            "detail": build_exception_detail(exception),
        }]}, frame_directory)
    finally:
        if open_states:
            await close_node_state(open_states.pop(), False)
        writer.close()
