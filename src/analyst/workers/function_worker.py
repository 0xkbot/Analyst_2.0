import argparse
import asyncio
import pkgutil
import socket
import sys
from pathlib import Path

from analyst.core.store.analysis_log import build_exception_detail
from analyst.workers.contract import FUNCTION_FRAME_FAILED, FUNCTION_FRAME_READY, FUNCTION_FRAME_RETURN
from analyst.workers.kernel import read_frame, write_frame


async def serve_function_calls(frame_fd: int, frame_directory: Path) -> int:
    reader, writer = await asyncio.open_connection(sock=socket.socket(fileno=frame_fd))
    try:
        await write_frame(writer, {"frame_kind": FUNCTION_FRAME_READY, "payload": {}}, frame_directory)
        while (frame := await read_frame(reader)) is not None:
            # resolve_name 直接接受 "<module>:<qualname>" 并逐层 getattr。
            function = pkgutil.resolve_name(frame["payload"]["function_reference"])
            value = function(*frame["payload"]["arguments"])
            await write_frame(writer, {"frame_kind": FUNCTION_FRAME_RETURN, "payload": {"value": value}}, frame_directory)
        return 0
    except Exception as exception:
        await write_frame(writer, {"frame_kind": FUNCTION_FRAME_FAILED,
                                   "payload": {"detail": build_exception_detail(exception)}}, frame_directory)
        return 1
    finally:
        writer.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--frame-fd", type=int, required=True)
    parser.add_argument("--frame-directory", type=Path, required=True)
    arguments = parser.parse_args()
    sys.exit(asyncio.run(serve_function_calls(arguments.frame_fd, arguments.frame_directory)))
