import contextlib
import json
import os
import sys
import tempfile

from emulate.kernel import EXECUTION_SCOPE_PROCESS, EmulationKernel
from emulate.loader import prepare_guest
from emulate.protocol import (
    build_blocks,
    build_envelope,
    build_guest_written_files,
    encode_hex,
)
from emulate.signatures import load_signature_library
from emulate.windows.file_api import collect_written_files


@contextlib.contextmanager
def capture_process_output(captured):
    """成功路径的 stdout 只能有信封：本模块与依赖库直接写 fd 1/2 的输出全部截进临时文件，收尾才还原并交回。"""
    sys.stdout.flush()
    sys.stderr.flush()
    saved_stdout, saved_stderr = os.dup(1), os.dup(2)
    with tempfile.TemporaryFile() as sink:
        os.dup2(sink.fileno(), 1)
        os.dup2(sink.fileno(), 2)
        try:
            yield
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(saved_stdout, 1)
            os.dup2(saved_stderr, 2)
            os.close(saved_stdout)
            os.close(saved_stderr)
            sink.seek(0)
            captured.append(sink.read().decode("utf-8", "replace"))


def _run_emulation(request, library, captured_output):
    with capture_process_output(captured_output):
        guest = prepare_guest(request, library)
        emulation_kernel = EmulationKernel(guest)
        return {"guest": guest, "kernel": emulation_kernel,
                "outcome": emulation_kernel.run(float(request["max_wall_seconds"]), (), 0, EXECUTION_SCOPE_PROCESS)}


def _collect_facts(guest, emulation_kernel, output_dir):
    observations = guest.collect_observations()
    facts = {
        "executed_instructions": guest.executed_instructions,
        "wall_ms": emulation_kernel.wall_ms,
        "blocks": build_blocks(output_dir, guest.collect_captures(observations["all_api_pointers"])),
        "api_pointers": [{"address": encode_hex(address), **pointer}
                         for address, pointer in sorted(observations["api_pointers"].items())],
        "api_calls": guest.api_calls,
        "delay_loop_skips": guest.delay_loop_skips,
        "coverage_gaps": guest.coverage_gaps,
        "file_requests": guest.file_requests,
        "guest_written_files": build_guest_written_files(output_dir, collect_written_files(guest)),
        "final_registers": guest.final_registers(),
        "exception_events": guest.exception_events,
    }
    if guest.process_exit_code is not None:
        facts["process_exit_code"] = encode_hex(guest.process_exit_code)
    return facts


def main(argv):
    """墙钟到期、内存故障、非法指令、未建模 syscall、未知 API 原型与 guest 执行期引擎异常都是观测：
    照常写 stdout 信封、退出码 0；异常的精简类型 / 消息在 facts，完整 traceback 在 diagnostics。这之外崩了（请求解不开、
    环境装不起来、回执写不出）才非零退出，stderr 留 traceback。

    返回：
        进程退出码：0 = 回执已完整写进 stdout。
    """
    with open(argv[1], encoding="utf-8") as request_file:
        request = json.load(request_file)

    library = load_signature_library()
    captured_output = []
    result = _run_emulation(request, library, captured_output)

    guest = result["guest"]
    diagnostics = {"messages": guest.diagnostic_messages, "internal_counters": guest.internal_counters}
    if captured_output and captured_output[0].strip():
        diagnostics["messages"].append(f"captured process output: {captured_output[0].strip()}")
    envelope = build_envelope(result["outcome"], _collect_facts(guest, result["kernel"], request["output_dir"]),
                              diagnostics, result["kernel"].locate)
    json.dump(envelope, sys.stdout, separators=(",", ":"))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
