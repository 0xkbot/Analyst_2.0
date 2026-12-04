import subprocess

from analyst.core.contract import Diagnostic
from analyst.core.store.content import ILSPYCMD_PATH

_DECOMPILE_PROCESS_WALL_S = 300.0


def decompile_assembly(content_path: str, output_dir: str, work_dir: str) -> dict[str, object]:  # Result，含 diagnostics
    argv = [ILSPYCMD_PATH, "--project", "--disable-updatecheck", "--outputdir", output_dir, content_path]
    try:
        # subprocess.run 在超时后 kill 并回收子进程再抛 TimeoutExpired，返回时 ilspycmd 已停止。
        completed = subprocess.run(argv, cwd=work_dir,
                                   env={"HOME": work_dir},
                                   capture_output=True,
                                   timeout=_DECOMPILE_PROCESS_WALL_S)
    except subprocess.TimeoutExpired as expired:
        return {"status": False, "detail": f"ilspycmd did not finish within {_DECOMPILE_PROCESS_WALL_S:.0f} s; decompilation aborted",
                "diagnostics": [_build_diagnostic(argv, "ilspycmd timed out", None, expired.stdout, expired.stderr)]}
    if completed.returncode != 0:
        return {"status": False, "detail": f"ilspycmd exited with code {completed.returncode}; decompilation did not fully complete",
                "diagnostics": [_build_diagnostic(argv, "ilspycmd exited non-zero", completed.returncode, completed.stdout, completed.stderr)]}
    return {"status": True, "diagnostics": []}


def _build_diagnostic(argv: list[str], message: str, exit_code: int | None, stdout: bytes | None,
                      stderr: bytes | None) -> Diagnostic:
    streams = "\n".join(f"{name}:\n{(data or b'').decode('utf-8', errors='replace')}"
                        for name, data in (("stdout", stdout), ("stderr", stderr)))
    return {"source": "dotnet.decompile", "message": message,
            "detail": f"argv: {argv}\nexit_code: {exit_code}\n{streams}"}
