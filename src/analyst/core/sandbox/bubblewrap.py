import asyncio
import json
import os
import select
import shutil
import signal
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

from analyst.core.contract import AnalysisId

BUBBLEWRAP_PATH = "/usr/bin/bwrap"


def build_sandbox_temp_dir(analysis_dir: Path) -> Path:
    return analysis_dir / "temp" / "sandbox"


def prepare_sandbox_temp(analysis_dir: Path) -> None:
    temporary_dir = build_sandbox_temp_dir(analysis_dir)
    for name in ("tmp", "var_tmp"):
        (temporary_dir / name).mkdir(mode=0o700, parents=True, exist_ok=True)


def remove_sandbox_temp(analysis_dir: Path) -> None:
    try:
        shutil.rmtree(build_sandbox_temp_dir(analysis_dir))
    except FileNotFoundError:
        pass


def build_engine_command(analysis_dir: Path, engine_argv: list[str], info_fd: int | None = None) -> list[str]:
    temporary_dir = build_sandbox_temp_dir(analysis_dir).absolute()
    return [
        BUBBLEWRAP_PATH,
        "--unshare-user", "--unshare-pid", "--disable-userns", "--die-with-parent", "--cap-drop", "ALL",
        "--dev-bind", "/", "/", "--proc", "/proc",
        "--bind", str(temporary_dir / "tmp"), "/tmp",
        "--bind", str(temporary_dir / "var_tmp"), "/var/tmp",
        "--setenv", "TMPDIR", "/tmp", "--setenv", "TEMP", "/tmp", "--setenv", "TMP", "/tmp",
        *(["--info-fd", str(info_fd)] if info_fd is not None else []),
        "--", *engine_argv,
    ]


class SandboxProcess:
    def __init__(self, process: asyncio.subprocess.Process, init_descriptor: int | None) -> None:
        self._process = process
        self._init_descriptor = init_descriptor

    @property
    def pid(self) -> int:
        return self._process.pid

    @property
    def stdin(self) -> asyncio.StreamWriter | None:
        return self._process.stdin

    @property
    def returncode(self) -> int | None:
        return self._process.returncode

    def stop(self) -> None:
        if self._init_descriptor is not None:
            try:
                signal.pidfd_send_signal(self._init_descriptor, signal.SIGKILL)
            except ProcessLookupError:
                pass

    async def wait(self) -> int:
        exit_code = await self._process.wait()
        if self._init_descriptor is not None:
            await asyncio.to_thread(select.select, [self._init_descriptor], [], [])
        return exit_code

    def close(self) -> None:
        if self._init_descriptor is not None:
            os.close(self._init_descriptor)


def stop_existing_engines(select_analysis: Callable[[list[str], Path], AnalysisId | None]) -> list[dict]:
    failures = []
    # 先取得全部目标的 pidfd，避免终止 wrapper 后丢失 init 与 engine 的发现入口。
    # 等待这些进程退出后，调用方才能回收命名空间绑定的目录。
    with ExitStack() as descriptors:
        targets = []
        for process_dir in Path("/proc").iterdir():
            if not process_dir.name.isdecimal():
                continue
            try:
                arguments = [os.fsdecode(value) for value in (process_dir / "cmdline").read_bytes().split(b"\0") if value]
                if arguments and arguments[0] == BUBBLEWRAP_PATH:
                    try:
                        arguments = arguments[arguments.index("--") + 1:]
                    except ValueError:
                        continue
                analysis_id = select_analysis(arguments, process_dir / "cwd")
                if analysis_id is None:
                    continue
                process_id = int(process_dir.name)
                process_group_id = os.getpgid(process_id)
                descriptor = os.pidfd_open(process_id)
                descriptors.callback(os.close, descriptor)
                targets.append({"analysis_id": analysis_id, "process_id": process_id,
                                "process_group_id": process_group_id, "descriptor": descriptor})
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue  # Process exited or belongs to another service account.
        for target in targets:
            try:
                if target["process_group_id"] == target["process_id"] and target["process_group_id"] != os.getpgrp():
                    os.killpg(target["process_group_id"], signal.SIGKILL)
                else:
                    signal.pidfd_send_signal(target["descriptor"], signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as error:
                failures.append({"analysis_id": target["analysis_id"], "process_id": target["process_id"], "error": error})
                continue
            select.select([target["descriptor"]], [], [])
    return failures


async def start_engine(analysis_dir: Path, engine_argv: list[str], cwd: Path, stdin: int) -> SandboxProcess:
    starting = asyncio.create_task(_start_engine(analysis_dir, engine_argv, cwd, stdin))
    try:
        return await asyncio.shield(starting)
    except asyncio.CancelledError:
        process = await starting
        try:
            process.stop()
            await process.wait()
        finally:
            process.close()
        raise


async def _start_engine(analysis_dir: Path, engine_argv: list[str], cwd: Path, stdin: int) -> SandboxProcess:
    read_descriptor, write_descriptor = os.pipe()
    with os.fdopen(read_descriptor, "r", encoding="utf-8") as information:
        try:
            process = await asyncio.create_subprocess_exec(
                *build_engine_command(analysis_dir, engine_argv, write_descriptor),
                cwd=cwd, start_new_session=True, stdin=stdin, pass_fds=(write_descriptor,))
        finally:
            os.close(write_descriptor)
        try:
            metadata = await asyncio.to_thread(json.load, information)
            try:
                init_descriptor = os.pidfd_open(metadata["child-pid"])
            except ProcessLookupError:
                init_descriptor = None  # Namespace already exited before the birth message was consumed.
            return SandboxProcess(process, init_descriptor)
        except BaseException:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
            raise
