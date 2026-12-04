import json
import os
import sys
import traceback
from pathlib import Path

from analyst.core.contract import TaskId, build_utc_timestamp
from analyst.core.store.content import (
    build_analysis_issue_log_path,
    build_task_diagnostic_log_path,
    build_task_llm_log_path,
    build_tools_log_path,
    ensure_system_log_path,
)


def _append_line(path: Path, line: dict[str, object]) -> None:
    encoded_line = (json.dumps(line, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            # One write per line keeps O_APPEND lines whole when several processes share a log.
            os.write(descriptor, encoded_line)
        finally:
            os.close(descriptor)
    except OSError as exception:
        print(f"日志 {path} 写入失败：{exception}", file=sys.stderr)


class AnalysisLog:
    def __init__(self, analysis_dir: Path) -> None:
        self._analysis_dir = analysis_dir

    @property
    def analysis_dir(self) -> Path:
        return self._analysis_dir

    def add_llm_line(self, task_id: TaskId, line: dict[str, object]) -> None:
        _append_line(build_task_llm_log_path(self._analysis_dir, task_id), line)

    def add_tool_line(self, line: dict[str, object]) -> None:
        _append_line(build_tools_log_path(self._analysis_dir), line)

    def add_diagnostic_line(self, task_id: TaskId, line: dict[str, object]) -> None:
        _append_line(build_task_diagnostic_log_path(self._analysis_dir, task_id), line)

    def add_issue_line(self, line: dict[str, object]) -> None:
        _append_line(build_analysis_issue_log_path(self._analysis_dir), line)


def add_system_line(data_root: Path, line: dict[str, object]) -> None:
    try:
        path = ensure_system_log_path(data_root, build_utc_timestamp()[:10])
    except OSError as exception:
        print(f"系统日志目录 {data_root / 'logs'} 创建失败：{exception}", file=sys.stderr)
        return
    _append_line(path, line)


def build_exception_detail(exception: BaseException) -> str:
    return "".join(traceback.format_exception(exception))
