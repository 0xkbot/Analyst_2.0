import shutil
import sys
from pathlib import Path

from analyst.core.contract import ISSUE_KIND_ERROR, ISSUE_KIND_WARN, build_utc_timestamp
from analyst.core.graph.contract import ANALYSIS_STATUS_RUNNING
from analyst.core.graph.sqlite import Database
from analyst.core.sandbox.bubblewrap import remove_sandbox_temp, stop_existing_engines
from analyst.core.store.analysis_log import AnalysisLog, add_system_line, build_exception_detail
from analyst.core.store.content import SOURCE_ROOT_PATH, build_analysis_dir

_ENGINE_SCRIPT = (Path(SOURCE_ROOT_PATH).parent / "src/analyst/run_analysis.py").resolve()
_ANALYSIS_DIRECTORIES = ("content", "work", "logs", "temp")


def recover_running_analyses(data_root: Path, database: Database) -> None:
    """Stop old engines and reset running analyses for the ordinary queue."""
    stopping_issues = _stop_old_engines(data_root)

    rows = database.query_rows("SELECT analysis_id, status FROM analyses", ())
    recovered_ids = []
    for row in rows:
        analysis_id = row["analysis_id"]
        if row["status"] != ANALYSIS_STATUS_RUNNING:
            try:
                remove_sandbox_temp(build_analysis_dir(data_root, analysis_id))
            except Exception as exception:
                add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "work_failed",
                                            "analysis_id": analysis_id, "detail": build_exception_detail(exception)})
                AnalysisLog(build_analysis_dir(data_root, analysis_id)).add_issue_line({
                    "occurred_at": build_utc_timestamp(), "kind": ISSUE_KIND_WARN, "messages": [
                        f"服务启动时回收分析隔离临时目录失败：{type(exception).__name__}: {exception}",
                        "原分析结果保留，残留临时文件在删除分析时回收。"]})
            continue
        try:
            _reset_analysis_directory(build_analysis_dir(data_root, analysis_id))
        except FileNotFoundError as error:
            print(f"分析 {analysis_id} 的目录缺失，删除任务并跳过：{error}", file=sys.stderr)
            database.analyses.delete_analysis(analysis_id)
            stopping_issues.pop(analysis_id, None)
            continue
        except OSError as error:
            print(f"恢复分析 {analysis_id} 失败，将该任务标为失败并跳过：{error}", file=sys.stderr)
            add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "work_failed",
                                        "analysis_id": analysis_id, "detail": build_exception_detail(error)})
            AnalysisLog(build_analysis_dir(data_root, analysis_id)).add_issue_line({
                "occurred_at": build_utc_timestamp(), "kind": ISSUE_KIND_ERROR, "messages": [
                    f"服务启动时恢复中断分析失败：{type(error).__name__}: {error}",
                    "本次分析标记为失败；原始输入保留，旧执行产物可能已被部分清理。"]})
            database.analyses.mark_failed(analysis_id, build_utc_timestamp())
            continue
        recovered_ids.append(analysis_id)
    # running 分析会重建目录；停止旧进程时取得的问题在目录重建后交付。
    for analysis_id, issues in stopping_issues.items():
        analysis_log = AnalysisLog(build_analysis_dir(data_root, analysis_id))
        for issue in issues:
            analysis_log.add_issue_line(issue)
    database.analyses.requeue_interrupted()
    for analysis_id in recovered_ids:
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "interrupted_analysis_requeued",
                                    "analysis_id": analysis_id})


def _stop_old_engines(data_root: Path) -> dict[str, list[dict]]:
    def select_analysis(arguments: list[str], working_dir: Path) -> str | None:
        if len(arguments) < 2:
            return None
        script = Path(arguments[1])
        if not script.is_absolute():
            script = working_dir / script
        if script.resolve() != _ENGINE_SCRIPT:
            return None
        process_data_root = _argument_value(arguments, "--data-root")
        if process_data_root is None or Path(process_data_root).resolve() != data_root.resolve():
            return None
        return _argument_value(arguments, "--analysis-id")

    issues: dict[str, list[dict]] = {}
    for failure in stop_existing_engines(select_analysis):
        analysis_id, process_id, error = failure["analysis_id"], failure["process_id"], failure["error"]
        print(f"终止旧分析进程 {process_id} 失败，跳过该进程：{error}", file=sys.stderr)
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "work_failed",
                                    "analysis_id": analysis_id, "detail": build_exception_detail(error)})
        issues.setdefault(analysis_id, []).append({
            "occurred_at": build_utc_timestamp(), "kind": ISSUE_KIND_WARN, "messages": [
                f"服务启动时终止旧分析进程 {process_id} 失败：{type(error).__name__}: {error}",
                "该旧进程未被总控成功回收。"]})
    return issues


def _argument_value(arguments: list[str], name: str) -> str | None:
    try:
        return arguments[arguments.index(name) + 1]
    except (ValueError, IndexError):
        return None


def _reset_analysis_directory(analysis_dir: Path) -> None:
    entries = list(analysis_dir.iterdir())
    logs_dir = analysis_dir / "logs"
    logs_dir.mkdir(exist_ok=True)
    for entry in entries:
        if entry.name in ("upload", "logs"):
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    for name in _ANALYSIS_DIRECTORIES:
        (analysis_dir / name).mkdir(exist_ok=True)
    # 保留日志目录本身，清理其它产物实际失败时仍能交付恢复问题。
    for entry in logs_dir.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
