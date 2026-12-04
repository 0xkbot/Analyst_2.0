#!/usr/bin/env python3
import argparse
import asyncio
import json
import sys
from pathlib import Path

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
import analyst.units.registry as registry
from analyst.core.contract import ISSUE_KIND_ERROR, AnalysisId, build_utc_timestamp
from analyst.core.graph.sqlite import Database
from analyst.core.runtime.contract import ENGINE_EXIT_REPORTED_FAILURE
from analyst.core.store.analysis_log import AnalysisLog, add_system_line, build_exception_detail
from analyst.core.store.content import build_analysis_dir, build_upload_path, ensure_database_path, remove_analysis_files


async def run_engine(data_root: Path, analysis_id: AnalysisId, settings: dict[str, object],
                     child_process_limit: int, interaction: bool = False) -> int:  # 进程退出码，只作诊断
    database = Database(ensure_database_path(data_root))
    try:
        try:
            await state.initialize_analysis_state(data_root, analysis_id, settings, child_process_limit, registry, interaction)
        except FileNotFoundError:
            if interaction:
                raise
            upload_path = build_upload_path(build_analysis_dir(data_root, analysis_id))
            try:
                with upload_path.open("rb"):
                    pass
            except FileNotFoundError as exception:
                print(f"分析 {analysis_id} 的输入缺失，删除任务并跳过：{exception}", file=sys.stderr)
                Database(ensure_database_path(data_root)).analyses.delete_analysis(analysis_id)
                await asyncio.to_thread(remove_analysis_files, data_root, analysis_id)
                return 1
            raise
        await driver.run_analysis()
        return 0
    except Exception as exception:
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "engine_failed",
                                    "analysis_id": analysis_id, "detail": build_exception_detail(exception)})
        AnalysisLog(build_analysis_dir(data_root, analysis_id)).add_issue_line({
            "occurred_at": build_utc_timestamp(), "kind": ISSUE_KIND_ERROR, "messages": [
                f"{'本次问答执行' if interaction else '分析执行'}发生异常：{type(exception).__name__}: {exception}",
                "本次问答执行已停止；原分析结果保留。" if interaction else "分析标记为失败；已有材料保留。"]})
    if not interaction:
        database.analyses.mark_failed(analysis_id, build_utc_timestamp())
    return ENGINE_EXIT_REPORTED_FAILURE


parser = argparse.ArgumentParser()
parser.add_argument("--data-root", type=Path, required=True)
parser.add_argument("--analysis-id", required=True)
parser.add_argument("--settings-json", required=True)
parser.add_argument("--child-process-limit", type=int, required=True)
parser.add_argument("--interaction", action="store_true")
arguments = parser.parse_args()
sys.exit(asyncio.run(run_engine(arguments.data_root, arguments.analysis_id, json.loads(arguments.settings_json),
                                arguments.child_process_limit, arguments.interaction)))
