import secrets
import shutil
import sys
from pathlib import Path

from starlette.applications import Starlette

from analyst.core.contract import ANALYSIS_ID_PREFIX
from analyst.core.graph.sqlite import Database
from analyst.core.store.content import ensure_database_path, ensure_incoming_upload_dir
from analyst.web.app import build_asgi_app
from analyst.web.loop import AnalysisExecutionLoop
from analyst.web.services.system import HostMetricsSampler

_SIGNING_KEY_BYTES = 32


async def build_app(data_root: Path, max_concurrent_analyses: int) -> Starlette:
    database = Database(ensure_database_path(data_root))
    try:
        shutil.rmtree(ensure_incoming_upload_dir(data_root))
    except OSError as error:
        print(f"清理临时上传失败，继续启动：{error}", file=sys.stderr)
    analysis_ids = {row["analysis_id"] for row in database.query_rows("SELECT analysis_id FROM analyses", ())}
    for analysis_dir in data_root.glob("analyses/*/"):
        if f"{ANALYSIS_ID_PREFIX}:{analysis_dir.name}" not in analysis_ids:
            try:
                shutil.rmtree(analysis_dir)
            except OSError as error:
                print(f"清理无任务记录的目录 {analysis_dir} 失败，继续启动：{error}", file=sys.stderr)
    asgi = build_asgi_app()
    asgi.state.data_root = data_root
    asgi.state.database = database
    asgi.state.analysis_loop = AnalysisExecutionLoop(data_root, database, max_concurrent_analyses)
    asgi.state.host_metrics_sampler = HostMetricsSampler(data_root)
    asgi.state.signing_key = secrets.token_bytes(_SIGNING_KEY_BYTES)
    return asgi
