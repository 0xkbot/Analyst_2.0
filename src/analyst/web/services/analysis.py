import hashlib
import json
import os
from collections import deque
from itertools import islice
from pathlib import Path
from typing import BinaryIO

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from analyst.core.contract import AnalysisId, UserId
from analyst.core.graph.sqlite import Database
from analyst.core.store.content import (
    build_analysis_dir,
    build_analysis_issue_log_path,
    build_upload_path,
    create_incoming_upload_file,
)
from analyst.web.contract import SERVICE_STATUS_OK, build_not_found_result

_UPLOAD_CHUNK_BYTES = 1 << 20


async def submit_analysis(data_root: Path, database: Database, owner_id: UserId, sample_file_name: str,
                          upload_file: UploadFile, custom_parameters: dict[str, object]) -> dict[str, object]:  # Result
    # 表单已由 Starlette 完整收进 SpooledTemporaryFile；同步读写与哈希整体放进线程池。
    return await run_in_threadpool(_create_analysis_from_upload, data_root, database, owner_id, sample_file_name,
                                   upload_file.file, custom_parameters)


async def submit_reanalysis(data_root: Path, database: Database, source_analysis_id: AnalysisId,
                            owner_id: UserId, custom_parameters: dict[str, object]) -> dict[str, object]:  # Result
    return await run_in_threadpool(_insert_reanalysis, data_root, database, source_analysis_id, owner_id,
                                   custom_parameters)


def page_analysis_issues(data_root: Path, analysis_id: AnalysisId, offset: int, limit: int) -> dict[str, object]:  # IssuePage
    issue_log_path = build_analysis_issue_log_path(build_analysis_dir(data_root, analysis_id))
    try:
        issue_log = issue_log_path.open("rb")
    except FileNotFoundError:
        return {"items": [], "total": 0}
    lines = deque(maxlen=offset + limit)
    total = 0
    with issue_log:
        for line in issue_log:
            if not line.endswith(b"\n"):
                break
            lines.append(line)
            total += 1
    items = [json.loads(line) for line in islice(reversed(lines), offset, offset + limit)]
    return {"items": items, "total": total}


def _create_analysis_from_upload(data_root: Path, database: Database, owner_id: UserId, sample_file_name: str,
                                 source_file: BinaryIO, custom_parameters: dict[str, object]) -> dict[str, object]:  # Result
    incoming_upload_path = create_incoming_upload_file(data_root)
    try:
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        size = 0
        with incoming_upload_path.open("wb") as incoming_file:
            while chunk := source_file.read(_UPLOAD_CHUNK_BYTES):
                sha256.update(chunk)
                md5.update(chunk)
                size += len(chunk)
                incoming_file.write(chunk)
            incoming_file.flush()
            os.fsync(incoming_file.fileno())
        created = database.analyses.create_analysis(data_root, incoming_upload_path, sample_file_name,
                                                    sha256.hexdigest(), md5.hexdigest(), size, owner_id,
                                                    custom_parameters)
    finally:
        # create_analysis 成功时已把临时文件移走。
        incoming_upload_path.unlink(missing_ok=True)
    return {"status": SERVICE_STATUS_OK, **created}


def _insert_reanalysis(data_root: Path, database: Database, source_analysis_id: AnalysisId, owner_id: UserId,
                       custom_parameters: dict[str, object]) -> dict[str, object]:  # Result
    rows = database.query_rows(
        "SELECT sample_file_name, root_sha256, root_md5, root_size FROM analyses WHERE analysis_id = ?",
        (source_analysis_id,))
    if not rows:
        return build_not_found_result([f"源分析 {source_analysis_id} 不存在。"])
    source = rows[0]
    inserted = database.analyses.insert_analysis(
        data_root, build_upload_path(build_analysis_dir(data_root, source_analysis_id)), source["sample_file_name"],
        source["root_sha256"], source["root_md5"], source["root_size"], owner_id, custom_parameters)
    if not inserted["status"]:
        return build_not_found_result([inserted["detail"]])
    return {"status": SERVICE_STATUS_OK, "analysis": inserted["analysis"], "created": True}
