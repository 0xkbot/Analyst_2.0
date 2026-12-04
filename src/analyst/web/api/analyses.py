import codecs
import json
import os
import re
import stat
from pathlib import Path

from jsonschema import Draft202012Validator
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from analyst.core.contract import build_utc_timestamp
from analyst.core.graph.contract import ANALYSIS_STATUSES, VERDICT_UNJUDGED, VERDICTS
from analyst.core.graph.sqlite import build_analysis
from analyst.core.store.content import build_analysis_dir
from analyst.web.api import legacy
from analyst.web.api._http import (
    ACCESS_ANALYSIS_OWNER,
    ACCESS_SIGNED_IN,
    JSON_BODY_MAX_BYTES,
    build_attachment_headers,
    build_service_error_response,
    build_service_response,
    check_query_names,
    check_sample_file_name,
    check_stable_read,
    has_control_character,
    parse_page_window,
    read_json_body,
    require_access_rule,
)
from analyst.web.contract import SERVICE_STATUS_OK, build_invalid_result, build_not_found_result
from analyst.web.services import analysis

_FILE_FIELD = "file"
_CUSTOM_PARAMETERS_FIELD = "custom_parameters"
_SAMPLE_QUERY_NAMES = frozenset({"q", "verdict", "status", "sort"})
_PATH_QUERY_NAMES = frozenset({"path"})
_SAMPLE_VERDICTS = VERDICTS | {VERDICT_UNJUDGED}
_SHA256_PATTERN = re.compile(r"\A[0-9a-f]{64}\Z")
_DOWNLOAD_CHUNK_BYTES = 1 << 20
_FILE_PREVIEW_BYTES = 1 << 16
# 外部 sort 值只用来选这里的固定表达式；并列再按 root_sha256。
_SAMPLE_ORDER_BY_SORT = {
    "newest": "first_submitted_at DESC",
    "oldest": "first_submitted_at",
    "largest": "first_root_size DESC",
    "smallest": "first_root_size",
    "name": "first_sample_file_name COLLATE NOCASE",
}
# 号是无前导零小写十六进制：先比长度再比文本即数值序。
_SAMPLE_CATALOG_SQL = """
WITH ranked AS (
  SELECT *,
    ROW_NUMBER() OVER (PARTITION BY root_sha256 ORDER BY created_at, length(analysis_id), analysis_id) AS first_rank,
    ROW_NUMBER() OVER (PARTITION BY root_sha256
                       ORDER BY created_at DESC, length(analysis_id) DESC, analysis_id DESC) AS latest_rank,
    COUNT(*) OVER (PARTITION BY root_sha256) AS analysis_count
  FROM analyses WHERE owner_id = ?
)
SELECT latest.*, first.sample_file_name AS first_sample_file_name, first.created_at AS first_submitted_at,
  first.root_md5 AS first_root_md5, first.root_size AS first_root_size
FROM ranked AS first JOIN ranked AS latest ON latest.root_sha256 = first.root_sha256 AND latest.latest_rank = 1
WHERE first.first_rank = 1"""


@require_access_rule(ACCESS_SIGNED_IN)
async def submit_analysis(request: Request) -> Response:
    # Starlette 只按路径与方法分路由：1.0 客户端的 JSON 体与 multipart 共用本入口，按媒体类型分派。
    if request.headers.get("content-type", "").partition(";")[0].strip() == "application/json":
        return await legacy.create_analysis_from_sample(request)
    state = request.app.state
    async with request.form(max_part_size=JSON_BODY_MAX_BYTES) as form:
        field_names = [name for name, _ in form.multi_items()]
        messages = [f"表单字段 {name} 重复出现。" for name in sorted(set(field_names)) if field_names.count(name) > 1]
        if set(field_names) not in ({_FILE_FIELD}, {_FILE_FIELD, _CUSTOM_PARAMETERS_FIELD}):
            messages.append(f"表单字段必须恰为 {_FILE_FIELD}，可另带 {_CUSTOM_PARAMETERS_FIELD}；收到 {sorted(set(field_names))}。")
        if messages:
            return build_service_error_response(build_invalid_result(messages))
        upload_file = form[_FILE_FIELD]
        if not isinstance(upload_file, UploadFile):
            return build_service_error_response(build_invalid_result([f"表单字段 {_FILE_FIELD} 必须是文件。"]))
        messages = check_sample_file_name(upload_file.filename)
        custom_parameters = {}
        if _CUSTOM_PARAMETERS_FIELD in form:
            custom_parameters_text = form[_CUSTOM_PARAMETERS_FIELD]
            if not isinstance(custom_parameters_text, str):
                messages.append(f"表单字段 {_CUSTOM_PARAMETERS_FIELD} 必须是文本。")
            else:
                try:
                    parsed_parameters = json.loads(custom_parameters_text)
                except ValueError as error:
                    messages.append(f"表单字段 {_CUSTOM_PARAMETERS_FIELD} 不是合法 JSON：{error}")
                else:
                    # 覆盖值的类型与取值域由调用方按设置契约保证，这里只校验信封。
                    if not Draft202012Validator({"type": "object"}).is_valid(parsed_parameters):
                        messages.append(f"表单字段 {_CUSTOM_PARAMETERS_FIELD} 必须是 JSON 对象。")
                    else:
                        custom_parameters = parsed_parameters
        if messages:
            return build_service_error_response(build_invalid_result(messages))
        result = await analysis.submit_analysis(state.data_root, state.database, request.state.user["user_id"],
                                                upload_file.filename, upload_file, custom_parameters)
    return build_service_response(result, 201 if result["created"] else 200)


@require_access_rule(ACCESS_SIGNED_IN)
async def page_sample_catalog(request: Request) -> Response:
    window = parse_page_window(request, _SAMPLE_QUERY_NAMES)
    if window["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(window)
    query_params = request.query_params
    messages = []
    if query_params.get("sort") not in _SAMPLE_ORDER_BY_SORT:
        messages.append(f"查询参数 sort 必给，取值属于 {sorted(_SAMPLE_ORDER_BY_SORT)}。")
    if "verdict" in query_params and query_params["verdict"] not in _SAMPLE_VERDICTS:
        messages.append(f"查询参数 verdict 取值属于 {sorted(_SAMPLE_VERDICTS)}。")
    if "status" in query_params and query_params["status"] not in ANALYSIS_STATUSES:
        messages.append(f"查询参数 status 取值属于 {sorted(ANALYSIS_STATUSES)}。")
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    sql = _SAMPLE_CATALOG_SQL
    parameters = [request.state.user["user_id"]]
    if "q" in query_params:
        pattern = "%" + re.sub(r"([%_\\])", r"\\\1", query_params["q"]) + "%"
        sql += " AND (first.sample_file_name LIKE ? ESCAPE '\\' OR first.root_md5 LIKE ? ESCAPE '\\')"
        parameters.extend((pattern, pattern))
    if "verdict" in query_params:
        sql += " AND COALESCE(latest.verdict_label, ?) = ?"
        parameters.extend((VERDICT_UNJUDGED, query_params["verdict"]))
    if "status" in query_params:
        sql += " AND latest.status = ?"
        parameters.append(query_params["status"])
    sql += f" ORDER BY {_SAMPLE_ORDER_BY_SORT[query_params['sort']]}, root_sha256"
    page = await run_in_threadpool(request.app.state.database.query_page, sql, tuple(parameters),
                                   window["offset"], window["limit"])
    return JSONResponse({"items": [{
        "root_sha256": row["root_sha256"], "root_md5": row["first_root_md5"], "root_size": row["first_root_size"],
        "sample_file_name": row["first_sample_file_name"], "first_submitted_at": row["first_submitted_at"],
        "latest_analysis": build_analysis(row), "analysis_count": row["analysis_count"],
    } for row in page["items"]], "total": page["total"]})


@require_access_rule(ACCESS_SIGNED_IN)
async def list_analysis_ids(request: Request) -> Response:
    messages = check_query_names(request, frozenset())
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    # 规范 ID 不补前导零：先比长度再比文本就是编号数值序。
    rows = await run_in_threadpool(
        request.app.state.database.query_rows,
        "SELECT analysis_id, sample_file_name FROM analyses WHERE owner_id = ?"
        " ORDER BY length(analysis_id), analysis_id", (request.state.user["user_id"],))
    return JSONResponse({"items": rows})


@require_access_rule(ACCESS_SIGNED_IN)
async def page_analyses_of_sample(request: Request) -> Response:
    root_sha256 = request.path_params["root_sha256"]
    if _SHA256_PATTERN.match(root_sha256) is None:
        return build_service_error_response(
            build_invalid_result([f"路径参数 root_sha256 必须是 64 位小写十六进制，收到 {root_sha256!r}。"]))
    window = parse_page_window(request, frozenset())
    if window["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(window)
    page = await run_in_threadpool(request.app.state.database.query_page,
                                   "SELECT * FROM analyses WHERE owner_id = ? AND root_sha256 = ?"
                                   " ORDER BY created_at, length(analysis_id), analysis_id",
                                   (request.state.user["user_id"], root_sha256), window["offset"], window["limit"])
    return JSONResponse({"items": [build_analysis(row) for row in page["items"]], "total": page["total"]})


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_analysis(request: Request) -> Response:
    return JSONResponse({"analysis": request.state.analysis})


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def post_message(request: Request) -> Response:
    body = await read_json_body(request, {"type": "object", "additionalProperties": False,
                                         "properties": {"content": {"type": "string"}}, "required": ["content"]})
    if body["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(body)
    result = await request.app.state.analysis_loop.post_message(request.state.analysis["analysis_id"], body["body"])
    return build_service_response(result, 202)


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def cancel_analysis(request: Request) -> Response:
    canceled = await run_in_threadpool(request.app.state.database.analyses.mark_cancelled,
                                       request.state.analysis["analysis_id"], build_utc_timestamp())
    if not canceled["status"]:
        return build_service_error_response(build_not_found_result([canceled["detail"]]))
    return JSONResponse({"analysis": canceled["analysis"]})


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def delete_analysis(request: Request) -> Response:
    result = await request.app.state.analysis_loop.delete_analysis(request.state.analysis["analysis_id"])
    return build_service_response(result, 200)


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def submit_reanalysis(request: Request) -> Response:
    # 覆盖值的类型与取值域由调用方按设置契约保证，这里只校验信封。
    body = await read_json_body(request, {"type": "object", "additionalProperties": False,
                                          "properties": {_CUSTOM_PARAMETERS_FIELD: {"type": "object"}}})
    if body["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(body)
    custom_parameters = body["body"].get(_CUSTOM_PARAMETERS_FIELD, {})
    state = request.app.state
    result = await analysis.submit_reanalysis(state.data_root, state.database, request.state.analysis["analysis_id"],
                                              request.state.user["user_id"], custom_parameters)
    return build_service_response(result, 201)


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def page_analysis_issues(request: Request) -> Response:
    window = parse_page_window(request, frozenset())
    if window["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(window)
    return JSONResponse(await run_in_threadpool(analysis.page_analysis_issues, request.app.state.data_root,
                                                request.state.analysis["analysis_id"], window["offset"],
                                                window["limit"]))


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def page_analysis_files(request: Request) -> Response:
    window = parse_page_window(request, _PATH_QUERY_NAMES | {"q"})
    if window["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(window)
    segments = _parse_file_path(request, True)
    if segments["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(segments)
    stable = await check_stable_read(request.app.state.analysis_loop, request.state.analysis)
    if stable["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(stable)
    return build_service_response(await run_in_threadpool(
        _list_analysis_files, request.app.state.data_root, request.state.analysis["analysis_id"],
        segments["value"], window["offset"], window["limit"], request.query_params.get("q", "")), 200)


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def preview_analysis_file(request: Request) -> Response:
    messages = check_query_names(request, _PATH_QUERY_NAMES)
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    segments = _parse_file_path(request, False)
    if segments["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(segments)
    stable = await check_stable_read(request.app.state.analysis_loop, request.state.analysis)
    if stable["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(stable)
    return build_service_response(await run_in_threadpool(
        _preview_analysis_file, request.app.state.data_root, request.state.analysis["analysis_id"],
        segments["value"]), 200)


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def download_analysis_file(request: Request) -> Response:
    messages = check_query_names(request, _PATH_QUERY_NAMES)
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    segments = _parse_file_path(request, False)
    if segments["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(segments)
    stable = await check_stable_read(request.app.state.analysis_loop, request.state.analysis)
    if stable["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(stable)
    opened = await run_in_threadpool(_open_analysis_file, request.app.state.data_root,
                                     request.state.analysis["analysis_id"], segments["value"])
    if opened["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(opened)
    return StreamingResponse(_iterate_file_chunks(opened["file"]), media_type="application/octet-stream",
                             headers={**build_attachment_headers(segments["value"][-1]),
                                      "Content-Length": str(opened["size"])})


def _parse_file_path(request: Request, allow_empty: bool) -> dict[str, object]:  # Result：ok → {value: 路径分段}
    if "path" not in request.query_params:
        return build_invalid_result(["查询参数 path 必给。"])
    path_text = request.query_params["path"]
    if path_text == "" and allow_empty:
        return {"status": SERVICE_STATUS_OK, "value": ()}
    segments = tuple(path_text.split("/"))
    if "\\" in path_text or has_control_character(path_text) or any(segment in ("", ".", "..") for segment in segments):
        return build_invalid_result([f"查询参数 path 必须是相对分析目录、以 / 分隔的真实路径，"
                                     f"分段不能为空、. 或 ..，不含反斜杠或控制字符；收到 {path_text!r}。"])
    return {"status": SERVICE_STATUS_OK, "value": segments}


def _lstat_path_chain(analysis_dir: Path, segments: tuple[str, ...]) -> os.stat_result | None:
    # 祖先逐段 lstat，任一不是真实目录（含符号链接）返回 None；否则交回目标自身的 lstat。
    for depth in range(len(segments)):
        if not stat.S_ISDIR(os.lstat(analysis_dir.joinpath(*segments[:depth])).st_mode):
            return None
    return os.lstat(analysis_dir.joinpath(*segments))


def _list_analysis_files(data_root: Path, analysis_id: str, segments: tuple[str, ...],
                         offset: int, limit: int, query: str) -> dict[str, object]:  # Result：ok → AnalysisFilePage
    analysis_dir = build_analysis_dir(data_root, analysis_id)
    missing = build_not_found_result([f"目录 {'/'.join(segments)!r} 不存在或不是目录。"])
    try:
        target_stat = _lstat_path_chain(analysis_dir, segments)
        if target_stat is None or not stat.S_ISDIR(target_stat.st_mode):
            return missing
        items = []
        directory_path = analysis_dir.joinpath(*segments)
        if query:
            for directory, _, file_names in os.walk(directory_path, followlinks=False):
                for file_name in file_names:
                    file_path = Path(directory, file_name)
                    relative_path = file_path.relative_to(analysis_dir).as_posix()
                    if query.casefold() not in relative_path.casefold():
                        continue
                    file_stat = os.lstat(file_path)
                    if stat.S_ISREG(file_stat.st_mode):
                        items.append({"path": relative_path, "kind": "file", "size": file_stat.st_size})
        else:
            with os.scandir(directory_path) as entries:
                for entry in entries:
                    entry_stat = entry.stat(follow_symlinks=False)
                    relative_path = Path(entry.path).relative_to(analysis_dir).as_posix()
                    if stat.S_ISDIR(entry_stat.st_mode):
                        items.append({"path": relative_path, "kind": "directory"})
                    elif stat.S_ISREG(entry_stat.st_mode):
                        items.append({"path": relative_path, "kind": "file", "size": entry_stat.st_size})
    except (FileNotFoundError, NotADirectoryError):
        return missing
    items.sort(key=lambda item: (item["kind"] != "directory", item["path"]))
    return {"status": SERVICE_STATUS_OK, "items": items[offset:offset + limit], "total": len(items)}


def _preview_analysis_file(data_root: Path, analysis_id: str, segments: tuple[str, ...]) -> dict[str, object]:
    opened = _open_analysis_file(data_root, analysis_id, segments)
    if opened["status"] != SERVICE_STATUS_OK:
        return opened
    with opened["file"] as source:
        prefix = source.read(_FILE_PREVIEW_BYTES)
    result = {"status": SERVICE_STATUS_OK, "path": "/".join(segments), "size": opened["size"],
              "preview_bytes": len(prefix), "kind": "binary"}
    encoding = ("utf-32" if prefix.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)) else
                "utf-16" if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig")
    try:
        text = codecs.getincrementaldecoder(encoding)().decode(prefix, final=len(prefix) == opened["size"])
    except UnicodeDecodeError:
        return result
    if "\x00" in text:
        return result
    return {**result, "kind": "text", "text": text, "encoding": encoding}


def _open_analysis_file(data_root: Path, analysis_id: str, segments: tuple[str, ...]) -> dict[str, object]:  # Result：ok → {file, size}
    analysis_dir = build_analysis_dir(data_root, analysis_id)
    missing = build_not_found_result([f"文件 {'/'.join(segments)!r} 不存在或不是普通文件。"])
    try:
        target_stat = _lstat_path_chain(analysis_dir, segments)
        if target_stat is None or not stat.S_ISREG(target_stat.st_mode):
            return missing
        # 无写者的稳定读下 lstat 已排除符号链接与非普通文件。
        file_descriptor = os.open(analysis_dir.joinpath(*segments), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return missing
    return {"status": SERVICE_STATUS_OK, "file": os.fdopen(file_descriptor, "rb"), "size": os.fstat(file_descriptor).st_size}


def _iterate_file_chunks(opened_file):
    # 文件对象而非裸 fd：响应未开始迭代就被丢弃时，生成器回收会连带关闭文件。
    with opened_file:
        while chunk := opened_file.read(_DOWNLOAD_CHUNK_BYTES):
            yield chunk


ROUTES = [
    Route("/api/analyses", submit_analysis, methods=["POST"]),
    Route("/api/analyses", list_analysis_ids, methods=["GET"]),
    Route("/api/samples", page_sample_catalog, methods=["GET"]),
    Route("/api/analyses/{analysis_id}", get_analysis, methods=["GET"]),
    Route("/api/analyses/{analysis_id}/messages", post_message, methods=["POST"]),
    Route("/api/analyses/{analysis_id}/cancel", cancel_analysis, methods=["POST"]),
    Route("/api/analyses/{analysis_id}", delete_analysis, methods=["DELETE"]),
    Route("/api/analyses/{analysis_id}/reanalyses", submit_reanalysis, methods=["POST"]),
    Route("/api/samples/{root_sha256}/analyses", page_analyses_of_sample, methods=["GET"]),
    Route("/api/analyses/{analysis_id}/issues", page_analysis_issues, methods=["GET"]),
    Route("/api/analyses/{analysis_id}/files", page_analysis_files, methods=["GET"]),
    Route("/api/analyses/{analysis_id}/files/preview", preview_analysis_file, methods=["GET"]),
    Route("/api/analyses/{analysis_id}/files/download", download_analysis_file, methods=["GET"]),
]
