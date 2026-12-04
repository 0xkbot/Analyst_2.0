from collections.abc import Callable

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from analyst.core.contract import ANALYSIS_ID_PREFIX, NODE_ID_PREFIX, normalize_id, read_id_number
from analyst.core.graph.sqlite import build_analysis
from analyst.web.api._http import (
    ACCESS_ANALYSIS_OWNER,
    ACCESS_SIGNED_IN,
    build_attachment_headers,
    build_service_error_response,
    build_service_response,
    check_query_names,
    check_stable_read,
    parse_page_window,
    parse_path_id,
    require_access_rule,
)
from analyst.web.contract import SERVICE_STATUS_OK, build_invalid_result
from analyst.web.services import results

_EXPORT_QUERY_NAMES = frozenset({"start_id", "stop_id"})


async def _read_stably(request: Request, read_function: Callable[..., dict], *arguments: object) -> dict:  # Result
    stable = await check_stable_read(request.app.state.analysis_loop, request.state.analysis)
    if stable["status"] != SERVICE_STATUS_OK:
        return stable
    return await run_in_threadpool(read_function, *arguments)


async def _respond_json(request: Request, read_function: Callable[..., dict], *arguments: object) -> Response:
    result = await _read_stably(request, read_function, *arguments)
    return await run_in_threadpool(build_service_response, result, 200)


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_analysis_result(request: Request) -> Response:
    messages = check_query_names(request, frozenset())
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    return await _respond_json(request, results.get_analysis_result, request.app.state.data_root,
                               request.state.analysis["analysis_id"])


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_node_result(request: Request) -> Response:
    node_id = parse_path_id(request, "node_id", NODE_ID_PREFIX)
    if node_id["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(node_id)
    window = parse_page_window(request, frozenset())
    if window["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(window)
    return await _respond_json(request, results.get_node_result, request.app.state.data_root,
                               request.state.analysis["analysis_id"], node_id["value"], window["offset"],
                               window["limit"])


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def download_analysis_export(request: Request) -> Response:
    messages = check_query_names(request, frozenset())
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    result = await _read_stably(request, results.build_analysis_export, request.app.state.data_root,
                                request.state.analysis)
    if result["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(result)
    return Response(result["content"], media_type="text/markdown; charset=utf-8",
                    headers=build_attachment_headers(result["file_name"]))


@require_access_rule(ACCESS_SIGNED_IN)
async def download_analyses_export(request: Request) -> Response:
    messages = check_query_names(request, _EXPORT_QUERY_NAMES)
    messages.extend(f"查询参数 {name} 必给。" for name in sorted(_EXPORT_QUERY_NAMES - set(request.query_params)))
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    # 参数只写编号，补上前缀后沿用 AnalysisId 的规范化。
    bounds = {name: normalize_id(f"{ANALYSIS_ID_PREFIX}:{request.query_params[name]}", ANALYSIS_ID_PREFIX)
              for name in ("start_id", "stop_id")}
    messages = [f"查询参数 {name} 必须是小写十六进制分析编号（不带 {ANALYSIS_ID_PREFIX}: 前缀），收到 {request.query_params[name]!r}。"
                for name, value in bounds.items() if value is None]
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    start_id, stop_id = bounds["start_id"], bounds["stop_id"]
    if read_id_number(start_id) > read_id_number(stop_id):
        return build_service_error_response(build_invalid_result(
            [f"起点 {read_id_number(start_id):x} 不能大于终点 {read_id_number(stop_id):x}。"]))
    state = request.app.state
    # 规范 ID 不补前导零：同前缀下先比长度再比文本，就是按编号数值比。
    rows = state.database.query_rows(
        "SELECT * FROM analyses WHERE owner_id = ?"
        " AND (length(analysis_id), analysis_id) BETWEEN (length(?), ?) AND (length(?), ?)"
        " ORDER BY length(analysis_id), analysis_id",
        (request.state.user["user_id"], start_id, start_id, stop_id, stop_id))
    analyses = [build_analysis(row) for row in rows]
    stable_analysis_ids = frozenset([analysis["analysis_id"] for analysis in analyses
                                     if (await check_stable_read(state.analysis_loop, analysis))["status"] == SERVICE_STATUS_OK])
    content = await run_in_threadpool(results.build_analyses_export, state.data_root, start_id, stop_id, analyses,
                                      stable_analysis_ids)
    return Response(content, media_type="application/zip", headers=build_attachment_headers(
        f"analyses-{read_id_number(start_id):x}-{read_id_number(stop_id):x}.zip"))


_ANALYSIS_PATH = "/api/analyses/{analysis_id}"
ROUTES = [
    Route("/api/analyses/export", download_analyses_export, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/result", get_analysis_result, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/result/nodes/{{node_id}}", get_node_result, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/result/export", download_analysis_export, methods=["GET"]),
]
