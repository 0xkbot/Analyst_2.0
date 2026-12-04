"""Analyst 1.0 平台客户端的兼容路由。例外保留，读者只有外部平台客户端 platform_clients_v2.AnalystClient。

1.0 的“先传样本再建分析”在 2.0 没有样本实体：上传即创建 queued 分析，sample_id 就是 analysis_id；
第二步只按该 id 查行。/result 不伪造 1.0 的平铺汇总，客户端拿到的是 2.0 的结果形状。
"""
import tempfile

from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from analyst.core.contract import ANALYSIS_ID_PREFIX, normalize_id
from analyst.core.graph.sqlite import build_analysis
from analyst.web.api._http import (
    ACCESS_ANALYSIS_OWNER,
    ACCESS_SIGNED_IN,
    build_service_error_response,
    check_query_names,
    check_sample_file_name,
    read_json_body,
    require_access_rule,
)
from analyst.web.contract import SERVICE_STATUS_OK, build_invalid_result, build_not_found_result
from analyst.web.services import analysis

_FILENAME_QUERY = "filename"
_SAMPLE_ID_FIELD = "sample_id"
_SPOOL_MAX_BYTES = 1 << 20


@require_access_rule(ACCESS_SIGNED_IN)
async def create_sample(request: Request) -> Response:
    messages = check_query_names(request, frozenset({_FILENAME_QUERY}))
    file_name = request.query_params.get(_FILENAME_QUERY)
    messages.extend(check_sample_file_name(file_name))
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    state = request.app.state
    with tempfile.SpooledTemporaryFile(max_size=_SPOOL_MAX_BYTES) as spooled_file:
        async for chunk in request.stream():
            spooled_file.write(chunk)
        spooled_file.seek(0)
        result = await analysis.submit_analysis(state.data_root, state.database, request.state.user["user_id"],
                                                file_name, UploadFile(spooled_file, filename=file_name), {})
    if result["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(result)
    return JSONResponse({_SAMPLE_ID_FIELD: result["analysis"]["analysis_id"], "analysis": result["analysis"]},
                        status_code=201 if result["created"] else 200)


async def create_analysis_from_sample(request: Request) -> Response:
    # 由 analyses.submit_analysis 按 application/json 转入，会话已校验、request.state.user 已就位。
    parsed = await read_json_body(request, {"type": "object", "required": [_SAMPLE_ID_FIELD], "additionalProperties": False,
                                            "properties": {_SAMPLE_ID_FIELD: {"type": "string"}}})
    if parsed["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(parsed)
    analysis_id = normalize_id(parsed["body"][_SAMPLE_ID_FIELD], ANALYSIS_ID_PREFIX)
    if analysis_id is None:
        return build_service_error_response(build_invalid_result([f"{_SAMPLE_ID_FIELD} 不是本服务签发的样本标识。"]))
    rows = request.app.state.database.query_rows("SELECT * FROM analyses WHERE analysis_id = ?", (analysis_id,))
    if not rows or rows[0]["owner_id"] != request.state.user["user_id"]:
        return build_service_error_response(build_not_found_result([f"样本 {analysis_id} 不存在。"]))
    analysis_row = build_analysis(rows[0])
    return JSONResponse({"analysis_id": analysis_row["analysis_id"], "analysis": analysis_row})


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_workspace(request: Request) -> Response:
    messages = check_query_names(request, frozenset())
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    return JSONResponse({"analysis": request.state.analysis})


ROUTES = [
    Route("/api/samples", create_sample, methods=["POST"]),
    Route("/api/analyses/{analysis_id}/workspace", get_workspace, methods=["GET"]),
]
