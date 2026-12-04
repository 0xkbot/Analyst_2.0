from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from analyst.web.api._http import (
    ACCESS_SIGNED_IN,
    build_service_error_response,
    read_json_body,
    require_access_rule,
)
from analyst.web.contract import SERVICE_STATUS_OK
from analyst.web.services.settings import build_settings_view, delete_setting_override, set_setting_override


@require_access_rule(ACCESS_SIGNED_IN)
async def get_settings(request: Request) -> Response:
    return JSONResponse(await run_in_threadpool(build_settings_view, request.app.state.database,
                                                request.state.user["username"]))


@require_access_rule(ACCESS_SIGNED_IN)
async def put_setting(request: Request) -> Response:
    # 设置值的类型与取值域由调用方保证，这里只解码信封。
    parsed = await read_json_body(request, {"type": "object", "required": ["value"], "additionalProperties": False,
                                            "properties": {"value": {}}})
    if parsed["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(parsed)
    return JSONResponse(await run_in_threadpool(set_setting_override, request.app.state.database,
                                                request.state.user["username"], request.path_params["key"],
                                                parsed["body"]["value"]))


@require_access_rule(ACCESS_SIGNED_IN)
async def delete_setting(request: Request) -> Response:
    return JSONResponse(await run_in_threadpool(delete_setting_override, request.app.state.database,
                                                request.state.user["username"], request.path_params["key"]))


ROUTES = [
    Route("/api/settings", get_settings, methods=["GET"]),
    Route("/api/settings/{key}", put_setting, methods=["PUT"]),
    Route("/api/settings/{key}", delete_setting, methods=["DELETE"]),
]
