from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from analyst.web.api._http import (
    ACCESS_SIGNED_IN,
    build_service_error_response,
    delete_session_cookie,
    read_json_body,
    require_access_rule,
    set_session_cookie,
)
from analyst.web.contract import SERVICE_STATUS_OK, build_invalid_result
from analyst.web.services.accounts import (
    SESSION_COOKIE_NAME,
    change_user_password,
    get_session_user,
    login_user,
)


async def login(request: Request) -> Response:
    parsed = await _read_string_body(request, ("username", "password"))
    if parsed["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(parsed)
    state = request.app.state
    result = await run_in_threadpool(login_user, state.database, parsed["body"]["username"],
                                     parsed["body"]["password"], state.signing_key)
    if result["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(result)
    response = JSONResponse({"user": result["user"]})
    set_session_cookie(response, result["session_cookie"])
    return response


async def logout(request: Request) -> Response:
    session = await _read_session_user(request)
    if session["status"] == SERVICE_STATUS_OK:
        await run_in_threadpool(request.app.state.database.users.increment_session_generation, session["user"]["user_id"])
    response = JSONResponse({})
    delete_session_cookie(response)
    return response


async def get_me(request: Request) -> Response:
    session = await _read_session_user(request)
    return JSONResponse({"user": session["user"]} if session["status"] == SERVICE_STATUS_OK else {})


@require_access_rule(ACCESS_SIGNED_IN)
async def change_password(request: Request) -> Response:
    parsed = await _read_string_body(request, ("current_password", "new_password"))
    if parsed["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(parsed)
    state = request.app.state
    result = await run_in_threadpool(change_user_password, state.database, request.state.user["user_id"],
                                     parsed["body"]["current_password"], parsed["body"]["new_password"],
                                     state.signing_key)
    if result["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(result)
    response = JSONResponse({})
    set_session_cookie(response, result["session_cookie"])
    return response


async def _read_string_body(request: Request, names: tuple[str, ...]) -> dict[str, object]:  # Result：ok → {body}
    return await read_json_body(request, {"type": "object", "required": list(names), "additionalProperties": False,
                                          "properties": {name: {"type": "string"} for name in names}})


async def _read_session_user(request: Request) -> dict[str, object]:  # Result：ok → {user}
    cookie_value = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_value is None:
        return build_invalid_result(["未登录。"])
    state = request.app.state
    return await run_in_threadpool(get_session_user, state.database, cookie_value, state.signing_key)


ROUTES = [
    Route("/api/auth/login", login, methods=["POST"]),
    Route("/api/auth/logout", logout, methods=["POST"]),
    Route("/api/auth/me", get_me, methods=["GET"]),
    Route("/api/auth/change-password", change_password, methods=["POST"]),
]
