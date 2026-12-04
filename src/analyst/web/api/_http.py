import functools
import json
import re
import unicodedata
from collections.abc import Awaitable, Callable
from urllib.parse import quote

from jsonschema import Draft202012Validator
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from analyst.core.contract import ANALYSIS_ID_PREFIX, normalize_id
from analyst.core.graph.contract import TERMINAL_ANALYSIS_STATUSES
from analyst.core.graph.sqlite import build_analysis
from analyst.web.contract import (
    SERVICE_STATUS_INVALID,
    SERVICE_STATUS_NOT_FOUND,
    SERVICE_STATUS_OK,
    build_invalid_result,
)
from analyst.web.loop import AnalysisExecutionLoop
from analyst.web.services.accounts import SESSION_COOKIE_NAME, get_session_user

API_PAGE_MAX_ITEMS = 100
_SAMPLE_FILE_NAME_MAX_BYTES = 255
JSON_BODY_MAX_BYTES = 65536
# 只有稳定读取门槛产生；service 不返回它。
_STABLE_READ_STATUS_CONFLICT = "conflict"

_HTTP_STATUS_OF_SERVICE_STATUS: dict[str, int] = {
    SERVICE_STATUS_NOT_FOUND: 404,
    SERVICE_STATUS_INVALID: 400,
    _STABLE_READ_STATUS_CONFLICT: 409,
}

ACCESS_SIGNED_IN = "signed_in"
ACCESS_ANALYSIS_OWNER = "analysis_owner"

_PAGE_QUERY_NAMES = frozenset({"offset", "limit"})
# str.isdigit / int() 还收全角数字、下划线与正负号：查询参数只认 ASCII 十进制。
_DECIMAL_PATTERN = re.compile(r"\A[0-9]+\Z")


def build_error_response(http_status: int, code: str, messages: list[str]) -> JSONResponse:
    return JSONResponse(status_code=http_status, content={"error": {"code": code, "messages": messages}})


def build_service_error_response(service_result: dict) -> JSONResponse:
    return build_error_response(_HTTP_STATUS_OF_SERVICE_STATUS[service_result["status"]], service_result["status"],
                                service_result["messages"])


def build_service_response(service_result: dict, http_status: int) -> JSONResponse:
    if service_result["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(service_result)
    return JSONResponse({key: value for key, value in service_result.items() if key != "status"}, status_code=http_status)


async def read_json_body(request: Request, body_schema: dict[str, object]) -> dict[str, object]:  # Result
    declared_length = request.headers.get("content-length")
    if declared_length is not None and (_DECIMAL_PATTERN.match(declared_length) is None
                                        or int(declared_length) > JSON_BODY_MAX_BYTES):
        return build_invalid_result([f"请求体必须是不超过 {JSON_BODY_MAX_BYTES} 字节的 JSON。"])
    chunks: list[bytes] = []
    received_bytes = 0
    async for chunk in request.stream():
        received_bytes += len(chunk)
        if received_bytes > JSON_BODY_MAX_BYTES:
            return build_invalid_result([f"请求体超过 {JSON_BODY_MAX_BYTES} 字节。"])
        chunks.append(chunk)
    try:
        body = json.loads(b"".join(chunks))
    except ValueError as error:
        # JSONDecodeError 与 UnicodeDecodeError 都是 ValueError：外部字节解不出来是已知输入拒绝。
        return build_invalid_result([f"请求体不是合法的 UTF-8 JSON：{error}"])
    messages = [f"请求体 {error.json_path} 不合形状：{error.message}"
                for error in Draft202012Validator(body_schema).iter_errors(body)]
    if messages:
        return build_invalid_result(messages)
    return {"status": SERVICE_STATUS_OK, "body": body}


def has_control_character(text: str) -> bool:
    return any(unicodedata.category(character).startswith("C") for character in text)


def check_sample_file_name(file_name: str | None) -> list[str]:
    if not file_name or file_name in (".", "..") or "/" in file_name or "\\" in file_name \
            or has_control_character(file_name):
        return [f"样本文件名必须是非空单个文件名，不能为 . / ..，不含 /、\\、NUL 或控制字符；收到 {file_name!r}。"]
    if len(file_name.encode("utf-8")) > _SAMPLE_FILE_NAME_MAX_BYTES:
        return [f"样本文件名按 UTF-8 编码不能超过 {_SAMPLE_FILE_NAME_MAX_BYTES} 字节。"]
    return []


def check_query_names(request: Request, names: frozenset[str]) -> list[str]:
    query_names = [name for name, _ in request.query_params.multi_items()]
    messages = [f"未知查询参数 {name}。" for name in sorted(set(query_names) - names)]
    messages.extend(f"查询参数 {name} 重复出现。" for name in sorted(set(query_names)) if query_names.count(name) > 1)
    return messages


def parse_decimal(text: str, name: str, minimum: int) -> dict[str, object]:  # Result：ok → {value: int}
    if _DECIMAL_PATTERN.match(text) is None or int(text) < minimum:
        return build_invalid_result([f"参数 {name} 必须是不小于 {minimum} 的十进制整数，收到 {text!r}。"])
    return {"status": SERVICE_STATUS_OK, "value": int(text)}


def parse_path_id(request: Request, name: str, prefix: str) -> dict[str, object]:  # Result：ok → {value: 规范 ID}
    raw_value = request.path_params[name]
    normalized = normalize_id(raw_value, prefix)
    if normalized is None:
        return build_invalid_result([f"路径参数 {name} 必须是 {prefix}:<小写十六进制>，收到 {raw_value!r}。"])
    return {"status": SERVICE_STATUS_OK, "value": normalized}


def parse_page_window(request: Request, extra_names: frozenset[str]) -> dict[str, object]:  # Result：ok → {offset, limit}
    messages = check_query_names(request, extra_names | _PAGE_QUERY_NAMES)
    if messages:
        return build_invalid_result(messages)
    if "offset" not in request.query_params:
        return build_invalid_result(["查询参数 offset 必给。"])
    offset = parse_decimal(request.query_params["offset"], "offset", 0)
    if offset["status"] != SERVICE_STATUS_OK:
        return offset
    limit = parse_page_limit(request)
    if limit["status"] != SERVICE_STATUS_OK:
        return limit
    return {"status": SERVICE_STATUS_OK, "offset": offset["value"], "limit": limit["value"]}


def parse_page_limit(request: Request) -> dict[str, object]:  # Result：ok → {value: int}
    if "limit" not in request.query_params:
        return build_invalid_result(["查询参数 limit 必给。"])
    limit = parse_decimal(request.query_params["limit"], "limit", 1)
    if limit["status"] != SERVICE_STATUS_OK:
        return limit
    if limit["value"] > API_PAGE_MAX_ITEMS:
        return build_invalid_result([f"查询参数 limit 不能超过 {API_PAGE_MAX_ITEMS}。"])
    return limit


async def check_stable_read(analysis_loop: AnalysisExecutionLoop, analysis: dict) -> dict[str, object]:  # Result：ok → {}；conflict → {messages}
    if analysis["status"] not in TERMINAL_ANALYSIS_STATUSES:
        return {"status": _STABLE_READ_STATUS_CONFLICT, "messages": [f"分析 {analysis['analysis_id']} 仍在 {analysis['status']}，稳定数据尚不可读。"]}
    if await analysis_loop.has_active_work(analysis["analysis_id"]):
        return {"status": _STABLE_READ_STATUS_CONFLICT, "messages": [f"分析 {analysis['analysis_id']} 正在收尾，稳定数据尚不可读。"]}
    return {"status": SERVICE_STATUS_OK}


def build_attachment_headers(file_name: str) -> dict[str, str]:
    ascii_fallback = "".join(character if character.isascii() and character.isprintable() and character not in '"\\'
                             else "_" for character in file_name)
    return {"Content-Disposition": f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{quote(file_name, safe='')}",
            "X-Content-Type-Options": "nosniff"}


def set_session_cookie(response: Response, cookie_value: str) -> None:
    response.set_cookie(SESSION_COOKIE_NAME, cookie_value, httponly=True, samesite="lax", path="/")


def delete_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", samesite="lax", httponly=True)


def require_access_rule(rule: str) -> Callable[[Callable[[Request], Awaitable[Response]]],
                                               Callable[[Request], Awaitable[Response]]]:
    def decorate(handler: Callable[[Request], Awaitable[Response]]) -> Callable[[Request], Awaitable[Response]]:
        @functools.wraps(handler)
        async def run_with_access_rule(request: Request) -> Response:
            state = request.app.state
            cookie_value = request.cookies.get(SESSION_COOKIE_NAME)
            if cookie_value is None:
                return build_error_response(403, "forbidden", ["未登录或会话已失效。"])
            session = get_session_user(state.database, cookie_value, state.signing_key)
            if session["status"] != SERVICE_STATUS_OK:
                return build_error_response(403, "forbidden", ["未登录或会话已失效。"])
            request.state.user = session["user"]
            if rule == ACCESS_ANALYSIS_OWNER:
                parsed = parse_path_id(request, "analysis_id", ANALYSIS_ID_PREFIX)
                if parsed["status"] != SERVICE_STATUS_OK:
                    return build_service_error_response(parsed)
                rows = state.database.query_rows("SELECT * FROM analyses WHERE analysis_id = ?", (parsed["value"],))
                if not rows or rows[0]["owner_id"] != session["user"]["user_id"]:
                    return build_error_response(404, SERVICE_STATUS_NOT_FOUND, [f"分析 {parsed['value']} 不存在。"])
                request.state.analysis = build_analysis(rows[0])
            return await handler(request)

        return run_with_access_rule

    return decorate
