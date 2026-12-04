import time
from pathlib import Path

from starlette.applications import Starlette
from starlette.convertors import PathConvertor, register_url_convertor
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from analyst.core.contract import build_utc_timestamp
from analyst.core.store.analysis_log import add_system_line, build_exception_detail
from analyst.web.api import analyses, auth, legacy, results, settings, system, tasks
from analyst.web.api._http import build_error_response

_FRONTEND_DIST_DIR = Path(__file__).resolve().parents[1] / "frontend" / "dist"
_FRONTEND_ASSETS_DIR = _FRONTEND_DIST_DIR / "assets"


class _PagePathConvertor(PathConvertor):
    # 页面回退只接非 /api/、非 /assets/ 路径：API 未命中与方法不允许仍由路由器判定。
    regex = "(?!api/|assets/).*"


register_url_convertor("page", _PagePathConvertor())


def build_asgi_app() -> Starlette:
    return Starlette(
        routes=[
            # results 在 analyses 之前：/api/analyses/export 不能被 /api/analyses/{analysis_id} 先匹配。
            *auth.ROUTES, *settings.ROUTES, *system.ROUTES, *results.ROUTES, *analyses.ROUTES, *tasks.ROUTES,
            *legacy.ROUTES,
            Route("/assets/{path:path}", send_asset, methods=["GET", "HEAD"]),
            Route("/{path:page}", send_index_page, methods=["GET", "HEAD"]),
        ],
        middleware=[Middleware(_build_http_boundary)],
        exception_handlers={HTTPException: send_http_exception},
    )


async def send_asset(request: Request) -> Response:
    asset_path = (_FRONTEND_ASSETS_DIR / request.path_params["path"]).resolve()
    if not asset_path.is_relative_to(_FRONTEND_ASSETS_DIR.resolve()) or not asset_path.is_file():
        return build_error_response(404, "http_exception", ["Not Found"])
    return FileResponse(asset_path)


async def send_index_page(request: Request) -> Response:
    index_path = _FRONTEND_DIST_DIR / "index.html"
    if not index_path.is_file():
        return build_error_response(404, "http_exception", ["Not Found"])
    return FileResponse(index_path)


async def send_http_exception(request: Request, exception: HTTPException) -> Response:
    response = build_error_response(exception.status_code, "http_exception", [str(exception.detail)])
    response.headers.update(exception.headers or {})
    return response


def _build_http_boundary(app: ASGIApp) -> ASGIApp:
    async def run_http_boundary(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await app(scope, receive, send)
            return
        data_root = scope["app"].state.data_root
        started_at_s = time.monotonic()
        response_start: dict[str, int] = {}

        async def send_observed(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_start["status"] = message["status"]
            await send(message)

        try:
            await app(scope, receive, send_observed)
        except Exception as exception:
            # 响应头已发出就不能改发 500：记录后让异常继续上行，中断本次流。
            add_system_line(data_root, {"occurred_at": build_utc_timestamp(),
                                        "kind": "http_stream_exception" if response_start else "http_exception",
                                        "method": scope["method"], "path": scope["path"],
                                        "detail": build_exception_detail(exception)})
            if response_start:
                raise
            await build_error_response(500, "http_exception", ["Internal server error"])(scope, receive, send_observed)
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "http_request",
                                    "method": scope["method"], "path": scope["path"],
                                    "status": response_start["status"],
                                    "duration_ms": round((time.monotonic() - started_at_s) * 1000)})

    return run_http_boundary
