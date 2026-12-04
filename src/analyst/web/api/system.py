from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from analyst.web.api._http import ACCESS_SIGNED_IN, require_access_rule
from analyst.web.services.system import build_system_metrics


@require_access_rule(ACCESS_SIGNED_IN)
async def get_system_metrics(request: Request) -> JSONResponse:
    state = request.app.state
    return JSONResponse(await run_in_threadpool(build_system_metrics, state.database, state.host_metrics_sampler))


ROUTES = [Route("/api/system/metrics", get_system_metrics, methods=["GET"])]
