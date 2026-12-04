from collections.abc import Callable

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from analyst.core.contract import CALL_ID_PREFIX, TASK_ID_PREFIX
from analyst.web.api._http import (
    ACCESS_ANALYSIS_OWNER,
    API_PAGE_MAX_ITEMS,
    build_service_error_response,
    build_service_response,
    check_query_names,
    parse_decimal,
    parse_page_limit,
    parse_path_id,
    require_access_rule,
)
from analyst.web.contract import SERVICE_STATUS_OK, build_invalid_result
from analyst.web.services.conversation import (
    load_llm_conversation_chunk,
    load_llm_conversation_chunk_before,
    load_tool_conversation_chunk,
    load_tool_conversation_chunk_before,
)
from analyst.web.services.trace import (
    build_task_session_head,
    find_interaction_start,
    get_tool_result,
    list_ai_log_records_of_call,
    list_logged_task_ids,
    load_llm_record_chunk,
    load_llm_record_chunk_before,
    load_tool_record_chunk,
    load_tool_record_chunk_before,
)

_ANALYSIS_PATH = "/api/analyses/{analysis_id}"


async def _respond(service: Callable[..., dict[str, object]], arguments: tuple) -> Response:
    # 大 JSON 的编码也留在线程池里。
    return await run_in_threadpool(lambda: build_service_response(service(*arguments), 200))


def _parse_chunk_query(request: Request) -> dict[str, object]:  # Result：ok → {direction, position, limit}
    messages = check_query_names(request, frozenset({"cursor", "before", "limit", "view"}))
    if messages:
        return build_invalid_result(messages)
    directions = [name for name in ("cursor", "before") if name in request.query_params]
    if len(directions) != 1:
        return build_invalid_result(["查询参数 cursor 与 before 必须恰给其一。"])
    position = parse_decimal(request.query_params[directions[0]], directions[0], 0)
    if position["status"] != SERVICE_STATUS_OK:
        return position
    limit = parse_page_limit(request)
    if limit["status"] != SERVICE_STATUS_OK:
        return limit
    return {"status": SERVICE_STATUS_OK, "direction": directions[0], "position": position["value"], "limit": limit["value"],
            "conversation": request.query_params.get("view") == "conversation"}


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def list_process_tasks(request: Request) -> Response:
    messages = check_query_names(request, frozenset())
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    task_ids = await run_in_threadpool(list_logged_task_ids, request.app.state.data_root,
                                       request.state.analysis["analysis_id"])
    return JSONResponse({"task_ids": task_ids})


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def load_llm_records(request: Request) -> Response:
    task_id = parse_path_id(request, "task_id", TASK_ID_PREFIX)
    if task_id["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(task_id)
    query = _parse_chunk_query(request)
    if query["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(query)
    readers = ({"cursor": load_llm_conversation_chunk, "before": load_llm_conversation_chunk_before}
               if query["conversation"] else {"cursor": load_llm_record_chunk, "before": load_llm_record_chunk_before})
    service = readers[query["direction"]]
    return await _respond(service, (request.app.state.data_root, request.state.analysis["analysis_id"],
                                    task_id["value"], query["position"], query["limit"]))


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def load_tool_records(request: Request) -> Response:
    query = _parse_chunk_query(request)
    if query["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(query)
    readers = ({"cursor": load_tool_conversation_chunk, "before": load_tool_conversation_chunk_before}
               if query["conversation"] else {"cursor": load_tool_record_chunk, "before": load_tool_record_chunk_before})
    service = readers[query["direction"]]
    return await _respond(service, (request.app.state.data_root, request.state.analysis["analysis_id"],
                                    query["position"], query["limit"]))


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_interaction_start(request: Request) -> Response:
    messages = check_query_names(request, frozenset({"cursor", "after_llm_call_number"}))
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    cursor = parse_decimal(request.query_params.get("cursor", "0"), "cursor", 0)
    if cursor["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(cursor)
    after_call = parse_decimal(request.query_params.get("after_llm_call_number", "0"), "after_llm_call_number", 0)
    if after_call["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(after_call)
    return await _respond(find_interaction_start, (request.app.state.data_root, request.state.analysis["analysis_id"],
                                                  cursor["value"], after_call["value"]))


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_task_session(request: Request) -> Response:
    task_id = parse_path_id(request, "task_id", TASK_ID_PREFIX)
    if task_id["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(task_id)
    messages = check_query_names(request, frozenset())
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    return await _respond(build_task_session_head, (request.app.state.data_root, request.state.analysis["analysis_id"],
                                                    task_id["value"]))


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def list_ai_log_records(request: Request) -> Response:
    task_id = parse_path_id(request, "task_id", TASK_ID_PREFIX)
    if task_id["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(task_id)
    llm_call_number = parse_decimal(request.path_params["llm_call_number"], "llm_call_number", 1)
    if llm_call_number["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(llm_call_number)
    messages = check_query_names(request, frozenset({"offsets"}))
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    if "offsets" not in request.query_params:
        return build_service_error_response(build_invalid_result(["查询参数 offsets 必给。"]))
    offsets = []
    for text in request.query_params["offsets"].split(","):
        offset = parse_decimal(text, "offsets", 0)
        if offset["status"] != SERVICE_STATUS_OK:
            return build_service_error_response(offset)
        offsets.append(offset["value"])
    if len(set(offsets)) != len(offsets) or len(offsets) > API_PAGE_MAX_ITEMS:
        return build_service_error_response(build_invalid_result(
            [f"查询参数 offsets 不能有重复位置，且最多 {API_PAGE_MAX_ITEMS} 项。"]))
    return await _respond(list_ai_log_records_of_call, (request.app.state.data_root, request.state.analysis["analysis_id"],
                                                        task_id["value"], llm_call_number["value"], tuple(offsets)))


@require_access_rule(ACCESS_ANALYSIS_OWNER)
async def get_task_tool_result(request: Request) -> Response:
    task_id = parse_path_id(request, "task_id", TASK_ID_PREFIX)
    if task_id["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(task_id)
    call_id = parse_path_id(request, "call_id", CALL_ID_PREFIX)
    if call_id["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(call_id)
    messages = check_query_names(request, frozenset({"offset"}))
    if messages:
        return build_service_error_response(build_invalid_result(messages))
    if "offset" not in request.query_params:
        return build_service_error_response(build_invalid_result(["查询参数 offset 必给。"]))
    offset = parse_decimal(request.query_params["offset"], "offset", 0)
    if offset["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(offset)
    result = await run_in_threadpool(get_tool_result, request.app.state.data_root, request.state.analysis["analysis_id"],
                                     task_id["value"], call_id["value"], offset["value"])
    if result["status"] != SERVICE_STATUS_OK:
        return build_service_error_response(result)
    return JSONResponse(result["tool_result"])


ROUTES = [
    Route(f"{_ANALYSIS_PATH}/interaction-start", get_interaction_start, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/process-tasks", list_process_tasks, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/tasks/{{task_id}}/llm-records", load_llm_records, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/tool-records", load_tool_records, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/tasks/{{task_id}}/session", get_task_session, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/tasks/{{task_id}}/ai-log/{{llm_call_number}}", list_ai_log_records, methods=["GET"]),
    Route(f"{_ANALYSIS_PATH}/tasks/{{task_id}}/tool-results/{{call_id}}", get_task_tool_result, methods=["GET"]),
]
