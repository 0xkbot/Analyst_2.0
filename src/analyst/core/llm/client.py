import json
import time

import httpx2
import jsonschema
import openai

from analyst.core.contract import ISSUE_KIND_WARN, TaskId, build_utc_timestamp
from analyst.core.llm.contract import (
    CALL_STATUS_COMPLETED,
    CALL_STATUS_CONTEXT_EXCEEDED,
    CALL_STATUS_FAILED,
    LLM_LINE_KIND_CALL,
    LLM_LINE_KIND_FAILURE,
    LLM_LINE_KIND_JSON_REQUEST,
    LLM_LINE_KIND_REQUEST,
    LLM_LINE_KIND_RESPONSE,
)
from analyst.core.llm.dialects import (
    CONTEXT_EXCEEDED_ERROR_CODE,
    build_chat_body,
    build_completion,
    build_json_body,
    collect_stream_response,
)
from analyst.core.store.analysis_log import AnalysisLog, build_exception_detail
from analyst.core.store.content import build_task_llm_log_path

_FAILED_MESSAGE = "The provider call got no valid reply; this call failed"
_CONTEXT_EXCEEDED_MESSAGE = "The provider rejected this request as exceeding the context and gave no reply; the caller may compact the context and resend"
_JSON_REJECTED_MESSAGE = "The provider reply body is not JSON matching the schema; no valid JSON output was obtained and this call failed"


class LlmClient:
    def __init__(self, settings: dict[str, object], analysis_log: AnalysisLog, task_id: TaskId) -> None:
        self._settings = settings
        self._analysis_log = analysis_log
        self._task_id = task_id
        self._llm_call_count = 0
        try:
            with build_task_llm_log_path(analysis_log.analysis_dir, task_id).open("r", encoding="utf-8") as handle:
                for line in handle:
                    record = json.loads(line)
                    if record["kind"] in (LLM_LINE_KIND_REQUEST, LLM_LINE_KIND_JSON_REQUEST, LLM_LINE_KIND_RESPONSE,
                                          LLM_LINE_KIND_CALL, LLM_LINE_KIND_FAILURE):
                        self._llm_call_count = max(self._llm_call_count, record["detail"]["llm_call_number"])
        except FileNotFoundError:
            pass
        budget = settings["call_budget_s"]
        self._client = openai.AsyncOpenAI(
            base_url=settings["base_url"],
            api_key=settings["api_key"],
            max_retries=3,
            timeout=openai.Timeout(connect=budget / 4, read=budget * 3 / 4, write=budget / 4, pool=budget / 4),
        )

    async def complete_chat(self, turns: list[dict], tools: tuple[dict[str, object], ...],
                            failure_issue_kind: str) -> dict[str, object]:  # Result
        tool_entries = list(tools)
        return await self._complete(LLM_LINE_KIND_REQUEST, {"turns": turns, "tools": tool_entries},
                                    build_chat_body(turns, tool_entries, self._settings),
                                    ISSUE_KIND_WARN, failure_issue_kind)

    async def complete_json(self, system_prompt: str, user_content: str, json_schema: dict[str, object],
                            failure_issue_kind: str) -> dict[str, object]:  # Result
        result = await self._complete(
            LLM_LINE_KIND_JSON_REQUEST,
            {"system_prompt": system_prompt, "user_content": user_content, "json_schema": json_schema},
            build_json_body(system_prompt, user_content, json_schema, self._settings),
            failure_issue_kind, failure_issue_kind)
        if result["status"] != CALL_STATUS_COMPLETED:
            return result
        completion = result["completion"]
        try:
            jsonschema.validate(json.loads(completion["text"]), json_schema)
            return result
        except json.JSONDecodeError as exception:
            reason = f"reply body is not JSON: {exception}"
        except jsonschema.ValidationError as exception:
            reason = f"reply JSON does not match the schema: {exception.json_path}: {exception.message}"
        self._add_failure(completion["llm_call"]["llm_call_number"], _JSON_REJECTED_MESSAGE, reason,
                          reason, failure_issue_kind)
        return {"status": CALL_STATUS_FAILED, "detail": reason, "cost_milli": completion["llm_call"]["cost_milli"]}

    async def close_llm_client(self) -> None:
        await self._client.close()

    async def _complete(self, request_kind: str, request: dict[str, object], body: dict[str, object],
                        context_issue_kind: str, failure_issue_kind: str) -> dict[str, object]:  # Result
        self._llm_call_count += 1
        llm_call_number = self._llm_call_count
        self._add_line(request_kind, {"llm_call_number": llm_call_number, "attempt": 1, "request": request})
        started_at = time.monotonic()
        try:
            # Only the raw-response form exposes the SDK's retries_taken.
            raw_response = await self._client.chat.completions.with_raw_response.create(**body)
            if self._settings["stream"]:
                async with raw_response.parse() as stream:
                    response = await collect_stream_response(
                        (chunk.model_dump(exclude_unset=True) async for chunk in stream), self._settings)
            else:
                response = raw_response.http_response.json()
        except openai.APIStatusError as exception:
            detail = f"{type(exception).__name__} (HTTP {exception.status_code})"
            if exception.status_code == 400 and exception.code == CONTEXT_EXCEEDED_ERROR_CODE:
                self._add_failure(llm_call_number, _CONTEXT_EXCEEDED_MESSAGE, build_exception_detail(exception),
                                  detail, context_issue_kind)
                return {"status": CALL_STATUS_CONTEXT_EXCEEDED, "detail": detail}
            self._add_failure(llm_call_number, _FAILED_MESSAGE, build_exception_detail(exception), detail, failure_issue_kind)
            return {"status": CALL_STATUS_FAILED, "detail": detail}
        except (openai.APIError, httpx2.RequestError, json.JSONDecodeError) as exception:
            detail = type(exception).__name__
            self._add_failure(llm_call_number, _FAILED_MESSAGE, build_exception_detail(exception), detail, failure_issue_kind)
            return {"status": CALL_STATUS_FAILED, "detail": detail}
        duration_ms = int((time.monotonic() - started_at) * 1000)
        attempt = raw_response.retries_taken + 1
        completion = build_completion(response, llm_call_number, attempt, duration_ms, self._settings)
        self._add_line(LLM_LINE_KIND_RESPONSE, {
            "llm_call_number": llm_call_number,
            "attempt": attempt,
            "response": {key: value for key, value in completion.items() if key != "llm_call"},
        })
        self._add_line(LLM_LINE_KIND_CALL, completion["llm_call"])
        return {"status": CALL_STATUS_COMPLETED, "completion": completion}

    def _add_failure(self, llm_call_number: int, message: str, failure_detail: str, result_detail: str,
                     issue_kind: str) -> None:
        self._add_line(LLM_LINE_KIND_FAILURE,
                       {"llm_call_number": llm_call_number, "message": message, "detail": failure_detail})
        self._analysis_log.add_issue_line({"occurred_at": build_utc_timestamp(), "kind": issue_kind,
                                           "task_id": self._task_id, "messages": [f"{message}: {result_detail}"]})

    def _add_line(self, kind: str, detail: dict[str, object]) -> None:
        self._analysis_log.add_llm_line(self._task_id,
                                        {"occurred_at": build_utc_timestamp(), "kind": kind, "detail": detail})
