import json
from collections.abc import Callable
from pathlib import Path

from analyst.core.contract import TOOL_STATUS_OK, AnalysisId, TaskId
from analyst.core.llm.contract import LLM_LINE_KIND_RESPONSE
from analyst.core.runtime.contract import USER_MESSAGES_LINE_KIND, USER_QUESTION_LINE_KIND
from analyst.web.contract import SERVICE_STATUS_OK
from analyst.web.services import trace


def _compact_value(value: object) -> object:
    if isinstance(value, str):
        return " ".join(value.split())
    if isinstance(value, list):
        return [_compact_value(child) for child in value]
    if isinstance(value, dict):
        return {key: _compact_value(child) for key, child in value.items()}
    return value


def preview_arguments(arguments: dict[str, object]) -> str:
    text = ", ".join(f"{key}={json.dumps(_compact_value(value), ensure_ascii=False, separators=(',', ':'))}"
                     for key, value in arguments.items()) or "()"
    return text[:79] + "…" if len(text) > 80 else text


def _project_llm_line(line: dict) -> dict:
    projected = {"kind": line["kind"], "occurred_at": line["occurred_at"]}
    if line["kind"] in (USER_MESSAGES_LINE_KIND, USER_QUESTION_LINE_KIND):
        projected["detail"] = line["detail"]
    elif line["kind"] == LLM_LINE_KIND_RESPONSE:
        response = line["detail"]["response"]
        projected["detail"] = {
            "llm_call_number": line["detail"]["llm_call_number"],
            "response": {"text": response["text"], "tool_calls": [
                {"tool_name": call["tool_name"], "provider_call_id": call["provider_call_id"]}
                for call in response["tool_calls"]]},
        }
    elif "llm_call_number" in line.get("detail", {}):
        projected["detail"] = {"llm_call_number": line["detail"]["llm_call_number"]}
    return projected


def _project_tool_line(line: dict) -> dict:
    projected = {key: line[key] for key in (
        "occurred_at", "kind", "task_id", "call_id", "llm_call_number", "source", "status")}
    if line["source"] == "runtime__submit_reply" and line["status"] == TOOL_STATUS_OK:
        projected["content"] = line["content"]
    elif line["source"] != "runtime__ask_user":
        projected["argument_preview"] = preview_arguments(line["arguments"])
    return projected


def _project_chunk(chunk: dict, project_line: Callable[[dict], dict]) -> dict:
    if chunk["status"] != SERVICE_STATUS_OK:
        return chunk
    return {**chunk, "items": [{"offset": item["offset"], "line": project_line(item["line"])}
                              for item in chunk["items"]]}


def load_llm_conversation_chunk(data_root: Path, analysis_id: AnalysisId, task_id: TaskId,
                                cursor: int, limit: int) -> dict[str, object]:
    return _project_chunk(trace.load_llm_record_chunk(data_root, analysis_id, task_id, cursor, limit), _project_llm_line)


def load_llm_conversation_chunk_before(data_root: Path, analysis_id: AnalysisId, task_id: TaskId,
                                       before: int, limit: int) -> dict[str, object]:
    return _project_chunk(trace.load_llm_record_chunk_before(data_root, analysis_id, task_id, before, limit), _project_llm_line)


def load_tool_conversation_chunk(data_root: Path, analysis_id: AnalysisId,
                                 cursor: int, limit: int) -> dict[str, object]:
    return _project_chunk(trace.load_tool_record_chunk(data_root, analysis_id, cursor, limit), _project_tool_line)


def load_tool_conversation_chunk_before(data_root: Path, analysis_id: AnalysisId,
                                        before: int, limit: int) -> dict[str, object]:
    return _project_chunk(trace.load_tool_record_chunk_before(data_root, analysis_id, before, limit), _project_tool_line)
