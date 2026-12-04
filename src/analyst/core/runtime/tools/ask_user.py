import asyncio
from typing import Annotated

from pydantic import Field

import analyst.core.runtime.state as state
from analyst.core.contract import TOOL_STATUS_OK, CallId, TaskId, build_utc_timestamp
from analyst.core.llm.contract import TOOL_RESULT_KIND_CONTROL
from analyst.core.llm.tool import ToolExecution, tool
from analyst.core.runtime.contract import USER_QUESTION_LINE_KIND


@tool(description="Display a question to the user and wait for the user's answer before continuing",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_CONTROL)
async def runtime__ask_user(
    content: Annotated[str, Field(description="Complete question to display to the user, written in Chinese Markdown")],
) -> ToolExecution: ...


async def handle_ask_user(caller_task_id: TaskId, call_id: CallId, arguments: dict[str, object]) -> ToolExecution:
    if state.g_user_input_reader.done():
        raise EOFError("The user input channel is closed")
    answer = asyncio.get_running_loop().create_future()
    state.g_user_answer_future = answer
    try:
        state.g_analysis_log.add_llm_line(caller_task_id, {
            "occurred_at": build_utc_timestamp(), "kind": USER_QUESTION_LINE_KIND,
            "detail": {"content": arguments["content"], "call_id": call_id},
        })
        message = await answer
        return ToolExecution({"status": TOOL_STATUS_OK}, (message["content"],))
    finally:
        state.g_user_answer_future = None
