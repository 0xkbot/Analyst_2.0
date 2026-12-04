from typing import Annotated

from pydantic import Field

from analyst.core.contract import TOOL_STATUS_OK, CallId, TaskId
from analyst.core.llm.contract import TOOL_RESULT_KIND_CONTROL
from analyst.core.llm.tool import ToolExecution, tool


@tool(description="Display a reply to the user from the available analysis findings",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_CONTROL)
async def runtime__submit_reply(
    content: Annotated[str, Field(description="Complete reply to display to the user, written in Chinese Markdown")],
) -> ToolExecution: ...


async def handle_submit_reply(caller_task_id: TaskId, call_id: CallId, arguments: dict[str, object]) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_OK}, (arguments["content"],))
