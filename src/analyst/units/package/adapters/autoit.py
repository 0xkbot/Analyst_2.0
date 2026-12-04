import analyst.units.package.extract as extract
from analyst.core.contract import StageId, TaskId
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_FILE
from analyst.units.package.adapters import MemberWorkspace

_EXTRACT_FUNCTION = f"{extract.__name__}:{extract.extract_autoit_members.__name__}"


async def adapt_autoit(source_task_id: TaskId | None, stage_id: StageId) -> dict:
    workspace = MemberWorkspace(source_task_id, stage_id)
    result = await workspace.run_extract_function(_EXTRACT_FUNCTION)
    if not result["status"]:
        return {"members": [], "observations": ["AutoIt unpacking did not return from restricted execution; neither members nor control script obtained"]}
    for member in result["value"]["members"]:
        workspace.move_member(member["name"], member["data_path"],
                              MEMBER_KIND_CONTROL_SCRIPT if member["is_control"] else MEMBER_KIND_FILE)
    return {"members": workspace.members, "observations": result["value"]["observations"]}
