import analyst.units.package.extract as extract
from analyst.core.contract import StageId, TaskId
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_FILE
from analyst.units.package.adapters import MemberWorkspace

_EXTRACT_FUNCTION = f"{extract.__name__}:{extract.extract_pyinstaller_members.__name__}"


async def adapt_pyinstaller(source_task_id: TaskId | None, stage_id: StageId) -> dict:
    # 入口保留原始 .pyc 字节，按内容识别进入 PYC 路线；kind=control_script 只表达入口角色。
    workspace = MemberWorkspace(source_task_id, stage_id)
    result = await workspace.run_extract_function(_EXTRACT_FUNCTION)
    if not result["status"]:
        return {"members": [], "observations": ["PyInstaller unpacking did not return from restricted execution; neither members nor entry obtained"]}
    archive = result["value"]
    for member in archive["members"]:
        workspace.move_member(member["name"], member["data_path"],
                              MEMBER_KIND_CONTROL_SCRIPT if member["is_entry"] else MEMBER_KIND_FILE)
    observations = archive["observations"]
    if archive["members"] and not any(member["is_entry"] for member in archive["members"]):
        observations.append("The extracted members contain no user entry .pyc from the last TOC entry with typecode s")
    return {"members": workspace.members, "observations": observations}
