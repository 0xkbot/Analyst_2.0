import os
from pathlib import Path

import analyst.units.package.extract as extract
from analyst.core.contract import StageId, TaskId
from analyst.core.store.content import UNPACK200_PATH
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_FILE
from analyst.units.package.adapters import MemberWorkspace

_EXTRACT_FUNCTION = f"{extract.__name__}:{extract.extract_install4j_members.__name__}"


async def adapt_install4j(source_task_id: TaskId | None, stage_id: StageId) -> dict:
    """Pack200 成员由 unpack200 还原成 JAR 后再交出；还原不成的保留原 Pack200 字节。"""
    workspace = MemberWorkspace(source_task_id, stage_id)
    result = await workspace.run_extract_function(_EXTRACT_FUNCTION)
    if not result["status"]:
        return {"members": [], "observations": ["install4j unpacking did not return from restricted execution; neither members nor control script obtained"]}
    observations = list(result["value"]["observations"])
    unrestored = []
    for member in result["value"]["members"]:
        if member["is_pack200"]:
            restored_path = f"{member['data_path']}.jar"
            # unpack200 reports deprecation on stderr even on success; the exit code and the written JAR decide.
            execution = await workspace.run_process([UNPACK200_PATH, "-q", member["data_path"], restored_path], str(workspace.workspace_dir))
            if execution["status"] and execution["exit_code"] == 0 and Path(restored_path).is_file():
                os.replace(restored_path, member["data_path"])
            else:
                Path(restored_path).unlink(missing_ok=True)
                unrestored.append(member["name"])
        workspace.move_member(member["name"], member["data_path"],
                              MEMBER_KIND_CONTROL_SCRIPT if member["is_control"] else MEMBER_KIND_FILE)
    if unrestored:
        observations.append(f"{len(unrestored)} Pack200 streams were not restored to JAR and are delivered as the original Pack200 bytes: "
                            + ", ".join(unrestored))
    return {"members": workspace.members, "observations": observations}
