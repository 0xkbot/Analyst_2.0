from collections import Counter

import analyst.units.package.extract as extract
from analyst.core.contract import StageId, TaskId
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_FILE
from analyst.units.package.adapters import MemberWorkspace

_EXTRACT_FUNCTION = f"{extract.__name__}:{extract.extract_dotnet_bundle_members.__name__}"
_RUNTIME_PACK_LIBRARY_TYPE = "runtimepack"


async def adapt_dotnet_bundle(source_task_id: TaskId | None, stage_id: StageId) -> dict:
    # 入口程序集保留原样字节，按内容识别进入 .NET 路线；kind=control_script 只表达入口角色。
    # 自包含发布带着整份运行时：归属 runtimepack 库的文件不交出，按库名给出个数，库名伪造时在首轮一眼可见；
    # 它们的字节随工作区临时目录回收。入口程序集总是交出。
    workspace = MemberWorkspace(source_task_id, stage_id)
    result = await workspace.run_extract_function(_EXTRACT_FUNCTION)
    if not result["status"]:
        return {"members": [], "observations": [".NET single-file bundle unpacking did not return from restricted execution; neither members nor entry assembly obtained"]}
    observations = result["value"]["observations"]
    runtime_pack_counts = Counter()
    for member in result["value"]["members"]:
        if member["is_entry"] or member.get("library_type") != _RUNTIME_PACK_LIBRARY_TYPE:
            workspace.move_member(member["name"], member["data_path"],
                                  MEMBER_KIND_CONTROL_SCRIPT if member["is_entry"] else MEMBER_KIND_FILE)
        else:
            runtime_pack_counts[member["library_name"]] += 1
    for library_name, count in sorted(runtime_pack_counts.items()):
        observations.append(f"{count} files of runtime pack {library_name} declared by the bundled deps.json were not registered")
    return {"members": workspace.members, "observations": observations}
