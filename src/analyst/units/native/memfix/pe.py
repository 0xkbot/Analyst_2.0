import asyncio
import mmap
from pathlib import Path

import offline_scylla

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.contract import StageId, TaskId
from analyst.core.runtime.tools.submit_shellcode import find_emulation_attributes
from analyst.units.native.advance import build_preparation_workspace_path, publish_advance

_SCYLLA_REBUILD_WALL_S = 30.0
_REBUILD_FUNCTION = "analyst.units.native.memfix.pe_rebuild:rebuild_memory_image"


def _inspect_file(content_path: Path) -> dict:  # offline_scylla Inspection
    # 每个 PE 都过这一步：只读映射代替整份读入，判定只触及头、目录与少量结构字节。
    # 映射的打开与关闭都在工作线程里，取消等待方不会在判定途中关掉映射。
    with open(content_path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        return offline_scylla.inspect_image(data)


async def repair_pe_memory_image(producer: str, source_task_id: TaskId | None, stage_id: StageId) -> None:
    """PE 执行：offline_scylla 判定内存布局；确认为内存映像时在函数 worker 中重建文件布局并 advance，判不出时留观察。"""
    stage = state.g_file_graph.get_stage(stage_id)
    if stage["size"] > offline_scylla.MAX_IMAGE_BYTES:
        return
    content_path = state.g_content_dir / stage["relative_path"]
    inspection = await asyncio.to_thread(_inspect_file, content_path)
    if not inspection["status"]:
        return
    if inspection["layout"] == offline_scylla.MEMORY_LAYOUT_AMBIGUOUS:
        await state.g_file_graph.save_stage_file_view(stage_id, {"memory_layout_observations": [
            "PE layout could not be determined: these bytes may be a memory image (sections placed at their VirtualAddress) "
            "rather than a disk-layout file, and were not rebuilt"]})
        return
    if inspection["layout"] != offline_scylla.MEMORY_LAYOUT_VIRTUAL:
        return
    emulation_attributes = find_emulation_attributes(stage_id)
    # 仿真快照偏移 0 是分配起址，即映像基址，偏移就是 RVA；导入名只取仿真实际解析到的指针槽。
    api_pointers = [{"rva": pointer["offset"], "module_file": pointer["module_file"], "export": pointer["export"]}
                    for pointer in emulation_attributes["api_pointers"]] if emulation_attributes else []
    target_path = build_preparation_workspace_path(stage_id, "memfix_rebuilt.bin")
    outcome = await state.g_process_pool.run_function(
        _REBUILD_FUNCTION, [str(content_path), str(target_path), api_pointers], _SCYLLA_REBUILD_WALL_S)
    state.add_diagnostic_lines(source_task_id, outcome["diagnostics"], stage["relative_path"])
    if not outcome["status"]:
        driver.record_problem(source_task_id, stage["relative_path"], "PE memory image rebuild returned no result",
                              "Later steps still use the memory-layout bytes; details in the diagnostic log")
        return
    rebuild = outcome["value"]
    if not rebuild["status"]:
        return
    description = "PE rebuilt from memory image"
    if "import_slot_count" in rebuild:
        description += (f"; import table rebuilt from {rebuild['import_slot_count']} API pointers observed in emulation"
                        " (pointers changed during emulation are not included)")
    elif "import_detail" in rebuild:
        description += "; API pointers observed in emulation were not written as an import table"
        driver.record_problem(source_task_id, stage["relative_path"],
                              "Import table not rebuilt from emulation-observed API pointers", rebuild["import_detail"])
    await publish_advance(source_task_id, stage, target_path, "rebuilt", "memory_image_rebuild", description, producer)
