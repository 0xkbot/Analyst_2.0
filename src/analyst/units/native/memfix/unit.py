import analyst.core.runtime.state as state
from analyst.core.classify.contract import PE_CARRIER_FAMILIES
from analyst.core.contract import StageId, TaskId
from analyst.core.runtime.contract import DeterministicUnit
from analyst.units.native.memfix.pe import repair_pe_memory_image


class NativeMemfixUnit(DeterministicUnit):
    """内存转储映像还原为文件布局；执行按格式分派，当前只有 PE 承载 family 的执行。"""
    unit_id = "native.memfix"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        if state.g_file_graph.get_stage(stage_id)["family"] in PE_CARRIER_FAMILIES:
            await repair_pe_memory_image(self.unit_id, source_task_id, stage_id)
