import analyst.core.runtime.state as state
from analyst.core.classify.contract import PE_CARRIER_FAMILIES
from analyst.core.contract import StageId, TaskId
from analyst.core.runtime.contract import DeterministicUnit
from analyst.units.native.depad.pe import depad_pe_body


class NativeDepadUnit(DeterministicUnit):
    """可执行映像主体去填充（file pumping / T1027.001）；执行按格式分派，当前只有 PE 承载 family 的执行。"""
    unit_id = "native.depad"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        if state.g_file_graph.get_stage(stage_id)["family"] in PE_CARRIER_FAMILIES:
            await depad_pe_body(self.unit_id, source_task_id, stage_id)
