import analyst.core.runtime.state as state
from analyst.core.classify.contract import PE_CARRIER_FAMILIES
from analyst.core.contract import StageId, TaskId
from analyst.core.runtime.contract import DeterministicUnit
from analyst.units.native.header_check.pe import check_pe_header


class NativeHeaderCheckUnit(DeterministicUnit):
    """可执行映像头部缺陷陈列；执行按格式分派，当前只有 PE 承载 family 的执行。"""
    unit_id = "native.header_check"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        if state.g_file_graph.get_stage(stage_id)["family"] in PE_CARRIER_FAMILIES:
            await check_pe_header(stage_id)
