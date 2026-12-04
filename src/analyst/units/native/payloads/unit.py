import analyst.core.runtime.state as state
from analyst.core.classify.contract import PE_CARRIER_FAMILIES
from analyst.core.contract import StageId, TaskId
from analyst.core.runtime.contract import DeterministicUnit
from analyst.units.native.payloads.pe import extract_pe_payloads


class NativePayloadsUnit(DeterministicUnit):
    """可执行映像载荷抽取：资源、托管嵌入资源、NativeAOT 资源、overlay 与声明之外结构有效的内嵌 PE 中可独立分析的对象各成子节点。
    执行按格式分派，当前只有 PE 承载 family 的执行。"""
    unit_id = "native.payloads"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        if state.g_file_graph.get_stage(stage_id)["family"] in PE_CARRIER_FAMILIES:
            await extract_pe_payloads(self.unit_id, source_task_id, stage_id)
