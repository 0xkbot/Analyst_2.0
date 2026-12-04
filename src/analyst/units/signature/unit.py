import analyst.core.runtime.state as state
from analyst.core.classify.contract import PE_CARRIER_FAMILIES
from analyst.core.classify.identification import FAMILY_MSI
from analyst.core.contract import StageId, TaskId
from analyst.core.runtime.contract import DeterministicUnit
from analyst.units.signature.authenticode import verify_authenticode


class SignatureVerifyUnit(DeterministicUnit):
    """代码签名验签；PE 承载类型与 MSI 按 Authenticode 执行，其它格式没有执行。"""
    unit_id = "signature.verify"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        family = state.g_file_graph.get_stage(stage_id)["family"]
        if family in PE_CARRIER_FAMILIES or family == FAMILY_MSI:
            await verify_authenticode(source_task_id, stage_id)
