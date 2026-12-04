import analyst.core.runtime.state as state
from analyst.core.contract import Diagnostic, StageId
from analyst.core.runtime.react_unit import ReactAnalysisUnit
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY
from analyst.units.file_info import parse_file_info
from analyst.units.script.preview_member import preview_script_member

_SCRIPT_REACT_TYPE = "script"

_PARSE_TEXT_INFOS = "analyst.units.script.file_info:parse_text_infos"


class ScriptInvestigateUnit(ReactAnalysisUnit):
    unit_id = "script.investigate"
    react_type = _SCRIPT_REACT_TYPE
    # 中文译文：你分析脚本、源文件或纯文本。
    domain_role = "You analyze a script, source file or plain text."
    tools = ()
    preview_member = staticmethod(preview_script_member)

    @staticmethod
    async def parse_text_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, _PARSE_TEXT_INFOS, frozenset({"encoding"}))

    async def build_first_turn(self) -> dict:
        facts = (await preview_script_member(state.g_file_graph.get_stage(
            state.g_task_graph.get_task(self.task_id)["task_view"]["analysis_stage_id"])["relative_path"]))["facts"]
        # 首轮没有 Tool 外层，限制留在对象投影自己的小节里。
        if PREVIEW_DETAILS_KEY in facts:
            facts["Not obtained"] = facts.pop(PREVIEW_DETAILS_KEY)
        return facts
