import analyst.core.runtime.state as state
from analyst.core.runtime.react_unit import ReactAnalysisUnit
from analyst.core.runtime.read_view import READ_VIEW_ASCII, READ_VIEW_UTF16LE
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY
from analyst.units.lnk.parse import FLAG_IS_UNICODE
from analyst.units.lnk.unit import LnkParseUnit

_LNK_REACT_TYPE = "lnk"
_TEXT_MAX_BYTES = 16 * 1024

class LnkInvestigateUnit(ReactAnalysisUnit):
    unit_id = "lnk.investigate"
    react_type = _LNK_REACT_TYPE
    # 中文译文：你分析 Windows 快捷方式（LNK）。
    domain_role = "You analyze a Windows shortcut (LNK)."
    tools = ()

    async def build_first_turn(self) -> dict:
        stage = state.g_file_graph.get_stage(state.g_task_graph.get_task(self.task_id)["task_view"]["analysis_stage_id"])
        facts = (await LnkParseUnit.preview_member(stage["relative_path"]))["facts"]
        if PREVIEW_DETAILS_KEY in facts:
            facts["ShellLink (not obtained)"] = facts.pop(PREVIEW_DETAILS_KEY)
            return facts
        # 参数是首轮仅有的可变长文本；超出上限时保留开头，并写明全长与完整原文在 LNK 中的位置。
        size = _measure_text(facts["Arguments"])
        if size > _TEXT_MAX_BYTES:
            file_view = stage["file_view"]
            # ANSI 代码页不在 view 闭集里：按 ascii 读，非 ASCII 字节如实写成 \xNN。
            view = READ_VIEW_UTF16LE if file_view["link_flags"] & FLAG_IS_UNICODE else READ_VIEW_ASCII
            kept = facts["Arguments"].encode("utf-8")[:_TEXT_MAX_BYTES].decode("utf-8", "ignore")
            facts["Arguments"] = (f"{kept}… (the first turn shows only the first {_measure_text(kept)} bytes of {size}; read the full raw text of the Arguments "
                                  f"in {stage['relative_path']} with runtime__read_bytes view={view} "
                                  f'ranges=[{{"file_offset": "{file_view["arguments_file_offset"]:#x}", "length": "{file_view["arguments_size"]:#x}"}}])')
        return facts


def _measure_text(text: str) -> int:
    return len(text.encode("utf-8"))
