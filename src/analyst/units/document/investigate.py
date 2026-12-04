import analyst.core.runtime.state as state
from analyst.core.llm.prompt import is_table_value, render_markdown
from analyst.core.runtime.react_unit import ReactAnalysisUnit
from analyst.core.runtime.windows import split_item_windows
from analyst.units.document import file_info
from analyst.units.document.preview_member import (
    EMBEDDED_TREE_MAX_BYTES,
    preview_document_member,
    project_document_stage,
)
from analyst.units.document.tools import DOCUMENT_TOOLS

_DOCUMENT_REACT_TYPE = "document"

_OMISSION_SUFFIX = " (display omission)"
# 可回读的小节写回读入口；其余声明类小节没有回读工具。
_READ_BACK_HINTS = {"Code unit navigation": "read code back with document__list_code_units",
                    "Auto-triggered code": "read the other bodies with document__read_code_unit",
                    "PDF actions and bindings": "read its code units back with document__list_code_units",
                    "Not obtained": ("read the extraction observations back from the first window of "
                                     "document__list_code_units; basic parse observations have no read-back entry")}
# 每节的上限（字节）；未列出的小节用默认上限。
# 内嵌对象导航由文件树按同一上限自行截断。
_SECTION_MAX_BYTES = {"Auto-triggered code": 64 * 1024, "Embedded object navigation": EMBEDDED_TREE_MAX_BYTES,
                      "PDF actions and bindings": 32 * 1024}
_DEFAULT_SECTION_MAX_BYTES = 16 * 1024


def _fit_section(key: str, value: object, budget_bytes: int) -> dict:  # {value?, omission?}
    """整节放得下就原样保留；表格值按完整记录、列表按整项取前缀（与 core 切窗同一语义单位与窗口函数），
    其它值放不下就整节省略（value 缺席）；有省略时带省略说明。"""
    if len(render_markdown({key: value}).encode("utf-8")) <= budget_bytes:
        return {"value": value}
    if is_table_value(value):
        items = value["rows"]
        rebuild = lambda rows: {**value, "rows": rows}  # noqa: E731
    elif type(value) is list:
        items, rebuild = value, list
    else:
        return {"omission": "the whole section is not shown this time"}
    empty_bytes = len(render_markdown({key: rebuild([])}).encode("utf-8"))
    sizes = [len(render_markdown({key: rebuild([item])}).encode("utf-8")) - empty_bytes for item in items]
    first_window = split_item_windows(items, sizes, len(items), budget_bytes - empty_bytes)[0]
    # 窗口函数总让首窗至少有一项；首项本身超预算时整节省略。
    if sum(sizes[:len(first_window)]) > budget_bytes - empty_bytes:
        return {"omission": "the whole section is not shown this time"}
    count = len(first_window)
    return {"value": rebuild(items[:count]),
            "omission": f"only the first {count} entries are shown; the other {len(items) - count} are not shown this time"}


class DocumentInvestigateUnit(ReactAnalysisUnit):
    """代码单元由 host 从确定性产物读取；本单元不声明领域 worker。"""
    unit_id = "document.investigate"
    react_type = _DOCUMENT_REACT_TYPE
    # 中文译文：你分析 Office、HWP、PDF 或 RTF 文档。
    domain_role = "You analyze an Office, HWP, PDF or RTF document."
    tools = DOCUMENT_TOOLS

    parse_ole_file_info = staticmethod(file_info.parse_ole_file_info)
    parse_ooxml_file_info = staticmethod(file_info.parse_ooxml_file_info)
    parse_hwp_file_info = staticmethod(file_info.parse_hwp_file_info)
    parse_pdf_file_info = staticmethod(file_info.parse_pdf_file_info)
    parse_rtf_file_info = staticmethod(file_info.parse_rtf_file_info)
    preview_member = staticmethod(preview_document_member)


    async def build_first_turn(self) -> dict:
        stage = state.g_file_graph.get_stage(state.g_task_graph.get_task(self.task_id)["task_view"]["analysis_stage_id"])
        projection = project_document_stage(stage)
        facts = projection["facts"]
        if projection["limitations"]:
            facts["Not obtained"] = "\n".join(projection["limitations"])
        selected: dict[str, object] = {}
        for key, value in facts.items():
            fitted = _fit_section(key, value, _SECTION_MAX_BYTES.get(key, _DEFAULT_SECTION_MAX_BYTES))
            if "value" in fitted:
                selected[key] = fitted["value"]
            if "omission" in fitted:
                selected[key + _OMISSION_SUFFIX] = "; ".join([fitted["omission"],
                                                              *([_READ_BACK_HINTS[key]] if key in _READ_BACK_HINTS else [])])
        return selected
