# 各文件类型基础解析静态方法共用的调用与保存骨架（units.md「基础解析平铺字段」）。
import analyst.core.runtime.state as state
from analyst.core.contract import TOOL_STATUS_FAILED, Diagnostic, StageId


async def parse_file_info(stage_id: StageId, function_reference: str, business_keys: frozenset[str]) -> list[Diagnostic]:
    """已有任一业务键时复用，不重跑；否则在函数 worker 执行私有解析入口并平铺保存可信字段。
    worker 不能写日志，它交回的 detail 作为远端现场随 diagnostics 交给调用边界归档。"""
    stage = state.g_file_graph.get_stage(stage_id)
    if not business_keys.isdisjoint(stage["file_view"]):
        return []
    called = await state.g_process_pool.run_function(
        function_reference, [str(state.g_content_dir / stage["relative_path"])], state.g_settings["format_parse_wall_s"])
    diagnostics = called["diagnostics"]
    if not called["status"]:
        return diagnostics
    parsed = called["value"]
    if "detail" in parsed:
        diagnostics = [*diagnostics, {"source": function_reference, "message": f"{stage['relative_path']} 的基础解析返回 {parsed['status']}",
                                      "detail": parsed["detail"]}]
    if parsed["status"] != TOOL_STATUS_FAILED:
        await state.g_file_graph.save_stage_file_view(stage_id, {**(parsed["infos"] if "infos" in parsed else {}),
                                                                 **({"strings": parsed["strings"]} if "strings" in parsed else {})})
    return diagnostics
