import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.identification import FAMILY_PE
from analyst.core.contract import TOOL_STATUS_FAILED, TaskId, read_id_number, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.tools.preview_member import FILE_INFORMATION_KEY
from analyst.core.runtime.tools.submit_shellcode import EMULATION_EDGE_PRODUCER
from analyst.units.native.file_info import is_packed
from analyst.units.native.ida.contract import (
    IDA_ENTRY_POINT_IMAGE,
    IDA_INVENTORY_HANDLER,
    IDA_RAW_CODE_INITIALIZE_HANDLER,
    IDA_REACT_TYPE,
)
from analyst.units.native.ida.emulate import handle_emulate
from analyst.units.native.ida.preview_member import (
    cut_section,
    project_native_object,
    project_raw_code_object,
    select_native_strings,
)

_CRYPTO_COLUMNS = ["Address (EA)", "file_offset", "Algorithm", "Table name", "Byte order", "Hits"]
# 首轮额外小节的上限（字节）；对象投影各节的上限归 preview_member。
_STRINGS_MAX_BYTES = 24 * 1024
_RAW_CODE_SECTION_MAX_BYTES = 8 * 1024
_EMULATION_MAX_BYTES = 24 * 1024
_EMULATION_KEY = "Emulation from the image entry"
_EMULATION_NOTE = "# run at task start because the file is identified as packed; ida__emulate runs again with other entries or memory"


def _archive_diagnostics(task_id: TaskId, stage: dict, execution: ToolExecution) -> None:
    if execution.diagnostics:
        state.add_diagnostic_lines(task_id, execution.diagnostics, stage["relative_path"])


async def _read_inventory(task_id: TaskId, stage: dict) -> dict:  # Result
    execution = await state.g_analysis_session_manager.execute_tool(
        IDA_REACT_TYPE, stage["stage_id"], IDA_INVENTORY_HANDLER, {})
    _archive_diagnostics(task_id, stage, execution)
    inventory = execution.result
    if inventory["status"] == TOOL_STATUS_FAILED:
        driver.record_problem(task_id, stage["relative_path"], "IDA session facts not obtained for the first turn", inventory["detail"])
    return inventory


async def build_investigate_first_turn(task_id: TaskId) -> dict:
    stage = state.g_file_graph.get_stage(state.g_task_graph.get_task(task_id)["task_view"]["analysis_stage_id"])
    string_references = None
    inventory = await _read_inventory(task_id, stage)
    emulation = None
    entry = None if inventory["status"] == TOOL_STATUS_FAILED else next(
        (entry["address"] for entry in inventory["entry_points"] if entry["type"] == IDA_ENTRY_POINT_IMAGE), None)
    if stage["family"] == FAMILY_PE and is_packed(stage) and entry is not None:
        # 加壳 PE 从映像入口仿真一次，与模型调用 ida__emulate 同一条执行与产物登记路径。
        execution = await handle_emulate(task_id, {"file_path": stage["relative_path"], "entry_address": entry})
        _archive_diagnostics(task_id, stage, execution)
        emulation = "\n".join([_EMULATION_NOTE, execution.result["detail"] if execution.result["status"] == TOOL_STATUS_FAILED
                               else "\n".join(execution.content_windows)])
        emulation = cut_section(_EMULATION_KEY, emulation, _EMULATION_MAX_BYTES, None)
        # 仿真写回 API 指针名后 worker 索引已清空，函数导航与字符串引用按写回后的 IDB 重读。
        inventory = await _read_inventory(task_id, stage)
    if inventory["status"] == TOOL_STATUS_FAILED:
        # 会话事实未取得时函数导航退回解析符号并先说明缺口，声明入口表照常保留。
        session_facts = {"Function navigation": f"IDA session facts not obtained for the first turn ({inventory['detail']}); each IDA tool call opens the session again when it is not open."}
        projection = project_native_object(stage, session_facts, None, True)
    else:
        # 同一张表在多处出现（内嵌二进制、重复链接）只列首个命中与命中数：首轮要的是"有哪些算法"，不是每份拷贝的地址。
        rows_by_table: dict[tuple, dict] = {}
        for hit in inventory["crypto_constants"]:
            table_key = (hit["algorithm"], hit["name"], hit.get("byte_order"))
            if table_key in rows_by_table:
                rows_by_table[table_key]["Hits"] = str(int(rows_by_table[table_key]["Hits"]) + 1)
                continue
            rows_by_table[table_key] = {"Address (EA)": hit["address"], "Algorithm": hit["algorithm"], "Table name": hit["name"], "Hits": "1",
                                        **({"file_offset": hit["file_offset"]} if "file_offset" in hit else {}),
                                        **({"Byte order": hit["byte_order"]} if "byte_order" in hit else {})}
        omitted = inventory.get("crypto_constants_omitted", [])
        crypto_notes = [
            "Only known constant tables are scanned; a hit does not establish use on a code path, and a miss does not rule out an algorithm.",
            "Determine the algorithm, mode and key/IV sources from the operations and arguments on the relevant code path.",
        ]
        if not rows_by_table:
            crypto_constants = "\n".join(["All segment bytes scanned; no known crypto constant table hit.", *crypto_notes, *omitted])
        else:
            crypto_constants = {"notes": crypto_notes, "columns": _CRYPTO_COLUMNS,
                                "rows": list(rows_by_table.values()), **({"footnotes": omitted} if omitted else {})}
        string_references = {int(offset, 16): counts for offset, counts in inventory["string_references"].items()}
        projection = project_native_object(stage, {"Crypto constants": crypto_constants}, inventory, True)
    facts = projection["facts"]
    # 字符串候选的缺口已写在 Brief strings 小节里，不再重复。
    strings = select_native_strings(stage, _STRINGS_MAX_BYTES, string_references)["facts"]
    if projection["gaps"]:
        strings["Not obtained"] = "\n".join(projection["gaps"])
    if emulation is None:
        return {**facts, **strings}
    return {FILE_INFORMATION_KEY: facts.pop(FILE_INFORMATION_KEY), _EMULATION_KEY: emulation, **facts, **strings}


async def build_raw_code_first_turn(task_id: TaskId) -> dict:
    stage = state.g_file_graph.get_stage(state.g_task_graph.get_task(task_id)["task_view"]["analysis_stage_id"])
    stage_number = read_id_number(stage["stage_id"])
    # 只有真实仿真 branch 的装载属性能配置地址空间；同一目标多条时取带 entry_offset 的一条。
    load = next((edge["attributes"] for edge in state.g_file_graph.list_edges()
                 if edge["kind"] == EDGE_KIND_BRANCH and edge["producer"] == EMULATION_EDGE_PRODUCER
                 and split_edge_id(edge["edge_id"])["target_number"] == stage_number and "entry_offset" in edge["attributes"]), None)
    initialize_detail = None
    if load is not None:
        execution = await state.g_analysis_session_manager.execute_tool(
            IDA_REACT_TYPE, stage["stage_id"], IDA_RAW_CODE_INITIALIZE_HANDLER,
            {"architecture": load["architecture"], "base_address": load["base_address"],
             "entry_offset": load["entry_offset"], "api_pointers": load["api_pointers"]})
        _archive_diagnostics(task_id, stage, execution)
        if execution.result["status"] == TOOL_STATUS_FAILED:
            initialize_detail = execution.result["detail"]
            driver.record_problem(task_id, stage["relative_path"], "Raw code address space initialization did not complete", initialize_detail)
    # 地址空间按 IDB 实际状态交付：声明时已建立、本轮按仿真装载事实建立或尚未配置。
    inventory = await _read_inventory(task_id, stage)
    projection = await project_raw_code_object(stage)
    facts, gaps = projection["facts"], projection["gaps"]
    state.add_diagnostic_lines(task_id, projection["diagnostics"], stage["relative_path"])
    # 预览的字符串只看文件头尾读取窗口；首轮与有格式对象同一选择，省略的候选由 ida__list_strings 交付。
    string_references = (None if inventory["status"] == TOOL_STATUS_FAILED
                         else {int(offset, 16): counts for offset, counts in inventory["string_references"].items()})
    facts.update(select_native_strings(stage, _STRINGS_MAX_BYTES, string_references)["facts"])
    if inventory["status"] == TOOL_STATUS_FAILED:
        address_space = (f"IDA session facts not obtained for the first turn ({inventory['detail']}); "
                         "each IDA tool call opens the session again when it is not open.")
    elif "architecture" not in inventory:
        reason = (f"Building the address space from emulation load facts failed ({initialize_detail})" if initialize_detail is not None
                  else "Architecture and entry not set yet")
        address_space = f"{reason}: bytes are loaded but no code has been created; configure the architecture and entry with ida__install_entry."
    else:
        image_entries = [entry["address"] for entry in inventory["entry_points"] if entry["type"] == IDA_ENTRY_POINT_IMAGE]
        address_space = "\n".join([f"Architecture: {inventory['architecture']}", f"Base address: {inventory['image_base']}",
                                   f"Entry EA: {', '.join(image_entries) or 'none'}", "EA = base address + file_offset"])
    facts = {FILE_INFORMATION_KEY: facts.pop(FILE_INFORMATION_KEY), "Address space": address_space, **facts}
    if gaps:
        facts["Not obtained"] = "\n".join(gaps)
    for key in ("Decode stub candidates", "API hash candidates"):
        facts[key] = cut_section(key, facts[key], _RAW_CODE_SECTION_MAX_BYTES, None)
    return facts
