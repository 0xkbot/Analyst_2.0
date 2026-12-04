import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import FAMILY_SHELLCODE, IDENTIFICATION_KIND_DECLARED
from analyst.core.classify.identification import FAMILY_UNKNOWN
from analyst.core.contract import (
    RAW_CODE_ARCHITECTURE_ARM,
    RAW_CODE_ARCHITECTURE_ARM64,
    RAW_CODE_ARCHITECTURE_X64,
    RAW_CODE_ARCHITECTURE_X86,
    RAW_CODE_ARCHITECTURE_X86_16,
    RAW_CODE_ARCHITECTURES,
    RAW_CODE_BASE_ADDRESSES,
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_OK,
    Diagnostic,
    StageId,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.tool import HEX_INTEGER_PATTERN, HexInt, ToolExecution, tool
from analyst.core.runtime.tools.tasks import describe_hand_off
from analyst.core.store.content import ensure_script_call_paths

# 两件裸码工具共用的架构说明：16 位实模式的装载基址不来自仿真，模型据此知道地址按 0x7C00 解释。
# 中文译文：CPU 架构；x86-16 是 MBR / VBR 引导代码这类 16 位实模式代码，映射在 BIOS 装载引导代码的 0x7C00。
RAW_CODE_ARCHITECTURE_DESCRIPTION = ("CPU architecture; x86-16 is 16-bit real-mode code such as MBR / VBR boot code, "
                                     "mapped at 0x7C00 where the BIOS loads boot code")


# 中文译文：把作为机器码运行的字节（从指定入口起、保持文件中布局的 shellcode）交给下游任务，
# 根据架构和入口建立这些字节的 IDA 地址空间。
@tool(description=("Hand off bytes that run as machine code (shellcode, in the layout they have in the file from the given entry) to a downstream task, building their IDA address space from the architecture and entry."),
      is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def runtime__submit_shellcode(
    # 中文译文：已登记的 unknown 或 shellcode 文件，或脚本工作目录中的文件；后者由本工具以相同相对路径登记。
    file_path: Annotated[str, Field(description="A registered unknown or shellcode file, or a file in the script working directory, which this tool registers under the same relative path")],
    architecture: Annotated[Literal[RAW_CODE_ARCHITECTURE_X86, RAW_CODE_ARCHITECTURE_X64, RAW_CODE_ARCHITECTURE_ARM,
                                    RAW_CODE_ARCHITECTURE_ARM64, RAW_CODE_ARCHITECTURE_X86_16] | None,
                            Field(description=RAW_CODE_ARCHITECTURE_DESCRIPTION)],
    # 中文译文：入口的文件偏移；与 architecture 一起省略时，两者取自 ida__emulate 交付这些字节时留下的记录。
    entry_offset: Annotated[HexInt | None, Field(description="File offset of the entry; when it and architecture are omitted, both come from the record ida__emulate made when it delivered these bytes")],
    # 中文译文：自包含的交接背景与调查问题，包括本任务对这些字节已取得的发现，
    # 以及本任务的代码在哪里产生这些字节、在哪里把执行移交到该入口；下游任务不继承本任务对话。
    reason: Annotated[str, Field(description="Self-contained hand-off context and investigation question, including this task's findings about the bytes and where its code produces them and transfers execution to the entry. The downstream task does not inherit this task's conversation.")],
) -> ToolExecution: ...


async def handle_submit_shellcode(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_path = arguments["file_path"]
    architecture = arguments["architecture"]
    if architecture is not None and architecture not in RAW_CODE_ARCHITECTURES:
        return build_failed(f"architecture={architecture} is not one of {', '.join(sorted(RAW_CODE_ARCHITECTURES))}", ())
    entry_offset = arguments["entry_offset"]
    if entry_offset is not None:
        if re.fullmatch(HEX_INTEGER_PATTERN, entry_offset) is None:
            return build_failed(f"entry_offset={entry_offset} is not a 0x-prefixed hexadecimal number", ())
        entry_offset = int(entry_offset, 16)
    file_graph = state.g_file_graph
    async with state.g_script_call_lock:
        stage_id = file_graph.get_stage_id_by_relative_path(file_path)
        if stage_id is None:
            parts = file_path.split("/")
            data_dir = Path(ensure_script_call_paths(state.g_work_dir)["data_dir"])
            draft_path = data_dir.joinpath(*parts)
            # 草稿只认脚本工作目录里沿途没有符号链接的真实文件。
            if ("\\" in file_path or "\0" in file_path or any(part in ("", ".", "..") for part in parts)
                    or any(data_dir.joinpath(*parts[:depth]).is_symlink() for depth in range(1, len(parts) + 1))
                    or not draft_path.is_file()):
                return build_failed(f"{file_path} is neither a registered file nor a readable regular file in the script working directory "
                                    "(absolute paths, empty segments, ., .., backslashes, symlinks and nonexistent paths are not accepted)", ())
            source_stage_id = state.g_task_graph.get_task(caller_task_id)["task_view"]["analysis_stage_id"]
            materialized = await driver.materialize_outputs(({
                "content_path": draft_path, "file_path": file_path, "producer": runtime__submit_shellcode.name,
                "source_file_path": file_graph.get_stage(source_stage_id)["relative_path"],
                "source_task_id": caller_task_id, "edge_kind": EDGE_KIND_BRANCH,
                "edge_attributes": {"request_analysis": False, "description": "Bytes declared as shellcode"},
                "identification": {"kind": IDENTIFICATION_KIND_DECLARED, "family": FAMILY_SHELLCODE}},))
            stage_result = materialized["stage_results"][0]
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                return build_failed(f"{stage_result['relative_path']} could not be registered: {stage_result['detail']}; nothing was overwritten or renamed; use a different path", ())
            # A branch request yields a new branch or a content-reuse link; either edge targets the actual Stage.
            stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
        await driver.wait_object_preparation(stage_id)
        stage = file_graph.get_stage(stage_id)
        relative_path = stage["relative_path"]
        if stage["family"] not in (FAMILY_UNKNOWN, FAMILY_SHELLCODE):
            return build_failed(f"{relative_path} is already identified as {stage['family']}; only unknown or shellcode files can be declared as shellcode; "
                                "to analyze it use runtime__analyze_targets", ())
        emulation_attributes = find_emulation_attributes(stage_id)
        if architecture is None:
            architecture = emulation_attributes.get("architecture")
        if entry_offset is None:
            entry_offset = emulation_attributes.get("entry_offset")
        if architecture is None or entry_offset is None:
            return build_failed(f"{relative_path} has no reusable emulation architecture or entry; give architecture and entry_offset explicitly; "
                                "the registered file is kept and no task was accepted", ())
        # Declaring replaces the object's data with Shellcode data and prepares it afresh.
        await driver.redeclare_object(stage_id, FAMILY_SHELLCODE, caller_task_id)
        route = state.g_registry.ROUTE_REGISTRY[FAMILY_SHELLCODE]
        execution = await state.g_analysis_session_manager.execute_tool(
            state.g_registry.REACT_ANALYSIS_UNITS_BY_ID[route[-1]].react_type, stage_id, "ida__initialize_raw_code",
            {"architecture": architecture, "base_address": emulation_attributes.get("base_address", RAW_CODE_BASE_ADDRESSES[architecture]),
             "entry_offset": entry_offset, "api_pointers": emulation_attributes.get("api_pointers", [])})
        if execution.result["status"] != TOOL_STATUS_OK:
            return build_failed(f"the address space of {relative_path} could not be built as {architecture}: {execution.result['detail']}; "
                                "the registered file and declaration are kept and no task was accepted", execution.diagnostics)
        async with state.g_task_admission_lock:
            admission = driver.check_task_admission(stage_id)
            if not admission["status"]:
                return build_failed(f"the address space of {relative_path} is configured, but no task was accepted: {admission['detail']}", execution.diagnostics)
            (submission,) = await state.g_task_graph.submit_tasks(
                caller_task_id, ({"stage_id": stage_id, "edge_attributes": {"reason": arguments["reason"]}},))
        if not submission["status"]:
            return build_failed(f"the address space of {relative_path} is configured, but no task was accepted: {submission['detail']}", execution.diagnostics)
        await driver.settle_object_branches(stage_id, submission["task_id"])
    return ToolExecution({"status": TOOL_STATUS_OK, "accepted_task_id": submission["task_id"], "detail": describe_hand_off(submission["task_id"], relative_path)}, diagnostics=execution.diagnostics)


# 仿真边的 producer：写方是 IDA 的 ida__emulate，读方按它筛选仿真边；L3 不能导入 L4，取值由这里唯一持有，须等于该工具名。
EMULATION_EDGE_PRODUCER = "ida__emulate"


def find_emulation_attributes(stage_id: StageId) -> dict[str, object]:
    # Only snapshot edges carry architecture, base_address and api_pointers; guest-written file edges of the same producer
    # carry none of them. entry_offset is present only on executed snapshots.
    stage_number = read_id_number(stage_id)
    attributes = {}
    for edge in state.g_file_graph.list_edges():
        if (edge["producer"] == EMULATION_EDGE_PRODUCER and "architecture" in edge["attributes"]
                and split_edge_id(edge["edge_id"])["target_number"] == stage_number):
            attributes = edge["attributes"]
            if "entry_offset" in attributes:
                break
    return attributes


def build_failed(detail: str, diagnostics: tuple[Diagnostic, ...]) -> ToolExecution:
    return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": detail}, diagnostics=diagnostics)
