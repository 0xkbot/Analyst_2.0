import itertools
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path, PurePosixPath

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import (
    FAMILY_SHELLCODE,
    IDENTIFICATION_KIND_CONTENT,
    IDENTIFICATION_KIND_DECLARED,
    PE_CARRIER_FAMILIES,
    UNIX_CODE_FAMILIES,
)
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    RAW_CODE_ARCHITECTURE_X64,
    RAW_CODE_ARCHITECTURE_X86,
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    TOOL_STATUS_LIMITED,
    TOOL_STATUS_OK,
    Diagnostic,
    StageId,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH, EDGE_KIND_LINK
from analyst.core.llm.prompt import escape_line_value
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.render import render_tsv
from analyst.core.runtime.tools.run_script import WRITTEN_DUPLICATE, WRITTEN_NEW
from analyst.core.runtime.tools.submit_shellcode import EMULATION_EDGE_PRODUCER, build_failed
from analyst.core.runtime.tools.tasks import describe_hand_off
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import ensure_workspace_dir
from analyst.units.native.ida.contract import (
    IDA_EMULATION_WRITE_BACK_HANDLER,
    IDA_INVENTORY_HANDLER,
    IDA_REACT_TYPE,
    IDA_RESOLVE_TARGET_HANDLER,
    IDA_STAGE_SEGMENT_NAME_PREFIX,
)

_EMULATION_WALL_MARGIN_S = 15.0

_EMULATED_ARCHITECTURES = frozenset({RAW_CODE_ARCHITECTURE_X86, RAW_CODE_ARCHITECTURE_X64})
_EXECUTED = "executed"
_COMPLETE_TERMINAL_REASONS = frozenset({"normal_exit", "idle_loop"})
# The analysis content directory is projected under one guest directory, keeping every published relative path.
_GUEST_ROOT = "C:\\Users\\Public\\Downloads"
_EMULATOR_MEMORY_BYTES = 4 * 1024 ** 3
_EMULATOR_FILE_SIZE_BYTES = 1024 ** 3

_BLOCK_COLUMNS = ("file_path", "outcome", "family", "final_snapshot", "size", "region_kind", "snapshot_source", "base_address", "entry_offset",
                  "architecture", "permissions", "writer_pc", "writer_api", "api_pointers", "similar_to")
# 跨仿真的提交相似度与仿真器同一调用内的快照归并取值相同：同长度，两份都为零的字节不计，差异字节不超过有效字节的 1/64。
_SIMILARITY_DIFFERING_BYTE_RATIO = 64
_DELAY_LOOP_COLUMNS = ("anchor_pc", "counter_register", "before_value", "after_value", "skipped_iterations")
_FILE_REQUEST_COLUMNS = ("api", "guest_path", "resolution")
_GUEST_FILE_COLUMNS = ("file_path", "outcome", "family", "guest_path", "size", "projected")
_REGISTER_COLUMNS = ("register", "value")
_CALL_STACK_COLUMNS = ("stack_address", "return_address", "location")
_API_SUMMARY_COLUMNS = ("name", "dispatch", "count", "distinct_arguments", "call_sites")
_LOADER_CALL_COLUMNS = ("name", "result", "count", "last_arguments", "last_call_site", "syscall_number")
_LOADER_EVIDENCE_APIS = frozenset({
    "NtOpenFile", "NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection", "NtQueryVirtualMemory",
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtQueryInformationProcess", "NtSetInformationProcess",
    "NtSetInformationThread", "NtQuerySystemInformation",
})
_EXCEPTION_COLUMNS = ("event_index", "code", "address", "parameters", "context_rip", "context_rsp", "outcome", "resume_rip", "detail")
_EXCEPTION_FAILURE_COLUMNS = ("event_index", "code", "address", "parameters", "context_rip", "context_rsp",
                              "search_rip", "search_rsp", "terminal_reason", "detail")
_BEHAVIOR_CALL_COLUMNS = ("name", "arguments", "result", "repeat_count")
_BEHAVIOR_CALL_ROWS_PER_API = 50
_SAMPLE_OUTPUT_CHARACTERS = 4096
# The only calls whose arguments reach the model: process start, file creation, registry writes and network
# contact. Everything else (loader resolution, heap, time, environment) is loop plumbing the summary already counts.
_BEHAVIOR_API_PATTERN = re.compile(
    r"(?:CreateProcess(?:AsUser|WithLogon|WithToken|Internal)?[AW]|NtCreateUserProcess|ZwCreateUserProcess"
    r"|NtCreateProcess(?:Ex)?|ZwCreateProcess(?:Ex)?|ShellExecute(?:Ex)?[AW]|WinExec"
    r"|CreateFile[AW]|NtCreateFile|ZwCreateFile|CopyFile(?:Ex)?[AW]|MoveFile(?:Ex)?[AW]|DeleteFile[AW]"
    r"|CreateDirectory[AW]"
    r"|RegCreateKey(?:Ex)?[AW]|RegOpenKey(?:Ex)?[AW]|RegSetValue(?:Ex)?[AW]|RegSetKeyValue[AW]"
    r"|NtSetValueKey|ZwSetValueKey"
    r"|connect|WSAConnect|bind|sendto|WSASendTo|gethostbyname|getaddrinfo|GetAddrInfoW|DnsQuery_[AW]"
    r"|InternetOpenUrl[AW]|InternetConnect[AW]|HttpOpenRequest[AW]|HttpSendRequest(?:Ex)?[AW]"
    r"|WinHttpConnect|WinHttpOpenRequest|WinHttpSendRequest|URLDownloadToFile[AW]|URLDownloadToCacheFile[AW]"
    r"|URLOpenBlockingStream[AW])\Z")


async def handle_emulate(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_graph = state.g_file_graph
    file_path = arguments["file_path"]
    stage_id = file_graph.get_stage_id_by_relative_path(file_path)
    if stage_id is None:
        return build_failed(f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files", ())
    stage = file_graph.get_stage(stage_id)
    if stage["family"] in UNIX_CODE_FAMILIES:
        return build_failed(f"Emulation only covers Windows x86/x64; {file_path} is {stage['family']}, nothing was executed; "
                             "continue static analysis with function bodies, cross-references and byte reads", ())
    inventory_execution = await state.g_analysis_session_manager.execute_tool(
        IDA_REACT_TYPE, stage_id, IDA_INVENTORY_HANDLER, {})
    diagnostics = inventory_execution.diagnostics
    inventory = inventory_execution.result
    if inventory["status"] == TOOL_STATUS_FAILED:
        return build_failed(f"Load facts of the current IDB could not be read, nothing was emulated: {inventory['detail']}", diagnostics)
    if "architecture" not in inventory:
        # 未配置裸码的可见事实：被别的任务受理，或由调用方配置。
        entry_task_id = read_entry_task_id(stage_id)
        configuration = (describe_accepting_task(file_path, entry_task_id) if entry_task_id is not None and entry_task_id != caller_task_id
                         else f"the architecture and entry of {file_path} are not configured; configure them with ida__install_entry")
        return build_failed(f"Nothing was emulated: {configuration}", diagnostics)
    if inventory["architecture"] not in _EMULATED_ARCHITECTURES:
        return build_failed(f"The current IDB architecture is {inventory['architecture']} and emulation only covers Windows x86/x64; "
                             "nothing was executed; continue with static analysis", diagnostics)
    # 名字表只在 worker 的 IDB 里，地址参数由它按 ida 工具的统一规则解析。
    resolve_execution = await state.g_analysis_session_manager.execute_tool(
        IDA_REACT_TYPE, stage_id, IDA_RESOLVE_TARGET_HANDLER, {"target": arguments["entry_address"]})
    diagnostics = (*diagnostics, *resolve_execution.diagnostics)
    if resolve_execution.result["status"] == TOOL_STATUS_FAILED:
        return build_failed(f"entry_address: {resolve_execution.result['detail']}; nothing was executed", diagnostics)
    entry_address = int(resolve_execution.result["address"], 16)
    is_shellcode = stage["family"] == FAMILY_SHELLCODE
    # A raw-code IDB holds the bound Stage's bytes in its stage_<n> segment, whose start is the real load base.
    segments = [(int(segment["start_address"], 16), int(segment["end_address"], 16))
                for segment in inventory["segments"]
                if not is_shellcode or segment["name"].startswith(IDA_STAGE_SEGMENT_NAME_PREFIX)]
    entry_segments = [segment for segment in segments if segment[0] <= entry_address < segment[1]]
    if not entry_segments:
        return build_failed(f"{entry_address:#x} is not inside the loaded address space of {file_path}, nothing was executed; "
                             "pick an entry EA within the loaded segments", diagnostics)
    base_address = entry_segments[0][0] if is_shellcode else int(inventory["image_base"], 16)
    # One directory per call: the guest only sees these copies, never the content store or other workspace files.
    call_dir = Path(tempfile.mkdtemp(prefix="emulate-", dir=ensure_workspace_dir(state.g_analysis_dir, caller_task_id)))
    try:
        host_files_dir = call_dir / "host_files"
        output_dir = call_dir / "output"
        output_dir.mkdir()
        # Every published file keeps its relative path under one guest root, so "own directory + sibling name" resolves.
        filesystem = []
        for node in file_graph.list_nodes():
            for published_stage in file_graph.list_stages_of_node(node["node_id"]):
                host_path = host_files_dir / published_stage["relative_path"]
                host_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(state.g_content_dir / published_stage["relative_path"], host_path)
                filesystem.append({"guest_path": _build_guest_path(published_stage["relative_path"]),
                                   "host_path": str(host_path)})
        emulation_wall_s = float(state.g_settings["emulation_wall_s"])
        request: dict[str, object] = {
            "content_path": str(host_files_dir / stage["relative_path"]), "host_files_dir": str(host_files_dir),
            "load": {"base_address": f"{base_address:#x}", "entry_offset": f"{entry_address - base_address:#x}"},
            "architecture": inventory["architecture"],
            "filesystem": {"cwd": _GUEST_ROOT, "module_path": _build_guest_path(stage["relative_path"]),
                           "entries": filesystem},
            "max_wall_seconds": emulation_wall_s, "output_dir": str(output_dir)}
        if is_shellcode:
            # Climb the confirmed source relation; the first PE ancestor is the resource host only when it is unambiguous.
            ancestor_stage_id = stage_id
            while True:
                origin_number = read_id_number(file_graph.get_node_of_stage(ancestor_stage_id)["origin_stage_id"])
                source_stage_ids = {build_id(STAGE_ID_PREFIX, split_edge_id(edge['edge_id'])["source_number"]) for edge in file_graph.list_edges()
                                    if edge["kind"] in (EDGE_KIND_BRANCH, EDGE_KIND_LINK)
                                    and split_edge_id(edge["edge_id"])["target_number"] == origin_number
                                    and split_edge_id(edge["edge_id"])["source_number"] != origin_number}
                if len(source_stage_ids) != 1:
                    break
                ancestor_stage_id = source_stage_ids.pop()
                resource_stage = file_graph.get_stage(ancestor_stage_id)
                if resource_stage["family"] in PE_CARRIER_FAMILIES:
                    request["resource_module"] = {"module_name": PurePosixPath(resource_stage["relative_path"]).name,
                                                  "host_path": str(host_files_dir / resource_stage["relative_path"])}
                    break
        # The request grows with every published file; a single argv string is capped at 128 KiB by execve.
        request_path = call_dir / "request.json"
        request_path.write_text(json.dumps(request, ensure_ascii=False), encoding="utf-8")
        child_wall_s = emulation_wall_s + _EMULATION_WALL_MARGIN_S
        child = await state.g_process_pool.run_child({
            # -I resolves the installed emulate package; the call directory holding sample copies never shadows it.
            "argv": [sys.executable, "-I", "-m", "emulate", str(request_path)],
            "limits": {"wall_s": child_wall_s, "cpu_s": child_wall_s, "memory_bytes": _EMULATOR_MEMORY_BYTES,
                       "file_size_bytes": _EMULATOR_FILE_SIZE_BYTES, "fence": FENCE_DENY_NETWORK},
            "cwd": str(call_dir), "env": {}})
        diagnostics = (*diagnostics, *child["diagnostics"])
        # The writer has stopped either way; a kill does not void an envelope it completely wrote before.
        try:
            envelope = json.loads(child.get("stdout", b""))
        except ValueError as error:
            rejection = f"stdout is not JSON: {error}"
            driver.record_problem(caller_task_id, file_path, "ida__emulate obtained no emulation result",
                                  f"The emulator did not deliver a complete receipt envelope ({rejection}); no emulation output was registered; see the debug log for the scene.")
            # 中文译文：仿真器未交付完整回执（原因），未登记任何产物。
            return build_failed(f"The emulator did not deliver a complete receipt envelope ({rejection}); no outputs were registered", (
                *diagnostics, {"source": EMULATION_EDGE_PRODUCER, "message": "emulator envelope not obtained",
                               "detail": f"{rejection}\nexit_code: {child.get('exit_code')}\n"
                                         f"stdout head: {child.get('stdout', b'')[:4096]!r}"}))
        diagnostics = (*diagnostics, {"source": EMULATION_EDGE_PRODUCER, "message": "emulator diagnostics",
                                      "detail": json.dumps(envelope["diagnostics"], ensure_ascii=False)})
        facts = envelope["facts"]
        # Outputs are registered blocks first, guest files after; written_rows keeps that order.
        identify_diagnostics: tuple[Diagnostic, ...] = ()
        output_requests = []
        blocks = facts["blocks"]
        outputs = [*((block["workspace_file_name"], block, None) for block in blocks),
                   *((written["workspace_file_name"], None, written) for written in facts["guest_written_files"])]
        emulation = f"emulating {stage['relative_path']} from entry {entry_address:#x}"
        for file_name, block, written in outputs:
            content_path = output_dir / file_name
            output_request = {"content_path": content_path, "producer": EMULATION_EDGE_PRODUCER, "source_file_path": stage["relative_path"],
                              "source_task_id": caller_task_id, "edge_kind": EDGE_KIND_BRANCH,
                              "edge_attributes": {"request_analysis": False, "description": f"file written to {written['guest_path']} during {emulation}"}
                              if block is None else {}, "identification": {"kind": IDENTIFICATION_KIND_CONTENT}}
            if block is not None:
                origin = block["origin"]
                is_executed = block["admission"] == _EXECUTED
                # Outputs only enter the graph: whether one is a payload to hand off is the caller task's judgment.
                if is_executed:
                    similar_path = _find_similar_snapshot(content_path.read_bytes())
                    if similar_path is not None:
                        block["similar_to"] = similar_path
                output_request["edge_attributes"] = {
                    "request_analysis": False, "description": _describe_snapshot(block, emulation, is_executed),
                    "architecture": origin["architecture"], "base_address": int(origin["base_address"], 16),
                    "final_snapshot": block["final_snapshot"],
                    # 下游首建裸码库时按它给快照里的 API 指针槽命名；native.memfix 重建 PE 快照时按它建导入表。
                    "api_pointers": [{**pointer, "offset": int(pointer["offset"], 16)} for pointer in block["api_pointers"]]}
                if is_executed:
                    output_request["edge_attributes"]["entry_offset"] = int(origin["entry_offset"], 16)
                    identification = (await identify_files(
                        [str(content_path)], state.g_settings["format_parse_wall_s"], state.g_process_pool))[0]
                    identify_diagnostics = (*identify_diagnostics, *identification["diagnostics"])
                    output_request["file_identification"] = identification
                    if identification.get("family") not in PE_CARRIER_FAMILIES:
                        output_request["identification"] = {"kind": IDENTIFICATION_KIND_DECLARED, "family": FAMILY_SHELLCODE}
            # A second emulation of the same object may hand over a same-named snapshot with other bytes: registered
            # names get a running suffix; identical bytes dedupe to the existing Stage inside FileGraph anyway.
            output_file_path = f"{stage['relative_path']}.emulated/{file_name}"
            for suffix in itertools.count(2):
                if file_graph.get_stage_id_by_relative_path(output_file_path) is None:
                    break
                output_file_path = f"{stage['relative_path']}.emulated/{PurePosixPath(file_name).stem}_{suffix}{PurePosixPath(file_name).suffix}"
            output_request["file_path"] = output_file_path
            output_requests.append(output_request)
        materialized = await driver.materialize_outputs(tuple(output_requests))
        stage_results = materialized["stage_results"]
        submitted_tasks = materialized["submitted_tasks"]
        task_ids = {task["file_path"]: task["task_id"] for task in submitted_tasks}
        written_rows = []
        for stage_result in stage_results:
            # Paths are unique per content, so a conflict is a producer bug and fails here as KeyError.
            edge = stage_result["edge"]
            target = file_graph.get_stage(build_id(STAGE_ID_PREFIX, split_edge_id(edge['edge_id'])["target_number"]))
            row = {"file_path": target["relative_path"], "outcome": WRITTEN_DUPLICATE if edge["kind"] == EDGE_KIND_LINK else WRITTEN_NEW,
                   "family": target["family"]}
            if target["relative_path"] in task_ids:
                row["task_id"] = task_ids[target["relative_path"]]
            written_rows.append(row)
    finally:
        shutil.rmtree(call_dir)
    # 仿真观测由这里写进当前 IDB，不等模型照着回执去写。
    write_back_execution = await state.g_analysis_session_manager.execute_tool(
        IDA_REACT_TYPE, stage_id, IDA_EMULATION_WRITE_BACK_HANDLER,
        {"api_pointers": facts["api_pointers"]})
    diagnostics = (*diagnostics, *write_back_execution.diagnostics)
    is_complete = child["status"] and facts["terminal_reason"] in _COMPLETE_TERMINAL_REASONS
    head = [f"# terminal_reason: {facts['terminal_reason']}",
            f"# terminal_detail: {escape_line_value(facts['terminal_detail'])}",
            # 中文译文：执行指令数为近似值；0 不证明没有执行指令。
            f"# executed_instructions: {facts['executed_instructions']} (approximate; 0 does not prove none ran)",
            f"# wall_ms: {facts['wall_ms']}"]
    head += [f"# {key}: {facts[key]}" for key in ("fail_pc", "fail_address") if key in facts]
    if "process_exit_code" in facts:
        head.append(f"# process_exit_code: {facts['process_exit_code']} (guest status; does not establish business success)")
    if "trigger_instruction" in facts:
        trigger = facts["trigger_instruction"]
        head.append(f"# trigger_instruction: {trigger['address']} {escape_line_value(trigger['instruction'])} "
                    f"({escape_line_value(trigger['location'])})")
    elif "fail_pc" in facts:
        head.append("# trigger_instruction: not identifiable at the scene - the fault location was not entered via call; entry via ret or jmp leaves no trace on the stack")
    block_rows = []
    for block, written in zip(blocks, written_rows[:len(blocks)], strict=True):
        row = {"final_snapshot": block["final_snapshot"], "size": block["size"], "region_kind": block["region_kind"],
               "snapshot_source": block["admission"], **block["origin"], "api_pointers": len(block["api_pointers"]),
               "file_path": written["file_path"], "outcome": written["outcome"], "family": written["family"]}
        if "writer" in block:
            row.update({f"writer_{key}": value for key, value in block["writer"].items()})
        if "similar_to" in block:
            row["similar_to"] = block["similar_to"]
        block_rows.append(row)
    guest_rows = [{**guest_file, "file_path": written["file_path"], "outcome": written["outcome"], "family": written["family"]}
                  for guest_file, written in zip(facts["guest_written_files"], written_rows[len(blocks):], strict=True)]
    block_body = render_tsv(block_rows, _BLOCK_COLUMNS)
    if block_rows:
        # 中文译文：同一次运行中基址相同的快照属于同一块分配；final_snapshot 为 false 表示首次执行快照，为 true 表示收尾快照。
        block_notes = ["# snapshots sharing base_address within this run belong to one allocation; final_snapshot=false marks first execution, true marks run end"]
        if any("similar_to" in row for row in block_rows):
            # 中文译文：similar_to 指向更早一次运行中近乎相同的快照。
            block_notes.append("# similar_to identifies a nearly identical snapshot from an earlier run")
        block_body = "\n".join([*block_notes, block_body])
    guest_body = render_tsv(guest_rows, _GUEST_FILE_COLUMNS)
    if any(row["projected"] for row in guest_rows):
        # 中文译文：projected=true 表示既有文件被重写。
        guest_body = "# projected=true means an existing file was rewritten\n" + guest_body
    api_calls = facts["api_calls"]
    api_summaries: dict[tuple[str, str], dict] = {}
    for call in api_calls:
        summary = api_summaries.setdefault((call["name"], call["dispatch"]), {
            "name": call["name"], "dispatch": call["dispatch"], "count": 0, "arguments": set(), "sites": {}})
        summary["count"] += 1
        summary["arguments"].add(call["arguments"])
        if "call_site" in call:
            summary["sites"][call["call_site"]] = None
    loader_calls: dict[tuple[str, str], dict] = {}
    for call in api_calls:
        name = call["name"].rsplit(".", 1)[-1]
        canonical = "Nt" + name[2:] if name.startswith("Zw") else name
        if canonical not in _LOADER_EVIDENCE_APIS:
            continue
        result = call["result"] if "result" in call else "not returned"
        row = loader_calls.setdefault((call["name"], result), {
            "name": call["name"], "result": result, "count": 0})
        row["count"] += 1
        row["last_arguments"] = call["arguments"]
        if "call_site" in call:
            row["last_call_site"] = call["call_site"]
        if "syscall" in call:
            row["syscall_number"] = call["syscall"]["number"]
    # One row per distinct (name, arguments) in first-occurrence order; a per-API cap bounds argument-varying loops.
    behavior_rows: dict[tuple[str, str], dict] = {}
    distinct_per_api: dict[str, int] = {}
    omitted_count = 0
    for call in api_calls:
        if not _BEHAVIOR_API_PATTERN.fullmatch(call["name"].rsplit(".", 1)[-1]):
            continue
        key = (call["name"], call["arguments"])
        if key in behavior_rows:
            behavior_rows[key]["repeat_count"] += 1
            continue
        if distinct_per_api.get(call["name"], 0) >= _BEHAVIOR_CALL_ROWS_PER_API:
            omitted_count += 1
            continue
        distinct_per_api[call["name"]] = distinct_per_api.get(call["name"], 0) + 1
        behavior_rows[key] = {"name": call["name"], "arguments": call["arguments"], "repeat_count": 1}
        if "result" in call:
            behavior_rows[key]["result"] = call["result"]
    sample_output = "".join(call["output"] for call in api_calls if "output" in call)
    omitted_characters = len(sample_output) - _SAMPLE_OUTPUT_CHARACTERS
    sample_text = ("\n".join(escape_line_value(line) for line in sample_output[:_SAMPLE_OUTPUT_CHARACTERS].split("\n"))
                   if sample_output else "")
    if omitted_characters > 0:
        sample_text = f"# output_characters_omitted: {omitted_characters}\n{sample_text}"
    registers = _render_section("final_registers", render_tsv([{"register": register, "value": value}
                                                                for register, value in facts["final_registers"].items()],
                                                               _REGISTER_COLUMNS), "no register records")
    # A fault reads as one scene: trigger instruction, call stack and the registers its operands refer to.
    is_fault = "call_stack" in facts
    sections = []
    if is_fault:
        call_stack_body = render_tsv(facts["call_stack"], _CALL_STACK_COLUMNS) if facts["call_stack"] else ""
        if call_stack_body:
            # 中文译文：调用栈按最内层在前排列，可能包含过期返回地址。
            call_stack_body = "# innermost first; may include stale return addresses\n" + call_stack_body
        sections = [_render_section("call_stack", call_stack_body, "no return address found on the stack"), registers]
    sections += [
        _render_section("blocks", block_body, "no snapshots"),
        _render_section("loader_call_results", render_tsv(list(loader_calls.values()), _LOADER_CALL_COLUMNS), "no loader calls"),
        *_render_exception_events(facts["exception_events"]),
        _render_section("delay_loop_skips", render_tsv(facts["delay_loop_skips"], _DELAY_LOOP_COLUMNS), "no fast-forwards"),
        _render_section("coverage_gaps", "\n".join(escape_line_value(gap) for gap in facts["coverage_gaps"]), "no coverage gaps"),
        _render_section("file_requests", render_tsv(facts["file_requests"], _FILE_REQUEST_COLUMNS), "no requests"),
        _render_section("guest_written_files", guest_body, "no written files"),
        *([] if is_fault else [registers]),
        _render_section("api_call_summary", "\n".join(filter(None, [
            f"# api_calls_total: {len(api_calls)}",
            render_tsv([{**summary, "distinct_arguments": len(summary["arguments"]), "call_sites": " ".join(summary["sites"])}
                        for summary in api_summaries.values()], _API_SUMMARY_COLUMNS)])), ""),
        _render_section("behavior_call_arguments", "\n".join(filter(None, [
            f"# behavior_calls_omitted: {omitted_count}" if omitted_count else "",
            render_tsv(list(behavior_rows.values()), _BEHAVIOR_CALL_COLUMNS)])), "no process, file, registry or network calls"),
        _render_section("sample_output", sample_text, "no standard stream or console output"),
    ]
    hand_offs = [describe_hand_off(row["task_id"], row["file_path"]) for row in written_rows if "task_id" in row]
    if hand_offs:
        sections.append("hand_offs:\n" + "\n".join(hand_offs))
    content = "\n".join(head) + "\n" + "\n\n".join(sections)
    if is_complete:
        return ToolExecution({"status": TOOL_STATUS_OK}, (content,), (*diagnostics, *identify_diagnostics))
    stop = (f"the run stopped with terminal_reason={facts['terminal_reason']} before a normal exit or idle loop; behavior after the stop was not observed"
            if facts["terminal_reason"] not in _COMPLETE_TERMINAL_REASONS else
            "the emulator process did not end normally after writing its complete receipt; the delivered run is kept")
    return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": stop}, (content,), (*diagnostics, *identify_diagnostics))


def _render_exception_events(events: list[dict]) -> list[str]:
    rows, failures = [], []
    for index, event in enumerate(events):
        rows.append({**event, "event_index": index,
                     **({"parameters": " ".join(event["parameters"])} if "parameters" in event else {})})
        if "dispatch_failure" in event:
            failure = event["dispatch_failure"]
            failures.append({**failure, "event_index": index,
                             **({"parameters": " ".join(failure["parameters"])} if "parameters" in failure else {})})
    return [_render_section("exception_events", render_tsv(rows, _EXCEPTION_COLUMNS), "no guest exceptions"),
            _render_section("exception_dispatch_failures", render_tsv(failures, _EXCEPTION_FAILURE_COLUMNS),
                            "no exception dispatch failures")]


def _build_guest_path(relative_path: str) -> str:
    return f"{_GUEST_ROOT}\\{relative_path.replace('/', '\\')}"


def describe_accepting_task(file_path: str, task_id: TaskId) -> str:
    return f"{file_path} is accepted by {task_id}; its architecture and entry are configured by that task"


def read_entry_task_id(stage_id: StageId) -> TaskId | None:
    entry_task = state.g_task_graph.get_node_entry_task(state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
    return None if entry_task is None else entry_task["task_id"]


def _describe_snapshot(block: dict, emulation: str, is_executed: bool) -> str:
    origin = block["origin"]
    parts = [f"memory snapshot taken while {emulation}: {origin['architecture']} region at {origin['base_address']}"]
    if "writer" in block:
        parts.append(f" written by code at {block['writer']['pc']}" if "pc" in block["writer"] else f" written by API {block['writer']['api']}")
    if is_executed:
        parts.append(f", execution entered at entry offset {origin['entry_offset']}")
    parts.append("; final snapshot of this allocation" if block["final_snapshot"] else "; not the final snapshot of this allocation")
    return "".join(parts)


def _find_similar_snapshot(content: bytes) -> str | None:
    """此前任一次仿真已物化、同长度且高度相似的快照路径。参照是 ida__emulate 边的目标 Stage，
    在本批物化之前取，所以不含本次的块。"""
    file_graph = state.g_file_graph
    stage_numbers = sorted({split_edge_id(edge["edge_id"])["target_number"] for edge in file_graph.list_edges()
                            if edge["producer"] == EMULATION_EDGE_PRODUCER})
    for stage_number in stage_numbers:
        reference = file_graph.get_stage(build_id(STAGE_ID_PREFIX, stage_number))
        if reference["size"] == len(content) and _is_highly_similar(
                (state.g_content_dir / reference["relative_path"]).read_bytes(), content):
            return reference["relative_path"]
    return None


def _is_highly_similar(first: bytes, second: bytes) -> bool:
    left, right = int.from_bytes(first, "little"), int.from_bytes(second, "little")
    length = len(first)
    differing = length - (left ^ right).to_bytes(length, "little").count(0)
    significant = length - (left | right).to_bytes(length, "little").count(0)
    return differing * _SIMILARITY_DIFFERING_BYTE_RATIO <= significant


def _render_section(label: str, body: str, empty_text: str) -> str:
    # Single-line empty notes read inline; tables and multi-line text start below their label.
    return f"{label}:\n{body}" if body else f"{label}: {empty_text}"

