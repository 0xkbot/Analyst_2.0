import re

from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.llm.prompt import escape_line_value, render_tsv_rows
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.units.native.ida.contract import (
    IDA_DECOMPILE_VIEW_PSEUDOCODE,
    IDA_DECOMPILE_VIEWS,
    IDA_ENTRY_POINT_EXPORT,
    IDA_ENTRY_POINT_IMAGE,
    IDA_ENTRY_POINT_TLS_CALLBACK,
    IDA_ENTRY_POINT_USER,
)
from analyst.units.native.ida.worker.handlers.common import (
    CHECKPOINT_FAILED_DETAIL,
    UNCONFIGURED_RAW_CODE_DETAIL,
    build_exception_execution,
    build_failed_execution,
    build_file_offset_lines,
    build_windows,
    is_library_function,
    is_unconfigured_raw_code,
    join_xref_types,
    read_semantic_name,
    resolve_target_address,
    resolve_xref_type,
)
from analyst.units.native.ida.worker.handlers.memory import count_readable
from analyst.units.native.ida.worker.handlers.strings import build_string_record, read_string_index
from analyst.units.native.ida.worker.handlers.symbols import (
    list_init_table_functions,
    map_file_offset,
    read_export_rows,
    read_import_index,
)
from analyst.units.native.ida.worker.idalib import (
    ida_auto,
    ida_bytes,
    ida_entry,
    ida_funcs,
    ida_hexrays,
    ida_ida,
    ida_idaapi,
    ida_idp,
    ida_lines,
    ida_loader,
    ida_name,
    ida_segment,
    ida_typeinf,
    ida_ua,
    ida_xref,
    idautils,
)

_IDA_DECOMPILE_BODY_WINDOW_LINES = 2500

_FUNCTION_COLUMNS = ("address", "name", "size", "xref_count")
_STRING_COLUMNS = ("address", "value")
_DATA_REF_COLUMNS = ("address", "file_offset", "types", "name", "content_hex")
_DATA_PREVIEW_BYTES = 32
_ADDRESS_RANGE_PATTERN = re.compile(r"\s*(?:0[xX])?([0-9a-fA-F]+)\s*-\s*(?:0[xX])?([0-9a-fA-F]+)\s*")
# 就地建函数后只在入口周边等自动分析：全库 auto_wait 在大 blob 上极慢。不做最终分析：它会把刚删出数据定义的未探索字节
# 重新归为数据。
_CREATE_WAIT_BYTES = 64 * 1024
_MODEL_RENAME_FLAGS = ida_name.SN_NOCHECK | ida_name.SN_NOWARN
# 指向一处内存的 ctree 表达式：其值为该处读出的指针，数组类型除外（数组名即地址）。
_STATIC_LOCATION_OPERATIONS = frozenset({ida_hexrays.cot_obj, ida_hexrays.cot_ptr, ida_hexrays.cot_idx,
                                         ida_hexrays.cot_memref, ida_hexrays.cot_memptr})
_STACK_RECOVERY_WARNINGS = frozenset({
    ida_hexrays.WARN_BAD_CALL_SP, ida_hexrays.WARN_BAD_SP,
    ida_hexrays.WARN_BAD_STKPNT, ida_hexrays.WARN_UNBALANCED_STACK,
})


# ── ida__list_functions ───────────────────────────────────────────────────────────────────────

def list_entry_points(state) -> list[dict]:
    """[{address:int, type, name?}]；同址多角色分别保留。"""
    is_pe = ida_ida.inf_get_filetype() == ida_ida.f_PE
    start_address = ida_ida.inf_get_start_ea()
    entries: list[dict] = []
    if start_address != ida_idaapi.BADADDR:
        entries.append({"address": start_address, "type": IDA_ENTRY_POINT_IMAGE})
    for index in range(ida_entry.get_entry_qty()):
        ordinal = ida_entry.get_entry_ordinal(index)
        address = ida_entry.get_entry(ordinal)
        # PE 入口表里序号等于地址、又不是映像入口的项是 TLS 回调；裸码 install 登记的入口按映像入口交出。
        if ordinal != address or address == start_address:
            continue
        if is_pe:
            entries.append({"address": address, "type": IDA_ENTRY_POINT_TLS_CALLBACK})
        elif state.is_raw_code:
            entries.append({"address": address, "type": IDA_ENTRY_POINT_IMAGE})
    main_address = ida_ida.inf_get_main()
    if main_address != ida_idaapi.BADADDR:
        entries.append({"address": main_address, "type": IDA_ENTRY_POINT_USER})
    entries.extend({"address": row["address"], "type": IDA_ENTRY_POINT_EXPORT} for row in read_export_rows(state))
    for entry in entries:
        name = read_semantic_name(entry["address"])
        if name is not None:
            entry["name"] = name
    return entries


def apply_go_main_entry(state, go_language: dict) -> None:
    """Go 映像首建后按结构修正 runtime.main 并补用户入口。runtime.main 取语言符号的地址，其身份来自 funcID，
    IDB 中名字不是 runtime.main（IDA 或混淆器另起的名字）就改名；runtime 链接时不知道 main 包地址，经静态 funcval
    间接调用 main.main，解析到函数起点的间接调用目标恰好一个时即 main.main，名字不是 main.main 同样改名，并登记为
    IDA 的 main 供入口列表读取。"""
    symbols = go_language.get("symbols", [])
    runtime_main = next((map_file_offset(symbol["file_offset"]) for symbol in symbols if symbol["name"] == "runtime.main"), None)
    function = None if runtime_main is None else ida_funcs.get_func(runtime_main)
    if function is None or function.start_ea != runtime_main:
        return
    named_addresses = state.record.setdefault("analysis_named_addresses", [])
    if ida_name.get_name(runtime_main) != "runtime.main" and ida_name.set_name(runtime_main, "runtime.main", _MODEL_RENAME_FLAGS):
        named_addresses.append(runtime_main)
    main_address = None
    if ida_ida.inf_get_main() == ida_idaapi.BADADDR:
        # runtime.main 中解析到函数起点的间接调用目标，恰好一个时即 main.main。
        decompiled = decompile_function(function)
        static_targets = {}
        if decompiled["status"]:
            # {调用指令 EA: 目标函数入口}：调用目标表达式只由全局数据、常数、取址与解引用构成，逐层读映像中已装载的
            # 初始数据后落在函数起点。读取链上任一地址有代码写引用即不解析：静态初值可能在运行时被改写。
            collector = _CallCollector()
            collector.apply_to(decompiled["cfunc"].body, None)
            for call in collector.calls:
                callee_expression = call.x
                while callee_expression.op == ida_hexrays.cot_cast:
                    callee_expression = callee_expression.x
                is_direct = (callee_expression.op == ida_hexrays.cot_obj
                             and ida_bytes.is_code(ida_bytes.get_flags(callee_expression.obj_ea)))
                if is_direct or callee_expression.op == ida_hexrays.cot_helper:
                    continue
                reads: list[int] = []
                static_target = _evaluate_static_value(call.x, reads)
                target_function = None if static_target is None else ida_funcs.get_func(static_target)
                if reads and target_function is not None and target_function.start_ea == static_target:
                    static_targets[call.ea] = static_target
        call_targets = set()
        for item in idautils.FuncItems(function.start_ea):
            instruction = ida_ua.insn_t()
            if ida_ua.decode_insn(instruction, item) <= 0 or not ida_idp.is_call_insn(instruction):
                continue
            if not is_indirect_transfer(instruction):
                continue
            call_targets.update(target for target in idautils.CodeRefsFrom(item, False)
                                if (callee := ida_funcs.get_func(target)) is not None and callee.start_ea == target)
            if item in static_targets:
                call_targets.add(static_targets[item])
        main_address = next(iter(call_targets)) if len(call_targets) == 1 else None
    if main_address is not None:
        if ida_name.get_name(main_address) != "main.main" and ida_name.set_name(main_address, "main.main", _MODEL_RENAME_FLAGS):
            named_addresses.append(main_address)
        ida_ida.inf_set_main(main_address)
    state.write_record()
    state.indexes.clear()


def _is_library_or_thunk(function) -> bool:
    return is_library_function(function) or bool(function.flags & ida_funcs.FUNC_THUNK)


def list_incoming_thunks(state, address: int) -> list[int]:
    """往上逐层跳到 address 的跳板入口，近者在前；跳板按 calc_thunk_func_target 的直接目标归档，导入跳板的目标是 IAT 槽。"""
    if "thunks" not in state.indexes:
        thunks_by_target: dict[int, list[int]] = {}
        for entry in idautils.Functions():
            function = ida_funcs.get_func(entry)
            if function.flags & ida_funcs.FUNC_THUNK:
                thunks_by_target.setdefault(ida_funcs.calc_thunk_func_target(function)[0], []).append(entry)
        state.indexes["thunks"] = thunks_by_target
    members = [address]
    for current in members:
        for thunk in state.indexes["thunks"].get(current, ()):
            if thunk not in members:
                members.append(thunk)
    return members[1:]


def read_function_index(state) -> list[dict]:
    """首轮函数导航同序的完整索引 {address:int, name, size, xref_count, navigable}；xref_count 为沿跳板往上追溯到的顶层代码引用点
    个数：指向函数入口及各级跳板入口的代码引用点取并集，跳板里的跳转只是通道，所在函数是库函数的点不计，函数外的点计入；
    同一点不因经过几层跳板重复计数。与字符串的 code 引用同一口径。
    非导出入口角色在前，其余按 xref_count 降序、再按地址；navigable 为假的函数首轮不列、排在末尾：库函数（含首建按语言符号标记的系统库成员）、FUNC_THUNK 跳板、
    只作导出、IDA 自动命名（sub_ 等地址名按 has_dummy_name 判定，空函数 nullsub_ 只有名字可判）与加载器或 CRT 按表调用的
    初始化表函数（按地址判定，不论名字）。"""
    if "functions" not in state.indexes:
        roles = {entry["address"] for entry in list_entry_points(state) if entry["type"] != IDA_ENTRY_POINT_EXPORT}
        exports = {row["address"] for row in read_export_rows(state)}
        init_table_functions = set(list_init_table_functions(state))
        rows = []
        for address in idautils.Functions():
            function = ida_funcs.get_func(address)
            name = ida_funcs.get_func_name(address)
            rows.append({"address": address, "name": name, "size": ida_funcs.calc_func_size(function),
                         "xref_count": sum(1 for caller in map(ida_funcs.get_func, {
                             site for target in [address, *list_incoming_thunks(state, address)]
                             for site in idautils.CodeRefsTo(target, False)})
                                           if caller is None or not _is_library_or_thunk(caller)),
                         "navigable": address in roles or not (
                             _is_library_or_thunk(function) or address in exports
                             or ida_bytes.has_dummy_name(ida_bytes.get_flags(address)) or name.startswith("nullsub_") or address in init_table_functions)})
        state.indexes["functions"] = sorted(rows, key=lambda row: (
            row["address"] not in roles, not row["navigable"], -row["xref_count"], row["address"]))
    return state.indexes["functions"]


async def list_functions(state, query: str | None, address_range: str | None) -> ToolExecution:
    try:
        if is_unconfigured_raw_code(state):
            return build_failed_execution(UNCONFIGURED_RAW_CODE_DETAIL)
        rows = read_function_index(state)
        if address_range is not None:
            matched = _ADDRESS_RANGE_PATTERN.fullmatch(address_range)
            if matched is None or int(matched[1], 16) >= int(matched[2], 16):
                return build_failed_execution(
                    f"address_range={escape_line_value(address_range)} is not a hex range <lo>-<hi> (lower bound inclusive, upper bound exclusive, lo < hi); "
                    "nothing was queried; for example 0x401000-0x402000")
            rows = [row for row in rows if int(matched[1], 16) <= row["address"] < int(matched[2], 16)]
        if query is not None:
            rows = [row for row in rows if query.casefold() in row["name"].casefold()]
        if not rows:
            return ToolExecution({"status": TOOL_STATUS_OK}, ("No matching functions.",))
        records = render_tsv_rows([{**row, "address": f"{row['address']:#x}"} for row in rows], _FUNCTION_COLUMNS)
        windows = build_windows([f"# total: {len(rows)}"], [], [{"header": "\t".join(_FUNCTION_COLUMNS), "items": records}],
                                TOOL_WINDOW_MAX_BYTES, None)
        return ToolExecution({"status": TOOL_STATUS_OK}, tuple(window["content"] for window in windows))
    except Exception as exception:
        return build_exception_execution(exception)


# ── ida__decompile ─────────────────────────────────────────────────────────────────────

def decompile_function(function) -> dict:  # Result：True → {cfunc}，False → {detail}
    """反编译器整体不可用与仅当前函数失败分别说明。"""
    if not ida_hexrays.init_hexrays_plugin():
        return {"status": False, "detail": "The IDA decompiler is unavailable; no pseudocode obtained"}
    failure = ida_hexrays.hexrays_failure_t()
    try:
        # 调用方缓存可能保留被调用函数恢复类型之前的参数位宽。
        cfunc = ida_hexrays.decompile(function, failure, ida_hexrays.DECOMP_NO_CACHE)
    except ida_hexrays.DecompilationFailure as exception:
        return {"status": False, "detail": f"Decompiling function {function.start_ea:#x} failed ({escape_line_value(str(exception))}); no pseudocode obtained"}
    if cfunc is None:
        # Hex-Rays 的失败原因（如 positive sp value、call analysis failed）及出错地址是反分析手法的直接线索，原样交给模型。
        reason = failure.desc() if failure.code else ""
        where = f", error address {failure.errea:#x}" if failure.errea != ida_idaapi.BADADDR else ""
        return {"status": False, "detail": f"Decompiling function {function.start_ea:#x} failed ({escape_line_value(reason) or 'reason not obtained'}{where}); no pseudocode obtained"}
    return {"status": True, "cfunc": cfunc}


def format_disassembly_line(address: int) -> str:
    return f"{address:#x}  {ida_lines.tag_remove(ida_lines.generate_disasm_line(address, 0))}"


def follow_thunks(function) -> list:
    """跳板链上的函数，首项是请求所在函数；目标不是函数入口（导入槽、函数中部）或回到链上时停在当前跳板。"""
    chain = [function]
    while chain[-1].flags & ida_funcs.FUNC_THUNK:
        target, _ = ida_funcs.calc_thunk_func_target(chain[-1])
        callee = ida_funcs.get_func(target)
        if callee is None or callee.start_ea != target or any(item.start_ea == target for item in chain):
            break
        chain.append(callee)
    return chain


def is_indirect_transfer(instruction) -> bool:
    return ida_idp.is_indirect_jump_insn(instruction) or (
        ida_idp.is_call_insn(instruction) and instruction.Op1.type not in (ida_ua.o_near, ida_ua.o_far))


class _CallCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self) -> None:
        super().__init__(ida_hexrays.CV_FAST)
        self.calls: list = []

    def visit_expr(self, expression) -> int:
        if expression.op == ida_hexrays.cot_call and expression.ea != ida_idaapi.BADADDR:
            self.calls.append(expression)
        return 0


def _evaluate_static_value(expression, reads: list[int]) -> int | None:
    """表达式的静态值；reads 按读取顺序收集读过的数据地址。"""
    operation = expression.op
    if operation == ida_hexrays.cot_cast:
        return _evaluate_static_value(expression.x, reads)
    if operation == ida_hexrays.cot_num:
        return expression.numval()
    if operation == ida_hexrays.cot_ref:
        return _evaluate_static_address(expression.x, reads)
    if operation == ida_hexrays.cot_add:
        left, right = expression.x, expression.y
        if right.type.is_ptr():
            left, right = right, left
        base, offset = _evaluate_static_value(left, reads), _evaluate_static_value(right, reads)
        if base is None or offset is None:
            return None
        return base + offset * (left.type.get_ptrarr_objsize() if left.type.is_ptr() else 1)
    if operation in _STATIC_LOCATION_OPERATIONS:
        address = _evaluate_static_address(expression, reads)
        if address is None or expression.type.is_array():
            return address
        pointer_size = 8 if ida_ida.inf_is_64bit() else 4
        if not (ida_bytes.is_loaded(address) and ida_bytes.is_loaded(address + pointer_size - 1)):
            return None
        if any(xref.type == ida_xref.dr_W and ida_bytes.is_code(ida_bytes.get_flags(xref.frm)) for xref in idautils.XrefsTo(address)):
            return None
        reads.append(address)
        return ida_bytes.get_qword(address) if pointer_size == 8 else ida_bytes.get_dword(address)
    return None


def _evaluate_static_address(expression, reads: list[int]) -> int | None:
    operation = expression.op
    if operation == ida_hexrays.cot_obj:
        return expression.obj_ea
    if operation == ida_hexrays.cot_ptr:
        return _evaluate_static_value(expression.x, reads)
    if operation == ida_hexrays.cot_idx:
        base = (_evaluate_static_address(expression.x, reads) if expression.x.type.is_array()
                else _evaluate_static_value(expression.x, reads))
        index = _evaluate_static_value(expression.y, reads)
        return None if base is None or index is None else base + index * expression.type.get_size()
    if operation == ida_hexrays.cot_memref:
        base = _evaluate_static_address(expression.x, reads)
        return None if base is None else base + expression.m
    if operation == ida_hexrays.cot_memptr:
        base = _evaluate_static_value(expression.x, reads)
        return None if base is None else base + expression.m
    return None


def _build_relation_section(label: str, records: list[dict], columns: tuple[str, ...]) -> dict:  # build_windows 的组
    if not records:
        return {"header": f"{label}: none", "items": []}
    return {"header": f"{label}:\n" + "\t".join(columns), "items": render_tsv_rows(records, columns)}


async def decompile(state, address: str, view: str) -> ToolExecution:
    try:
        if view not in IDA_DECOMPILE_VIEWS:
            return build_failed_execution(f"view={escape_line_value(view)} is not one of {' / '.join(sorted(IDA_DECOMPILE_VIEWS))}")
        if is_unconfigured_raw_code(state):
            return build_failed_execution(UNCONFIGURED_RAW_CODE_DETAIL)
        resolved = resolve_target_address(address)
        if not resolved["status"]:
            return build_failed_execution(resolved["detail"])
        requested = resolved["value"]
        function = ida_funcs.get_func(requested)
        replaced_lines = []
        if function is None:
            # 请求地址不在函数里时就地建码建函数；被数据定义占用时先删掉那一项。建不成时 IDB 保持原状。
            segment = ida_segment.getseg(requested)
            if segment is None or not ida_bytes.is_loaded(requested):
                return build_failed_execution(f"{requested:#x} is not inside a loaded segment, so there are no bytes to decode; the IDB was not changed; retry with an EA inside a loaded segment")
            is_code = ida_bytes.is_code(ida_bytes.get_flags(requested))
            if not is_code and ida_ua.decode_insn(ida_ua.insn_t(), requested) <= 0:
                return build_failed_execution(f"The bytes at {requested:#x} are not an instruction of the current architecture; the IDB was not changed; use another entry address or first check the bytes with ida__read_bytes")
            if not state.save_checkpoint():
                return build_failed_execution(CHECKPOINT_FAILED_DETAIL)
            # IDA 只把未探索字节建成代码：请求地址与新函数直接 call 的目标落在数据定义里时，先整项删除再建函数，
            # 新建的函数再查自己的直接 call 目标，直到没有新的。数据定义只是 IDB 的分类，不决定字节是否执行；
            # 间接调用读取的指针槽与解不出指令的目标不动。
            pending = [requested]
            while pending:
                entry = pending.pop()
                if entry != requested and ida_funcs.get_func(entry) is not None:
                    continue
                data_head = ida_bytes.get_item_head(entry)
                data_flags = ida_bytes.get_flags(data_head)
                removed = ""
                if ida_bytes.is_data(data_flags):
                    data_size = ida_bytes.get_item_size(data_head)
                    ida_bytes.del_items(data_head, ida_bytes.DELIT_SIMPLE, data_size)
                    removed = (f"# replaced_data: the {'string literal' if ida_bytes.is_strlit(data_flags) else 'data item'} defined at {data_head:#x} "
                               f"({data_size} bytes) was removed")
                if not ida_bytes.is_code(ida_bytes.get_flags(entry)) and not ida_ua.create_insn(entry):
                    if entry == requested:
                        state.restore_checkpoint()
                        return build_failed_execution(f"IDA could not create the first instruction at {requested:#x}; the IDB was restored to its state before this call; retry with another entry address")
                    if removed:
                        replaced_lines.append(f"{removed} to create code at the call target {entry:#x}, but IDA could not create an instruction there; those bytes are now undefined")
                    continue
                if removed:
                    replaced_lines.append(f"{removed} so code could be created at {entry:#x}")
                ida_funcs.add_func(entry)
                ida_auto.plan_and_wait(entry, min(entry + _CREATE_WAIT_BYTES, ida_segment.getseg(entry).end_ea), False)
                created = ida_funcs.get_func(entry)
                if created is None:
                    continue
                for item in idautils.FuncItems(created.start_ea):
                    instruction = ida_ua.insn_t()
                    if (ida_ua.decode_insn(instruction, item) <= 0 or not ida_idp.is_call_insn(instruction)
                            or instruction.Op1.type not in (ida_ua.o_near, ida_ua.o_far)):
                        continue
                    target = ida_ua.map_code_ea(instruction, instruction.Op1)
                    if (ida_segment.getseg(target) is not None and ida_funcs.get_func(target) is None
                            and ida_bytes.is_data(ida_bytes.get_flags(ida_bytes.get_item_head(target)))
                            and ida_ua.decode_insn(ida_ua.insn_t(), target) > 0):
                        pending.append(target)
            state.indexes.clear()
            function = ida_funcs.get_func(requested)
            if function is None:
                # 建出代码、没有函数边界：从请求地址沿已建代码的控制流收集指令，跟顺序流与跳转，call 只跟返回后的顺序流。
                seen: set[int] = set()
                pending = [requested]
                while pending:
                    code_address = pending.pop()
                    if code_address in seen or not ida_bytes.is_code(ida_bytes.get_flags(code_address)):
                        continue
                    seen.add(code_address)
                    instruction = ida_ua.insn_t()
                    ida_ua.decode_insn(instruction, code_address)
                    targets = list(idautils.CodeRefsFrom(code_address, True))
                    if ida_idp.is_call_insn(instruction):
                        targets = [target for target in targets if target == code_address + instruction.size]
                    pending.extend(targets)
                body = [format_disassembly_line(code_address) for code_address in sorted(seen)]
                windows = build_windows(
                    [f"# body_total_lines: {len(body)}", *replaced_lines],
                    [f"# address: {requested:#x}", *build_file_offset_lines(requested)],
                    [{"header": "Body:", "items": body}], TOOL_WINDOW_MAX_BYTES, _IDA_DECOMPILE_BODY_WINDOW_LINES)
                return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": (
                    "reachable code was created but IDA could not determine the function boundary; the body is only disassembly collected along control flow from the requested address, without string or data reference tables; "
                    "it proves neither function boundaries nor complete behavior")}, tuple(window["content"] for window in windows))
        chain = follow_thunks(function)
        function = chain[-1]
        thunk_lines = []
        if len(chain) > 1:
            requested = function.start_ea
            thunk_lines.append("# thunk_path: " + " -> ".join(f"{item.start_ea:#x}" for item in chain))
        items = list(idautils.FuncItems(function.start_ea))
        window_lines = [*thunk_lines, f"# function_address: {function.start_ea:#x}", *build_file_offset_lines(function.start_ea),
                        f"# function_size: {ida_funcs.calc_func_size(function)}"]
        result = {"status": TOOL_STATUS_OK}
        body = None
        anchor = 0
        if view == IDA_DECOMPILE_VIEW_PSEUDOCODE:
            decompiled = decompile_function(function)
            if decompiled["status"]:
                cfunc = decompiled["cfunc"]
                body = [f"{index}: {ida_lines.tag_remove(line.line)}" for index, line in enumerate(cfunc.get_pseudocode())]
                if requested != function.start_ea:
                    # 伪代码里最接近且不越过请求地址的 EA 所在首行；没有映射项时回到第 0 行。
                    eamap = cfunc.get_eamap()
                    preceding = [mapped_address for mapped_address in eamap.keys() if mapped_address <= requested]
                    if preceding:
                        rows = [cfunc.find_item_coords(item)[1] for item in eamap[max(preceding)]]
                        anchor = min((row for row in rows if row >= 0), default=0)
                warnings = []
                for warning in cfunc.get_warnings():
                    if warning.id in _STACK_RECOVERY_WARNINGS:
                        where = f"{warning.ea:#x}: " if warning.ea != ida_idaapi.BADADDR else ""
                        warnings.append(where + escape_line_value(warning.text))
                if warnings:
                    result = {"status": TOOL_STATUS_LIMITED, "detail": (
                        "pseudocode obtained, but stack or call argument recovery is limited (" + "; ".join(warnings)
                        + "); the body is kept; verify key arguments and operations in IDA's disassembly of this function: call ida__decompile at this address with view=disassembly")}
            else:
                result = {"status": TOOL_STATUS_LIMITED, "detail": (
                    f"{decompiled['detail']}; the whole body falls back to disassembly, which is IDA's own decoding of this function in the IDB")}
        if body is None:
            body = [format_disassembly_line(item) for item in items]
            if requested != function.start_ea:
                # 函数分块时 FuncItems 不保证按 EA 排序，按值取最接近者而不是二分。
                preceding = [index for index, item in enumerate(items) if item <= requested]
                anchor = max(preceding, key=items.__getitem__, default=0)
        string_index = {item["address"]: item for item in read_string_index(state)}
        strings = [string_index[target] for target in dict.fromkeys(
            target for item in items for target in idautils.DataRefsFrom(item) if target in string_index)]
        # 本函数作为数据访问的数据项。字符串表已交出内容的目标不重复成行；代码地址与导入项归调用，不是数据；
        # 只被 call / 间接 jmp 取转移目标的槽位（函数指针槽、跳转表）由正文的调用表达，也不成行。
        string_addresses = {item["address"] for item in strings}
        imports = {row["address"] for module in read_import_index(state)["modules"] for row in module["rows"]}
        types_by_target: dict[int, set[str]] = {}
        data_accessed: set[int] = set()
        for item in items:
            instruction = ida_ua.insn_t()
            is_transfer = ida_ua.decode_insn(instruction, item) > 0 and (
                ida_idp.is_call_insn(instruction) or ida_idp.is_indirect_jump_insn(instruction))
            block = ida_xref.xrefblk_t()
            found = block.first_from(item, ida_xref.XREF_DATA)
            while found:
                # 栈变量引用指向 IDA 帧结构的伪地址，不在任何段内，不是数据引用。
                if (ida_segment.getseg(block.to) is not None and block.to not in string_addresses and block.to not in imports
                        and not ida_bytes.is_code(ida_bytes.get_flags(block.to))):
                    types_by_target.setdefault(block.to, set()).add(resolve_xref_type(block.type, False))
                    if not is_transfer:
                        data_accessed.add(block.to)
                found = block.next_from()
        data_refs = []
        for target, types in types_by_target.items():
            if target not in data_accessed:
                continue
            record = {"address": f"{target:#x}", "types": join_xref_types(types)}
            file_offset = ida_loader.get_fileregion_offset(target)
            if file_offset != -1:
                record["file_offset"] = f"{file_offset:#x}"
            name = read_semantic_name(target)
            if name is not None:
                record["name"] = name
            loaded = count_readable(target, _DATA_PREVIEW_BYTES)["loaded"]
            if loaded:
                record["content_hex"] = ida_bytes.get_bytes(target, loaded).hex()
            data_refs.append(record)
        first_lines = [f"# body_total_lines: {len(body)}", f"# strings_total: {len(strings)}",
                       f"# data_refs_total: {len(data_refs)}", *replaced_lines]
        relations = [_build_relation_section("Strings", [build_string_record(item) for item in strings], _STRING_COLUMNS),
                     _build_relation_section("Data references", data_refs, _DATA_REF_COLUMNS)]
        windows = build_windows(first_lines, window_lines, [{"header": "Body:", "items": body}, *relations],
                                TOOL_WINDOW_MAX_BYTES, _IDA_DECOMPILE_BODY_WINDOW_LINES)
        if len(windows) > 1:
            # 目标行不在常规首窗时，首窗从目标行前约 1/4 窗起读到函数末尾，其后补函数开头到该处，最后交关系表。
            first_window_body_lines = len(windows[0]["item_indices"][0])
            if anchor >= first_window_body_lines:
                start = anchor - first_window_body_lines // 4
                windows = [*build_windows(first_lines, window_lines, [{"header": "Body:", "items": body[start:]}],
                                          TOOL_WINDOW_MAX_BYTES, _IDA_DECOMPILE_BODY_WINDOW_LINES),
                           *build_windows([], window_lines, [{"header": "Body:", "items": body[:start]}, *relations],
                                          TOOL_WINDOW_MAX_BYTES, _IDA_DECOMPILE_BODY_WINDOW_LINES)]
        return ToolExecution(result, tuple(window["content"] for window in windows))
    except Exception as exception:
        return build_exception_execution(exception)


# ── ida__set_symbol ───────────────────────────────────────────────────────────────────────────

async def set_symbol(state, address: str, name: str | None, type: str | None) -> ToolExecution:
    try:
        if is_unconfigured_raw_code(state):
            return build_failed_execution(UNCONFIGURED_RAW_CODE_DETAIL)
        if name is None and type is None:
            return build_failed_execution("Both name and type were omitted, nothing was written; give at least one")
        if name is not None and not name.strip():
            return build_failed_execution("name is empty, nothing was written; give a name derived from analysis")
        resolved = resolve_target_address(address)
        if not resolved["status"]:
            return build_failed_execution(resolved["detail"] + "; nothing was written")
        requested = resolved["value"]
        if ida_segment.getseg(requested) is None:
            return build_failed_execution(f"{requested:#x} is not inside any loaded segment; nothing was written")
        # apply_cdecl 只解析以分号结束的声明；idc.parse_decl 同样先补上分号。
        declaration = None if type is None else f"{type.rstrip().removesuffix(';')};"
        data_size = None
        if declaration is not None:
            parsed_type = ida_typeinf.tinfo_t()
            if ida_typeinf.parse_decl(parsed_type, None, declaration, ida_typeinf.PT_SIL) is None:
                return build_failed_execution(f"IDA could not parse type {escape_line_value(type)}; nothing was written; check the C syntax, then retry")
            if not parsed_type.is_func():
                data_size = parsed_type.get_size()
                if data_size == ida_typeinf.BADSIZE:
                    return build_failed_execution(f"Type {escape_line_value(type)} has no known size, so the range it occupies cannot be determined; nothing was written; give a complete type")
        if data_size is None:
            function = ida_funcs.get_func(requested)
            target = function.start_ea if function is not None else ida_bytes.get_item_head(requested)
        else:
            head = ida_bytes.get_item_head(requested)
            target = head if ida_bytes.is_data(ida_bytes.get_flags(head)) else requested
        named_addresses = state.record.get("analysis_named_addresses", [])
        if ida_bytes.has_user_name(ida_bytes.get_flags(target)) and target not in named_addresses:
            return build_failed_execution(
                f"{target:#x} already has a name from the sample, debug info, a signature library, the import table or manual input: {escape_line_value(ida_name.get_name(target))}; "
                "nothing was written: such names and their types are existing facts and are not overwritten")
        if not state.save_checkpoint():
            return build_failed_execution(CHECKPOINT_FAILED_DETAIL)
        if data_size is not None:
            # 数据类型先清出它占的整段：入口落在段内的函数和段内的代码、数据项都删掉，名称保留；误建成代码的数据由此恢复。
            for function_start in list(idautils.Functions(target, target + data_size)):
                ida_funcs.del_func(function_start)
            ida_bytes.del_items(target, ida_bytes.DELIT_SIMPLE, data_size)
        if declaration is not None and not ida_typeinf.apply_cdecl(None, target, declaration, ida_typeinf.TINFO_DEFINITE):
            state.restore_checkpoint()
            return build_failed_execution(
                f"IDA could not apply type {escape_line_value(type)} to {target:#x}; the IDB was restored to its state before this call; check the item at that address, then retry")
        if name is not None and not ida_name.set_name(target, name, _MODEL_RENAME_FLAGS):
            # 类型已经写下：退回保存点，名称与类型一起不生效。
            state.restore_checkpoint()
            return build_failed_execution(
                f"IDA refused to write {escape_line_value(name)} as the name of {target:#x} (usually a clash with an existing name); nothing was written; retry with another name")
        if name is not None and target not in named_addresses:
            state.record["analysis_named_addresses"] = [*named_addresses, target]
            state.write_record()
        state.indexes.clear()
        return ToolExecution({"status": TOOL_STATUS_OK})
    except Exception as exception:
        return build_exception_execution(exception)
