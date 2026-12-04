import pefile

from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.llm.prompt import escape_line_value, render_tsv_rows
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.units.native.ida.worker.handlers.common import (
    CHECKPOINT_FAILED_DETAIL,
    UNCONFIGURED_RAW_CODE_DETAIL,
    build_exception_execution,
    build_failed_execution,
    build_windows,
    is_unconfigured_raw_code,
    join_xref_types,
    read_semantic_name,
    resolve_target_address,
    resolve_xref_type,
)
from analyst.units.native.ida.worker.handlers.functions import (
    decompile_function,
    follow_thunks,
    format_disassembly_line,
    is_indirect_transfer,
    list_incoming_thunks,
)
from analyst.units.native.ida.worker.handlers.symbols import read_import_index
from analyst.units.native.ida.worker.idalib import (
    ida_bytes,
    ida_funcs,
    ida_ida,
    ida_idaapi,
    ida_idp,
    ida_lines,
    ida_nalt,
    ida_segment,
    ida_ua,
    ida_xref,
)

_CONTEXT_LINES = 5
_OUTGOING_COLUMNS = ("address", "types", "name")
_DIRECTORY_EXCEPTION = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]


def _collect_sites(addresses: list[int], incoming: bool) -> dict[int, set[str]]:
    """对端地址 → 引用类型集合；同址多种用途合并，普通顺序流不列，栈帧伪地址（不在段内的数据引用）不列；段外代码目标照列。"""
    sites: dict[int, set[str]] = {}
    for address in addresses:
        block = ida_xref.xrefblk_t()
        found = block.first_to(address, ida_xref.XREF_NOFLOW) if incoming else block.first_from(
            address, ida_xref.XREF_NOFLOW)
        while found:
            other = block.frm if incoming else block.to
            if block.iscode or ida_segment.getseg(other) is not None:
                sites.setdefault(other, set()).add(resolve_xref_type(block.type, block.iscode))
            found = block.next_to() if incoming else block.next_from()
    return sites


def _follow_down(address: int, slots: set[int]) -> list[int]:
    """address 起往下的跳板链 EA，末项是第一个非跳板函数入口或导入槽；address 不是跳板入口时只有它自己。"""
    function = ida_funcs.get_func(address)
    if function is None or function.start_ea != address or not function.flags & ida_funcs.FUNC_THUNK:
        return [address]
    functions = follow_thunks(function)
    chain = [item.start_ea for item in functions]
    if functions[-1].flags & ida_funcs.FUNC_THUNK:
        target, _ = ida_funcs.calc_thunk_func_target(functions[-1])
        if target in slots:
            chain.append(target)
    return chain


def _build_pseudocode_view(function) -> dict:  # Result：True → {texts, line_by_address}，False → {detail}
    """引用点所在函数的伪代码行与指令 EA → 行号。

    eamap 把每个指令 EA 映到生成它的 ctree 语句，find_item_coords 再给出语句所在伪代码行；
    不按行文本逐列问 get_line_item：x=0 恒落在缩进上，非零列取到的是操作数所指对象。
    """
    decompiled = decompile_function(function)
    if not decompiled["status"]:
        return decompiled
    cfunc = decompiled["cfunc"]
    line_by_address: dict[int, int] = {}
    for address, statements in cfunc.get_eamap().items():
        for statement in statements:
            coordinates = cfunc.find_item_coords(statement)
            if coordinates is not None:
                line_by_address[address] = coordinates[1]
                break
    return {"status": True, "texts": [ida_lines.tag_remove(line.line) for line in cfunc.get_pseudocode()],
            "line_by_address": line_by_address}


def _build_context(site: int, view: dict | None) -> dict:
    """{context: 上下文块, degraded: 是否降级}；view 为 None 表示引用点不在函数内，没有伪代码可降级。"""
    lines = [f"# address: {site:#x}"]
    if view is not None and view["status"] and site in view["line_by_address"]:
        line_index = view["line_by_address"][site]
        first = max(0, line_index - _CONTEXT_LINES)
        for offset, text in enumerate(view["texts"][first:line_index + _CONTEXT_LINES + 1]):
            lines.append(f"{first + offset}: {text}")
        return {"context": "\n".join(lines), "degraded": False}
    if view is not None:
        reason = view["detail"] if not view["status"] else "the referencing site has no corresponding pseudocode line"
        lines.append(f"# detail: {reason}; the context here falls back to disassembly")
    before: list[int] = []
    cursor = site
    while len(before) < _CONTEXT_LINES:
        cursor = ida_bytes.prev_head(cursor, 0)
        if cursor == ida_idaapi.BADADDR:
            break
        before.insert(0, cursor)
    after = [site]
    while len(after) <= _CONTEXT_LINES:
        following = ida_bytes.next_head(after[-1], ida_idaapi.BADADDR)
        if following == ida_idaapi.BADADDR:
            break
        after.append(following)
    for item in [*before, *after]:
        lines.append(format_disassembly_line(item))
    return {"context": "\n".join(lines), "degraded": view is not None}


async def get_xrefs(state, target: str) -> ToolExecution:
    try:
        if is_unconfigured_raw_code(state):
            return build_failed_execution(UNCONFIGURED_RAW_CODE_DETAIL)
        resolved = resolve_target_address(target)
        if not resolved["status"]:
            return build_failed_execution(resolved["detail"])
        address = resolved["value"]
        if ida_segment.getseg(address) is None:
            return build_failed_execution(f"{address:#x} is not inside a loaded segment of the current IDB; write an EA inside a loaded segment")
        slots = {row["address"] for module in read_import_index(state)["modules"] for row in module["rows"]}
        # 导入在本映像没有正文，槽与各级跳板都是同一导入：落到槽上就以槽为原点；其余目标原地不动。
        landing = _follow_down(address, slots)[-1]
        if landing in slots:
            address = landing
        thunks = list_incoming_thunks(state, address)
        # PE 异常目录的 EA 范围：其中的 RUNTIME_FUNCTION 对每个函数各有一条数据引用，只确定函数边界，不是调用方。
        exception_directory = range(0)
        if ida_ida.inf_get_filetype() == ida_ida.f_PE:
            # 头部解析失败时不过滤，异常目录引用照常列为调用方。
            try:
                pe = pefile.PE(str(state.content_path), fast_load=True)
            except Exception:
                pass
            else:
                directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
                if len(directories) > _DIRECTORY_EXCEPTION:
                    exception_start = ida_nalt.get_imagebase() + directories[_DIRECTORY_EXCEPTION].VirtualAddress
                    exception_directory = range(exception_start, exception_start + directories[_DIRECTORY_EXCEPTION].Size)
        incoming = {}
        for site, types in _collect_sites([address, *thunks], True).items():
            function = ida_funcs.get_func(site)
            if site not in exception_directory and (function is None or function.start_ea not in thunks):
                incoming[site] = types
        # 函数外的数据引用点（Location 记录、指针表项）只说明地址被存进了数据；使用方是引用这个数据项的代码，
        # 代码可能引用引用点本身，也可能引用它所属数据项的起点，两处都查。不按邻近地址推测表基址。
        via_data: dict[int, dict] = {}
        for site in incoming:
            if ida_funcs.get_func(site) is not None:
                continue
            for item in {site, ida_bytes.get_item_head(site)} - {address}:
                for code_site, types in _collect_sites([item], True).items():
                    if code_site not in incoming and ida_funcs.get_func(code_site) is not None:
                        record = via_data.setdefault(code_site, {"types": set(), "via": set()})
                        record["types"] |= types
                        record["via"].add(item)
        outgoing = _collect_sites([address], False)
        window_lines = [f"# target_address: {address:#x}"]
        target_name = read_semantic_name(address)
        if target_name is not None:
            window_lines.append(f"# target_name: {escape_line_value(target_name)}")
        if thunks:
            window_lines.append("# incoming_thunks: " + ", ".join(f"{thunk:#x}" for thunk in thunks))
        if not incoming and not outgoing:
            return ToolExecution({"status": TOOL_STATUS_OK}, ("\n".join([*window_lines, "No incoming or outgoing cross-references."]),))
        sections: list[dict] = []
        degraded_count = 0
        # 直接引用与经数据项的一跳引用共用同一套按函数分组的索引与上下文；后者多一列 via。
        rows_by_site = {site: {"address": f"{site:#x}", "types": join_xref_types(types)} for site, types in incoming.items()}
        via_rows_by_site = {site: {"address": f"{site:#x}", "types": join_xref_types(record["types"]),
                                   "via": ", ".join(f"{item:#x}" for item in sorted(record["via"]))}
                            for site, record in via_data.items()}
        for rows, index_label, context_label, columns in (
                (rows_by_site, "Incoming references", "Reference contexts", ("address", "types")),
                (via_rows_by_site, "Incoming references through data items", "Reference contexts through data items",
                 ("address", "types", "via"))):
            groups: dict[int | None, list[int]] = {}
            for site in sorted(rows):
                function = ida_funcs.get_func(site)
                groups.setdefault(function.start_ea if function is not None else None, []).append(site)
            for owner, sites in groups.items():
                if owner is None:
                    identity = "# referencing sites are not inside a recognized function"
                    view = None
                else:
                    # 名字与地址二选一：ida__decompile 按名字或地址都能定位，有语义名时只给名字。
                    owner_name = read_semantic_name(owner)
                    identity = (f"# function_name: {escape_line_value(owner_name)}" if owner_name is not None
                                else f"# function_address: {owner:#x}")
                    view = _build_pseudocode_view(ida_funcs.get_func(owner))
                sections.append({"header": f"{index_label}:\n{identity}\n" + "\t".join(columns),
                                 "items": render_tsv_rows([rows[site] for site in sites], columns)})
                contexts = []
                for site in sites:
                    site_context = _build_context(site, view)
                    degraded_count += site_context["degraded"]
                    contexts.append(site_context["context"])
                sections.append({"header": f"{context_label}:\n{identity}", "items": contexts})
        if not incoming:
            sections.append({"header": "Incoming references: none", "items": []})
        outgoing_records = []
        for other in sorted(outgoing):
            # 类型留原始那条引用的用途（表项是 data、跳板是 jump），目的地址换成往下跟随的终点。
            chain = _follow_down(other, slots)
            record = {"address": f"{chain[-1]:#x}", "types": join_xref_types(outgoing[other])}
            other_name = read_semantic_name(chain[-1])
            if other_name is not None:
                record["name"] = other_name
            if len(chain) > 1:
                record["thunk_path"] = " -> ".join(f"{item:#x}" for item in chain)
            outgoing_records.append(record)
        outgoing_columns = (*_OUTGOING_COLUMNS, "thunk_path") if any(
            "thunk_path" in record for record in outgoing_records) else _OUTGOING_COLUMNS
        sections.append({"header": "Outgoing references:\n" + "\t".join(outgoing_columns),
                         "items": render_tsv_rows(outgoing_records, outgoing_columns)}
                        if outgoing_records else {"header": "Outgoing references: none", "items": []})
        counts = [f"# total_to: {len(incoming)}", *([f"# total_via_data: {len(via_data)}"] if via_data else []), f"# total_from: {len(outgoing)}"]
        windows = build_windows(counts, window_lines, sections,
                                TOOL_WINDOW_MAX_BYTES, None)
        contents = tuple(window["content"] for window in windows)
        if not degraded_count:
            return ToolExecution({"status": TOOL_STATUS_OK}, contents)
        return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": (
            f"the pseudocode context of {degraded_count} referencing sites was not obtained; those contexts fall back to disassembly and state their reason")}, contents)
    except Exception as exception:
        return build_exception_execution(exception)


async def add_xref(state, from_address: str, to_addresses: list[str]) -> ToolExecution:
    try:
        if is_unconfigured_raw_code(state):
            return build_failed_execution(UNCONFIGURED_RAW_CODE_DETAIL)
        resolved_source = resolve_target_address(from_address)
        if not resolved_source["status"]:
            return build_failed_execution(f"from_address: {resolved_source['detail']}; nothing was written")
        source = resolved_source["value"]
        instruction = ida_ua.insn_t()
        if (ida_funcs.get_func(source) is None or not ida_bytes.is_code(ida_bytes.get_flags(source))
                or ida_bytes.get_item_head(source) != source or ida_ua.decode_insn(instruction, source) <= 0):
            return build_failed_execution(f"{source:#x} is not an instruction start inside a recognized function; nothing was written")
        if not is_indirect_transfer(instruction):
            return build_failed_execution(f"{source:#x} is not an indirect call or indirect jump; IDA already records the targets of direct calls and jumps; nothing was written")
        flow = ida_xref.fl_CN if ida_idp.is_call_insn(instruction) else ida_xref.fl_JN
        if not to_addresses:
            return build_failed_execution("to_addresses is empty, nothing was written; give at least one resolved target")
        targets = []
        for address in to_addresses:
            resolved_target = resolve_target_address(address)
            if not resolved_target["status"]:
                return build_failed_execution(f"to_addresses: {resolved_target['detail']}; nothing was written")
            targets.append(resolved_target["value"])
        rejected = [f"{target:#x}" for target in targets
                    if not ida_bytes.is_code(ida_bytes.get_flags(target)) or ida_bytes.get_item_head(target) != target]
        if rejected:
            return build_failed_execution(
                f"{', '.join(rejected)} are not instruction starts of recognized code; nothing was written; first create functions at these addresses with ida__decompile")
        if not state.save_checkpoint():
            return build_failed_execution(CHECKPOINT_FAILED_DETAIL)
        if not all([ida_xref.add_cref(source, target, flow) for target in targets]):
            state.restore_checkpoint()
            return build_failed_execution(f"IDA refused to write targets at {source:#x}; nothing was written")
        state.indexes.clear()
        return ToolExecution({"status": TOOL_STATUS_OK})
    except Exception as exception:
        return build_exception_execution(exception)
