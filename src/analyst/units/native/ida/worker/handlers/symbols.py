import sys

from analyst.core.classify.identification import FAMILY_ELF, FAMILY_MACH_O, list_subject_detects
from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK, Diagnostic
from analyst.core.llm.prompt import escape_line_value, render_tsv_rows
from analyst.core.llm.tool import ToolExecution
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.units.native.formats.elf import (
    ELF_ENTRY_POINT_SOURCE_DT_INIT,
    ELF_ENTRY_POINT_SOURCE_DT_INIT_ARRAY,
    ELF_ENTRY_POINT_SOURCE_DT_PREINIT_ARRAY,
)
from analyst.units.native.formats.language.symbols import FILE_SYMBOL_KIND_FUNCTION
from analyst.units.native.formats.library_symbols import list_library_function_offsets
from analyst.units.native.formats.mach_o import MACH_O_ENTRY_POINT_SOURCE_INITIALIZER
from analyst.units.native.ida.contract import (
    FUNCTION_SIGNATURE_DIR,
    FUNCTION_SIGNATURE_PLUGIN_PATH,
    select_function_signature_names,
)
from analyst.units.native.ida.worker.handlers.common import (
    build_exception_execution,
    build_windows,
    list_data_references_to,
)
from analyst.units.native.ida.worker.idalib import (
    ida_bytes,
    ida_entry,
    ida_expr,
    ida_funcs,
    ida_ida,
    ida_idaapi,
    ida_loader,
    ida_nalt,
    ida_name,
    ida_segment,
    ida_typeinf,
    ida_ua,
    idautils,
)

_DIAGNOSTIC_SOURCE = "units.native.ida.worker.handlers.symbols"
_IMPORT_COLUMNS = ("address", "name")
_EXPORT_COLUMNS = ("address", "name", "forward_target")
_IMPORT_LIMIT_REASON = "IDA aborted module enumeration on a bad import name; the following modules are entirely absent"
# (IDA 处理器名, 应用位宽) → Mach-O cputype；用来在 fat 文件中选出当前 IDB 实际装载的 slice。
_MACH_O_CPU_TYPES = {("metapc", 32): 7, ("metapc", 64): 0x01000007, ("arm", 32): 12, ("arm", 64): 0x0100000C}
_LANGUAGE_RENAME_FLAGS = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_AUTO | ida_name.SN_FORCE
# 初始化表函数的首建名前缀：名字在回执里交代这些函数由加载器或 CRT 按表调用。
_INIT_TABLE_NAME_PREFIX = "init_table_"
_INIT_TABLE_SECTIONS = frozenset({".preinit_array", ".init_array", ".fini_array", ".ctors", ".dtors"})
# 从末项往前调用的段表；退出时才调用、排在全部启动期函数之后的段表。
_REVERSED_TABLE_SECTIONS = frozenset({".ctors", ".fini_array"})
_EXIT_TABLE_SECTIONS = frozenset({".fini_array", ".dtors"})
_INITTERM_IMPORT_NAMES = frozenset({"_initterm", "_initterm_e"})
_ELF_INITIALIZER_SOURCES = frozenset({ELF_ENTRY_POINT_SOURCE_DT_PREINIT_ARRAY, ELF_ENTRY_POINT_SOURCE_DT_INIT,
                                      ELF_ENTRY_POINT_SOURCE_DT_INIT_ARRAY})


# ── ida__list_imports ─────────────────────────────────────────────────────────────────────────

def _read_module_name(module_index: int) -> str:
    # 模块名是样本字节：不是合法 UTF-8 时 SWIG 取值即抛，改用 IDA 模块序号形成稳定标识。
    try:
        name = ida_nalt.get_import_module_name(module_index)
    except UnicodeDecodeError:
        return f"#{module_index}"
    return name or f"#{module_index}"


def build_import_index(state) -> list[Diagnostic]:
    """建导入索引并缓存 {modules: [{name, rows: [{address:int, name, ordinal?:int}]}], omitted_modules}，按实际枚举顺序；
    交回模块枚举失败的现场。开库初始化时调用，现场随 opened 帧交出。"""
    modules: list[dict] = []
    omitted_modules: list[str] = []
    diagnostics: list[Diagnostic] = []
    for module_index in range(ida_nalt.get_import_module_qty()):
        module = _read_module_name(module_index)
        # 回调只收实参：名字解不成 UTF-8 时 C 桥接层只传 ea 一个实参，回调体若因此抛错进程会 abort。
        entries: list[tuple] = []
        try:
            ida_nalt.enum_import_names(module_index, lambda *arguments: entries.append(arguments) or True)  # noqa: B023
        except SystemError as failure:
            # 坏名字的解码失败以 SystemError 炸在下一个 C-API 边界上，整个模块的枚举作废。
            omitted_modules.append(module)
            diagnostics.append({"source": _DIAGNOSTIC_SOURCE, "message": f"import module {module} enumeration aborted",
                                "detail": f"module_index={module_index}: {type(failure).__name__}: {failure}"})
            continue
        # 名称与序号都缺的槽仍是真实导入，name 为空串照列，不从计数里消失。
        rows = [{"address": address, "name": name or (f"ordinal:{ordinal}" if ordinal else ""),
                 **({"ordinal": ordinal} if ordinal else {})}
                for address, name, ordinal in entries]
        if rows:
            modules.append({"name": module, "rows": rows})
    state.indexes["imports"] = {"modules": modules, "omitted_modules": omitted_modules}
    return diagnostics


def read_import_index(state) -> dict:
    """缓存的导入索引；IDB 修改后按需重建。同一份库重建得到相同的枚举结局，其现场已在开库初始化时交出，不再重复交付。"""
    if "imports" not in state.indexes:
        build_import_index(state)
    return state.indexes["imports"]


async def list_imports(state) -> ToolExecution:
    try:
        index = read_import_index(state)
        total = sum(len(module["rows"]) for module in index["modules"])
        if index["omitted_modules"]:
            omitted = ", ".join(escape_line_value(module) for module in index["omitted_modules"])
            result = {"status": TOOL_STATUS_LIMITED, "detail": f"{_IMPORT_LIMIT_REASON}: {omitted}"}
        else:
            result = {"status": TOOL_STATUS_OK}
        if total == 0:
            return ToolExecution(result, ("No import entries.",))
        sections = [{"header": f"# module: {escape_line_value(module['name'])}\n" + "\t".join(_IMPORT_COLUMNS),
                     "items": render_tsv_rows([{"address": f"{row['address']:#x}", "name": row["name"]} for row in module["rows"]],
                                              _IMPORT_COLUMNS)}
                    for module in index["modules"]]
        windows = build_windows([f"# total: {total}"], [], sections, TOOL_WINDOW_MAX_BYTES, None)
        return ToolExecution(result, tuple(window["content"] for window in windows))
    except Exception as exception:
        return build_exception_execution(exception)


# ── ida__list_exports ─────────────────────────────────────────────────────────────────────────

def read_export_rows(state) -> list[dict]:
    """{address:int, name?, forward_target?}。

    IDA 的入口表同时装着导出、映像入口与 TLS 回调；PE 里后两者的「序号」就是地址，据此剔除。ELF / Mach-O 的入口表项
    序号恒等于地址，只剔除映像入口。裸码入口表只装 install 登记的入口，没有导出。
    """
    if "exports" not in state.indexes:
        is_pe = ida_ida.inf_get_filetype() == ida_ida.f_PE
        start_address = ida_ida.inf_get_start_ea()
        rows = []
        for index in range(0 if state.is_raw_code else ida_entry.get_entry_qty()):
            ordinal = ida_entry.get_entry_ordinal(index)
            address = ida_entry.get_entry(ordinal)
            if (is_pe and ordinal == address) or (not is_pe and address == start_address):
                continue
            row: dict = {"address": address}
            name = ida_entry.get_entry_name(ordinal)
            if name:
                row["name"] = name
            elif is_pe:
                row["name"] = f"ordinal:{ordinal}"
            forwarder = ida_entry.get_entry_forwarder(ordinal) if is_pe else None
            if forwarder:
                row["forward_target"] = forwarder
            rows.append(row)
        state.indexes["exports"] = rows
    return state.indexes["exports"]


async def list_exports(state) -> ToolExecution:
    try:
        rows = read_export_rows(state)
        if not rows:
            return ToolExecution({"status": TOOL_STATUS_OK}, ("No exports.",))
        records = render_tsv_rows([{**row, "address": f"{row['address']:#x}"} for row in rows], _EXPORT_COLUMNS)
        windows = build_windows([f"# total: {len(rows)}"], [], [{"header": "\t".join(_EXPORT_COLUMNS), "items": records}],
                                TOOL_WINDOW_MAX_BYTES, None)
        return ToolExecution({"status": TOOL_STATUS_OK}, tuple(window["content"] for window in windows))
    except Exception as exception:
        return build_exception_execution(exception)


# ── 语言符号：Mach-O 切片选择、语言事实读取与首建时的符号修复 ────────────────────────────────────────────────────────────────

def select_mach_o_slice(state) -> dict | None:
    """fat 文件里与当前 IDB 处理器、位宽唯一对应的 slice；对不上或不唯一时为 None。"""
    cpu_type = _MACH_O_CPU_TYPES.get((ida_ida.inf_get_procname(), ida_ida.inf_get_app_bitness()))
    matches = [item for item in state.stage["file_view"].get("slices", []) if item.get("cpu_type") == cpu_type]
    return matches[0] if len(matches) == 1 else None


def read_language_map(state) -> dict:
    """当前映像（Mach-O 为当前装载 slice）的 LanguageSymbols；基础解析未交付或选不出 slice 时为空表：首建修复对此与没有语言同样跳过。"""
    if state.stage["family"] != FAMILY_MACH_O:
        return state.stage["file_view"].get("language", {})
    selected = select_mach_o_slice(state)
    return selected.get("language", {}) if selected is not None else {}


def map_file_offset(file_offset: int) -> int | None:
    address = ida_loader.get_fileregion_ea(file_offset)
    return None if address == ida_idaapi.BADADDR else address


def _is_renameable_symbol(kind: str, address: int) -> bool:
    flags = ida_bytes.get_flags(address)
    if not ida_bytes.has_dummy_name(flags):
        return False
    if kind == FILE_SYMBOL_KIND_FUNCTION:
        function = ida_funcs.get_func(address)
        return function is not None and function.start_ea == address
    return ida_bytes.is_head(flags) and ida_bytes.is_data(flags)


def apply_function_signatures(state, languages: dict) -> None:
    """x86 / x64 映像首建末尾加载函数签名插件，按 DIEC 主体识别与语言事实选出的签名库给仍是自动地址名的函数起名并标 FUNC_LIB；
    DIEC 报告未取得或未识别出家族时不加载。插件加载失败或签名库读不出时只进 worker 日志，首建照常继续。"""
    if ida_ida.inf_get_procname() != "metapc" or "diec_report" not in state.stage:
        return
    identified = {(value["type"], value["name"]) for detect in list_subject_detects(state.stage["diec_report"])
                  for value in detect["values"]}
    identified |= {("language", language) for language in languages}
    names = select_function_signature_names(identified, ida_ida.inf_get_app_bitness())
    if not names:
        return
    if ida_loader.load_plugin(str(FUNCTION_SIGNATURE_PLUGIN_PATH)) is None:
        print(f"ida.worker: function signature plugin {FUNCTION_SIGNATURE_PLUGIN_PATH} could not be loaded", file=sys.stderr, flush=True)
        return
    # IDC 字符串字面量：路径之间的换行与路径里的反斜杠、引号都按 C 转义写
    paths = "\\n".join(str(FUNCTION_SIGNATURE_DIR / f"{name}.fsig").replace("\\", "\\\\").replace('"', '\\"') for name in names)
    returned = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(returned, ida_idaapi.BADADDR, f'analyst_apply_function_signatures("{paths}")')
    if error or returned.num == -1:
        print(f"ida.worker: function signatures were not applied ({error or 'the plugin reported the signature library it could not load'})",
              file=sys.stderr, flush=True)


def apply_language_symbols(state, languages: dict) -> None:
    """IDB 首建后的符号修复：用 LanguageInfo.symbols 的恢复名改写仍是自动地址名的已有函数入口或数据项（同址先到的符号占名），
    并给系统库模块、库类节点的成员与系统库符号中的函数写 FUNC_LIB（与首轮节点过滤同一判据）；函数索引沉底、字符串引用分档与
    IDA 自身据此识别运行库。没有可改项时不写库。"""
    symbol_addresses = [(symbol, address) for info in languages.values() for symbol in info.get("symbols", [])
                        if (address := map_file_offset(symbol["file_offset"])) is not None]
    library_addresses = {address for file_offset in list_library_function_offsets(languages)
                         if (address := map_file_offset(file_offset)) is not None}
    candidates = [(symbol, address) for symbol, address in symbol_addresses
                  if _is_renameable_symbol(symbol["kind"], address)]
    library_functions = [function for address in library_addresses
                         if (function := ida_funcs.get_func(address)) is not None and function.start_ea == address
                         and not function.flags & ida_funcs.FUNC_LIB]
    if not candidates and not library_functions:
        return
    named_addresses = state.record.setdefault("analysis_named_addresses", [])
    for symbol, address in candidates:
        if ida_bytes.has_dummy_name(ida_bytes.get_flags(address)) and ida_name.set_name(address, symbol["name"], _LANGUAGE_RENAME_FLAGS):
            named_addresses.append(address)
    for function in library_functions:
        function.flags |= ida_funcs.FUNC_LIB
        ida_funcs.update_func(function)
    state.write_record()
    state.indexes.clear()


# ── 初始化表函数：首建时命名 ──────────────────────────────────────────────────────────────────

def list_init_table_functions(state) -> list[int]:
    """加载器或 CRT 在用户入口之外按表逐项调用的函数入口，按调用顺序去重。来源：ELF 的 DT_PREINIT_ARRAY / DT_INIT /
    DT_INIT_ARRAY 声明与 .preinit_array / .init_array / .fini_array / .ctors / .dtors 段（按 IDA 已应用重定位的视图读），
    Mach-O 当前 slice 的初始化器声明，PE 的 _initterm / _initterm_e 两个常量实参圈出的指针区间，以及各格式中 GCC 有数据
    引用、以 -1 开头、0 结尾的构造/析构表（MinGW __CTOR_LIST__）。构造与析构不区分；声明缺失或实参取不到的来源不计。
    各表按自身调用方向展开，来源按启动先后排列，退出期段表排在最后。"""
    pointer_size = 8 if ida_ida.inf_is_64bit() else 4
    sentinel = (1 << (8 * pointer_size)) - 1
    # 各初始化段的段名与按调用顺序排列的函数指针。
    section_tables = []
    for segment in map(ida_segment.getnseg, range(ida_segment.get_segm_qty())):
        segment_name = ida_segment.get_segm_name(segment)
        if segment_name not in _INIT_TABLE_SECTIONS:
            continue
        table_pointers = [pointer for pointer in _read_pointers(segment.start_ea, segment.end_ea, pointer_size)
                          if pointer not in (0, sentinel)]
        section_tables.append((segment_name, table_pointers[::-1] if segment_name in _REVERSED_TABLE_SECTIONS else table_pointers))
    # ELF 动态段与 Mach-O 当前 slice 声明的初始化函数地址；其它格式与声明未取得时没有。
    if state.stage["family"] == FAMILY_ELF:
        addresses = [entry["virtual_address"] for entry in state.stage["file_view"].get("entry_points", [])
                     if entry["source"] in _ELF_INITIALIZER_SOURCES]
    elif state.stage["family"] == FAMILY_MACH_O and (selected := select_mach_o_slice(state)) is not None:
        addresses = [entry["virtual_address"] for entry in selected.get("entry_points", [])
                     if entry["source"] == MACH_O_ENTRY_POINT_SOURCE_INITIALIZER]
    else:
        addresses = []
    addresses.extend(pointer for name, pointers in section_tables if name not in _EXIT_TABLE_SECTIONS for pointer in pointers)
    for module in read_import_index(state)["modules"]:
        for row in module["rows"]:
            if row["name"] not in _INITTERM_IMPORT_NAMES:
                continue
            for call_address in _list_import_call_sites(row["address"]):
                bounds = [_read_argument_address(address) for address in ida_typeinf.get_arg_addrs(call_address) or ()]
                if len(bounds) == 2 and None not in bounds and bounds[0] <= bounds[1]:
                    addresses.extend(_read_pointers(bounds[0], bounds[1], pointer_size))
    # GCC 构造/析构表：有数据引用的 -1 表头，其后连续的函数起点以 0 结束；空表与中途断开的不算。MinGW 把 .ctors 并进 .text，
    # 故不按段权限筛。构造表由 __do_global_ctors 从末项往前调用，成员按此倒序交付；析构表无法与构造表区分，同样倒序。
    for segment_index in range(ida_segment.get_segm_qty()):
        segment = ida_segment.getnseg(segment_index)
        # IDA 把未装载字节（.bss、节的内存尾部）读成 0xFF：只有装载掩码全置位的格子才可能是真的 -1 表头。
        content, mask = ida_bytes.get_bytes_and_mask(segment.start_ea, segment.end_ea - segment.start_ea)
        slot_values = [int.from_bytes(content[offset:offset + pointer_size], "little")
                       for offset in range(0, len(content) - pointer_size + 1, pointer_size)]
        for index, value in enumerate(slot_values):
            offset = index * pointer_size
            if (value != sentinel
                    or not all(mask[byte >> 3] >> (byte & 7) & 1 for byte in range(offset, offset + pointer_size))
                    or not list_data_references_to(segment.start_ea + offset)):
                continue
            members = []
            for pointer in slot_values[index + 1:]:
                if pointer == 0 or not _is_function_start(pointer):
                    break
                members.append(pointer)
            terminator = index + 1 + len(members)
            if members and terminator < len(slot_values) and slot_values[terminator] == 0:
                addresses.extend(reversed(members))
    addresses.extend(pointer for name, pointers in section_tables if name in _EXIT_TABLE_SECTIONS for pointer in pointers)
    return [address for address in dict.fromkeys(addresses) if _is_function_start(address)]


def apply_init_table_names(state) -> None:
    """IDB 首建后把初始化表函数中仍是自动地址名的入口命名为 init_table_<序号>，序号是调用顺序：模型按名字顺序复现初始化，
    按表内位置编号会把倒序调用的表跑反。已有符号名或 IDA 装载器名（如 ELF 的 ctor_NNN）保留且不占序号。
    名字记入 analysis_named_addresses，模型理解用途后可以再改。"""
    renameable = [address for address in list_init_table_functions(state)
                  if ida_bytes.has_dummy_name(ida_bytes.get_flags(address))]
    if not renameable:
        return
    named_addresses = state.record.setdefault("analysis_named_addresses", [])
    for index, address in enumerate(renameable):
        if ida_name.set_name(address, f"{_INIT_TABLE_NAME_PREFIX}{index}", _LANGUAGE_RENAME_FLAGS):
            named_addresses.append(address)
    state.write_record()
    state.indexes.clear()


def _list_import_call_sites(slot_address: int) -> list[int]:
    """读导入槽的指令；落在跳板函数里时换成跳板的调用点（MinGW 经 jmp [__imp__initterm] 跳板调用）。"""
    call_sites: list[int] = []
    for reference in list_data_references_to(slot_address):
        function = ida_funcs.get_func(reference)
        if function is not None and function.flags & ida_funcs.FUNC_THUNK:
            call_sites.extend(idautils.CodeRefsTo(function.start_ea, False))
        else:
            call_sites.append(reference)
    return call_sites


def _read_argument_address(instruction_address: int) -> int | None:
    instruction = ida_ua.insn_t()
    if instruction_address == ida_idaapi.BADADDR or not ida_ua.decode_insn(instruction, instruction_address):
        return None
    for operand in instruction.ops:
        if operand.type == ida_ua.o_mem and ida_bytes.is_loaded(operand.addr):
            return operand.addr
        if operand.type == ida_ua.o_imm and ida_bytes.is_loaded(operand.value):
            return operand.value
    return None


def _read_pointers(start: int, end: int, pointer_size: int) -> list[int]:
    data = ida_bytes.get_bytes(start, end - start) or b""
    return [int.from_bytes(data[offset:offset + pointer_size], "little")
            for offset in range(0, len(data) - pointer_size + 1, pointer_size)]


def _is_function_start(address: int) -> bool:
    function = ida_funcs.get_func(address)
    return function is not None and function.start_ea == address
