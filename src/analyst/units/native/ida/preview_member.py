import re

from string_semantics import (
    is_library_symbol_name,
    is_system_source_path,
    project_strings,
)

import analyst.core.runtime.state as state
from analyst.core.classify.identification import FAMILY_ELF, FAMILY_MACH_O, FAMILY_NATIVEAOT
from analyst.core.contract import TOOL_STATUS_LIMITED, read_id_number
from analyst.core.llm.prompt import (
    LONG_STRING_REFERENCE_CHARS,
    build_long_string_reference,
    escape_line_breaks,
    escape_line_value,
    is_table_value,
    measure_text_line,
    render_markdown,
    render_tsv_rows,
)
from analyst.core.runtime.render import (
    attach_tree_row,
    build_tree_node,
    build_tree_root,
    merge_tree_headers,
    prune_tree,
    render_file_tree,
    render_tree,
)
from analyst.core.runtime.tools.preview_member import (
    FILE_INFORMATION_KEY,
    PREVIEW_DETAILS_KEY,
    build_binary_preview,
    build_file_information,
)
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.units.native.formats.language.symbols import FILE_SYMBOL_KIND_FUNCTION, FILE_SYMBOL_KIND_VARIABLE
from analyst.units.native.formats.library_symbols import split_library_symbols
from analyst.units.native.formats.mach_o import MACH_O_EXPORT_KIND_LOCAL, MACH_O_EXPORT_KIND_REEXPORT
from analyst.units.native.formats.string_order import (
    list_file_dependencies,
    list_known_names,
    order_by_references,
    repeats_known_name,
)
from analyst.units.native.ida.algorithms.raw_code_signals import RAW_CODE_CANDIDATE_KINDS
from analyst.units.native.ida.contract import IDA_ENTRY_POINT_EXPORT
from analyst.units.native.projection import (
    PE_PAYLOAD_ORIGINS,
    RESOURCE_DISPLAY_MIN_SIZE,
    project_payload_groups,
    project_payload_results,
    render_header_defect_lines,
)
from analyst.units.signature.authenticode import render_authenticode_lines

_STRING_COLUMNS = ["value", "xrefs"]
_STRING_HEADER = "\t".join(_STRING_COLUMNS)
_XREFS_CELL_BYTES = 7
_NO_REFERENCES = {"code": 0, "library": 0}
_RAW_CODE_SIGNALS_FUNCTION = "analyst.units.native.ida.algorithms.raw_code_signals:collect_raw_code_signals"
_NATIVEAOT_NOTES_KEY = "NativeAOT reading notes"
_NATIVEAOT_NOTES = (
    "Assemblies named System.*, Microsoft.* and Internal.* are the .NET runtime and framework compiled into the image and make up most of it; "
    "the program's own logic is in its other assemblies.\n"
    "The program's own code starts at the managed entry method; the code between the native entry and the managed entry is runtime startup.\n"
    "Bodies of async methods, iterators and lambdas live in compiler-generated state-machine or closure types; the original method only creates and starts them.\n"
    "Virtual, interface and delegate calls are indirect jumps through object contents; the target is determined by the receiver object's type or by where the delegate was created.\n"
    "String literals are string objects: code references the object address, not the first character, so string-table cross-references often miss their users; "
    "the characters follow the object header.\n"
    "Some data, such as type descriptors, is stored compressed in the file and expanded at startup; statically it reads as zeros, which are not null pointers.")
_SHELLCODE_NOTES_KEY = "Shellcode reading notes"
_SHELLCODE_NOTES = (
    "Registers, stack and base address at entry are set by the code that hands over control; the shellcode itself declares none of them.\n"
    "IDA's split of formatless bytes into code and data is a guess: a wrong architecture or entry, inline data or a jump over data desynchronizes the disassembly, "
    "and functions and references built after that point rest on the wrong split.\n"
    "The file range was chosen by whoever extracted the bytes; code may reference bytes outside it, which are at the corresponding position of the shellcode's source file.\n"
    "This IDB maps none of the sections, imports or exports of a module image the bytes may carry.")
# 源码路径声明每个语言组的上限（字节），含树外说明行。
_SOURCE_PATHS_MAX_BYTES = 8 * 1024
_SOURCE_PATHS_HIDDEN_LINE = "# {hidden} more source paths not shown at this display cap; search them with the query of ida__list_strings."
_FACT_ORDER = (FILE_INFORMATION_KEY, _NATIVEAOT_NOTES_KEY, "Format structure", "Padding removal", "Qt resources",
               "Preprocessing (not obtained)", "Declared entry points", "Function navigation", "Crypto constants",
               "Dependent libraries", "Imports", "Exports", "Variables", "Languages and source paths")
# PE IMAGE_SCN_MEM_*；ELF p_flags；Mach-O VM_PROT_*，均按 (读, 写, 执行) 位排列。
_PE_PERMISSION_BITS = (0x40000000, 0x80000000, 0x20000000)
_ELF_PERMISSION_BITS = (4, 2, 1)
_MACH_O_PERMISSION_BITS = (1, 2, 4)
_ELF_SHF_ALLOC = 0x2
_ELF_PT_LOAD = 1
_ELF_SEGMENT_TYPES = {0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE", 6: "PT_PHDR",
                      7: "PT_TLS", 0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK", 0x6474E552: "PT_GNU_RELRO"}
_MACH_O_MACHINE_NAMES = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32",
                         18: "ppc", 0x01000012: "ppc64"}
# 导入摘要只展示注册表、进程、内存、文件系统、服务、网络与加密相关的 API，运行库与界面样板由 ida__list_imports 读取。
# Windows 按名字片段匹配（Processor / FileVersion 是几乎每个 MSVC 映像都有的样板，排除）；libc 名字短，按完整名匹配。
_INVESTIGATE_IMPORT_PATTERN = re.compile(
    r"^Reg[A-Z]|^SHReg|Process(?!or)|Thread|Toolhelp|Token|Privilege|QueueUserAPC|^WinExec|^ShellExecute"
    r"|^LoadLibrary|^Ldr|^Nt[A-Z]|^Zw[A-Z]|^Virtual|Memory"
    r"|FlushInstructionCache|File(?!Version)|Director|Path|Drive|DeviceIoControl"
    r"|Service|SCManager"
    r"|^WSA|^Internet|^Http|^WinHttp|^Ftp|^URLDownload|^Dns[A-Z]|^WNet|^Net[A-Z]"
    r"|^Crypt|^BCrypt|^NCrypt|^CCCrypt|^EVP_|^AES_|^RC4"
    r"|^_?(f?open(at)?|write|pwrite|unlink(at)?|rename(at)?|mkdir(at)?|rmdir"
    r"|socket|connect|bind|listen|accept4?|send(to|msg)?|recv(from|msg)?|getaddrinfo|gethostbyname2?|inet_(addr|aton|pton)"
    r"|chmod|chown|fork|vfork|clone|exec[lv]p?e?|system|popen|posix_spawnp?|kill|ptrace|prctl|set[ug]id|setsid|daemon"
    r"|dlopen|dlsym|mmap|mprotect|munmap|mremap|memfd_create|shm_open|ioctl|inotify_add_watch)$")
# 只读取或查询状态的 API（Get / Query / Read / Find / Enum / Is 等动词，含 Nt、Reg、SH 一类前缀之后的同类动词）与
# 无副作用的 X To Y 换算不进摘要：
# 摘要留给创建、修改、删除、执行与跨进程写入这类改变状态的调用。
_READ_IMPORT_PATTERN = re.compile(
    r"^(?:K32|Nt|Zw|Rtl|Ldr|SH|Reg|Wow64|Sym|Path|Drag|Process32|Heap|Virtual)?"
    r"(?:Get|Query|Read|Find|Enum|Is|Are|Check|Lookup|Need|First|Next|Size|Validate|Walk)(?=[A-Z0-9_]|$)"
    r"|^GlobalMemoryStatus|^(?!URLDownload|Crypt)[A-Z][A-Za-z]*To[A-Z][A-Za-z]*$|^_?(?:read|pread|readdir|opendir|f?stat|lstat)$")
# 例行维护类 API 不进摘要：只调整句柄或进程运行属性的设置（文件指针、完成通知、DLL 搜索目录、线程优先级与亲和性、
# 关机顺序、错误模式与当前目录）、缓冲与映射视图刷新、注册表键关闭、全部堆管理、Global / Local 内存与文件区域锁。改变文件内容、属性、时间或令牌、线程上下文与
# 缓解策略的 Set* 仍保留。
_ROUTINE_IMPORT_PATTERN = re.compile(
    r"^(?:Set(?:FilePointer(?:Ex)?|FileCompletionNotificationModes|DefaultDllDirectories|DllDirectory[AW]"
    r"|ThreadPriority(?:Boost)?|ThreadAffinityMask|ThreadGroupAffinity|ThreadIdealProcessor(?:Ex)?|ThreadInformation"
    r"|ThreadDescription|ThreadStackGuarantee|ProcessShutdownParameters|ProcessPriorityBoost|ProcessAffinityMask"
    r"|ProcessInformation|PriorityClass|ErrorMode|ThreadErrorMode|CurrentDirectory[AW]?|CurrentProcessExplicitAppUserModelID)"
    r"|Flush(?:FileBuffers|ViewOfFile)|RegCloseKey|WSA(?:GetLastError|SetLastError|Cleanup)|NetApiBufferFree|Heap[A-Z]\w*|(?:Global|Local)(?:Alloc|ReAlloc|Lock|Unlock|Free)"
    r"|(?:Un)?LockFile(?:Ex)?)$")
# 图形界面、打印、字体、无障碍与音视频/属性系统模块（按模块名末段，Windows DLL 不分大小写）整组不进摘要：
# GDI 的绘图路径与图元文件、USER32 的线程消息与桌面、DPI 设置、Media Foundation 与属性存储的内存缓冲一类 API 名字里
# 带 Path / File / Thread / Process / Memory，却与文件系统、进程和内存操作无关。
_UI_MEDIA_IMPORT_MODULE_PATTERN = re.compile(
    r"(?i)(?:gdi32|user32|comctl32|comdlg32|gdiplus|uxtheme|dwmapi|dwrite|d2d1|d3d\d+|d3dcompiler_\d+|dxgi|opengl32"
    r"|msimg32|imm32|uiautomationcore|oleacc|dcomp|winspool|fontsub|winmm|mmdevapi|mf|mfplat|mfreadwrite|propsys"
    r"|api-ms-win-shcore-scaling-[\w-]+|ext-ms-win-(?:gdi|ntuser|rtcore-ntuser)-[\w-]+)"
    r"(?:\.dll|\.drv)?|AppKit|Cocoa|CoreGraphics|QuartzCore|Metal|UIKit")
# API set 只是转发到核心 DLL 的契约名：没有选中符号时不单列；其中的符号仍按名字进摘要（系统映像常经 API set 导入进程/内存 API）。
_API_SET_MODULE_PATTERN = re.compile(r"(?i)(?:api|ext)-ms-win-[\w-]+(?:\.dll)?")
_GO_MAIN_FUNCTIONS = ("main.main", "main.init")
# 函数导航与变量两节的字节上限。
_FUNCTION_NAVIGATION_MAX_BYTES = 64 * 1024
_VARIABLES_MAX_BYTES = 8 * 1024


def _render_hex(value: int) -> str:
    return f"0x{value:x}"


def _render_permissions(mask: int, bits: tuple[int, int, int]) -> str:
    return "".join(letter if mask & bit else "-" for letter, bit in zip("rwx", bits, strict=True))


def _render_entropy(record: dict) -> dict:
    return {"Entropy": round(record["entropy"], 2)} if "entropy" in record else {}


def _project_table(records: list[dict], columns: list[str]) -> dict | str:
    # 未取得的单元格留空：显式空串会写成 ""，所以先去掉空值键；没有记录时交 none。
    rows = [{key: value for key, value in record.items() if value != ""} for record in records]
    return {"columns": columns, "rows": rows} if rows else "none"


def _join_values(values: list) -> object:
    """多组表格值或文本：一组时直接交该值，多组时按原顺序成列表；调用方保证非空。"""
    return values[0] if len(values) == 1 else values


def _map_file_offset(address: int, ranges: list[tuple[int, int, int]]) -> int | None:
    for start, size, file_offset in ranges:
        if start <= address < start + size:
            return file_offset + address - start
    return None


def _map_address(file_offset: int, ranges: list[tuple[int, int, int]]) -> int | None:
    for start, size, range_offset in ranges:
        if range_offset <= file_offset < range_offset + size:
            return start + file_offset - range_offset
    return None


def _build_slice_identity(mach_o_slice: dict) -> dict:
    if "cpu_type" in mach_o_slice:
        machine = _MACH_O_MACHINE_NAMES.get(mach_o_slice["cpu_type"], f"cpu_type={mach_o_slice['cpu_type']}")
        label = f"{machine}/cpu_subtype={mach_o_slice['cpu_subtype']}"
    else:
        label = f"slice@{_render_hex(mach_o_slice['file_offset'])}"
    return {"slice": label, "slice_file_offset": _render_hex(mach_o_slice["file_offset"])}


def _render_slice_group(identity: dict, text: str) -> str:
    """Mach-O 各切片地址空间不同，各自成组并带切片身份；PE / ELF 没有切片身份，原文成组。"""
    if not identity:
        return text
    return f"# slice: {identity['slice']}\n# slice_file_offset: {identity['slice_file_offset']}\n{text}"


def _join_slice_groups(slices: list[dict], render_slice) -> str:
    return "\n\n".join(_render_slice_group(_build_slice_identity(mach_o_slice), text) for mach_o_slice in slices
                       if (text := render_slice(mach_o_slice)) is not None)


def _join_slice_tables(slices: list[dict], project_slice) -> object:
    """各切片的表格值（或一句说明）带切片身份成组：身份是表前说明，文本组沿用注释行；没有任何切片取得时为 None。"""
    values = []
    for mach_o_slice in slices:
        value = project_slice(mach_o_slice)
        if value is None:
            continue
        identity = _build_slice_identity(mach_o_slice)
        values.append({**value, "notes": [f"slice: {identity['slice']}", f"slice_file_offset: {identity['slice_file_offset']}",
                                          *value.get("notes", [])]}
                      if is_table_value(value) else _render_slice_group(identity, value))
    return _join_values(values) if values else None


def _list_chain_stages(stage: dict) -> list[dict]:
    # 同一 Node 的形态链按 StageId 递增；只取起点到当前形态，不含未来形态。
    stage_number = read_id_number(stage["stage_id"])
    node_id = state.g_file_graph.get_node_of_stage(stage["stage_id"])["node_id"]
    return [chain_stage for chain_stage in state.g_file_graph.list_stages_of_node(node_id)
            if read_id_number(chain_stage["stage_id"]) <= stage_number]


# ═══════════ 函数导航、变量与语言 ═══════════


def _place_symbols(scope: dict, root: dict) -> dict:
    """把解析符号挂到库/模块 → 类节点下（节点追加为 root 的子节点，未归属尾部挂 root）。
    返回 {placements: [{node: 所属节点, symbol, language, index: 符号下标}], omitted: 省略的系统库/库类节点数}；
    省略节点的成员与系统库符号不列入。"""
    placements = []
    omitted = 0
    for language, info in scope["holder"]["language"].items():
        split = split_library_symbols(language, info)
        omitted += split["omitted"]
        omitted_indices = split["omitted_indices"]
        node_by_index: dict[int, dict] = {}
        has_symbols = "symbols" in info
        for module, classes in split["kept_modules"]:
            node = build_tree_node(module["name"], root)
            root["children"].append(node)
            if has_symbols:
                first_class = module["hierarchy"][0]["symbol_start"] if module["hierarchy"] else module["symbol_end"]
                node_by_index.update(dict.fromkeys(range(module["symbol_start"], first_class), node))
            for library_class in classes:
                child = build_tree_node(library_class["name"], node)
                node["children"].append(child)
                if has_symbols:
                    node_by_index.update(dict.fromkeys(range(library_class["symbol_start"], library_class["symbol_end"]), child))
        placements.extend({"node": node_by_index.get(index, root), "symbol": symbol, "language": language, "index": index}
                          for index, symbol in enumerate(info.get("symbols", [])) if index not in omitted_indices)
    return {"placements": placements, "omitted": omitted}


def _locate_symbol(symbol: dict, loading: dict) -> str:
    """装载信息未取得时首行已声明各行是文件偏移；有装载信息却落在范围外的偏移才在行内标明。"""
    if not loading:
        return _render_hex(symbol["file_offset"])
    address = _map_address(symbol["file_offset"], loading["ranges"])
    return _render_hex(address) if address is not None else f"file_offset {_render_hex(symbol['file_offset'])}"


def _merge_variable_headers(node: dict) -> None:
    """节点里与节点同名的变量是类引用本身（Delphi VMT），该变量行代替节点行。"""
    for child in node["children"]:
        header = next((row for row in child["rows"] if row["name"] == child["name"]), None)
        if header is not None:
            child["rows"].remove(header)
            child["header"] = header
        _merge_variable_headers(child)


def _prune_symbol_tree(root: dict) -> bool:
    """prune_tree 之后，首个优先级键相同的顶层节点里 C/C++ 全局命名空间 `::` 排在具名命名空间之后：
    `::` 常挂满未登记的第三方全局类。"""
    has_rows = prune_tree(root)
    root["children"].sort(key=lambda child: (_lead_priority(child), child["name"] == "::"))
    return has_rows


def _lead_priority(node: dict) -> object:
    return min([row["priority"][0] for row in node["rows"]] + [_lead_priority(child) for child in node["children"]]
               + ([node["header"]["priority"][0]] if node["header"] else []))


def _render_coordinate_head(loading: dict) -> str:
    return f"Image base {_render_hex(loading['base_address'])}" if loading else "file_offset (load information not obtained; each line is a file_offset)"


def _project_scope_functions(scope: dict) -> str | None:
    """预览与未取得会话事实的首轮：函数代表只来自解析符号，入口优先、其余按数组顺序。"""
    root = build_tree_root()
    placed = _place_symbols(scope, root)
    omitted = placed["omitted"]
    for placement in placed["placements"]:
        symbol = placement["symbol"]
        if symbol["kind"] != FILE_SYMBOL_KIND_FUNCTION or symbol["file_offset"] in scope["export_offsets"]:
            continue
        attach_tree_row(placement["node"], symbol.get("demangled_name", symbol["name"]), _locate_symbol(symbol, scope["loading"]), "",
                        (symbol["file_offset"] not in scope["entry_offsets"],
                         not (placement["language"] == "go" and symbol["name"] in _GO_MAIN_FUNCTIONS), placement["index"]))
    merge_tree_headers(root)
    if not _prune_symbol_tree(root):
        return None
    notes = [("; ".join([*([f"omitted {omitted} system/standard library nodes"] if omitted else []), "system library members and exports are not listed"])
              + "; search all functions with ida__list_functions.")]
    return render_tree(root, _FUNCTION_NAVIGATION_MAX_BYTES, _render_coordinate_head(scope["loading"]), notes)["text"]


def _project_scope_variables(scope: dict) -> str | None:
    root = build_tree_root()
    placements = _place_symbols(scope, root)["placements"]
    for placement in placements:
        symbol = placement["symbol"]
        if symbol["kind"] == FILE_SYMBOL_KIND_VARIABLE:
            attach_tree_row(placement["node"], symbol.get("demangled_name", symbol["name"]), _locate_symbol(symbol, scope["loading"]), "",
                            (placement["index"],))
    for name, address in scope["export_variables"].items():
        attach_tree_row(root, name, _render_hex(address) if scope["loading"] else f"VA {_render_hex(address)}", "", (len(placements),))
    _merge_variable_headers(root)
    if not _prune_symbol_tree(root):
        return None
    variable_tree = render_tree(root, _VARIABLES_MAX_BYTES, _render_coordinate_head(scope["loading"]), [])
    return variable_tree["text"] + (f"\n{variable_tree['hidden']} more variables not shown this time." if variable_tree["hidden"] else "")


def _project_scope_languages(scope: dict) -> dict:
    """{groups: 各语言的展示组, gaps}"""
    holder = scope["holder"]
    groups = []
    gaps = []
    for language, info in holder["language"].items():
        if "symbols" not in info:
            gaps.append(f"{scope['identity'].get('slice', '')} {language} function and variable symbols not obtained".strip())
        group = {"Language": language, **scope["identity"]}
        if "source_paths" in info:
            group["Declared source paths"] = _render_source_paths(language, info["source_paths"])
        if "obfuscated_names" in info:
            group["Symbol obfuscation"] = _render_symbol_obfuscation(language, info["obfuscated_names"])
        groups.append(group)
    return {"groups": groups, "gaps": gaps}


def _render_symbol_obfuscation(language: str, examples: list[str]) -> str:
    tail = (f"Withheld library name examples: {', '.join(f'`{escape_line_value(name)}`' for name in examples)}"
            if examples else "Obfuscated names are empty.")
    return (f"function names in the {language} pclntab are obfuscated; this table was already parsed and re-parsing it "
            "will not recover the original names. Library function names are not delivered: those functions keep IDA "
            "auto names unless library-signature matching named them (sig_ prefix). main-package and entry names are "
            "delivered as obfuscated; linker-generated names (type:, go:) are delivered as-is, with obfuscated type names "
            f"inside. {tail}")


def _render_source_paths(language: str, source_paths: list[str]) -> str:
    """按目录段折叠成共享文件树；`\\` 与 `/` 都是分隔符，绝对路径的首个空段渲染成根目录 `/`。"""
    kept = [path for path in source_paths if not is_system_source_path(language, path)]
    omitted = len(source_paths) - len(kept)
    omitted_lines = [f"# Omitted {omitted} standard library/toolchain source paths."] if omitted else []
    if not kept:
        return "\n".join(omitted_lines) or "none"
    leaves = []
    for path in kept:
        segments = re.split(r"[\\/]", path)
        segments = segments[:1] + [segment for segment in segments[1:] if segment]
        leaves.append({"directories": tuple(segments[:-1]), "row": {"File": segments[-1]}, "key": (),
                       "notes": [], "shared_note": None, "pinned": False})
    reserved = sum(len(line.encode("utf-8")) + 1 for line in
                   [*omitted_lines, _SOURCE_PATHS_HIDDEN_LINE.format(hidden=len(kept))])
    file_tree = render_file_tree(leaves, ("File",), {}, _SOURCE_PATHS_MAX_BYTES - reserved)
    lines = file_tree["lines"]
    hidden = file_tree["hidden"]
    return "\n".join([*lines, *omitted_lines, *([_SOURCE_PATHS_HIDDEN_LINE.format(hidden=hidden)] if hidden else [])])


def _join_scope_texts(scopes: list[dict], render_scope) -> str | None:
    return "\n\n".join(_render_slice_group(scope["identity"], text) for scope in scopes
                       if (text := render_scope(scope)) is not None) or None


# ═══════════ 格式 ═══════════

def _project_pe(stage: dict, inventory: dict | None) -> dict:
    """{parts, scopes, base_address}；声明基址未取得时 base_address 缺席。"""
    file_view = stage["file_view"]
    parts: dict = {}
    # IDA 按声明基址装载，EA = 基址 + RVA；基址未取得时 EA 列缺席。
    ea_columns = ["EA"] if "base_address" in file_view else []
    structure = {}
    if "sections" in file_view:
        missing_entropy = [section["name"] for section in file_view["sections"] if "entropy" not in section]
        structure["Sections"] = _project_table([
            {"Name": section["name"], "Permissions": _render_permissions(section["characteristics"], _PE_PERMISSION_BITS),
             "RVA": _render_hex(section["relative_virtual_address"]), **_render_pe_ea(file_view, section["relative_virtual_address"]),
             "file_offset": _render_hex(section["file_offset"]),
             "File size (bytes)": section["file_size"], "Virtual size (bytes)": section["virtual_size"], **_render_entropy(section)}
            for section in file_view["sections"]],
            ["Name", "Permissions", "RVA", *ea_columns, "file_offset", "File size (bytes)", "Virtual size (bytes)", "Entropy"])
        if missing_entropy:
            structure["Sections"]["footnotes"] = [
                f"Section bodies not fully obtained, entropy absent: {', '.join(escape_line_value(name) for name in missing_entropy)}"]
        ranges = [(section["relative_virtual_address"], section["file_size"], section["file_offset"])
                  for section in file_view["sections"]]
    else:
        structure["Sections"] = "PE section table not obtained."
        ranges = []
    catalog_note = "Use ida__list_pe_resources for the complete resource directory."
    payload_tables = project_payload_results(state.g_file_graph, stage["stage_id"], PE_PAYLOAD_ORIGINS)
    if payload_tables:
        payload_tables[-1]["footnotes"] = [
            f"Resources of at most {RESOURCE_DISPLAY_MIN_SIZE} bytes that are not registered derived files are not listed; {catalog_note}"]
        structure["Resources and derived objects"] = _join_values(payload_tables)
    elif payload_tables is not None:
        structure["Resources and derived objects"] = (
            f"Checked: no registered derived files, bytes appended after the end of the PE image (overlay), embedded PE candidates or resources declared larger than {RESOURCE_DISPLAY_MIN_SIZE} bytes; {catalog_note}")
    elif "resources" not in file_view:
        structure["Resources and derived objects"] = "PE resource directory not obtained."
    elif not file_view["resources"]:
        structure["Resources and derived objects"] = "Confirmed: no resources."
    else:
        resource_tables = project_payload_groups([
            {"origin": "resource", "Resource identity": f"{resource['type']}/{resource['name']}/{resource['language']}",
             **({"file_offset": _render_hex(resource["file_offset"])} if "file_offset" in resource else {}),
             "Size (bytes)": resource["size"], **({"Head bytes": resource["head_hex"]} if "head_hex" in resource else {})}
            for resource in file_view["resources"] if resource["size"] > RESOURCE_DISPLAY_MIN_SIZE])
        if resource_tables:
            resource_tables[-1]["footnotes"] = [
                "Resource preprocessing results not obtained: only raw directory declarations are listed, target paths are empty.", catalog_note]
            structure["Resources and derived objects"] = _join_values(resource_tables)
        else:
            structure["Resources and derived objects"] = (
                f"Resource preprocessing results not obtained, and no resource is declared larger than {RESOURCE_DISPLAY_MIN_SIZE} bytes; none shown this time.\n{catalog_note}")
    parts["Format structure"] = structure
    entry_offsets = set()
    if "entry_points" in file_view:
        entries = []
        for entry in file_view["entry_points"]:
            if "relative_virtual_address" in entry:
                coordinate, address = "RVA", entry["relative_virtual_address"]
                rva = address
                ea = _render_pe_ea(file_view, rva)
            else:
                coordinate, address = "VA", entry["virtual_address"]
                rva = address - file_view["base_address"] if "base_address" in file_view else None
                ea = {}
            if rva is not None and (file_offset := _map_file_offset(rva, ranges)) is not None:
                entry_offsets.add(file_offset)
            entries.append({"Role": entry["source"], f"Address ({coordinate})": _render_hex(address), **ea})
        if inventory is None:
            parts["Declared entry points"] = _project_entry_table(entries)
    elif inventory is None:
        parts["Declared entry points"] = "Declared entry points not obtained."
    if "imports" in file_view:
        # 序号导入在导入表里没有名字；首轮用 IDA 按序号库解析出的名字参与筛选，预览没有 inventory 时保留 ordinal 形状。
        resolved_names = {(_read_module_stem(record["module"]), record["ordinal"]): record["name"]
                          for record in inventory["ordinal_import_names"]} if inventory is not None else {}
        names_by_module: dict[str, list[str]] = {}
        incomplete = []
        for descriptor in file_view["imports"]:
            names = names_by_module.setdefault(descriptor["module"], [])
            if "symbols" not in descriptor:
                incomplete.append(descriptor["module"])
                continue
            for symbol in descriptor["symbols"]:
                name = symbol["name"] if symbol["kind"] == "name" else resolved_names.get(
                    (_read_module_stem(descriptor["module"]), symbol["ordinal"]), f"ordinal:{symbol['ordinal']}")
                if name not in names:
                    names.append(name)
        if names_by_module:
            parts["Imports"] = "\n".join([
                _project_imports([{"identity": {"Module": module}, "names": names} for module, names in names_by_module.items()], True),
                *([f"Symbol tables of modules {', '.join(dict.fromkeys(incomplete))} not obtained."] if incomplete else [])])
        else:
            parts["Imports"] = "None."
    else:
        parts["Imports"] = "Import table not obtained."
    # 没有导出是常态，小节缺席；导出表未取得才说明。
    if "exports" not in file_view:
        parts["Exports"] = "Export table not obtained."
    elif file_view["exports"]:
        parts["Exports"] = _project_exports([
            {"Name": name, "ordinal": export["ordinal"],
             **({"RVA": _render_hex(export["relative_virtual_address"]), **_render_pe_ea(file_view, export["relative_virtual_address"])}
                if "relative_virtual_address" in export else {}),
             **({"Forward target": export["forward_target"]} if "forward_target" in export else {})}
            for export in file_view["exports"] for name in (export["names"] or [""])],
            ["Name", "ordinal", "RVA", *ea_columns, "Forward target"])
    loading = ({"base_address": file_view["base_address"],
                "ranges": [(file_view["base_address"] + start, size, file_offset) for start, size, file_offset in ranges]}
               if "base_address" in file_view and ranges else {})
    export_offsets = {file_offset for export in file_view.get("exports", ()) if "relative_virtual_address" in export
                      and (file_offset := _map_file_offset(export["relative_virtual_address"], ranges)) is not None}
    scope = {"holder": file_view, "entry_offsets": entry_offsets, "export_offsets": export_offsets,
             "export_variables": {}, "loading": loading, "identity": {}}
    return {"parts": parts, "scopes": [scope],
            **({"base_address": file_view["base_address"]} if "base_address" in file_view else {})}


def _render_pe_ea(file_view: dict, rva: int) -> dict:
    return {"EA": _render_hex(file_view["base_address"] + rva)} if "base_address" in file_view else {}


def _read_module_stem(module: str) -> str:
    """导入表写 WS2_32.dll，IDA 写 WS2_32；两边按去扩展名的小写模块名对应。"""
    return module.rsplit(".", 1)[0].lower()


def _project_exports(rows: list[dict], columns: list[str]) -> dict | str:
    """名字属于 C/C++ 运行库或登记应用框架的导出不进表，只计数并指向完整导出表；rows 非空。"""
    shown = [row for row in rows if not is_library_symbol_name(row["Name"])]
    omitted = len(rows) - len(shown)
    note = f"Omitted {omitted} runtime/application framework exports; use ida__list_exports for the complete exports."
    if not shown:
        return note
    table = _project_table(shown, columns)
    return {**table, "footnotes": [note]} if omitted else table


def _project_entry_table(entries: list[dict]) -> dict | str:
    """各坐标种类的入口同一张表：每行只填自己坐标的地址列（Address (RVA) / (VA) / (file_offset)），EA 紧跟所属 RVA 列。"""
    return _project_table(entries, list(dict.fromkeys(column for entry in entries for column in entry)))


def _project_imports(groups: list[dict], list_modules: bool) -> str:
    """每组是 {identity: 模块 / 切片身份, names: 该组全部符号名}，交付一个缩进文本：身份各值逐级缩进，相邻组相同的身份前缀只写一次，
    其下是名字匹配 _INVESTIGATE_IMPORT_PATTERN、且不是只读查询或例行维护 API 的符号；图形界面与媒体模块整组不展示。
    list_modules 为 True（PE）时没有选中符号的模块也单列一行，API set 只在有选中符号时出现；末尾一行说明省略数。"""
    lines: list[str] = []
    previous: list[str] = []
    omitted_names = 0
    omitted_modules = 0
    for group in groups:
        identity, names = group["identity"], group["names"]
        # PE 模块是 DLL 名；Mach-O 是装载路径，框架路径的末段就是框架名；ELF 符号不分模块。
        module = identity["Module"].rsplit("/", 1)[-1] if "Module" in identity else None
        ui_media_module = module is not None and _UI_MEDIA_IMPORT_MODULE_PATTERN.fullmatch(module) is not None
        shown = [] if ui_media_module else [name for name in names
                                            if _INVESTIGATE_IMPORT_PATTERN.search(name) and not _READ_IMPORT_PATTERN.match(name)
                                            and not _ROUTINE_IMPORT_PATTERN.match(name)]
        omitted_names += len(names) - len(shown)
        if not shown and not (list_modules and not ui_media_module and not _API_SET_MODULE_PATTERN.fullmatch(module or "")):
            if list_modules:
                omitted_modules += 1
            continue
        parents = [escape_line_value(value) for value in identity.values()]
        common = 0
        while common < min(len(parents), len(previous)) and parents[common] == previous[common]:
            common += 1
        lines.extend("  " * depth + parent for depth, parent in enumerate(parents) if depth >= common)
        lines.extend("  " * len(parents) + escape_line_value(name) for name in shown)
        previous = parents
    if omitted_names or omitted_modules:
        lines.append(f"{omitted_names} more imports not shown this time"
                     + (f", including {omitted_modules} GUI, media and API set modules not listed as whole groups" if omitted_modules else "")
                     + "; use ida__list_imports for the complete list.")
    return "\n".join(lines) or "none"


def _project_elf(stage: dict, inventory: dict | None) -> dict:
    """{parts, scopes, base_address}；没有 PT_LOAD 时 base_address 缺席。"""
    file_view = stage["file_view"]
    parts: dict = {}
    structure = {}
    if "sections" in file_view:
        structure["Sections"] = _project_table([
            {"Name": section["name"], "Type": section["type"],
             "Start address": _render_hex(section["virtual_address"]) + ("" if section["flags"] & _ELF_SHF_ALLOC else " (raw sh_addr)"),
             **({"file_offset": _render_hex(section["file_offset"])} if "file_offset" in section else {}),
             "Size (bytes)": section["size"]} for section in file_view["sections"]],
            ["Name", "Type", "Start address", "file_offset", "Size (bytes)"])
    else:
        structure["Sections"] = "ELF section table not obtained."
    segments = file_view.get("segments", [])
    if "segments" in file_view:
        structure["Segments"] = _project_table([
            {"Type": _ELF_SEGMENT_TYPES.get(segment["type"], _render_hex(segment["type"])),
             "Permissions": _render_permissions(segment["flags"], _ELF_PERMISSION_BITS),
             "Start address (VA)": _render_hex(segment["virtual_address"]), "file_offset": _render_hex(segment["file_offset"]),
             "File size (bytes)": segment["file_size"], "Memory size (bytes)": segment["memory_size"], **_render_entropy(segment)}
            for segment in segments],
            ["Type", "Permissions", "Start address (VA)", "file_offset", "File size (bytes)", "Memory size (bytes)", "Entropy"])
    else:
        structure["Segments"] = "ELF program headers not obtained."
    parts["Format structure"] = structure
    loads = [segment for segment in segments if segment["type"] == _ELF_PT_LOAD]
    ranges = [(segment["virtual_address"], segment["file_size"], segment["file_offset"]) for segment in loads]
    entry_offsets = set()
    if "entry_points" in file_view:
        for entry in file_view["entry_points"]:
            if (file_offset := _map_file_offset(entry["virtual_address"], ranges)) is not None:
                entry_offsets.add(file_offset)
        if inventory is None:
            parts["Declared entry points"] = _project_entry_table(
                [{"Role": entry["source"], "Address (VA)": _render_hex(entry["virtual_address"])} for entry in file_view["entry_points"]])
    elif inventory is None:
        parts["Declared entry points"] = "Declared entry points not obtained."
    if "dependencies" in file_view:
        parts["Dependent libraries"] = "\n".join(dict.fromkeys(escape_line_value(dependency["name"])
                                                 for dependency in file_view["dependencies"])) or "none"
    if "imports" in file_view:
        names = list(dict.fromkeys(symbol["name"] for symbol in file_view["imports"]))
        parts["Imports"] = _project_imports([{"identity": {}, "names": names}], False) if names else "None."
    else:
        parts["Imports"] = "Dynamic import symbols not obtained."
    if "exports" not in file_view:
        parts["Exports"] = "Dynamic export symbols not obtained."
    elif file_view["exports"]:
        parts["Exports"] = _project_exports([
            {"Name": export["name"],
             **({"Address (VA)": _render_hex(export["virtual_address"])} if "virtual_address" in export else {})}
            for export in file_view["exports"]], ["Name", "Address (VA)"])
    base_address = min((segment["virtual_address"] for segment in loads), default=None)
    export_offsets = {file_offset for export in file_view.get("exports", ()) if "virtual_address" in export
                      and (file_offset := _map_file_offset(export["virtual_address"], ranges)) is not None}
    scope = {"holder": file_view, "entry_offsets": entry_offsets, "export_offsets": export_offsets,
             "export_variables": {},
             "loading": {"base_address": base_address, "ranges": ranges} if base_address is not None else {},
             "identity": {}}
    return {"parts": parts, "scopes": [scope],
            **({"base_address": base_address} if base_address is not None else {})}


def _project_mach_o_segments(mach_o_slice: dict) -> dict | str | None:
    if "segments" not in mach_o_slice:
        return None
    return _project_table([
        {"Name": segment["name"], "Permissions": _render_permissions(segment["initial_protection"], _MACH_O_PERMISSION_BITS),
         "Start address (VA)": _render_hex(segment["virtual_address"]), "file_offset": _render_hex(segment["file_offset"]),
         "File size (bytes)": segment["file_size"], "Memory size (bytes)": segment["memory_size"], **_render_entropy(segment)}
        for segment in mach_o_slice["segments"]],
        ["Name", "Permissions", "Start address (VA)", "file_offset", "File size (bytes)", "Memory size (bytes)", "Entropy"])


def _project_mach_o_sections(mach_o_slice: dict) -> dict | str | None:
    if "sections" not in mach_o_slice:
        return None
    return _project_table([
        {"Name": section["name"], "Segment": section["segment_name"], "Start address": _render_hex(section["virtual_address"]),
         **({"file_offset": _render_hex(section["file_offset"])} if "file_offset" in section else {}),
         "Size (bytes)": section["size"]} for section in mach_o_slice["sections"]],
        ["Name", "Segment", "Start address", "file_offset", "Size (bytes)"])


def _project_mach_o_entries(mach_o_slice: dict) -> dict:
    """返回 {entries: 声明入口表，入口表未取得时缺席; entry_offsets: 能换算出的入口文件偏移}。"""
    entry_offsets = set()
    if "entry_points" not in mach_o_slice:
        return {"entry_offsets": entry_offsets}
    ranges = [(segment["virtual_address"], segment["file_size"], segment["file_offset"])
              for segment in mach_o_slice.get("segments", [])]
    entries = []
    for entry in mach_o_slice["entry_points"]:
        if "file_offset" in entry:
            coordinate, address, file_offset = "file_offset", entry["file_offset"], entry["file_offset"]
        else:
            coordinate, address = "VA", entry["virtual_address"]
            file_offset = _map_file_offset(address, ranges)
        if file_offset is not None:
            entry_offsets.add(file_offset)
        role = entry["source"] + (f" {entry['segment_name']},{entry['section_name']}" if "section_name" in entry else "")
        entries.append({"Role": role, f"Address ({coordinate})": _render_hex(address)})
    return {"entries": _project_entry_table(entries), "entry_offsets": entry_offsets}


def _project_mach_o_exports(mach_o_slice: dict) -> dict | str | None:
    """导出只列转出到其它库的 reexport；本映像定义的 local 符号按种类归函数导航与变量。"""
    libraries = {library["ordinal"]: library["name"] for library in mach_o_slice.get("libraries", [])}
    rows = [{"Name": export["name"],
             "Target library": libraries.get(export["library_ordinal"], f"unbound library ordinal {export['library_ordinal']}"),
             "Target name": export["target_name"] or "(same name)"}
            for export in mach_o_slice.get("exports", ()) if export["kind"] == MACH_O_EXPORT_KIND_REEXPORT]
    return _project_exports(rows, ["Name", "Target library", "Target name"]) if rows else None


def _project_mach_o(stage: dict, inventory: dict | None) -> dict:
    """{parts, gaps, scopes}；各切片基址不同，没有整体 base_address。"""
    file_view = stage["file_view"]
    parts: dict = {}
    gaps: list[str] = []
    scopes: list[dict] = []
    if "slices" not in file_view:
        parts["Format structure"] = "Mach-O architecture structure not obtained."
        return {"parts": parts, "gaps": gaps, "scopes": scopes}
    slices = file_view["slices"]
    slice_rows = []
    # 同一 file_offset 的切片共用一份入口偏移集合。
    entry_offsets_by_slice = {mach_o_slice["file_offset"]: set() for mach_o_slice in slices}
    entry_tables = {}
    for mach_o_slice in slices:
        entry_projection = _project_mach_o_entries(mach_o_slice)
        entry_tables[id(mach_o_slice)] = entry_projection.get("entries")
        entry_offsets_by_slice[mach_o_slice["file_offset"]].update(entry_projection["entry_offsets"])
        row = {"Machine": _build_slice_identity(mach_o_slice)["slice"].split("/")[0],
               "slice_file_offset": _render_hex(mach_o_slice["file_offset"])}
        if "cpu_type" in mach_o_slice:
            row.update(cpu_type=mach_o_slice["cpu_type"], cpu_subtype=mach_o_slice["cpu_subtype"])
        base = _read_slice_base_address(mach_o_slice)
        if base is not None:
            row["Declared base address (VA)"] = _render_hex(base)
        slice_rows.append(row)
        for key, label in (("segments", "Segments"), ("sections", "Sections"), ("entry_points", "Declared entry points"),
                           ("imports", "Imports"), ("exports", "Exports")):
            if key not in mach_o_slice:
                gaps.append(f"{_build_slice_identity(mach_o_slice)['slice']} {label} not obtained")
    structure = {"Architecture slices": _project_table(slice_rows, ["Machine", "cpu_type", "cpu_subtype", "slice_file_offset", "Declared base address (VA)"])}
    for label, project_slice in (("Sections", _project_mach_o_sections), ("Segments", _project_mach_o_segments)):
        tables = _join_slice_tables(slices, project_slice)
        if tables is not None:
            structure[label] = tables
    parts["Format structure"] = structure
    entries = _join_slice_tables(slices, lambda mach_o_slice: entry_tables[id(mach_o_slice)])
    if entries is not None and inventory is None:
        parts["Declared entry points"] = entries
    libraries = _join_slice_groups(slices, lambda mach_o_slice: "\n".join(
        escape_line_value(library["name"]) for library in mach_o_slice["libraries"]) or "none"
        if "libraries" in mach_o_slice else None)
    if libraries:
        parts["Dependent libraries"] = libraries
    import_groups: list[dict] = []
    for mach_o_slice in slices:
        if "imports" not in mach_o_slice:
            continue
        identity = _build_slice_identity(mach_o_slice)
        slice_line = {"Slice": f"{identity['slice']} (file_offset {identity['slice_file_offset']})"}
        libraries_by_ordinal = {library["ordinal"]: library["name"] for library in mach_o_slice.get("libraries", [])}
        names_by_module: dict[str | None, list[str]] = {}
        for symbol in mach_o_slice["imports"]:
            # 只有普通正序号能绑定到本切片的依赖库；特殊序号不伪造库。
            module = libraries_by_ordinal.get(symbol.get("library_ordinal"))
            names = names_by_module.setdefault(module, [])
            if symbol["name"] not in names:
                names.append(symbol["name"])
        import_groups.extend({"identity": {**slice_line, **({"Module": module} if module is not None else {})}, "names": names}
                             for module, names in names_by_module.items())
    if import_groups:
        parts["Imports"] = _project_imports(import_groups, False)
    exports = _join_slice_tables(slices, _project_mach_o_exports)
    if exports is not None:
        parts["Exports"] = exports
    for mach_o_slice in slices:
        # local 函数已是解析符号，进函数导航；没有对应解析符号的 local（未初始化数据等）作变量。
        symbol_names = {symbol["name"] for info in mach_o_slice.get("language", {}).values() for symbol in info.get("symbols", ())}
        export_variables = {export["name"]: export["virtual_address"] for export in mach_o_slice.get("exports", ())
                            if export["kind"] == MACH_O_EXPORT_KIND_LOCAL and "virtual_address" in export
                            and export["name"] not in symbol_names and not is_library_symbol_name(export["name"])}
        scopes.append({"holder": mach_o_slice, "entry_offsets": entry_offsets_by_slice[mach_o_slice["file_offset"]],
                       "export_offsets": set(), "export_variables": export_variables,
                       "loading": _build_slice_loading(mach_o_slice), "identity": _build_slice_identity(mach_o_slice)})
    return {"parts": parts, "gaps": gaps, "scopes": scopes}


def _read_slice_base_address(mach_o_slice: dict) -> int | None:
    """声明基址取映射切片头部的段，即文件偏移等于切片起点且有文件正文的段。"""
    return next((segment["virtual_address"] for segment in mach_o_slice.get("segments", [])
                 if segment["file_offset"] == mach_o_slice["file_offset"] and segment["file_size"]), None)


def _build_slice_loading(mach_o_slice: dict) -> dict:
    base_address = _read_slice_base_address(mach_o_slice)
    if base_address is None:
        return {}
    return {"base_address": base_address, "ranges": [(segment["virtual_address"], segment["file_size"], segment["file_offset"])
                                                     for segment in mach_o_slice.get("segments", [])]}


# ═══════════ 公开投影 ═══════════

# 对象投影各节的上限（字节）：(所属容器键或 None, 小节键, 完整回读工具, 上限)；首轮与预览共用。函数导航与变量在投影时已按各自上限选取完整行。
_SECTION_CAPS = ((("Format structure", "Resources and derived objects", "ida__list_pe_resources", 12 * 1024)),
                 (None, "Qt resources", "runtime__list_files", 12 * 1024),
                 (None, "Exports", "ida__list_exports", 24 * 1024),
                 (None, "Crypto constants", None, 8 * 1024))


def cut_section(key: str, value: object, cap_bytes: int, tool_name: str | None) -> object:
    """小节按最终渲染字节（含标签与围栏）超出上限时从末尾省略：文本按行、表格值按记录、多组列表按整组，
    省略说明追加在末尾（表格值写成表后说明）；全部省略时只剩说明。"""
    excess = len(render_markdown({key: value}).encode("utf-8")) - cap_bytes
    if excess <= 0:
        return value
    note = "Content after this point omitted at this display cap" + (f"; use {tool_name} for the complete content." if tool_name else ".")
    removed = 0
    if type(value) is str:
        lines = value.split("\n")
        while lines and removed < excess + measure_text_line(note):
            removed += measure_text_line(lines.pop())
        return "\n".join([*lines, note])
    if is_table_value(value):
        rows = list(value["rows"])
        while rows and removed < excess + measure_text_line(note):
            removed += measure_text_line(render_tsv_rows([rows.pop()], value["columns"])[0])
        return {**value, "rows": rows, "footnotes": [*value.get("footnotes", []), note]} if rows else note

    def measure_item(item: object) -> int:
        # 一项的成本是它在列表里的增量渲染字节（列表项标记、容器缩进与自身围栏）。
        return len(render_markdown({key: [item, item]}).encode("utf-8")) - len(render_markdown({key: [item]}).encode("utf-8"))

    items = list(value)
    while items and removed < excess + measure_item(note):
        removed += measure_item(items.pop())
    return [*items, note] if items else note


def project_native_object(stage: dict, session_facts: dict, inventory: dict | None, observations_in_facts: bool) -> dict:
    """返回 {facts: 不含简要字符串的对象投影, gaps: 实际缺口说明}。session_facts 是首轮的 IDA 会话小节（会话事实未取得时是函数导航的缺口说明），
    inventory 是首轮取得的 IDA inventory：函数导航据此列当前 IDB 函数，入口角色写在函数行里，不生成声明入口表；
    预览与会话事实未取得时 inventory 为 None，函数导航只用解析符号并交付声明入口表；
    observations_in_facts 为 True 时预处理/恢复观察作为首轮小节交付，否则并入缺口供预览 details。"""
    observations: list[str] = []
    if stage["family"] == FAMILY_ELF:
        format_projection = _project_elf(stage, inventory)
    elif stage["family"] == FAMILY_MACH_O:
        format_projection = _project_mach_o(stage, inventory)
    else:
        format_projection = _project_pe(stage, inventory)
    parts = {**session_facts, **format_projection["parts"]}
    # 只有 Mach-O 逐切片记录格式表缺口。
    gaps = list(format_projection["gaps"]) if "gaps" in format_projection else []
    scopes = format_projection["scopes"]
    if stage["family"] == FAMILY_NATIVEAOT:
        parts[_NATIVEAOT_NOTES_KEY] = _NATIVEAOT_NOTES
    file_lines = ([f"Declared base address: {_render_hex(format_projection['base_address'])}"]
                  if "base_address" in format_projection else [])
    if stage["family"] not in (FAMILY_ELF, FAMILY_MACH_O):
        file_lines += render_authenticode_lines(stage["file_view"])
    parts.update(build_file_information(stage, file_lines + render_header_defect_lines(state.g_file_graph, stage["stage_id"])))
    normalizations = []
    qt_tables = []
    for chain_stage in _list_chain_stages(stage):
        path = chain_stage["relative_path"]
        file_view = chain_stage["file_view"]
        # removed_bytes 只在实际重写出去填充主体时出现；未达阈值等未重写的情形整节不展示。
        if "removed_bytes" in file_view:
            normalizations.append({"Source file": path, "Depadded file": file_view.get("normalized_file_path", ""),
                                   "Removed padding bytes": file_view["removed_bytes"],
                                   "Detail": file_view.get("normalization_detail", "")})
        observations.extend(f"{path}: {observation}" for observation in file_view.get("payload_observations", []))
        observations.extend(f"{path}: unpacking {observation}" for observation in file_view.get("unpack_observations", []))
        observations.extend(f"{path}: {observation}" for observation in file_view.get("memory_layout_observations", []))
        observations.extend(f"{path}: Qt resources: {observation}" for observation in file_view.get("qt_resource_observations", []))
        if "qt_resources" in file_view:
            qt_tables.append({"source_path": path, "table": _project_table(
                [{"Resource path": resource["resource_path"], "file_offset": _render_hex(resource["file_offset"]),
                  "Stored size (bytes)": resource["stored_size"], "Compression": resource.get("compression", ""),
                  "file_path": resource.get("file_path", ""), "Detail": resource.get("detail", "")}
                 for resource in file_view["qt_resources"]],
                ["Resource path", "file_offset", "Stored size (bytes)", "Compression", "file_path", "Detail"])})
    if qt_tables:
        notes = ["Files compiled into the image by the Qt resource system; file_offset is the stored record in this file, file_path holds the decompressed content"]
        parts["Qt resources"] = _join_values([{**qt_table["table"], "notes": [
            *([f"Source file: {qt_table['source_path']}"] if len(qt_tables) > 1 else []), *notes]} for qt_table in qt_tables])
    if normalizations:
        parts["Padding removal"] = _project_table(normalizations, ["Source file", "Depadded file", "Removed padding bytes", "Detail"])
    for scope in scopes:
        if "language" not in scope["holder"]:
            gaps.append(f"{scope['identity'].get('slice', '')} language structure not obtained".strip())
    scopes = [scope for scope in scopes if "language" in scope["holder"]]
    if inventory is not None:
        # 当前 IDB 的函数按文件偏移挂到解析符号的库/类节点下，按 navigation_functions 的次序选代表；导出接口归「导出」小节。
        root = build_tree_root()
        by_offset: dict[int, dict] = {}
        omitted = 0
        for scope in scopes:
            placed = _place_symbols(scope, root)
            by_offset.update((placement["symbol"]["file_offset"], placement) for placement in placed["placements"]
                             if placement["symbol"]["kind"] == FILE_SYMBOL_KIND_FUNCTION)
            omitted += placed["omitted"]
        roles: dict[str, list[str]] = {}
        navigation_functions = {function["address"]: function for function in inventory["navigation_functions"]}
        entries_without_function = {}
        for entry in inventory["entry_points"]:
            if entry["type"] != IDA_ENTRY_POINT_EXPORT:
                roles.setdefault(entry["address"], []).append(entry["type"])
                if entry["address"] not in navigation_functions:
                    entries_without_function.setdefault(entry["address"], entry)
        # navigation_functions 已按入口优先、引用次数降序排好；没有函数的入口排最前。
        for rank, (address, function) in enumerate({**entries_without_function, **navigation_functions}.items()):
            placement = by_offset.get(int(function["file_offset"], 16)) if "file_offset" in function else None
            if placement is not None:
                node, name = placement["node"], placement["symbol"].get("demangled_name", placement["symbol"]["name"])
            else:
                # 没有可靠名字的入口只列地址：共享树行以空名字表示不显示名字。
                node, name = root, function["name"] if "name" in function else ""
            suffix = (f"  {','.join(roles[address])}" if address in roles else "") + (
                f"  {function['size']} B  refs {function['xref_count']}" if "size" in function else "")
            attach_tree_row(node, name, address, suffix, (rank,))
        merge_tree_headers(root)
        _prune_symbol_tree(root)
        notes = ["; ".join([*([f"omitted {omitted} system/standard library nodes"] if omitted else []),
                           "library functions, thunks, exports, runtime and application framework, IDA auto-named and init-table functions are not listed",
                           "TLS callbacks and functions in static initializer tables (named init_table_N, numbered in call order) run before the image entry",
                           "in all IDA output, a name with the sig_ prefix comes from approximate library-signature matching: library code close to the named function, possibly a structurally similar sibling"])]
        head = f"Image base {inventory['image_base']}; each line: EA name [entry roles] size reference count (calls through thunks count once for the function they reach; calls inside library functions not counted)"
        navigation_tree = render_tree(root, _FUNCTION_NAVIGATION_MAX_BYTES, head, notes)
        parts["Function navigation"] = navigation_tree["text"] + ("; search the remaining unshown functions" if navigation_tree["hidden"]
                                                                  else "; search the complete index") + " with ida__list_functions."
    else:
        # 首轮会话事实未取得时 parts 里已有说明，解析符号导航接在它后面。
        texts = [text for text in (parts.get("Function navigation"), _join_scope_texts(scopes, _project_scope_functions))
                 if text is not None]
        if texts:
            parts["Function navigation"] = "\n".join(texts)
    variables = _join_scope_texts(scopes, _project_scope_variables)
    if variables is not None:
        parts["Variables"] = variables
    languages = []
    for scope in scopes:
        scope_languages = _project_scope_languages(scope)
        languages.extend(scope_languages["groups"])
        gaps.extend(scope_languages["gaps"])
    if languages:
        parts["Languages and source paths"] = languages
    if observations_in_facts and observations:
        parts["Preprocessing (not obtained)"] = "\n".join(observations)
    else:
        gaps.extend(observations)
    for container_key, key, tool_name, cap_bytes in _SECTION_CAPS:
        holder = parts if container_key is None else parts[container_key]
        if key in holder:
            holder[key] = cut_section(key, holder[key], cap_bytes, tool_name)
    return {"facts": {key: parts[key] for key in _FACT_ORDER if key in parts}, "gaps": gaps}


def select_native_strings(stage: dict, budget_bytes: int, string_references: dict[int, dict[str, int]] | None) -> dict:
    """返回 {facts: 简要字符串小节, gaps: 缺口}。
    string_references 是 IDA 字符串表条目的文件偏移 → {code, library} 引用数（首轮由 IDA 会话取得），决定同类内部顺序并交付 xrefs 列；
    偏移不在表中的行 xrefs 留空；预览与会话失败时为 None，顺序键为常量、逐行文本不带 xrefs。"""
    file_view = stage["file_view"]
    if "strings" not in file_view:
        return {"facts": {"Brief strings": "String candidates not obtained; this does not show that the file has no strings."}, "gaps": ["string candidates not obtained"]}
    if not file_view["strings"]:
        return {"facts": {"Brief strings": "none"}, "gaps": []}
    known_names = list_known_names(file_view)
    items = [{"file_offset": candidate["coordinate"], "value": candidate["value"], "encoding": candidate["encoding"]}
             for candidate in file_view["strings"]]
    values = {position: escape_line_breaks(candidate["value"]) if len(candidate["value"]) <= LONG_STRING_REFERENCE_CHARS
              else build_long_string_reference(candidate["value"], "file_offset", candidate["coordinate"], candidate["byte_length"],
                                               candidate["encoding"], "runtime__read_bytes", True)
              for position, candidate in enumerate(file_view["strings"])
              if not repeats_known_name(candidate["value"], known_names)}
    if not values:
        return {"facts": {"Brief strings": "none (all candidates repeat import, export or language symbol names)"}, "gaps": []}
    if string_references is None:
        projected = project_strings(items, values, measure_text_line, budget_bytes, len(values), True, True,
                                    list_file_dependencies(file_view), lambda item: ())
    else:
        projected = project_strings(
            items, values, _measure_string_row, budget_bytes - len(_STRING_HEADER.encode("utf-8")) - 1, len(values), True, True,
            list_file_dependencies(file_view),
            lambda item: order_by_references(string_references.get(item["file_offset"], _NO_REFERENCES)))
    lines, unselected = projected["lines"], projected["unselected"]
    if not lines and not unselected:
        return {"facts": {"Brief strings": "none (all candidates judged runtime boilerplate, symbol names or unreadable); use ida__list_strings for the complete strings"}, "gaps": []}
    omitted = f"{unselected} more string candidates not shown this time; use ida__list_strings for the complete strings" if unselected else None
    if string_references is None or not lines:
        return {"facts": {"Brief strings": "\n".join([*(line["value"] for line in lines), *([omitted] if omitted else [])])}, "gaps": []}
    rows = []
    for line in lines:
        # 偏移不在 IDA 字符串表的行没有引用数，xrefs 键缺席即留空，不写 0。
        counts = string_references.get(items[line["item_index"]]["file_offset"])
        rows.append({"value": line["value"], **({"xrefs": sum(counts.values())} if counts is not None else {})})
    return {"facts": {"Brief strings": {**({"notes": [omitted]} if omitted else {}), "columns": _STRING_COLUMNS, "rows": rows}}, "gaps": []}


def _measure_string_row(value: str) -> int:
    # 单元格按共享 TSV 编码计费（含引号转义），xrefs 列按制表符加六位数字预留。
    return measure_text_line(render_tsv_rows([{"value": value}], ["value"])[0]) + _XREFS_CELL_BYTES


async def project_raw_code_object(stage: dict) -> dict:  # {facts, gaps, diagnostics}
    """通用二进制预览加解码桩与 API 哈希候选；候选位置恒为当前 Stage 的文件偏移。"""
    facts = build_binary_preview(stage)
    facts[_SHELLCODE_NOTES_KEY] = _SHELLCODE_NOTES
    gaps = [facts.pop(PREVIEW_DETAILS_KEY)] if PREVIEW_DETAILS_KEY in facts else []
    outcome = await state.g_process_pool.run_function(
        _RAW_CODE_SIGNALS_FUNCTION, [str(state.g_content_dir / stage["relative_path"])],
        state.g_settings["format_parse_wall_s"])
    if not outcome["status"]:
        gaps.append("decode stub and API hash candidate collection did not complete, so there are no candidates this time; this does not show that there are no hits")
        return {"facts": facts, "gaps": gaps, "diagnostics": outcome["diagnostics"]}
    signals = outcome["value"]
    lines = []
    for kind in sorted(RAW_CODE_CANDIDATE_KINDS):
        candidates = [candidate for candidate in signals["decode_stubs"] if candidate["candidate_kind"] == kind]
        if not candidates:
            continue
        lines.append(f"{kind}:")
        lines.extend(f"file_offset: {_render_hex(candidate['file_offset'])} reason: {escape_line_value('; '.join(candidate['reasons']))}"
                     for candidate in candidates)
    facts["Decode stub candidates"] = "\n".join(lines) or "No candidates."
    hash_tables = [{"notes": [f"file_offset: {_render_hex(item['file_offset'])}", f"value: 0x{item['value']:08x}"],
                    "columns": ["algorithm", "api_name"], "rows": item["candidates"]} for item in signals["api_hashes"]]
    facts["API hash candidates"] = _join_values(hash_tables) if hash_tables else "No candidates."
    if signals["status"] == TOOL_STATUS_LIMITED:
        gaps.append(signals["detail"])
    return {"facts": facts, "gaps": gaps, "diagnostics": outcome["diagnostics"]}


async def preview_native_member(file_path: str) -> dict:  # {facts, diagnostics}
    stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
    projection = project_native_object(stage, {}, None, False)
    facts, gaps = projection["facts"], projection["gaps"]
    # 字符串小节由 L3 单独切窗，续窗不再带身份，选择预算按一整窗。
    strings = select_native_strings(stage, TOOL_WINDOW_MAX_BYTES, None)
    facts.update(strings["facts"])
    gaps.extend(strings["gaps"])
    if gaps:
        facts[PREVIEW_DETAILS_KEY] = ";\n".join(gaps) + "."
    return {"facts": facts, "diagnostics": []}


async def preview_raw_code_member(file_path: str) -> dict:  # {facts, diagnostics}
    stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
    projection = await project_raw_code_object(stage)
    facts = projection["facts"]
    if projection["gaps"]:
        facts[PREVIEW_DETAILS_KEY] = "\n".join(projection["gaps"])
    return {"facts": facts, "diagnostics": projection["diagnostics"]}
