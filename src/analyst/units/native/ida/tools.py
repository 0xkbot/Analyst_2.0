import json
import tempfile
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import FAMILY_SHELLCODE, IDENTIFICATION_KIND_CONTENT
from analyst.core.classify.identification import FAMILY_UNKNOWN
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    RAW_CODE_ARCHITECTURE_ARM,
    RAW_CODE_ARCHITECTURE_ARM64,
    RAW_CODE_ARCHITECTURE_X64,
    RAW_CODE_ARCHITECTURE_X86,
    RAW_CODE_ARCHITECTURE_X86_16,
    RAW_CODE_BASE_ADDRESSES,
    STAGE_ID_PREFIX,
    TOOL_STATUS_LIMITED,
    TOOL_STATUS_OK,
    TaskId,
    build_id,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.llm.contract import TOOL_RESULT_KIND_CONTROL, TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.tool import HexInt, ToolExecution, tool
from analyst.core.runtime.read_view import (
    READ_VIEW_ASCII,
    READ_VIEW_HEX,
    READ_VIEW_UTF8,
    READ_VIEW_UTF16BE,
    READ_VIEW_UTF16LE,
    READ_VIEW_UTF32LE,
)
from analyst.core.runtime.render import render_tsv_windows
from analyst.core.runtime.tools.submit_shellcode import RAW_CODE_ARCHITECTURE_DESCRIPTION, build_failed, find_emulation_attributes
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.core.store.content import ensure_workspace_dir
from analyst.units.native.ida.contract import (
    IDA_DECOMPILE_VIEW_DISASSEMBLY,
    IDA_DECOMPILE_VIEW_PSEUDOCODE,
    IDA_REACT_TYPE,
    IDA_TARGET_DESCRIPTION,
    parse_hex_argument,
)
from analyst.units.native.ida.emulate import describe_accepting_task, handle_emulate, read_entry_task_id


# 中文译文：
# 列出 IDB 函数索引。xref_count 统计指向函数入口的非库代码引用位置，包括经跳板抵达的引用；每个位置只计一次。
# 参数 file_path：待查询原生代码文件的相对路径。
# 参数 query：函数名的子串。
# 参数 address_range：十六进制 EA 范围 <lo>-<hi>，0x 前缀可省略，下界包含，上界不包含。
@tool(description="List indexed IDB functions. xref_count counts non-library code reference sites to the entry, including through thunks; each site counts once.",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__list_functions(
    file_path: Annotated[str, Field(description="Relative path of the native code file to query")],
    query: Annotated[str | None, Field(description="Substring of the function name")],
    address_range: Annotated[str | None, Field(description="EA range <lo>-<hi> in hex, 0x prefix optional, lower bound inclusive, upper bound exclusive")],
) -> ToolExecution: ...


# 中文译文：
# 列出 IDA 已索引的字符串（单字节与 UTF-16）。xrefs 包含库函数内部的引用。
# 参数 file_path：待查询原生代码文件的相对路径。
# 参数 query：字符串值的子串。
@tool(description="List indexed IDA strings (single-byte and UTF-16). xrefs includes references inside library functions.",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__list_strings(
    file_path: Annotated[str, Field(description="Relative path of the native code file to query")],
    query: Annotated[str | None, Field(description="Substring of the string value")],
) -> ToolExecution: ...


# 中文译文：
# 列出当前 IDB 的导入。
# 参数 file_path：待查询原生代码文件的相对路径。
@tool(description="List the current IDB's imports.", is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__list_imports(
    file_path: Annotated[str, Field(description="Relative path of the native code file to query")],
) -> ToolExecution: ...


# 中文译文：
# 列出 IDB 导出；forward_target 表示转发导出，其 address 不是实现入口。
# 参数 file_path：待查询原生代码文件的相对路径。
@tool(description="List IDB exports; forward_target identifies a forwarded export, whose address is not its implementation entry.", is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__list_exports(
    file_path: Annotated[str, Field(description="Relative path of the native code file to query")],
) -> ToolExecution: ...


# 中文译文：
# 对包含指定 EA 的函数进行反编译或反汇编，并沿跳板跟随到最终函数（thunk_path）。
# 在函数外，就地创建代码和函数，替换该处及可解码的直接调用目标处已定义的数据；replaced_data 列出被移除的定义。
# data_refs 列出数据访问，不包含代码/导入目标、call/jump 目标槽和字符串。content_hex 预览前 32 个已存储字节，未初始化数据不提供该字段。
# 参数 file_path：待分析原生代码文件的相对路径。
# 参数 address：待反编译的地址；地址格式见 IDA_TARGET_DESCRIPTION 的中文译文。
@tool(description=("Decompile or disassemble the function containing an EA, following thunks to their final function (thunk_path).\n"
                   "Outside a function, create code and functions in place, replacing defined data there and at decodable direct-call targets; replaced_data lists removed definitions.\n"
                   "data_refs lists data accesses, excluding code/import targets, call/jump target slots and strings. content_hex previews the first 32 stored bytes and is absent for uninitialized data."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__decompile(
    file_path: Annotated[str, Field(description="Relative path of the native code file to analyze")],
    address: Annotated[str, Field(description="Address to decompile: " + IDA_TARGET_DESCRIPTION)],
    view: Literal[IDA_DECOMPILE_VIEW_PSEUDOCODE, IDA_DECOMPILE_VIEW_DISASSEMBLY],
) -> ToolExecution: ...


# 中文译文：
# 读取带上下文的入向引用及出向引用。入向引用沿跳板向上追溯（incoming_thunks）；出向目标沿跳板向下跟随（thunk_path）。
# 导入槽及其跳板作为同一个导入查询。未解析的间接目标不列出。
# 引用位于数据项中时，在 Incoming references through data items 中向前回溯一跳，列出引用该数据项的代码；via 给出数据项地址。包含库函数和运行时引用。
# 参数 file_path：待查询原生代码文件的相对路径。
# 参数 target：查询目标；目标格式见 IDA_TARGET_DESCRIPTION 的中文译文。
@tool(description=("Read incoming references with context and outgoing references. Incoming references are traced up through thunks (incoming_thunks); outgoing targets are followed through thunks (thunk_path). "
                   "An import slot and its thunks are queried as one import. Unresolved indirect targets are absent. "
                   "For a reference in a data item, code referencing that item is listed one step back under Incoming references through data items; via gives the item address. Library and runtime references are included."), is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__get_xrefs(
    file_path: Annotated[str, Field(description="Relative path of the native code file to query")],
    target: Annotated[str, Field(description="Query target: " + IDA_TARGET_DESCRIPTION)],
) -> ToolExecution: ...


# 中文译文：
# 按 EA 读取 IDB 中已存储的字节，包括会话补丁与新增段。未初始化区域没有已存储字节。按原始文件偏移读取时使用 runtime__read_bytes。
# 参数 file_path：待读取原生代码文件的相对路径。
# 参数 view：hex，或字符串视图的文本编码，例如 string_ref 给出的编码。
# 参数 address：起始地址；地址格式见 IDA_TARGET_DESCRIPTION 的中文译文。
# 参数 length：待读取的字节数；view=hex 时必填；字符串视图中省略时读取到终止符。
@tool(description="Read stored IDB bytes by EA, including session patches and added segments. Uninitialized areas have no stored bytes. Use runtime__read_bytes for original file offsets.",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__read_bytes(
    file_path: Annotated[str, Field(description="Relative path of the native code file to read")],
    view: Annotated[Literal[READ_VIEW_HEX, READ_VIEW_ASCII, READ_VIEW_UTF8, READ_VIEW_UTF16LE, READ_VIEW_UTF16BE, READ_VIEW_UTF32LE],
                    Field(description="hex, or the text encoding of a string view, such as the encoding a string_ref gives")],
    address: Annotated[str, Field(description="Start address: " + IDA_TARGET_DESCRIPTION)],
    length: Annotated[HexInt | None, Field(description="Number of bytes to read; required for view=hex; in a string view omit it to read up to the terminator")],
) -> ToolExecution: ...


# 中文译文：
# 在当前 IDB 地址空间中搜索十六进制模式；content_hex 包含匹配字节及两侧各最多 8 个字节。
# 参数 file_path：待搜索原生代码文件的相对路径。
# 参数 hex_pattern：十六进制字节模式：每字节两位十六进制数字，?? 匹配任意单个字节，允许空白。
@tool(description="Search the current IDB address space for a hex pattern; content_hex is the matched bytes plus up to 8 bytes on each side",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__search_bytes(
    file_path: Annotated[str, Field(description="Relative path of the native code file to search")],
    hex_pattern: Annotated[str, Field(description="Hex byte pattern: two hex digits per byte, ?? matches any single byte, whitespace allowed")],
) -> ToolExecution: ...


# 中文译文：
# 列出 PE 文件的资源叶项；head_hex 最多包含正文的前 64 个字节。
# 参数 file_path：待查询 PE 文件的相对路径。
# 参数 resource_type_id：按 type_id 精确筛选；不能与 resource_type_name 同时提供。
# 参数 resource_type_name：按原始 type_name 字符串精确筛选。
@tool(description="List the resource leaves of a PE file; head_hex is at most the first 64 bytes of the body",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__list_pe_resources(
    file_path: Annotated[str, Field(description="Relative path of the PE file to query")],
    resource_type_id: Annotated[HexInt | None, Field(
        description="Exact filter by type_id; cannot be given together with resource_type_name")],
    resource_type_name: Annotated[str | None, Field(
        description="Exact filter by the raw type_name string")],
) -> ToolExecution: ...


# 中文译文：
# 按资源正文的 file_offset 提取完整 PE 资源并登记为独立文件；直到 runtime__analyze_targets 交接前，没有任务受理它。
# 参数 file_path：从中提取资源的 PE 文件相对路径。
# 参数 file_offset：ida__list_pe_resources 返回的 file_offset。
# 参数 output_path：提取文件的相对路径；省略时自动命名。
@tool(description="Extract a whole PE resource by the file_offset of its body as a separate file and register it; no task accepts it until runtime__analyze_targets hands it off", is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__extract_pe_resource(
    file_path: Annotated[str, Field(description="Relative path of the PE file to extract the resource from")],
    file_offset: Annotated[HexInt, Field(description="file_offset returned by ida__list_pe_resources")],
    output_path: Annotated[str | None, Field(description="Relative path of the extracted file; named automatically when omitted")],
) -> ToolExecution: ...


# 中文译文：
# 配置裸码架构并添加入口，供本任务进行 IDA 分析；unknown 文件会被声明为 shellcode。
# 省略的 architecture 或 entry_offset 取自该文件的 ida__emulate 记录；首次配置还恢复该次仿真的基址与 API 指针名称。
# 相同架构只添加入口；改变架构会从原始字节重建 IDB，已被替换的架构不能再次设置。
# 参数 file_path：已登记的 unknown 或 shellcode 文件相对路径。
# 参数 entry_offset：文件内偏移，与回执中的 file_offset 使用相同坐标。
# 参数 architecture：说明见 RAW_CODE_ARCHITECTURE_DESCRIPTION 的中文译文。
@tool(description=("Configure raw-code architecture and add an entry for IDA analysis in this task; an unknown file is declared shellcode. "
                   "Omitted architecture or entry_offset comes from this file's ida__emulate record; the first configuration also restores its base address and API pointer names. "
                   "The same architecture adds an entry; changing it rebuilds the IDB from raw bytes, and a replaced architecture cannot be set again."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__install_entry(
    file_path: Annotated[str, Field(description="Relative path of the registered unknown or shellcode file")],
    entry_offset: Annotated[HexInt | None, Field(
        description="Offset within the file, in the same coordinates as file_offset in receipts")],
    architecture: Annotated[Literal[RAW_CODE_ARCHITECTURE_X86, RAW_CODE_ARCHITECTURE_X64, RAW_CODE_ARCHITECTURE_ARM,
                                    RAW_CODE_ARCHITECTURE_ARM64, RAW_CODE_ARCHITECTURE_X86_16] | None,
                            Field(description=RAW_CODE_ARCHITECTURE_DESCRIPTION)],
) -> ToolExecution: ...


# 中文译文：
# 向 IDB 写入名称、C 类型或两者，后续 IDA 读取可见。函数或指针与 API 完全同名时（允许 _0 这样的后缀）会获得其原型；带前缀的名称不会。
# 仅写名称或写入函数原型时，应用于所在函数的入口，否则应用于项起点。数据类型应用于数据项起点或请求的 EA，并移除其占用范围内的函数、代码和数据。允许内联结构体定义。
# 仅无名、IDA 自动命名或本次分析命名的地址（包括 init_table_N）可修改。其它既有名称及其类型受保护。
# 参数 file_path：待修改原生代码文件的相对路径。
# 参数 address：函数、全局变量或数据的地址；地址格式见 IDA_TARGET_DESCRIPTION 的中文译文。
# 参数 name：分析得出的名称；省略此字段则保持名称不变。
# 参数 type：C 类型声明；省略则保持类型不变。
@tool(description=("Write a name, C type or both to the IDB, visible in later IDA reads. Functions or pointers named exactly after an API (a suffix such as _0 is allowed) receive its prototype; prefixed names do not.\n"
                   "A name alone or function prototype applies to the containing function's entry, otherwise the item start. A data type applies at the data item start, or the requested EA, and removes functions, code and data in the range it occupies. Inline struct definitions are accepted.\n"
                   "Only unnamed, IDA auto-named or analysis-named addresses (including init_table_N) can be changed. Other existing names and their types are protected."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_CONTROL)
async def ida__set_symbol(
    file_path: Annotated[str, Field(description="Relative path of the native code file to modify")],
    address: Annotated[str, Field(description="Address of the function, global variable or data: " + IDA_TARGET_DESCRIPTION)],
    name: Annotated[str | None, Field(description="Name derived from analysis; omit this field to leave the name unchanged")],
    type: Annotated[str | None, Field(description="C type declaration; omit to leave the type unchanged")],
) -> ToolExecution: ...


# 中文译文：
# 记录一条间接 call 或 jump 的全部已解析目标，供 ida__get_xrefs 查询；任一目标无效则拒绝整次调用。
# 这不会改变伪代码；对目标指针或数据使用 ida__set_symbol，使其名称和类型显示在伪代码中。
# 参数 file_path：待修改原生代码文件的相对路径。
# 参数 from_address：间接 call 或间接 jump 指令的地址；地址格式见 IDA_TARGET_DESCRIPTION 的中文译文。
# 参数 to_addresses：已解析的目标代码地址，至少一个；每项的地址格式见 IDA_TARGET_DESCRIPTION 的中文译文。
@tool(description=("Record all resolved targets of one indirect call or jump for ida__get_xrefs; any invalid target rejects the whole call. "
                   "This does not change pseudocode; use ida__set_symbol on the target pointer or data for its name and type to appear there."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_CONTROL)
async def ida__add_xref(
    file_path: Annotated[str, Field(description="Relative path of the native code file to modify")],
    from_address: Annotated[str, Field(description="Address of the indirect call or indirect jump instruction: " + IDA_TARGET_DESCRIPTION)],
    to_addresses: Annotated[list[str], Field(description="Resolved target code addresses, at least one; each is a " + IDA_TARGET_DESCRIPTION)],
) -> ToolExecution: ...


# 中文译文：
# 在时间上限内从已装载 EA 运行 Windows x86/x64 代码；返回停止情况、API 观察、内存快照、写入文件和最终寄存器。
# 快照与写入文件会登记；由 runtime__analyze_targets 交接。对于 image/blob 之外执行过的快照，ida__install_entry 恢复该次运行的架构与入口，供 IDA 读取。
# 程序入口会复现 TLS 回调与入口参数。其它起始 EA 没有调用参数或调用者初始化。计数延迟循环可能被跳过；delay_loop_skips 记录这些跳过。
# 外部 API 使用建模实现或 signature_fallback，后者不提供真实数据。persona 的 DLL 集合之外的模块无法加载；不提供真实命令行、注册表、域名或密钥。fallback 或 coverage_gaps 之后的路径与产物可能偏离实际。
# 本次分析的文件按 file_path 出现在 guest 工作目录 C:\Users\Public\Downloads 下（/ 替换为 \）。
# 运行后，样本内存中未改变的 API 指针会在其 IDB 中命名并设置类型；快照指针在快照自己的 IDB 中命名。
# 参数 file_path：待仿真原生代码文件的相对路径。
# 参数 entry_address：起跑地址；地址格式见 IDA_TARGET_DESCRIPTION 的中文译文。
@tool(description=("Run Windows x86/x64 code from a loaded EA under a time limit; return the stop, API observations, memory snapshots, written files and final registers.\n"
                   "Snapshots and written files are registered; runtime__analyze_targets hands them off. For executed snapshots outside the image/blob, ida__install_entry restores this run's architecture and entry for IDA reads.\n"
                   "The program entry reproduces TLS callbacks and entry arguments. Other start EAs have no call arguments or caller initialization. Counted delay loops may be skipped; delay_loop_skips records them.\n"
                   "External APIs use modeled implementations or signature_fallback, which supplies no real data. Modules outside the persona's DLL set fail to load; no real command line, registry, domain names or keys are supplied. Later paths and artifacts may deviate after fallback or coverage_gaps.\n"
                   "Analysis files appear under guest working directory C:\\Users\\Public\\Downloads by file_path (/ replaced with \\).\n"
                   "After the run, unchanged API pointers in sample memory are named and typed in its IDB; snapshot pointers are named in the snapshot's IDB."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def ida__emulate(
    file_path: Annotated[str, Field(description="Relative path of the native code file to emulate")],
    entry_address: Annotated[str, Field(
        description="Address to start from: " + IDA_TARGET_DESCRIPTION)],
) -> ToolExecution: ...


IDA_INVESTIGATE_TOOLS = (
    ida__list_functions, ida__list_strings, ida__list_imports, ida__list_exports,
    ida__decompile, ida__get_xrefs, ida__read_bytes, ida__search_bytes,
    ida__list_pe_resources, ida__extract_pe_resource, ida__set_symbol, ida__add_xref, ida__emulate, ida__install_entry,
)
# 裸代码没有 PE 资源目录，两个资源工具不进它的工具表。
IDA_RAW_CODE_TOOLS = (
    ida__list_functions, ida__list_strings, ida__list_imports, ida__list_exports,
    ida__decompile, ida__get_xrefs, ida__read_bytes, ida__search_bytes,
    ida__set_symbol, ida__add_xref, ida__emulate, ida__install_entry,
)

_RESOURCE_COLUMNS = ("type_id", "type_name", "name_id", "name", "language_id", "language", "size", "file_offset",
                     "head_hex")
# Integer directory identity goes to the *_id column, a named entry to the name column; the other cell stays empty.
_RESOURCE_IDENTITY_COLUMNS = {"type": ("type_id", "type_name"), "name": ("name_id", "name"),
                              "language": ("language_id", "language")}
_RESOURCE_EXTRACTION_ACTION = "pe_resource_extraction"
_DIAGNOSTIC_SOURCE = "units.native.ida.tools"


def _read_resources(file_path: str) -> dict:  # Result：True → {stage}，False → {detail}
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(file_path)
    if stage_id is None:
        return {"status": False, "detail": f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files"}
    stage = state.g_file_graph.get_stage(stage_id)
    if "resources" not in stage["file_view"]:
        return {"status": False, "detail": (
            f"{file_path} ({stage['family']}) has no usable PE resource information: the resource directory from basic PE parsing was not obtained or does not apply; "
            "if needed, read directly by file offset with runtime__read_bytes")}
    return {"status": True, "stage": stage}


async def handle_list_pe_resources(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    resource_lookup = _read_resources(arguments["file_path"])
    if not resource_lookup["status"]:
        return build_failed(resource_lookup["detail"], ())
    stage = resource_lookup["stage"]
    if arguments["resource_type_id"] is not None and arguments["resource_type_name"] is not None:
        return build_failed("Only one of resource_type_id and resource_type_name can be used as a filter; a numeric ID and a string name are different identities", ())
    resources = stage["file_view"]["resources"]
    if not resources:
        return ToolExecution({"status": TOOL_STATUS_OK}, ("No resources found.\nnote: basic PE parsing confirmed that this file has no resource directory entries.",))
    if arguments["resource_type_id"] is not None:
        parsed_type_id = parse_hex_argument("resource_type_id", arguments["resource_type_id"])
        if not parsed_type_id["status"]:
            return build_failed(parsed_type_id["detail"], ())
        wanted = parsed_type_id["value"]
        selected = [resource for resource in resources if type(resource["type"]) is int and resource["type"] == wanted]
    elif arguments["resource_type_name"] is not None:
        selected = [resource for resource in resources if resource["type"] == arguments["resource_type_name"]]
    else:
        selected = resources
    unread_count = sum(1 for resource in selected
                       if resource["size"] > 0 and not ("file_offset" in resource and "head_hex" in resource))
    if not selected:
        available_types = json.dumps(list(dict.fromkeys(resource["type"] for resource in resources)), ensure_ascii=False)
        return ToolExecution({"status": TOOL_STATUS_OK}, (f"No matching resources found.\nnote: the obtained resource directory has no resource of the requested type.\navailable_types: {available_types}",))
    head = f"# total: {len(selected)}"
    rows = [_build_resource_row(resource) for resource in selected]
    windows = render_tsv_windows(rows, _RESOURCE_COLUMNS, len(rows), TOOL_WINDOW_MAX_BYTES - len(head.encode("utf-8")) - 1)
    # The window-group total only heads the first window.
    contents = tuple(f"{head}\n{window}" if index == 0 else window for index, window in enumerate(windows))
    if not unread_count:
        return ToolExecution({"status": TOOL_STATUS_OK}, contents)
    return ToolExecution({"status": TOOL_STATUS_LIMITED, "detail": (
        f"{unread_count} non-empty resources have no obtained body location or head preview; those cells are left empty")}, contents)


def _build_resource_row(resource: dict) -> dict:
    row: dict[str, object] = {"size": resource["size"]}
    for key, (id_column, name_column) in _RESOURCE_IDENTITY_COLUMNS.items():
        row[id_column if type(resource[key]) is int else name_column] = resource[key]
    # Zero-length resources leave file_offset / head_hex empty: size 0 already states the empty body.
    if resource["size"] > 0:
        if "file_offset" in resource:
            row["file_offset"] = f"{resource['file_offset']:#x}"
        if "head_hex" in resource:
            row["head_hex"] = resource["head_hex"]
    return row


async def handle_extract_pe_resource(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    resource_lookup = _read_resources(arguments["file_path"])
    if not resource_lookup["status"]:
        return build_failed(resource_lookup["detail"], ())
    stage = resource_lookup["stage"]
    file_path = stage["relative_path"]
    parsed_offset = parse_hex_argument("file_offset", arguments["file_offset"])
    if not parsed_offset["status"]:
        return build_failed(parsed_offset["detail"], ())
    file_offset = parsed_offset["value"]
    leaves = [resource for resource in stage["file_view"]["resources"]
              if resource["size"] > 0 and resource.get("file_offset") == file_offset]
    if not leaves:
        return build_failed(f"{file_offset:#x} is not the first body byte of a non-empty resource with an obtained body location in {file_path}; "
                             f"see {ida__list_pe_resources.name} for usable file_offset values", ())
    sizes = {leaf["size"] for leaf in leaves}
    if len(sizes) > 1:
        return build_failed(f"The resource leaves at {file_offset:#x} declare different lengths {sorted(sizes)}, so the extraction range cannot be determined; "
                             "check the body with runtime__read_bytes and cut it out with a script as needed", ())
    size = leaves[0]["size"]
    if file_offset + size > stage["size"]:
        return build_failed(f"The {size}-byte resource body at {file_offset:#x} extends beyond the {stage['size']} bytes of {file_path}, "
                             "so it cannot be read back in full; not registered", ())
    with (state.g_content_dir / file_path).open("rb") as content_file:
        content_file.seek(file_offset)
        content = content_file.read(size)
    # A fresh directory per call: a reused-content write leaves the candidate in place, so a fixed name could collide.
    content_path = Path(tempfile.mkdtemp(prefix="pe-resource-", dir=ensure_workspace_dir(state.g_analysis_dir,
                                                                                        caller_task_id))) / "resource"
    content_path.write_bytes(content)
    identification = (await identify_files([str(content_path)], state.g_settings["format_parse_wall_s"], state.g_process_pool))[0]
    diagnostics = tuple(identification["diagnostics"])
    if "detail" in identification:
        diagnostics = (*diagnostics, {"source": _DIAGNOSTIC_SOURCE, "message": "提取资源的文件类型未完整识别",
                                      "detail": identification["detail"]})
    attributes = {"request_analysis": False, "description": "extracted PE resource",
                  "action": _RESOURCE_EXTRACTION_ACTION, "file_offset": file_offset, "size": size}
    requested_path = (arguments["output_path"] if arguments["output_path"] is not None
                      else f"{file_path}.extracted/resource_{file_offset:#x}")
    materialized = await driver.materialize_outputs(({
        "content_path": content_path, "file_path": requested_path, "producer": ida__extract_pe_resource.name,
        "source_file_path": file_path, "source_task_id": caller_task_id, "edge_kind": EDGE_KIND_BRANCH,
        "edge_attributes": {**attributes, "resource_identity": _build_resource_identity(leaves[0])},
        "identification": {"kind": IDENTIFICATION_KIND_CONTENT}, "file_identification": identification},))
    stage_result = materialized["stage_results"][0]
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
        return build_failed(f"{stage_result['relative_path']} cannot be registered: {stage_result['detail']}; the existing file was not overwritten, "
                             "retry with another output_path", diagnostics)
    target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
    # Leaves sharing one body get one copy of the bytes; every further identity keeps its own source relation.
    for leaf in leaves[1:]:
        await state.g_file_graph.add_link(stage["stage_id"], target_stage_id,
                                          {**attributes, "resource_identity": _build_resource_identity(leaf)},
                                          caller_task_id, ida__extract_pe_resource.name)
    return ToolExecution({"status": TOOL_STATUS_OK, "file_path": state.g_file_graph.get_stage(target_stage_id)["relative_path"]}, diagnostics=diagnostics)


async def handle_install_entry(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_path = arguments["file_path"]
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(file_path)
    if stage_id is None:
        return build_failed(f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files", ())
    entry_task_id = read_entry_task_id(stage_id)
    if entry_task_id is not None and entry_task_id != caller_task_id:
        return build_failed(f"{describe_accepting_task(file_path, entry_task_id)}; nothing was changed", ())
    emulation_attributes = find_emulation_attributes(stage_id)
    architecture = arguments["architecture"] if arguments["architecture"] is not None else emulation_attributes.get("architecture")
    entry_offset = (arguments["entry_offset"] if arguments["entry_offset"] is not None
                    else f"{emulation_attributes['entry_offset']:#x}" if "entry_offset" in emulation_attributes else None)
    if architecture is None or entry_offset is None:
        return build_failed(f"{file_path} has no emulation record with an architecture and entry; give architecture and entry_offset explicitly; nothing was changed", ())
    if state.g_file_graph.get_stage(stage_id)["family"] == FAMILY_UNKNOWN:
        await driver.redeclare_object(stage_id, FAMILY_SHELLCODE, caller_task_id)
    return await state.g_analysis_session_manager.execute_tool(
        IDA_REACT_TYPE, stage_id, ida__install_entry.name,
        {"entry_offset": entry_offset, "architecture": architecture,
         "base_address": emulation_attributes.get("base_address", RAW_CODE_BASE_ADDRESSES[architecture]), "api_pointers": emulation_attributes.get("api_pointers", [])})


def _build_resource_identity(resource: dict) -> dict:
    return {"type": resource["type"], "name": resource["name"], "language": resource["language"]}


IDA_HOST_TOOL_HANDLERS = {
    ida__list_pe_resources.name: handle_list_pe_resources,
    ida__extract_pe_resource.name: handle_extract_pe_resource,
    ida__emulate.name: handle_emulate,
    ida__install_entry.name: handle_install_entry,
}
