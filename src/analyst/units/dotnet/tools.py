import asyncio
import hashlib
import itertools
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT
from analyst.core.classify.identify import identify_files
from analyst.core.contract import STAGE_ID_PREFIX, TOOL_STATUS_FAILED, TOOL_STATUS_OK, TaskId, build_id, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.llm.contract import TOOL_RESULT_KIND_DOMAIN
from analyst.core.llm.tool import HEX_INTEGER_PATTERN, HexInt, ToolExecution, tool
from analyst.core.runtime.windows import TOOL_WINDOW_MAX_BYTES
from analyst.core.store.content import ensure_workspace_dir
from analyst.units.dotnet import projection, queries
from analyst.units.dotnet.index import (
    DOTNET_METADATA_ASSEMBLY_REFERENCE,
    DOTNET_METADATA_CUSTOM_ATTRIBUTE,
    DOTNET_METADATA_EVENT,
    DOTNET_METADATA_FIELD,
    DOTNET_METADATA_KINDS,
    DOTNET_METADATA_MEMBER_REFERENCE,
    DOTNET_METADATA_PINVOKE,
    DOTNET_METADATA_PROPERTY,
    DOTNET_METHOD_VIEW_IL,
    DOTNET_METHOD_VIEW_SOURCE,
    DOTNET_METHOD_VIEWS,
    DOTNET_XREF_BOTH,
    DOTNET_XREF_DIRECTIONS,
    DOTNET_XREF_FROM,
    DOTNET_XREF_TO,
    read_dotnet_index,
)


# 中文译文：
# 列出已索引的托管类型与方法，顺序与首轮 Type and method navigation 小节相同；编译器生成的类型排在最后。
# 参数 file_path：待查询 .NET 文件的相对路径。
# 参数 query：子串：类型行匹配类型名；方法行匹配方法名与签名，不匹配声明该方法的类型名。
@tool(description="List indexed managed types and methods, in the same order as the first-turn Type and method navigation section; compiler-generated types come last", is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__list_methods(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to query")],
    query: Annotated[str | None, Field(description="Substring: type rows match the type name; method rows match the method name and signature, not the declaring type name")],
) -> ToolExecution: ...


# 中文译文：
# 列出已索引的字符串，包括代码字面量、元数据名称和特性参数；#Strings 元数据标识符排在最后。
# 参数 file_path：待查询 .NET 文件的相对路径。
# 参数 query：字符串值的子串。
@tool(description="List indexed strings, including code literals, metadata names and attribute arguments; #Strings metadata identifiers come last",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__list_strings(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to query")],
    query: Annotated[str | None, Field(description="Substring of the string value")],
) -> ToolExecution: ...


# 中文译文：
# 按种类列出已索引的元数据记录：程序集引用、成员引用、字段、属性、事件、P/Invoke 声明与自定义特性。
# 成员引用是全部 MemberRef 行：以声明类型和签名标识的方法与字段，来自其它程序集或本程序集实例化的泛型类型。
# 类型与方法见 dotnet__list_methods；字符串见 dotnet__list_strings；资源见 dotnet__list_resources。
# 参数 file_path：待查询 .NET 文件的相对路径。
# 参数 query：元数据名称的子串。
# 参数 metadata_kind：省略则返回全部种类。
@tool(description=("List indexed metadata records by kind: assembly references, member references, fields, properties, events, P/Invoke declarations and custom attributes. "
                   "Member references are all MemberRef rows: methods and fields named by declaring type and signature, from other assemblies or from instantiated generic types of this assembly. "
                   "Types and methods are in dotnet__list_methods; strings are in dotnet__list_strings; resources are in dotnet__list_resources."),
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__list_metadata(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to query")],
    query: Annotated[str | None, Field(description="Substring of the metadata name")],
    metadata_kind: Annotated[Literal[DOTNET_METADATA_ASSEMBLY_REFERENCE,
                                     DOTNET_METADATA_MEMBER_REFERENCE, DOTNET_METADATA_FIELD,
                                     DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT, DOTNET_METADATA_PINVOKE,
                                     DOTNET_METADATA_CUSTOM_ATTRIBUTE] | None,
                             Field(description="Omit for all kinds")],
) -> ToolExecution: ...


# 中文译文：
# 读取哪个方法中的哪条指令引用了类型、方法、字符串、元数据项或资源；目标为方法时，还可以读取其出向引用。
# 引用记录声明的目标。运行时选定的目标（virtual、interface、delegate、reflection）及运行时构造的名称不解析。
# 模块初始化器与静态构造函数由运行时调用，没有显式调用者。
# 参数 file_path：待查询 .NET 文件的相对路径。
# 参数 file_offset：目标的 file_offset，从首轮或 dotnet__* 回执原样复制。
# 参数 direction：目标为方法时可取 to、from 或 both；其它目标仅接受 to。
@tool(description="Read which instruction in which method references a type, method, string, metadata item or resource; for a method, its outgoing references can also be read. "
                   "References record the declared target. "
                   "Runtime-chosen targets (virtual, interface, delegate, reflection) and names built at run time are not resolved. "
                   "Module initializers and static constructors are called by the runtime without an explicit caller.",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__get_xrefs(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to query")],
    file_offset: Annotated[HexInt, Field(description="file_offset of the target, copied verbatim from the first turn or a dotnet__* receipt")],
    direction: Annotated[Literal[DOTNET_XREF_TO, DOTNET_XREF_FROM, DOTNET_XREF_BOTH],
                         Field(description="to, from or both when the target is a method; other targets accept only to")],
) -> ToolExecution: ...


# 中文译文：
# 读取方法的 IL 或整个声明类型的反编译源码，以及该方法的出向引用。
# 参数 file_path：待分析 .NET 文件的相对路径。
# 参数 file_offset：方法的 MethodDef file_offset，从首轮或 dotnet__* 回执原样复制。
# 参数 view：il 是精确 CIL，source 从 IL 重建；两者不一致时以 il 为准，source 不可用时返回 il。
@tool(description="Read a method's IL or the decompiled source of its whole declaring type, together with that method's outgoing references",
      is_terminal=False, result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__analyze_method(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to analyze")],
    file_offset: Annotated[HexInt, Field(description="MethodDef file_offset of the method, copied verbatim from the first turn or a dotnet__* receipt")],
    view: Annotated[Literal[DOTNET_METHOD_VIEW_IL, DOTNET_METHOD_VIEW_SOURCE],
                    Field(description="il is exact CIL; source is reconstructed from IL. Where they differ, il is authoritative; when source is unavailable, il is returned.")],
) -> ToolExecution: ...


# 中文译文：
# 列出当前程序集的嵌入资源与链接资源。
# 参数 file_path：待查询 .NET 文件的相对路径。
@tool(description="List the embedded and linked resources of the current assembly", is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__list_resources(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to query")],
) -> ToolExecution: ...


# 中文译文：
# 提取首轮未给出现有文件路径的嵌入资源，并登记为独立文件；直到 runtime__analyze_targets 交接前，没有任务受理它。
# 参数 file_path：从中提取资源的 .NET 文件相对路径。
# 参数 file_offset：嵌入资源正文首字节的 file_offset，从首轮或 dotnet__list_resources 原样复制。
# 参数 output_path：提取文件的相对路径；省略时自动命名。
@tool(description="Extract an embedded resource for which the first turn gives no existing file path and register it as a separate file; no task accepts it until runtime__analyze_targets hands it off", is_terminal=False,
      result_kind=TOOL_RESULT_KIND_DOMAIN)
async def dotnet__extract_resource(
    file_path: Annotated[str, Field(description="Relative path of the .NET file to extract the resource from")],
    file_offset: Annotated[HexInt, Field(description="file_offset of the first byte of the embedded resource body, copied verbatim from the first turn or dotnet__list_resources")],
    output_path: Annotated[str | None, Field(description="Relative path of the extracted file; named automatically when omitted")],
) -> ToolExecution: ...


DOTNET_TOOLS = (
    dotnet__list_methods,
    dotnet__list_strings,
    dotnet__list_metadata,
    dotnet__analyze_method,
    dotnet__get_xrefs,
    dotnet__list_resources,
    dotnet__extract_resource,
)


def _parse_offset(value: str) -> int | None:
    return int(value, 16) if re.fullmatch(HEX_INTEGER_PATTERN, value) else None


def _find_stage(file_path: str) -> dict | None:
    stage_id = state.g_file_graph.get_stage_id_by_relative_path(file_path)
    return None if stage_id is None else state.g_file_graph.get_stage(stage_id)


def _query_index(stage: dict, query: Callable[[dict, dict, Path], ToolExecution]) -> ToolExecution:
    index = read_dotnet_index(state.g_work_dir, stage["md5"])
    if index is None:
        return queries.build_failed(
            f"{stage['relative_path']}: managed index not built; .NET query tools are unavailable, "
            "read the bytes with runtime__read_bytes, runtime__search_bytes or runtime__run_script instead")
    return query(index, stage, state.g_content_dir / stage["relative_path"])


async def _run_query(file_path: str, query: Callable[[dict, dict, Path], ToolExecution]) -> ToolExecution:
    stage = _find_stage(file_path)
    if stage is None:
        return queries.build_failed(f"{file_path} is not a registered file of this analysis; copy the path verbatim from runtime__list_files")
    # 索引快照与程序集解析是同步读，放到线程里不阻塞同一 engine 的其它任务；图只在事件循环里读。
    return await asyncio.to_thread(_query_index, stage, query)


async def handle_list_methods(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    return await _run_query(arguments["file_path"], lambda index, stage, content_path: queries.list_methods(
        index, projection.project_entries(index, stage["file_view"], projection.find_entry_method_offset(
            content_path, stage["file_view"]))["entry_offsets"], arguments["query"], TOOL_WINDOW_MAX_BYTES))


async def handle_list_strings(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    return await _run_query(arguments["file_path"], lambda index, stage, content_path: queries.list_strings(
        index, arguments["query"], TOOL_WINDOW_MAX_BYTES))


async def handle_list_metadata(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    metadata_kind = arguments["metadata_kind"]
    if metadata_kind is not None and metadata_kind not in DOTNET_METADATA_KINDS:
        return queries.build_failed(f"metadata_kind={metadata_kind} is not one of {', '.join(sorted(DOTNET_METADATA_KINDS))}")
    return await _run_query(arguments["file_path"], lambda index, stage, content_path: queries.list_metadata(
        index, arguments["query"], metadata_kind, TOOL_WINDOW_MAX_BYTES))


async def handle_get_xrefs(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_offset = _parse_offset(arguments["file_offset"])
    if file_offset is None or arguments["direction"] not in DOTNET_XREF_DIRECTIONS:
        return queries.build_failed("file_offset must be a 0x-prefixed hex number, direction must be to, from or both")
    return await _run_query(arguments["file_path"], lambda index, stage, content_path: queries.get_xrefs(
        index, file_offset, arguments["direction"], TOOL_WINDOW_MAX_BYTES))


async def handle_analyze_method(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_offset = _parse_offset(arguments["file_offset"])
    if file_offset is None or arguments["view"] not in DOTNET_METHOD_VIEWS:
        return queries.build_failed("file_offset must be a 0x-prefixed hex number, view must be il or source")
    return await _run_query(arguments["file_path"], lambda index, stage, content_path: queries.analyze_method(
        index, content_path, state.g_content_dir, file_offset, arguments["view"], TOOL_WINDOW_MAX_BYTES))


async def handle_list_resources(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    return await _run_query(arguments["file_path"], lambda index, stage, content_path: queries.list_resources(
        index, content_path, TOOL_WINDOW_MAX_BYTES))


def _read_resource(stage: dict, file_offset: int) -> dict[str, object]:  # Result
    """True → {declarations, content}：精确命中正文首字节的全部声明及完整正文；False → {detail}。"""
    index = read_dotnet_index(state.g_work_dir, stage["md5"])
    if index is None:
        return {"status": False, "detail": f"{stage['relative_path']}: managed index not built, resources cannot be located through the index"}
    declarations = [record for record in index["resources"]["embedded"]
                    if record["file_offset"] == file_offset and record["byte_size"]]
    if not declarations:
        return {"status": False, "detail": (
            f"file_offset={file_offset:#x} is not the first body byte of a non-empty embedded resource; offsets inside a resource, "
            "linked resources, zero-length resources and ordinary file regions cannot be extracted; "
            "copy a file_offset from the Embedded resources group of dotnet__list_resources")}
    # 正文起点紧随长度头、长度读自同一长度头：同一起点的声明长度必然相同。
    with (state.g_content_dir / stage["relative_path"]).open("rb") as content_file:
        content_file.seek(file_offset)
        content = content_file.read(declarations[0]["byte_size"])
    return {"status": True, "declarations": declarations, "content": content}


async def handle_extract_resource(caller_task_id: TaskId, arguments: dict[str, object]) -> ToolExecution:
    file_offset = _parse_offset(arguments["file_offset"])
    if file_offset is None:
        return queries.build_failed("file_offset must be a 0x-prefixed hex number")
    stage = _find_stage(arguments["file_path"])
    if stage is None:
        return queries.build_failed(f"{arguments['file_path']} is not a registered file of this analysis; copy the path verbatim from runtime__list_files")
    resource = await asyncio.to_thread(_read_resource, stage, file_offset)
    if not resource["status"]:
        return queries.build_failed(resource["detail"])
    content = resource["content"]
    output_path = arguments["output_path"]
    if output_path is None:
        # 默认名已被另一份内容占用时顺延编号；同内容由 FileGraph 复用为既有 Stage。
        base_path = f"{stage['relative_path']}.extracted/resource_0x{file_offset:x}"
        sha256 = hashlib.sha256(content).hexdigest()
        for number in itertools.count():
            output_path = f"{base_path}_{number}" if number else base_path
            existing = _find_stage(output_path)
            if existing is None or existing["sha256"] == sha256:
                break
    # 每个共享同一正文范围的声明各交一份候选：同内容由 FileGraph 复用，来源关系按各自资源身份分别保留。
    workspace_dir = ensure_workspace_dir(state.g_analysis_dir, caller_task_id)
    candidate_paths = [workspace_dir / f"dotnet_resource_{uuid.uuid4().hex}" for _ in resource["declarations"]]
    for candidate_path in candidate_paths:
        with open(candidate_path, "xb") as candidate_file:
            candidate_file.write(content)
    file_identification = (await identify_files(
        [str(candidate_paths[0])], state.g_settings["format_parse_wall_s"], state.g_process_pool))[0]
    diagnostics = tuple(file_identification["diagnostics"])
    requests = tuple({
        "content_path": candidate_path, "file_path": output_path, "producer": dotnet__extract_resource.name,
        "source_file_path": stage["relative_path"], "source_task_id": caller_task_id, "edge_kind": EDGE_KIND_BRANCH,
        "edge_attributes": {"request_analysis": False, "description": "Extracted managed embedded resource",
                            "file_offset": file_offset, "size": len(content),
                            "resource_name": declaration["name"]},
        "identification": {"kind": IDENTIFICATION_KIND_CONTENT},
        # 分类未交付时不传回执，由物化入口自行识别并记录。
        **({"file_identification": file_identification} if "family" in file_identification else {}),
    } for candidate_path, declaration in zip(candidate_paths, resource["declarations"], strict=True))
    materialized = await driver.materialize_outputs(requests)
    stage_results = materialized["stage_results"]
    stage_result = stage_results[0]
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
        return ToolExecution({"status": TOOL_STATUS_FAILED, "detail": f"requested path {stage_result['relative_path']} was rejected: {stage_result['detail']}; nothing was overwritten or registered, choose another output_path"}, diagnostics=diagnostics)
    target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
    return ToolExecution({"status": TOOL_STATUS_OK, "file_path": state.g_file_graph.get_stage(target_stage_id)["relative_path"]}, diagnostics=diagnostics)


DOTNET_HOST_TOOL_HANDLERS = {
    dotnet__list_methods.name: handle_list_methods,
    dotnet__list_strings.name: handle_list_strings,
    dotnet__list_metadata.name: handle_list_metadata,
    dotnet__get_xrefs.name: handle_get_xrefs,
    dotnet__analyze_method.name: handle_analyze_method,
    dotnet__list_resources.name: handle_list_resources,
    dotnet__extract_resource.name: handle_extract_resource,
}
