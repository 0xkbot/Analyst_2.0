import asyncio

import analyst.core.runtime.state as state
from analyst.core.contract import TaskId, read_id_number, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_ADVANCE
from analyst.core.llm.prompt import render_markdown
from analyst.core.runtime.tools.preview_member import FILE_INFORMATION_KEY, PREVIEW_DETAILS_KEY, build_file_information
from analyst.units.dotnet import projection
from analyst.units.dotnet.index import (
    DOTNET_INDEX_AREA_METADATA,
    DOTNET_INDEX_AREA_METHODS,
    DOTNET_INDEX_AREA_RESOURCES,
    DOTNET_INDEX_AREA_STRINGS,
    DOTNET_INDEX_AREA_TYPES,
    read_dotnet_index,
)
from analyst.units.dotnet.unit import DEOBFUSCATE_ADVANCE_LIMIT, DotnetDeobfuscateUnit
from analyst.units.native.projection import (
    MANAGED_PAYLOAD_ORIGINS,
    PE_PAYLOAD_ORIGINS,
    RESOURCE_DISPLAY_MIN_SIZE,
    project_payload_results,
    render_header_defect_lines,
)
from analyst.units.signature.authenticode import render_authenticode_lines

# 类型与方法导航超出上限时依次减少方法代表；仍超出的小节从尾部省略整组，回读入口写在省略说明里。
_FIRST_TURN_REPRESENTATIVES = (projection.METHOD_REPRESENTATIVES, 2, 1, 0)
_NAVIGATION_MAX_BYTES = 32 * 1024
# 首轮与预览各小节的上限（字节）：(小节, 回读工具, 上限)。
_SECTION_CAPS = (("Type and method navigation", "dotnet__list_methods", _NAVIGATION_MAX_BYTES),
                 ("P/Invoke imports", "dotnet__list_metadata", 12 * 1024), ("External managed APIs", "dotnet__list_metadata", 12 * 1024))
_STRINGS_MAX_BYTES = 16 * 1024
_SOURCES_MAX_BYTES = 48 * 1024
_SECTION_ORDER = (FILE_INFORMATION_KEY, "Assembly identity", "Declared entries", "Deobfuscation scope", "Managed index",
                  "Type and method navigation", "P/Invoke imports", "External managed APIs", "Brief strings", "Assembly embedded resources", "Assembly linked resources",
                  "PE resources and derived objects", "PE body normalization", "PE preprocessing", "Available source files", "Full auxiliary source")
_OMISSION_SUFFIX = " (display omission)"
_GAP_SUFFIX = " (not obtained)"
# 小节 → 影响它的索引覆盖面；未取得面归并到所属小节，不展示内部索引标签。
_GAP_AREAS_BY_SECTION = {
    "Type and method navigation": frozenset({DOTNET_INDEX_AREA_TYPES, DOTNET_INDEX_AREA_METHODS}),
    "P/Invoke imports": frozenset({DOTNET_INDEX_AREA_METADATA}),
    "External managed APIs": frozenset({DOTNET_INDEX_AREA_METADATA}),
    "Brief strings": frozenset({DOTNET_INDEX_AREA_STRINGS}),
    "Assembly linked resources": frozenset({DOTNET_INDEX_AREA_RESOURCES}),
}


def _read_graph_sections(stage: dict) -> dict:  # {sections: {小节: 内容}, gaps: {小节: [说明]}, header_defect_lines}
    """同一 Node 起点至当前 Stage 的去混淆历史、PE 预处理结果与头部缺陷；只读真实边与各源 file_view，不重新配对。
    图只在事件循环里读，投影线程只消费这里的结果。"""
    file_graph = state.g_file_graph
    node_id = file_graph.get_node_of_stage(stage["stage_id"])["node_id"]
    current_number = read_id_number(stage["stage_id"])
    history = [record for record in file_graph.list_stages_of_node(node_id)
               if read_id_number(record["stage_id"]) <= current_number]
    history_numbers = {read_id_number(record["stage_id"]) for record in history}
    sections: dict[str, object] = {}
    gaps: dict[str, list[str]] = {}
    advances = sum(1 for edge in file_graph.list_edges() if edge["kind"] == EDGE_KIND_ADVANCE
                   and edge["producer"] == DotnetDeobfuscateUnit.unit_id and split_edge_id(edge["edge_id"])["source_number"] in history_numbers)
    if advances:
        text = f"The current form is produced by {advances} deobfuscation passes."
        if advances >= DEOBFUSCATE_ADVANCE_LIMIT:
            text += f"\nThe limit of {DEOBFUSCATE_ADVANCE_LIMIT} passes has been reached; further obfuscation layers were not checked."
        sections["Deobfuscation scope"] = text
    normalizations = []
    limitations = []
    for source in history:
        file_view = source["file_view"]
        if {"normalized_file_path", "removed_bytes", "normalization_detail"} & file_view.keys():
            normalizations.append({"Source file": source["relative_path"], "Normalized file_path": file_view.get("normalized_file_path", ""),
                                   **({"Padding bytes removed": file_view["removed_bytes"]} if "removed_bytes" in file_view else {}),
                                   "Detail": file_view.get("normalization_detail", "")})
        limitations += [f"{source['relative_path']}: {observation}"
                        for observation in [*file_view.get("payload_observations", []),
                                            *file_view.get("unpack_observations", []),
                                            *file_view.get("memory_layout_observations", [])]]
    # 载荷表组一组时直接交表格值，多组时按原顺序成列表。
    managed_payloads = project_payload_results(file_graph, stage["stage_id"], MANAGED_PAYLOAD_ORIGINS)
    if managed_payloads is None:
        gaps["Assembly embedded resources"] = ["PE preprocessing results not obtained; managed embedded resources not checked"]
    elif managed_payloads:
        sections["Assembly embedded resources"] = managed_payloads[0] if len(managed_payloads) == 1 else managed_payloads
    elif "managed_resources" in stage["file_view"]:
        sections["Assembly embedded resources"] = "none"
    else:
        gaps["Assembly embedded resources"] = ["Managed resource table not obtained; embedded resources not checked"]
    payloads = project_payload_results(file_graph, stage["stage_id"], PE_PAYLOAD_ORIGINS)
    if payloads is None:
        gaps["PE resources and derived objects"] = ["PE preprocessing results not obtained; PE resources, overlay and embedded PE not checked"]
    elif payloads:
        sections["PE resources and derived objects"] = payloads[0] if len(payloads) == 1 else payloads
    else:
        sections["PE resources and derived objects"] = (
            f"Checked: no registered derived files, overlay, embedded PE candidates or resources declared larger than {RESOURCE_DISPLAY_MIN_SIZE} bytes.")
    if normalizations:
        sections["PE body normalization"] = {"columns": ["Source file", "Normalized file_path", "Padding bytes removed", "Detail"],
                                             "rows": normalizations}
    if limitations:
        gaps["PE preprocessing"] = limitations
    if stage["file_view"].get("decompile_observations"):
        gaps["Available source files"] = list(stage["file_view"]["decompile_observations"])
    return {"sections": sections, "gaps": gaps, "header_defect_lines": render_header_defect_lines(file_graph, stage["stage_id"])}


def _build_skeleton(stage: dict, index: dict | None, entry_method_offset: int | None, representatives: int,
                    graph: dict) -> dict:  # {facts, gaps}
    file_view = stage["file_view"]
    # 载体的验签与头部缺陷未取得时各自写成一行说明，不另进缺口小节。
    facts: dict = build_file_information(stage, [*render_authenticode_lines(file_view), *graph["header_defect_lines"]])
    gaps: dict[str, list[str]] = {}
    if "assembly" in file_view:
        facts["Assembly identity"] = f"Name: {file_view['assembly']['name']}\nVersion: {file_view['assembly']['version']}"
    elif "managed_resources" not in file_view:
        gaps["Assembly identity"] = ["Basic CLI metadata parsing not obtained; assembly identity unknown"]
    entries = projection.project_entries(index, file_view, entry_method_offset)
    gaps["Declared entries"] = entries["gaps"]
    facts["Declared entries"] = entries["entry_table"]
    # 小节顺序由 _order_facts 按 _SECTION_ORDER 统一排定。
    facts.update(graph["sections"])
    if index is None:
        gaps["Managed index"] = ["Managed index not built: types, methods, P/Invoke, external APIs, indexed strings, assembly resources and "
                         "source navigation are unavailable, and dotnet__* queries are unavailable too"]
    else:
        navigation = projection.project_type_navigation(index, entries["entry_offsets"], representatives)
        facts["Type and method navigation"] = navigation["type_navigation"] or "none"
        if navigation["notes"]:
            facts["Type and method navigation" + _OMISSION_SUFFIX] = "; ".join(navigation["notes"])
        facts["P/Invoke imports"] = projection.project_pinvokes(index) or "none"
        external_projection = projection.project_external_apis(index)
        external_apis, system_groups = external_projection["text"], external_projection["system_groups"]
        system_note = (f"{system_groups} reference groups of system assemblies (mscorlib, System*, Microsoft.* etc.) are not shown; "
                       "read them back with dotnet__list_metadata")
        facts["External managed APIs"] = external_apis or (system_note if system_groups else "none")
        if external_apis and system_groups:
            facts["External managed APIs" + _OMISSION_SUFFIX] = system_note
        facts["Assembly linked resources"] = projection.project_linked_resources(index)
        for section, areas in _GAP_AREAS_BY_SECTION.items():
            gaps[section] = projection.describe_gaps(index, areas)
        facts["Available source files"] = projection.list_source_paths(index) or "none; verify methods with IL"
    return {"facts": facts, "gaps": gaps}


def _measure_section(facts: dict, section: str) -> int:
    return len(facts[section].encode("utf-8")) if section in facts else 0


def _order_facts(facts: dict, gaps: dict[str, list[str]]) -> dict:
    """按投影顺序排列小节；首轮的未取得面以“（未取得面）”后缀紧跟所属小节，没有对应小节的单独成节。"""
    ordered = {}
    for section in _SECTION_ORDER:
        if section in facts:
            ordered[section] = facts[section]
        if section + _OMISSION_SUFFIX in facts:
            ordered[section + _OMISSION_SUFFIX] = facts[section + _OMISSION_SUFFIX]
        if section in gaps:
            ordered[section + _GAP_SUFFIX] = "; ".join(gaps[section])
    return ordered


def _merge_gaps(*gap_maps: dict[str, list[str]]) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    for gaps in gap_maps:
        for section, texts in gaps.items():
            merged.setdefault(section, []).extend(texts)
    return {section: texts for section, texts in merged.items() if texts}


def _assemble_projection(stage: dict, graph: dict) -> dict:  # {facts, gaps}
    """首轮与预览共用同一份按节上限的投影。"""
    content_path = state.g_content_dir / stage["relative_path"]
    index = read_dotnet_index(state.g_work_dir, stage["md5"])
    entry_method_offset = projection.find_entry_method_offset(content_path, stage["file_view"])
    for representatives in _FIRST_TURN_REPRESENTATIVES:
        skeleton = _build_skeleton(stage, index, entry_method_offset, representatives, graph)
        if _measure_section(skeleton["facts"], "Type and method navigation") <= _NAVIGATION_MAX_BYTES:
            break
    facts = skeleton["facts"]
    gaps = skeleton["gaps"]
    for section, read_tool, cap_bytes in _SECTION_CAPS:
        excess = _measure_section(facts, section) - cap_bytes
        if excess <= 0:
            continue
        # 缩进文本按不缩进的父行切成组；组的成本就是它的行字节。
        groups = []
        for line in facts[section].split("\n"):
            if line.startswith(" ") and groups:
                groups[-1] += "\n" + line
            else:
                groups.append(line)
        kept = list(groups)
        while kept and excess > 0:
            excess -= len(kept.pop().encode("utf-8")) + 1
        facts[section] = "\n".join(kept) if kept else f"not shown this time; read back with {read_tool}"
        if kept:
            facts[section + _OMISSION_SUFFIX] = "; ".join(filter(None, [
                facts.get(section + _OMISSION_SUFFIX), f"the following {len(groups) - len(kept)} groups are omitted this time; read back with {read_tool}"]))
    if index is not None:
        strings = projection.select_strings(index, _STRINGS_MAX_BYTES)
        read_back = "; read the full strings with dotnet__list_strings"
        if not strings["selected"] and not strings["unselected"]:
            facts["Brief strings"] = "none (no strings other than metadata identifiers; type and method names are in Type and method navigation)" + read_back
        else:
            omitted = ([f"{strings['unselected']} more string candidates are not shown this time{read_back}"]
                       if strings["unselected"] else [])
            facts["Brief strings"] = "\n".join([*strings["selected"], *omitted])
        # 按最终编码成本能完整放入上限的辅助源码直接内联，其余只留路径导航。
        remaining = _SOURCES_MAX_BYTES
        inlined = []
        for source_path in projection.list_source_paths(index):
            path = state.g_content_dir / source_path
            if not path.is_file():
                gaps.setdefault("Available source files", []).append(f"{source_path} could not be read")
                continue
            if path.stat().st_size > remaining:
                continue
            entry = {"source_path": source_path, "Body": path.read_text(encoding="utf-8")}
            cost = len(render_markdown({"Full auxiliary source": [entry]}).encode("utf-8"))
            if cost <= remaining:
                inlined.append(entry)
                remaining -= cost
        if inlined:
            facts["Full auxiliary source"] = inlined
    return {"facts": facts, "gaps": gaps}


async def preview_dotnet_member(file_path: str) -> dict:  # {facts, diagnostics}
    stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
    graph = _read_graph_sections(stage)
    projected = await asyncio.to_thread(_assemble_projection, stage, graph)
    details = [text for texts in _merge_gaps(projected["gaps"], graph["gaps"]).values() for text in texts]
    facts = _order_facts(projected["facts"], {})
    return {"facts": {**facts, PREVIEW_DETAILS_KEY: "; ".join(details)} if details else facts, "diagnostics": []}


async def build_dotnet_first_turn(task_id: TaskId) -> dict:
    stage = state.g_file_graph.get_stage(state.g_task_graph.get_task(task_id)["task_view"]["analysis_stage_id"])
    graph = _read_graph_sections(stage)
    projected = await asyncio.to_thread(_assemble_projection, stage, graph)
    # 首轮没有 Tool Result 外层：限制留在所属小节。
    return _order_facts(projected["facts"], _merge_gaps(projected["gaps"], graph["gaps"]))
