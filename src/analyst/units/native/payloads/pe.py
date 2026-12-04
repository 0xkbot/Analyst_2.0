import asyncio
import mmap

from nativeaot_vendor import locate_nativeaot_resources

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import (
    DOCUMENT_FAMILIES,
    IDENTIFICATION_KIND_CONTENT,
    PACKAGE_FAMILIES,
    PE_CODE_FAMILIES,
    UNIX_CODE_FAMILIES,
)
from analyst.core.classify.identification import FAMILY_NATIVEAOT
from analyst.core.classify.identify import identify_files
from analyst.core.contract import TOOL_STATUS_FAILED, StageId, TaskId
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_EDGE
from analyst.units.native.advance import build_preparation_workspace_path, read_target_path
from analyst.units.native.pe_image import parse_pe_headers, write_regions
from analyst.units.native.projection import (
    PAYLOAD_ORIGIN_EMBEDDED_PE,
    PAYLOAD_ORIGIN_MANAGED_RESOURCE,
    PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE,
    PAYLOAD_ORIGIN_OVERLAY,
    PAYLOAD_ORIGIN_RESOURCE,
)

_NATIVEAOT_SCAN_BYTES = 1024 ** 3
# 本单元自己的物理线，不是设置键：构造海量合法候选是现成的手法。
_EMBEDDED_PE_LIMIT = 64
_PAYLOAD_FAMILIES = PE_CODE_FAMILIES | UNIX_CODE_FAMILIES | PACKAGE_FAMILIES | DOCUMENT_FAMILIES
_ACTION_BY_ORIGIN = {PAYLOAD_ORIGIN_RESOURCE: "pe_resource_extraction", PAYLOAD_ORIGIN_OVERLAY: "pe_overlay_extraction",
                     PAYLOAD_ORIGIN_EMBEDDED_PE: "pe_embedded_extraction",
                     PAYLOAD_ORIGIN_MANAGED_RESOURCE: "pe_managed_resource_extraction",
                     PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE: "pe_nativeaot_resource_extraction"}
_DESCRIPTION_BY_ORIGIN = {PAYLOAD_ORIGIN_RESOURCE: "Extracted PE resource", PAYLOAD_ORIGIN_OVERLAY: "Bytes appended after the end of the PE structure (overlay)",
                          PAYLOAD_ORIGIN_EMBEDDED_PE: "Extracted embedded PE", PAYLOAD_ORIGIN_MANAGED_RESOURCE: "Extracted managed embedded resource",
                          PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE: "Extracted NativeAOT resource"}


async def extract_pe_payloads(producer: str, source_task_id: TaskId | None, stage_id: StageId) -> None:
    """声明载荷（资源 → 托管 / NativeAOT 资源 → overlay）先发布，再从偏移 1 起逐个检查声明之外的 MZ；全部进入 payload_results。
    声明载荷的可抽取范围按 (origin, offset, size) 归并，共用一份正文的多个资源项只写出、分类一次，各自保留结果项。
    MZ 起点落在已发布声明载荷之内的归那个对象，落在前一个有效内嵌 PE 结构范围之内的归那份子 PE 自己的下一层扫描；
    同一片字节只有一个分析对象。"""
    stage = state.g_file_graph.get_stage(stage_id)
    file_path = stage["relative_path"]
    stage_size = stage["size"]
    file_view = stage["file_view"]
    payload_results = []
    payload_observations = []
    nativeaot_resources = []
    if stage["family"] == FAMILY_NATIVEAOT:
        located = await asyncio.to_thread(locate_nativeaot_resources, str(state.g_content_dir / file_path),
                                          _NATIVEAOT_SCAN_BYTES)
        nativeaot_resources = located["resources"]
        payload_observations.extend(located["observations"])
    region_candidates = {}

    def add_candidate(entry: dict) -> None:
        key = (entry["origin"], entry["offset"], entry["size"])
        if key not in region_candidates:
            region_candidates[key] = _build_candidate(stage_id, entry["origin"], entry["offset"], entry["size"])
        region_candidates[key]["entries"].append(entry)

    def add_resource(entry: dict, resource: dict) -> None:
        if "head_hex" in resource:
            entry["head_hex"] = resource["head_hex"]
        if "file_offset" not in resource:
            entry["detail"] = "Resource body location not obtained or body empty; not extracted"
        else:
            entry["offset"] = resource["file_offset"]
            if entry["offset"] + entry["size"] > stage_size:
                entry["detail"] = "Resource body extends past end of file and cannot be read completely; not extracted"
            else:
                add_candidate(entry)
        payload_results.append(entry)

    if "resources" in file_view:
        for resource in file_view["resources"]:
            add_resource({"origin": PAYLOAD_ORIGIN_RESOURCE, "size": resource["size"],
                          "resource_identity": {key: resource[key] for key in ("type", "name", "language")}}, resource)
    else:
        payload_observations.append("Basic parse did not obtain the resource directory; resource payloads not checked")
    # 只有 .NET 基础解析交付托管嵌入资源；其它 PE 没有这一面，字段缺席。
    if "managed_resources" in file_view:
        for resource in file_view["managed_resources"]:
            add_resource({"origin": PAYLOAD_ORIGIN_MANAGED_RESOURCE, "size": resource["size"],
                          "resource_name": resource["name"]}, resource)
    for resource in nativeaot_resources:
        add_resource({"origin": PAYLOAD_ORIGIN_NATIVEAOT_RESOURCE, "size": resource["size"],
                      "resource_name": resource["name"]}, resource)
    if "overlay" in file_view:
        for file_range in file_view["overlay"]:
            entry = {"origin": PAYLOAD_ORIGIN_OVERLAY, "offset": file_range["file_offset"], "size": file_range["size"]}
            add_candidate(entry)
            payload_results.append(entry)
    else:
        payload_observations.append("Basic parse did not confirm the tail boundary; overlay not checked")
    if region_candidates:
        with (state.g_content_dir / file_path).open("rb") as content_file, \
                mmap.mmap(content_file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            for candidate in region_candidates.values():
                write_regions(data, b"", [(candidate["offset"], candidate["size"])], candidate["content_path"])
    await _publish_candidates(producer, source_task_id, file_path, list(region_candidates.values()))
    claimed = [(payload["offset"], payload["offset"] + payload["size"]) for payload in payload_results if "file_path" in payload]
    embedded_candidates = []
    with (state.g_content_dir / file_path).open("rb") as content_file, \
            mmap.mmap(content_file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        scan_cursor = 1
        while (offset := data.find(b"MZ", scan_cursor)) >= 0:
            claimed_end = max((end for start, end in claimed if start <= offset < end), default=0)
            if claimed_end > 0:
                scan_cursor = claimed_end
                continue
            embedded = parse_pe_headers(data, offset, stage_size)
            if not embedded["status"]:
                scan_cursor = offset + 2
                continue
            if len(embedded_candidates) == _EMBEDDED_PE_LIMIT:
                payload_observations.append(f"More than {_EMBEDDED_PE_LIMIT} structurally valid embedded PEs; remaining bytes from offset 0x{offset:x} not scanned")
                break
            entry = {"origin": PAYLOAD_ORIGIN_EMBEDDED_PE, "offset": offset, "size": min(embedded["structural_end"], stage_size - offset)}
            candidate = {**_build_candidate(stage_id, PAYLOAD_ORIGIN_EMBEDDED_PE, offset, entry["size"]), "entries": [entry],
                         "suffix": "dll" if embedded["is_dll"] else "exe"}
            write_regions(data, b"", [(offset, entry["size"])], candidate["content_path"])
            embedded_candidates.append(candidate)
            payload_results.append(entry)
            scan_cursor = offset + entry["size"]
    await _publish_candidates(producer, source_task_id, file_path, embedded_candidates)
    await state.g_file_graph.save_stage_file_view(stage_id, {"payload_results": payload_results,
                                                             "payload_observations": payload_observations})


def _build_candidate(stage_id: StageId, origin: str, offset: int, size: int) -> dict:  # {origin, offset, size, entries, content_path}
    return {"origin": origin, "offset": offset, "size": size, "entries": [],
            "content_path": build_preparation_workspace_path(stage_id, f"{origin}_0x{offset:x}_{size:x}")}


async def _publish_candidates(producer: str, source_task_id: TaskId | None, file_path: str, candidates: list[dict]) -> None:
    """候选字节已写在工作区：按分类选出独立载荷并发布，未选中、发布冲突与发布结局原地写回各候选的结果项。"""
    identifications = await identify_files([str(candidate["content_path"]) for candidate in candidates],
                                           state.g_settings["format_parse_wall_s"], state.g_process_pool)
    selected = []
    for candidate, identification in zip(candidates, identifications, strict=True):
        state.add_diagnostic_lines(source_task_id, identification["diagnostics"], file_path)
        if identification["status"] == TOOL_STATUS_FAILED:
            detail = "Candidate classification not obtained"
        elif identification["family"] not in _PAYLOAD_FAMILIES:
            detail = f"{identification['family']}; not registered as a separate file"
        else:
            selected.append({**candidate, "identification": identification})
            continue
        result_fields = {"detail": detail}
        if "family" in identification:
            result_fields["family"] = identification["family"]
        for entry in candidate["entries"]:
            entry.update(result_fields)
    materialized = await driver.materialize_outputs(tuple(
        _build_payload_request(producer, source_task_id, file_path, candidate) for candidate in selected))
    for candidate, stage_result in zip(selected, materialized["stage_results"], strict=True):
        if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE:
            result_fields = {"file_path": read_target_path(stage_result)}
        else:
            driver.record_problem(source_task_id, file_path, "Output path conflict for PE payload; not published", stage_result["detail"])
            result_fields = {"family": candidate["identification"]["family"], "detail": "Payload path conflict; not registered"}
        for entry in candidate["entries"]:
            entry.update(result_fields)


def _build_payload_request(producer: str, source_task_id: TaskId | None, file_path: str, candidate: dict) -> dict:  # MaterializeRequest
    file_name = f"{candidate['origin']}_0x{candidate['offset']:x}"
    if candidate["origin"] == PAYLOAD_ORIGIN_EMBEDDED_PE:
        file_name += f".{candidate['suffix']}"
    # 一份字节可能被多个资源项共用，名字逐个列出。
    names = [f"{entry['resource_identity']['type']}/{entry['resource_identity']['name']}/{entry['resource_identity']['language']}"
             if "resource_identity" in entry else entry["resource_name"]
             for entry in candidate["entries"] if "resource_identity" in entry or "resource_name" in entry]
    named = f" {', '.join(names)}" if names else ""
    return {"content_path": candidate["content_path"], "file_path": f"{file_path}.extracted/{file_name}",
            "producer": producer, "source_file_path": file_path, "source_task_id": source_task_id,
            "edge_kind": EDGE_KIND_BRANCH, "edge_attributes": {
                "request_analysis": True, "action": _ACTION_BY_ORIGIN[candidate["origin"]],
                "description": f"{_DESCRIPTION_BY_ORIGIN[candidate['origin']]}{named}, file offset 0x{candidate['offset']:x}, {candidate['size']} bytes",
                "file_offset": candidate["offset"], "size": candidate["size"]},
            "identification": {"kind": IDENTIFICATION_KIND_CONTENT}, "file_identification": candidate["identification"]}
