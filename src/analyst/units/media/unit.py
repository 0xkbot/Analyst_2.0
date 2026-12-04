import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import ASSET_FAMILIES, IDENTIFICATION_KIND_CONTENT, MEDIA_FAMILIES
from analyst.core.classify.identification import FAMILY_BMP, FAMILY_JPEG, FAMILY_PNG, FAMILY_UNKNOWN
from analyst.core.classify.identify import identify_files
from analyst.core.contract import STAGE_ID_PREFIX, TOOL_STATUS_FAILED, StageId, TaskId, build_id, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information
from analyst.core.store.content import ensure_preparation_workspace_dir

_UNIT_ID = "media.extract"
_ORIGIN_STEGANOGRAPHY = "steganography"
_ORIGIN_TRAILING = "trailing"
_PAYLOAD_COLUMNS = ["source", "file_offset", "evidence", "family", "content_size", "file_path", "handling"]
_DETECTORS_BY_FAMILY = {
    FAMILY_PNG: "analyst.units.media.png:detect_png",
    FAMILY_JPEG: "analyst.units.media.jpeg:detect_jpeg",
    FAMILY_BMP: "analyst.units.media.bmp:detect_bmp",
}


async def _detect_image(source_task_id: TaskId | None, stage: dict) -> dict:  # {infos: ImageInfos, observations}
    """检测结果只在本次准备中使用：完整隐藏内容随即物化，不在 file_view 保留第二份字节。"""
    relative_path = stage["relative_path"]
    execution = await state.g_process_pool.run_function(
        _DETECTORS_BY_FAMILY[stage["family"]], [str(state.g_content_dir / relative_path)],
        state.g_settings["format_parse_wall_s"])
    state.add_diagnostic_lines(source_task_id, execution["diagnostics"], relative_path)
    if not execution["status"]:
        driver.record_problem(source_task_id, relative_path, "Image steganography and appended-bytes detection did not return",
                              "Hidden content and appended bytes not checked")
        return {"infos": {}, "observations": []}
    detection = execution["value"]
    observations = [f"Image detection incomplete: {detection['detail']}"] if "detail" in detection else []
    return {"infos": detection.get("infos", {}), "observations": observations}


class MediaExtractUnit(DeterministicUnit):
    """物化已完整取得的隐藏内容与符合独立路由类别选择条件的图片尾随载荷。"""
    unit_id = _UNIT_ID

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        relative_path = stage["relative_path"]
        workspace_dir = ensure_preparation_workspace_dir(
            state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
        payload_results: list[dict] = []
        # 候选字节先写进工作区并攒齐，识别一次完成；隐写内容一律物化，尾随字节按 family 选择。
        candidates: list[dict] = []  # {row: payload_results 行, request: MaterializeRequest 缺 file_identification}
        common = {"producer": _UNIT_ID, "source_file_path": relative_path, "source_task_id": source_task_id,
                  "edge_kind": EDGE_KIND_BRANCH, "identification": {"kind": IDENTIFICATION_KIND_CONTENT}}
        detection = await _detect_image(source_task_id, stage)
        infos = detection["infos"]
        observations = detection["observations"]
        if "steganography" not in infos:
            observations.append("Steganography detection result not obtained; hidden content not checked; this does not mean the image has no hidden content")
        for index, finding in enumerate(infos.get("steganography", [])):
            row = {"origin": _ORIGIN_STEGANOGRAPHY, "steganography_index": index,
                   "source": finding["source"], "evidence": finding["evidence"]}
            payload_results.append(row)
            if "content_hex" not in finding:
                row["detail"] = "complete hidden content not obtained; only a detection clue"
                continue
            content = bytes.fromhex(finding["content_hex"])
            row["content_size"] = len(content)
            content_path = workspace_dir / f"steganography-{index}"
            with open(content_path, "xb") as workspace_file:
                workspace_file.write(content)
            candidates.append({"row": row, "request": {
                **common, "content_path": content_path, "file_path": f"{relative_path}.extracted/steganography-{index}",
                "edge_attributes": {"request_analysis": True, "steganography_index": index,
                                    "description": f"complete hidden content recovered from {finding['source']}, {len(content)} bytes"}}})
        if "trailing_bytes" not in infos:
            observations.append("Image structure end not confirmed; appended bytes not checked")
        for extent in infos.get("trailing_bytes", []):
            row = {"origin": _ORIGIN_TRAILING, **extent,
                   "evidence": f"{extent['size']} bytes appended after the end of the image structure"}
            payload_results.append(row)
            content_path = workspace_dir / f"trailing-0x{extent['file_offset']:x}"
            with (state.g_content_dir / relative_path).open("rb") as content_file, open(content_path, "xb") as workspace_file:
                content_file.seek(extent["file_offset"])
                workspace_file.write(content_file.read(extent["size"]))
            candidates.append({"row": row, "request": {
                **common, "content_path": content_path, "file_path": f"{relative_path}.extracted/trailing-0x{extent['file_offset']:x}",
                "edge_attributes": {"request_analysis": True, **extent,
                                    "description": (f"bytes appended after the end of the image structure, "
                                                    f"file offset 0x{extent['file_offset']:x}, {extent['size']} bytes")}}})
        identifications = await identify_files([str(candidate["request"]["content_path"]) for candidate in candidates],
                                               state.g_settings["format_parse_wall_s"], state.g_process_pool)
        published: list[tuple[dict, dict]] = []  # (payload_results 行, MaterializeRequest)
        for candidate, identification in zip(candidates, identifications, strict=True):
            row, request = candidate["row"], candidate["request"]
            state.add_diagnostic_lines(source_task_id, identification["diagnostics"], request["file_path"])
            if identification["status"] == TOOL_STATUS_FAILED:
                driver.record_problem(source_task_id, request["file_path"], "file type of the image payload candidate not identified",
                                      identification["detail"])
            if row["origin"] == _ORIGIN_TRAILING:
                if "family" not in identification:
                    row["detail"] = "file type not identified; not registered as a separate file"
                    continue
                family = identification["family"]
                if family == FAMILY_UNKNOWN or family in MEDIA_FAMILIES or family in ASSET_FAMILIES:
                    row["family"] = family
                    row["detail"] = f"{family}; not registered as a separate file"
                    continue
            published.append((row, {**request, "file_identification": identification}))
        materialized = await driver.materialize_outputs(tuple(request for _row, request in published))
        stage_results = materialized["stage_results"]
        for (row, request), stage_result in zip(published, stage_results, strict=True):
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                driver.record_problem(source_task_id, request["file_path"], "image payload registration path conflict; not registered",
                                      stage_result["detail"])
                row["detail"] = "complete bytes obtained; registration path conflicted; not registered"
            else:
                target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
                row["file_path"] = state.g_file_graph.get_stage(target_stage_id)["relative_path"]
        fields: dict[str, object] = {"payload_observations": observations}
        if payload_results:
            fields["payload_results"] = payload_results
        await state.g_file_graph.save_stage_file_view(stage_id, fields)

    @staticmethod
    async def preview_member(file_path: str) -> dict:  # {facts, diagnostics}
        stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
        file_view = stage["file_view"]
        facts: dict[str, object] = build_file_information(stage, [])
        if "payload_observations" in file_view:
            rows = []
            for payload_result in file_view.get("payload_results", []):
                row = {"source": "appended bytes", "file_offset": f"0x{payload_result['file_offset']:x}"} if payload_result["origin"] == _ORIGIN_TRAILING else {
                    "source": ("hidden content: " if "content_size" in payload_result else "steganography clue: ") + payload_result["source"]}
                if "evidence" in payload_result:
                    row["evidence"] = payload_result["evidence"]
                if "file_path" in payload_result:
                    row["family"] = state.g_file_graph.get_stage(
                        state.g_file_graph.get_stage_id_by_relative_path(payload_result["file_path"]))["family"]
                    row["file_path"] = payload_result["file_path"]
                elif "family" in payload_result:
                    row["family"] = payload_result["family"]
                if "content_size" in payload_result:
                    row["content_size"] = payload_result["content_size"]
                if "detail" in payload_result:
                    row["handling"] = payload_result["detail"]
                rows.append(row)
            if file_view["payload_observations"]:
                facts[PREVIEW_DETAILS_KEY] = "\n".join(file_view["payload_observations"])
        else:
            facts[PREVIEW_DETAILS_KEY] = "Image payload detection results not obtained; this does not mean the image has no hidden content or appended bytes"
            return {"facts": facts, "diagnostics": []}
        facts["Payload findings"] = {"columns": _PAYLOAD_COLUMNS, "rows": rows} if rows else "none"
        return {"facts": facts, "diagnostics": []}
