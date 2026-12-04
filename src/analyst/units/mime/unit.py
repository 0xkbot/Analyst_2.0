import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import ASSET_FAMILIES, IDENTIFICATION_KIND_CONTENT, MEDIA_FAMILIES
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    Diagnostic,
    StageId,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.store.content import ensure_preparation_workspace_dir
from analyst.units.file_info import parse_file_info

_UNIT_ID = "mime.extract"
_PARSE_MIME_INFOS = "analyst.units.mime.parts:parse_mime_infos"
_DECODE_MIME_PARTS = "analyst.units.mime.parts:decode_mime_parts"


class MimeExtractUnit(DeterministicUnit):
    """解码 MIME 部件：正文作材料，ActiveMime 解压后与其它附件部件作独立对象。"""
    unit_id = _UNIT_ID

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        relative_path = stage["relative_path"]
        if "mime_parts" not in stage["file_view"]:
            await state.g_file_graph.save_stage_file_view(stage_id, {"extraction_observations": [
                "MIME part directory not obtained; parts not decoded"]})
            return
        mime_parts = [dict(part) for part in stage["file_view"]["mime_parts"]]
        rows = {part["part_number"]: part for part in mime_parts}
        node_id = state.g_file_graph.get_node_of_stage(stage_id)["node_id"]
        output_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, node_id) / f"mime-{read_id_number(stage_id):x}"
        output_dir.mkdir()
        execution = await state.g_process_pool.run_function(
            _DECODE_MIME_PARTS, [str(state.g_content_dir / relative_path), str(output_dir)],
            state.g_settings["format_parse_wall_s"])
        state.add_diagnostic_lines(source_task_id, execution["diagnostics"], relative_path)
        if not execution["status"] or execution["value"]["status"] == TOOL_STATUS_FAILED:
            detail = execution["value"]["detail"] if execution["status"] else "the function worker returned no result"
            driver.record_problem(source_task_id, relative_path, "MIME part decoding did not complete", detail)
            await state.g_file_graph.save_stage_file_view(stage_id, {"extraction_observations": [
                "MIME part decoding did not complete; neither body nor embedded objects were registered"]})
            return
        # 正文是材料，不分类也不请求分析；其余部件攒齐后识别一次，按实际类型选择，图片与素材只留目录记录。
        decoded_parts: list[dict] = []  # {row, request, is_body}
        for decoded in execution["value"]["parts"]:
            row = rows[decoded["part_number"]]
            if "detail" in decoded:
                row["detail"] = decoded["detail"]
                continue
            request = {"content_path": output_dir / decoded["file_name"], "file_path": f"{relative_path}.extracted/{decoded['file_name']}",
                       "producer": _UNIT_ID, "source_file_path": relative_path, "source_task_id": source_task_id,
                       "edge_kind": EDGE_KIND_BRANCH, "identification": {"kind": IDENTIFICATION_KIND_CONTENT},
                       "edge_attributes": {"request_analysis": not decoded["is_body"], "action": decoded["action"],
                                           "part_number": decoded["part_number"],
                                           "description": f"MIME part {decoded['part_number']} ({row['content_type']}), {decoded['action']}"}}
            decoded_parts.append({"row": row, "request": request, "is_body": decoded["is_body"]})
        attachments = [part for part in decoded_parts if not part["is_body"]]
        identifications = await identify_files([str(part["request"]["content_path"]) for part in attachments],
                                               state.g_settings["format_parse_wall_s"], state.g_process_pool)
        for part, identification in zip(attachments, identifications, strict=True):
            row = part["row"]
            state.add_diagnostic_lines(source_task_id, identification["diagnostics"], relative_path)
            if identification["status"] == TOOL_STATUS_FAILED:
                driver.record_problem(source_task_id, relative_path, f"type of MIME part {row['part_number']} not identified",
                                      identification["detail"])
                row["detail"] = "file type not identified; not registered as a separate file"
            elif identification["family"] in MEDIA_FAMILIES or identification["family"] in ASSET_FAMILIES:
                row["family"] = identification["family"]
                row["detail"] = f"{identification['family']}; not registered as a separate file"
            else:
                part["request"]["file_identification"] = identification
        published = [part for part in decoded_parts if part["is_body"] or "file_identification" in part["request"]]
        materialized = await driver.materialize_outputs(tuple(item["request"] for item in published))
        stage_results = materialized["stage_results"]
        for item, stage_result in zip(published, stage_results, strict=True):
            row, request = item["row"], item["request"]
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                driver.record_problem(source_task_id, request["file_path"], "MIME part publication path conflict; not published",
                                      stage_result["detail"])
                row["detail"] = "decoded; registration path conflicted; not registered"
            else:
                target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
                row["file_path"] = state.g_file_graph.get_stage(target_stage_id)["relative_path"]
        await state.g_file_graph.replace_stage_file_view(stage_id, ("mime_parts",), {"mime_parts": mime_parts, "extraction_observations": []})

    @staticmethod
    async def parse_mime_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, _PARSE_MIME_INFOS, frozenset({"mime_parts"}))
