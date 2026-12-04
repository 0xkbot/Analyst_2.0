import os
import tempfile

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT
from analyst.core.classify.identification import list_subject_detects
from analyst.core.contract import STAGE_ID_PREFIX, StageId, TaskId, build_id, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.store.content import ensure_preparation_workspace_dir
from analyst.units.members import ExtractedPaths

_EXTRACT_FUNCTION = "analyst.units.native.qt.extract:extract_qt_resource_files"
# 我方 DIEC 规则按导入结构报出的 Qt QML 引擎；Qt Quick 程序必然链接它，编进 RCC 的 QML/JS 由它执行。
_DIEC_QT_QML = ("library", "Qt QML")


class QtResourcesUnit(DeterministicUnit):
    """链接 Qt QML 引擎的映像：定位编进映像的 rcc 资源树，每个文件条目解开后各成一个 branch。"""
    unit_id = "qt.resources"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        file_graph = state.g_file_graph
        stage = file_graph.get_stage(stage_id)
        file_path = stage["relative_path"]
        if "diec_report" not in stage:
            await file_graph.save_stage_file_view(stage_id, {"qt_resource_observations": [
                "DIEC identification report not obtained; whether the image links the Qt QML engine is unknown, so Qt resources were not searched"]})
            return
        if not any((value["type"], value["name"]) == _DIEC_QT_QML
                   for detect in list_subject_detects(stage["diec_report"]) for value in detect["values"]):
            return

        workspace_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, file_graph.get_node_of_stage(stage_id)["node_id"])
        output_dir = tempfile.mkdtemp(prefix="qt-resources-", dir=workspace_dir)
        outcome = await state.g_process_pool.run_function(
            _EXTRACT_FUNCTION, [str(state.g_content_dir / file_path), output_dir], state.g_settings["format_parse_wall_s"])
        state.add_diagnostic_lines(source_task_id, outcome["diagnostics"], file_path)
        if not outcome["status"]:
            driver.record_problem(source_task_id, file_path, "Qt resource extraction returned no result",
                                  "Qt resources were not obtained; details in the diagnostic log")
            await file_graph.save_stage_file_view(stage_id, {"qt_resource_observations": [
                "Qt resource extraction did not return from restricted execution; Qt resources were not obtained"]})
            return
        resources = outcome["value"]["resources"]
        if not resources:
            await file_graph.save_stage_file_view(stage_id, {"qt_resource_observations": [
                "the image links the Qt QML engine, but no uniquely determinable resource tree was located"]})
            return

        paths = ExtractedPaths()
        requests = []
        for resource in resources:
            if "data_path" not in resource:
                continue
            target_path = f"{file_path}.qt_resources/{paths.allocate(resource['resource_path'][2:])}"
            content_path = workspace_dir / target_path
            content_path.parent.mkdir(parents=True, exist_ok=True)
            os.replace(resource.pop("data_path"), content_path)
            requests.append({
                "content_path": content_path, "file_path": target_path, "producer": self.unit_id,
                "source_file_path": file_path, "source_task_id": source_task_id, "edge_kind": EDGE_KIND_BRANCH,
                "edge_attributes": {
                    "request_analysis": True, "action": "qt_resource_extraction",
                    # 资源路径由物化路径表达，记录位置在边的范围键与 qt_resources；固定说明让文件树在派生目录上只写一次。
                    "description": "Qt resource file compiled into the image",
                    "file_offset": resource["file_offset"], "size": resource["stored_size"]},
                "identification": {"kind": IDENTIFICATION_KIND_CONTENT}})
        stage_results = (await driver.materialize_outputs(tuple(requests)))["stage_results"] if requests else []
        published = iter(zip(requests, stage_results, strict=True))
        for resource in resources:
            if "detail" in resource:
                continue
            request, stage_result = next(published)
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE:
                target_number = split_edge_id(stage_result["edge"]["edge_id"])["target_number"]
                resource["file_path"] = file_graph.get_stage(build_id(STAGE_ID_PREFIX, target_number))["relative_path"]
            else:
                # 路径由 ExtractedPaths 保证唯一，conflict 只会来自生产者路径分配错误。
                driver.record_problem(source_task_id, request["file_path"], "Qt resource publication conflict; not added to the graph", stage_result["detail"])
                resource["detail"] = "resource bytes extracted but not registered"
        await file_graph.save_stage_file_view(stage_id, {"qt_resources": resources})
