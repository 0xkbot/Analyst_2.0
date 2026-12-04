import os
import tempfile

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT, PARTITION_TABLE_FAMILIES
from analyst.core.contract import STAGE_ID_PREFIX, StageId, TaskId, build_id, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT, STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.store.content import ensure_preparation_workspace_dir

_READ_FUNCTION = "analyst.units.disk.table:read_partition_table"
# 分区按字节范围整段复制，最大到 1 GiB；墙钟按复制量而不是解析量设定。
_READ_FUNCTION_WALL_S = 600.0


class DiskPartitionsUnit(DeterministicUnit):
    """MBR / GPT 磁盘镜像：按分区表交出各分区、引导代码、首个分区前的空隙与分区表文本。"""
    unit_id = "disk.partitions"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        file_graph = state.g_file_graph
        stage = file_graph.get_stage(stage_id)
        if stage["family"] not in PARTITION_TABLE_FAMILIES:
            return
        file_path = stage["relative_path"]
        member_root = f"{file_path}.extracted"
        workspace_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, file_graph.get_node_of_stage(stage_id)["node_id"])
        output_dir = tempfile.mkdtemp(prefix="partitions-", dir=workspace_dir)
        outcome = await state.g_process_pool.run_function(
            _READ_FUNCTION, [str(state.g_content_dir / file_path), stage["family"], member_root, output_dir], _READ_FUNCTION_WALL_S)
        state.add_diagnostic_lines(source_task_id, outcome["diagnostics"], file_path)
        if not outcome["status"]:
            driver.record_problem(source_task_id, file_path, "partition table reading returned no result",
                                  "Partitions, boot code and the partition table text were not obtained; details in the diagnostic log")
            await file_graph.save_stage_file_view(stage_id, {"recovery_observations": [
                "Partition table reading did not return from restricted execution; no partition content was obtained"]})
            return

        regions = outcome["value"]["regions"]
        requests = []
        for region in regions:
            if "data_path" not in region:
                continue
            target_path = f"{member_root}/{region['member_path']}"
            content_path = workspace_dir / target_path
            content_path.parent.mkdir(parents=True, exist_ok=True)
            os.replace(region["data_path"], content_path)
            edge_attributes = {"request_analysis": False, "description": region["description"]}
            if "file_offset" in region:
                # FileRange 是实际复制出的字节；越过文件末尾的分区只复制到末尾，声明大小留在成员 size。
                edge_attributes |= {"file_offset": region["file_offset"], "size": content_path.stat().st_size}
            requests.append({
                "content_path": content_path, "file_path": target_path, "producer": self.unit_id, "source_file_path": file_path,
                "source_task_id": source_task_id, "edge_kind": EDGE_KIND_BRANCH, "edge_attributes": edge_attributes,
                "identification": {"kind": IDENTIFICATION_KIND_CONTENT}})
        stage_results = (await driver.materialize_outputs(tuple(requests)))["stage_results"] if requests else ()
        published = iter(zip(requests, stage_results, strict=True))
        member_results = []
        for region in regions:
            member = {"member_path": region["member_path"], "kind": region["kind"]}
            if "size" in region:
                member["size"] = region["size"]
            if "data_path" in region:
                request, stage_result = next(published)
                if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE:
                    target_number = split_edge_id(stage_result["edge"]["edge_id"])["target_number"]
                    member["file_path"] = file_graph.get_stage(build_id(STAGE_ID_PREFIX, target_number))["relative_path"]
                elif stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                    driver.record_problem(source_task_id, request["file_path"], "partition member path conflicts with an existing file; not registered",
                                          stage_result["detail"])
            if "detail" in region:
                member["detail"] = region["detail"]
            elif "file_path" not in member:
                member["detail"] = "content extracted but not registered"
            member_results.append(member)
        observations = outcome["value"]["observations"]
        await file_graph.save_stage_file_view(stage_id, {"member_results": member_results, "recovery_observations": observations})
