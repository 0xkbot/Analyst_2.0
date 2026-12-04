from pathlib import Path

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_DECLARED
from analyst.core.contract import STAGE_ID_PREFIX, StageId, TaskId, build_id, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_ADVANCE
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.store.content import ensure_preparation_workspace_dir


def build_preparation_workspace_path(stage_id: StageId, file_name: str) -> Path:
    node_id = state.g_file_graph.get_node_of_stage(stage_id)["node_id"]
    return ensure_preparation_workspace_dir(state.g_analysis_dir, node_id) / file_name


def read_target_path(stage_result: dict) -> str:  # StageWriteResult with disposition edge
    target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
    return state.g_file_graph.get_stage(target_stage_id)["relative_path"]


async def publish_advance(source_task_id: TaskId | None, stage: dict, content_path: Path, suffix: str,
                          action: str, description: str, producer: str) -> dict:  # StageWriteResult
    """family-preserving rewrite with restart_route=false; a conflict is recorded here and reported as not advanced."""
    materialized = await driver.materialize_outputs(({
        "content_path": content_path, "file_path": f"{stage['relative_path']}.{suffix}", "producer": producer,
        "source_file_path": stage["relative_path"], "source_task_id": source_task_id, "edge_kind": EDGE_KIND_ADVANCE,
        "edge_attributes": {"restart_route": False, "action": action, "description": description},
        "identification": {"kind": IDENTIFICATION_KIND_DECLARED, "family": stage["family"]}},))
    stage_result = materialized["stage_results"][0]
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
        driver.record_problem(source_task_id, stage["relative_path"], f"Output path conflict for {producer}; new stage not published",
                              stage_result["detail"])
    return stage_result
