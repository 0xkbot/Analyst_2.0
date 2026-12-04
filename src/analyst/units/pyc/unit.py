from pathlib import PurePosixPath

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT
from analyst.core.contract import StageId, TaskId
from analyst.core.graph.contract import EDGE_KIND_ADVANCE
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.store.content import ensure_preparation_workspace_dir
from analyst.units.pyc.decompile import PYC_DECOMPILE_WALL_S

_UNIT_ID = "pyc.decompile"
_DECOMPILE_REFERENCE = "analyst.units.pyc.decompile:decompile_to_source"


class PycDecompileUnit(DeterministicUnit):
    """.pyc 反编译：出得来源码就作 advance 推进并重新识别，出不来就结束路由。"""
    unit_id = _UNIT_ID

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        relative_path = stage["relative_path"]
        execution = await state.g_process_pool.run_function(
            _DECOMPILE_REFERENCE, [str(state.g_content_dir / relative_path)], PYC_DECOMPILE_WALL_S)
        state.add_diagnostic_lines(source_task_id, execution["diagnostics"], relative_path)
        if not execution["status"]:
            driver.record_problem(source_task_id, relative_path, "pyc decompilation returned no result",
                                  "this bytecode was not decompiled to source; see the diagnostic log for the full context")
            await state.g_file_graph.save_stage_file_view(stage_id, {"decompile_observations": [
                "Python source not obtained"]})
            return
        decompilation = execution["value"]
        if not decompilation["status"]:
            state.add_diagnostic_lines(source_task_id, ({"source": _DECOMPILE_REFERENCE, "message": "pyc_decompile 拒绝反编译",
                                                         "detail": decompilation["detail"]},), relative_path)
            await state.g_file_graph.save_stage_file_view(stage_id, {
                "python_version_magic": decompilation["python_version_magic"],
                "decompile_observations": ["Python source not obtained"]})
            return
        source_path = ensure_preparation_workspace_dir(
            state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage_id)["node_id"]) / "decompiled.py"
        with open(source_path, "xb") as source_file:
            source_file.write(decompilation["source"].encode("utf-8"))
        file_path = f"{relative_path}.decompiled/{PurePosixPath(relative_path).stem}.py"
        materialized = await driver.materialize_outputs(({
            "content_path": source_path, "file_path": file_path, "producer": _UNIT_ID,
            "source_file_path": relative_path, "source_task_id": source_task_id, "edge_kind": EDGE_KIND_ADVANCE,
            "edge_attributes": {"restart_route": True, "description": "Python source decompiled from this bytecode"},
            "identification": {"kind": IDENTIFICATION_KIND_CONTENT}},))
        stage_result = materialized["stage_results"][0]
        if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
            driver.record_problem(source_task_id, file_path, "decompiled source registration path conflict; not registered", stage_result["detail"])
