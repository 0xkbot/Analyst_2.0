import asyncio
import hashlib
import os
import tempfile
from pathlib import Path

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
import analyst.units.dotnet.index as index
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT
from analyst.core.contract import STAGE_ID_PREFIX, TOOL_STATUS_FAILED, StageId, TaskId, build_id, read_id_number, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_ADVANCE, EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT, STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import DE4DOT_PATH, ensure_preparation_workspace_dir
from analyst.units.dotnet.decompile import decompile_assembly

DEOBFUSCATE_ADVANCE_LIMIT = 8

# 托管运行时的地址空间预留与实际用量无关，RLIMIT_AS 收紧会让 CLR 拒绝启动：内存线只防失控，靠墙钟与 CPU 界定。
_MANAGED_MEMORY_BYTES = 8 * 1024 ** 3
_MANAGED_FILE_SIZE_BYTES = 2 * 1024 ** 3
_DETECT_LIMITS = {"wall_s": 120.0, "cpu_s": 120.0, "memory_bytes": _MANAGED_MEMORY_BYTES,
                  "file_size_bytes": _MANAGED_FILE_SIZE_BYTES, "fence": FENCE_DENY_NETWORK}
_CLEAN_LIMITS = {**_DETECT_LIMITS, "wall_s": 600.0, "cpu_s": 600.0}
_DECOMPILE_FUNCTION_WALL_S = 310.0
_INDEX_FUNCTION_WALL_S = 300.0

_DECOMPILE_FUNCTION = f"{decompile_assembly.__module__}:{decompile_assembly.__name__}"
_BUILD_INDEX_FUNCTION = f"{index.__name__}:{index.build_dotnet_index.__name__}"
_DOTNET_INFOS_FUNCTION = "analyst.units.dotnet.cli_format:parse_dotnet_infos"

_DE4DOT_TOOL = "de4dotEx --dont-rename"
# 检测行是 `Detected <混淆器名> (<-f 给的路径>)`；认不出时混淆器名就是下面这句。
_DETECTED_PREFIX = "Detected "
_UNKNOWN_OBFUSCATOR = "Unknown Obfuscator"
_SOURCE_FILE_SUFFIX = ".cs"


class DotnetDeobfuscateUnit(DeterministicUnit):
    unit_id = "dotnet.deobfuscate"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        node_id = state.g_file_graph.get_node_of_stage(stage_id)["node_id"]
        stage_numbers = {read_id_number(node_stage["stage_id"]) for node_stage in state.g_file_graph.list_stages_of_node(node_id)}
        if sum(1 for edge in state.g_file_graph.list_edges()
               if edge["kind"] == EDGE_KIND_ADVANCE and edge["producer"] == self.unit_id
               and split_edge_id(edge["edge_id"])["target_number"] in stage_numbers) >= DEOBFUSCATE_ADVANCE_LIMIT:
            return
        file_path = stage["relative_path"]
        content_path = state.g_content_dir / file_path
        workspace_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, node_id)
        detection = await _run_managed_tool(source_task_id, file_path, [DE4DOT_PATH, "-d", "-f", str(content_path)],
                                            _DETECT_LIMITS, workspace_dir)
        suffix = f" ({content_path})"
        detected = [line.strip()[len(_DETECTED_PREFIX):-len(suffix)]
                    for line in detection.get("stdout", b"").decode("utf-8", errors="replace").splitlines()
                    if line.strip().startswith(_DETECTED_PREFIX) and line.strip().endswith(suffix)]
        if not detected:
            driver.record_problem(source_task_id, file_path, "de4dotEx returned no interpretable detection report; deobfuscation not performed",
                                  _describe_execution(detection))
            return
        if detected[0] == _UNKNOWN_OBFUSCATOR:
            return
        cleaned_path = workspace_dir / f"{stage['md5']}.deobfuscated"
        cleaned_path.unlink(missing_ok=True)
        cleaning = await _run_managed_tool(source_task_id, file_path, [
            DE4DOT_PATH, "--dont-rename", "-f", str(content_path), "-o", str(cleaned_path)], _CLEAN_LIMITS, workspace_dir)
        # 写者已停止后的产物判据：本次生成的非空普通文件、摘要异于输入，且 CLI 结构解析（内含 PE 解析）确认托管身份。
        accepted = False
        if not cleaned_path.is_symlink() and cleaned_path.is_file() and cleaned_path.stat().st_size != 0:
            with cleaned_path.open("rb") as cleaned_file:
                is_new_content = hashlib.file_digest(cleaned_file, "sha256").hexdigest() != stage["sha256"]
            if is_new_content:
                # parse_dotnet_infos 只在 CLI 头与元数据表解析成立时交出 managed_resources；仅有 PE 事实的 limited 不算托管身份。
                dotnet_infos = await _run_format_parse(source_task_id, stage, _DOTNET_INFOS_FUNCTION, cleaned_path)
                accepted = (dotnet_infos is not None and dotnet_infos["status"] != TOOL_STATUS_FAILED
                            and "managed_resources" in dotnet_infos["infos"])
        if not cleaning["status"] or cleaning["exit_code"] != 0:
            driver.record_problem(source_task_id, file_path, (
                f"de4dotEx cleaning of {detected[0]} did not finish normally; " + ("the valid assembly it wrote was adopted" if accepted
                                                          else "no trustworthy output obtained, continuing with the original assembly")),
                _describe_execution(cleaning))
        if not accepted:
            return
        materialized = await driver.materialize_outputs(({
            "content_path": cleaned_path, "file_path": f"{file_path}.deobfuscated", "producer": self.unit_id,
            "source_file_path": file_path, "source_task_id": source_task_id, "edge_kind": EDGE_KIND_ADVANCE,
            "edge_attributes": {"restart_route": True, "tool": _DE4DOT_TOOL, "obfuscator": detected[0],
                                "description": f"Assembly cleaned by de4dotEx for detected obfuscator {detected[0]}"},
            "identification": {"kind": IDENTIFICATION_KIND_CONTENT}},))
        stage_result = materialized["stage_results"][0]
        if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
            driver.record_problem(source_task_id, file_path, "Publish path conflict for the deobfuscated output; object not advanced", stage_result["detail"])


class DotnetDecompileUnit(DeterministicUnit):
    unit_id = "dotnet.decompile"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        file_path = stage["relative_path"]
        content_path = state.g_content_dir / file_path
        workspace_dir = ensure_preparation_workspace_dir(
            state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
        output_dir = Path(tempfile.mkdtemp(prefix="decompiled-", dir=workspace_dir))
        observations = []
        result = await state.g_process_pool.run_function(
            _DECOMPILE_FUNCTION, [str(content_path), str(output_dir), str(workspace_dir)], _DECOMPILE_FUNCTION_WALL_S)
        diagnostics = result["diagnostics"]
        if result["status"]:
            decompilation = result["value"]
            diagnostics = [*diagnostics, *decompilation["diagnostics"]]
        state.add_diagnostic_lines(source_task_id, diagnostics, file_path)
        if not result["status"] or not decompilation["status"]:
            driver.record_problem(source_task_id, file_path, "ilspycmd decompilation not confirmed complete; only the source already written is published",
                                  decompilation["detail"] if result["status"] else "Decompile function call returned no result")
            observations.append("Decompilation did not fully complete; C# source is partial")
        original_paths = sorted(path.relative_to(output_dir).as_posix() for path in output_dir.rglob("*")
                                if path.is_file() and not path.is_symlink())
        materialized = await driver.materialize_outputs(tuple({
            "content_path": output_dir / original_path, "file_path": f"{file_path}.decompiled/{original_path}",
            "producer": self.unit_id, "source_file_path": file_path, "source_task_id": source_task_id,
            "edge_kind": EDGE_KIND_BRANCH, "edge_attributes": {
                "request_analysis": False,
                "description": ("C# source file decompiled by ilspycmd" if original_path.endswith(_SOURCE_FILE_SUFFIX)
                                else "project file written by ilspycmd decompilation"),
                "original_output_path": original_path},
            "identification": {"kind": IDENTIFICATION_KIND_CONTENT}} for original_path in original_paths))
        stage_results = materialized["stage_results"]
        source_paths = {}
        conflicts = []
        for original_path, stage_result in zip(original_paths, stage_results, strict=True):
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE:
                target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
                source_paths[original_path] = state.g_file_graph.get_stage(target_stage_id)["relative_path"]
            else:
                conflicts.append(stage_result["detail"])
        if conflicts:
            driver.record_problem(source_task_id, file_path, f"{len(conflicts)} decompiled output files had publish conflicts and were not added to the graph",
                                  "\n".join(conflicts))
            observations.append(f"{len(conflicts)} decompiled output files were not registered due to path conflicts")
        if not any(original_path.endswith(_SOURCE_FILE_SUFFIX) for original_path in source_paths):
            observations.append("No C# source obtained")
        if not await self._build_index(source_task_id, stage, content_path, source_paths):
            observations.append("Managed index not obtained; method, string, metadata, resource and reference queries are unavailable")
        await state.g_file_graph.save_stage_file_view(stage_id, {"decompile_observations": observations})

    async def _build_index(self, source_task_id: TaskId | None, stage: dict, content_path: Path,
                           source_paths: dict[str, str]) -> bool:
        index_path = index.build_dotnet_index_path(state.g_work_dir, stage["md5"])
        staging_path = index_path.with_name(f"{index_path.name}.partial")
        staging_path.unlink(missing_ok=True)
        result = await state.g_process_pool.run_function(
            _BUILD_INDEX_FUNCTION, [str(content_path), str(staging_path), source_paths], _INDEX_FUNCTION_WALL_S)
        state.add_diagnostic_lines(source_task_id, result["diagnostics"], stage["relative_path"])
        if result["status"]:
            accepted = result["value"]["status"]
            if not accepted:
                driver.record_problem(source_task_id, stage["relative_path"], "Managed index not built", result["value"]["detail"])
        else:
            # 回执丢失不否定写者停止前已写完的文件：本次候选完整解析即已写完。
            accepted = (staging_path.is_file() and not staging_path.is_symlink() and staging_path.stat().st_size > 0
                        and await asyncio.to_thread(index.check_dotnet_index_file, staging_path))
            driver.record_problem(source_task_id, stage["relative_path"], "Managed index build call returned no result",
                                  "The candidate index from this run " + ("parsed as complete JSON and was registered" if accepted else "is incomplete and was not registered"))
        if accepted:
            os.replace(staging_path, index_path)
            return True
        staging_path.unlink(missing_ok=True)
        return False


async def _run_managed_tool(source_task_id: TaskId | None, file_path: str, argv: list[str], limits: dict,
                            workspace_dir: Path) -> dict[str, object]:  # Result
    # cwd 与 HOME 给对象准备工作区：托管运行时落下的缓存随准备收场清掉。
    result = await state.g_process_pool.run_child({
        "argv": argv, "limits": limits, "cwd": str(workspace_dir), "env": {"HOME": str(workspace_dir)}})
    state.add_diagnostic_lines(source_task_id, result["diagnostics"], file_path)
    return result


async def _run_format_parse(source_task_id: TaskId | None, stage: dict, function_reference: str,
                            content_path: Path) -> dict | None:  # 格式解析 Result；调用未交回时 None
    result = await state.g_process_pool.run_function(
        function_reference, [str(content_path)], state.g_settings["format_parse_wall_s"])
    state.add_diagnostic_lines(source_task_id, result["diagnostics"], stage["relative_path"])
    return result["value"] if result["status"] else None


def _describe_execution(result: dict) -> str:
    # 捕获流与 argv 已由进程池写入诊断与系统日志，这里只给可读结局。
    return f"Process exited with code {result['exit_code']}" if result["status"] else "Process did not finish within the time limit and was killed"
