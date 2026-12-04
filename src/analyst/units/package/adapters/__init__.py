import asyncio
import os
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import PurePosixPath

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
import analyst.units.package.extract as extract
from analyst.core.contract import StageId, TaskId
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import ensure_preparation_workspace_dir
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_FILE
from analyst.units.members import ExtractedPaths
from analyst.units.package.extract import EXTRACTION_LIMITS

_TOOL_PROCESS_LIMITS = {"wall_s": 600.0, "cpu_s": 600.0, "memory_bytes": 4 * 1024 ** 3,
                        "file_size_bytes": 512 * 1024 ** 2, "fence": FENCE_DENY_NETWORK}
# 纯 Python 解包挪进函数 worker：样本声明可放大内存、解密占满 CPU，失控只收掉 worker。
_EXTRACT_FUNCTION_WALL_S = 600.0


class MemberWorkspace:
    """一次安装器展开的接线：源字节位置、vendor 临时目录、7zz 回调，以及成员写入。

    成员落在 <对象准备工作区>/<源 relative_path>.extracted/<relative_path>；relative_path 由 ExtractedPaths 分配。
    """

    def __init__(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        self._source_task_id = source_task_id
        self._source_file_path = stage["relative_path"]
        self.content_path = state.g_content_dir / stage["relative_path"]
        self.workspace_dir = ensure_preparation_workspace_dir(
            state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
        self._extraction_dir = self.workspace_dir / f"{stage['relative_path']}.extracted"
        self.members: list[dict] = []
        self._paths = ExtractedPaths()

    def _write_member(self, name: str, data: bytes, kind: str) -> dict:
        placed = self._place_member(name)
        placed["member_path"].write_bytes(data)
        return self._record_member(name, placed["relative_path"], kind)

    def move_member(self, name: str, data_path: str, kind: str) -> dict:
        """函数 worker 已写在本工作区内的成员文件直接移到占好的成员路径。"""
        placed = self._place_member(name)
        os.replace(data_path, placed["member_path"])
        return self._record_member(name, placed["relative_path"], kind)

    def _place_member(self, name: str) -> dict:  # {relative_path, member_path}
        relative_path = self._paths.allocate(name)
        member_path = self._extraction_dir / relative_path
        member_path.parent.mkdir(parents=True, exist_ok=True)
        return {"relative_path": relative_path, "member_path": member_path}

    def _record_member(self, name: str, relative_path: str, kind: str) -> dict:
        member = {"relative_path": relative_path, "kind": kind}
        if relative_path != name:
            member["name"] = name
        self.members.append(member)
        return member

    def _write_extraction(self, extraction: dict) -> dict:  # {members, observations}
        """格式库交出的文本控制成员已是 UTF-8；角色由格式结构决定。"""
        for member in extraction["members"]:
            self._write_member(member["name"], member["data"],
                              MEMBER_KIND_CONTROL_SCRIPT if member.get("is_control") else MEMBER_KIND_FILE)
        if "control_script" in extraction:
            control_script = extraction["control_script"]
            self._write_member(control_script["name"], control_script["text"].encode("utf-8"), MEMBER_KIND_CONTROL_SCRIPT)
        return {"members": self.members, "observations": extraction["observations"]}

    async def run_process(self, argv: list[str], working_directory: str) -> dict[str, object]:  # L1 run_child Result
        result = await state.g_process_pool.run_child(
            {"argv": argv, "limits": _TOOL_PROCESS_LIMITS, "cwd": working_directory, "env": {}})
        state.add_diagnostic_lines(self._source_task_id, result["diagnostics"], self._source_file_path)
        if not result["status"]:
            driver.record_problem(self._source_task_id, self._source_file_path,
                                  f"{PurePosixPath(argv[0]).name} did not fully return from restricted execution; installer members may not be fully obtained",
                                  "see the diagnostic log for the full context")
        return result

    async def run_extract_function(self, function_reference: str) -> dict[str, object]:  # run_function Result
        """value 是 vendor 结果，成员 data 换成工作区内的 data_path；未交回时 worker 已写的半成品不交付。"""
        output_dir = tempfile.mkdtemp(prefix="extract-", dir=self.workspace_dir)
        result = await state.g_process_pool.run_function(
            function_reference, [str(self.content_path), output_dir], _EXTRACT_FUNCTION_WALL_S)
        state.add_diagnostic_lines(self._source_task_id, result["diagnostics"], self._source_file_path)
        if not result["status"]:
            driver.record_problem(self._source_task_id, self._source_file_path,
                                  "the unpacking function did not return from restricted execution; installer members not obtained", "see the diagnostic log for the full context")
        return result


async def adapt_tool_unpacker(source_task_id: TaskId | None, stage_id: StageId,
                              unpack_function: Callable[..., Awaitable[dict]], tool_path: str) -> dict:
    """调用 vendor 的 (path, work_dir, tool_binary, process_runner, limits) 入口（MSI）。
    内联 JS / VBS 等带来源编码的 is_control 成员与表文本 control_script 一样声明为 installer_script。"""
    workspace = MemberWorkspace(source_task_id, stage_id)
    extraction = await unpack_function(str(workspace.content_path), str(workspace.workspace_dir), tool_path,
                                       workspace.run_process, EXTRACTION_LIMITS)
    return workspace._write_extraction(extraction)


async def adapt_thread_extractor(source_task_id: TaskId | None, stage_id: StageId,
                                 extract_function: Callable[[bytes, dict], dict], limits: dict) -> dict:
    """Inno 与 Setup Factory 共用：vendor 入口同为 (data, limits)，在本进程线程中执行。"""
    workspace = MemberWorkspace(source_task_id, stage_id)
    extraction = await asyncio.to_thread(extract_function, workspace.content_path.read_bytes(), limits)
    return workspace._write_extraction(extraction)


async def adapt_function_unpacker(source_task_id: TaskId | None, stage_id: StageId, function_name: str, format_name: str) -> dict:
    """Wise、BitRock、Qt Installer Framework、Advanced Installer 与 InstallShield 共用：函数 worker 交回成员
    （只有 IFW、Advanced Installer 与 InstallShield 带 is_control）与可选 control_script 的 vendor 结果。"""
    workspace = MemberWorkspace(source_task_id, stage_id)
    result = await workspace.run_extract_function(f"{extract.__name__}:{function_name}")
    if not result["status"]:
        return {"members": [], "observations": [f"{format_name} unpacking did not return from restricted execution; neither members nor control script obtained"]}
    extraction = result["value"]
    for member in extraction["members"]:
        workspace.move_member(member["name"], member["data_path"],
                              MEMBER_KIND_CONTROL_SCRIPT if member.get("is_control") else MEMBER_KIND_FILE)
    if "control_script" in extraction:
        control_script = extraction["control_script"]
        workspace._write_member(control_script["name"], control_script["text"].encode("utf-8"), MEMBER_KIND_CONTROL_SCRIPT)
    return {"members": workspace.members, "observations": extraction["observations"]}

