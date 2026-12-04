import json
import math
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

import analyst.core.runtime.state as state
from analyst.core.contract import StageId, read_id_number
from analyst.core.runtime.react_unit import ReactAnalysisUnit
from analyst.core.runtime.sessions import WorkerDefinition
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import SOURCE_ROOT_PATH
from analyst.units.native.file_info import (
    parse_binary_file_info,
    parse_elf_file_info,
    parse_mach_o_file_info,
    parse_pe_file_info,
)
from analyst.units.native.ida.contract import IDA_INSTALL_DIR, IDA_REACT_TYPE
from analyst.units.native.ida.first_turn import build_investigate_first_turn, build_raw_code_first_turn
from analyst.units.native.ida.preview_member import preview_native_member, preview_raw_code_member
from analyst.units.native.ida.tools import IDA_INVESTIGATE_TOOLS, IDA_RAW_CODE_TOOLS

_IDA_HOME_DIR_NAME = "ida-home"
# The service account's ~/.idapro holds the EULA-accepted registry and the license; IDA never falls back to the
# license in IDADIR once ida.reg records another path, so IDA_LICENSE names it explicitly.
_HOST_IDA_CONFIG_DIR = Path.home() / ".idapro"
_IDA_REGISTRY_NAME = "ida.reg"
_IDA_LICENSE_PATH = _HOST_IDA_CONFIG_DIR / "idapro.hexlic"


@dataclass(frozen=True)
class _IdaWorkerDefinition(WorkerDefinition):
    async def build_process_launch(self, stage_id: StageId) -> dict:  # ProcessLaunch
        # One private HOME per analysis, shared by all its IDA sessions; it isolates the real HOME, not IDBs.
        ida_home = state.g_work_dir / _IDA_HOME_DIR_NAME
        ida_home.mkdir(exist_ok=True)
        # A running session may be rewriting ida.reg, so an existing projection is never overwritten.
        if not (ida_home / _IDA_REGISTRY_NAME).exists():
            shutil.copyfile(_HOST_IDA_CONFIG_DIR / _IDA_REGISTRY_NAME, ida_home / _IDA_REGISTRY_NAME)
        stage = state.g_file_graph.get_stage(stage_id)
        # The Stage carries strings and language symbols: far beyond ARG_MAX, so it travels by file, not argv.
        stage_path = state.g_work_dir / "ida" / f"stage_{read_id_number(stage_id):x}.stage.json"
        stage_path.parent.mkdir(exist_ok=True)
        stage_path.write_text(json.dumps(stage, ensure_ascii=False), encoding="utf-8")
        return {
            "argv": [sys.executable, "-m", self.worker_module,
                     "--stage-path", str(stage_path),
                     "--content-path", str(state.g_content_dir / stage["relative_path"]),
                     "--work-dir", str(state.g_work_dir),
                     "--content-dir", str(state.g_content_dir),
                     "--script-wall-s", str(state.g_settings["script_wall_s"])],
            "limits": self.process_limits,
            "cwd": str(state.g_work_dir),
            "env": {"PYTHONPATH": SOURCE_ROOT_PATH, "IDADIR": str(IDA_INSTALL_DIR), "IDA_LICENSE": str(_IDA_LICENSE_PATH),
                    "HOME": str(ida_home), "IDAUSR": str(ida_home)},
        }

    def discard_save_points(self, stage_id: StageId) -> None:
        # Matches the .i64, its loose files, the rebuild side database and the Stage JSON; stage_1.* never hits stage_1a.*.
        for path in (state.g_work_dir / "ida").glob(f"stage_{read_id_number(stage_id):x}.*"):
            path.unlink()


# PE_LOAD_RESOURCES = NO is the deployed runtime-deps/tools/ida/cfg value, so no per-process loader override.
_IDA_WORKER_DEFINITION = _IdaWorkerDefinition("analyst.units.native.ida.worker", {
    "wall_s": math.inf, "cpu_s": 86_400.0, "memory_bytes": 8 * 1024 ** 3, "file_size_bytes": 4 * 1024 ** 3,
    "fence": FENCE_DENY_NETWORK})

class IdaInvestigateUnit(ReactAnalysisUnit):
    unit_id = "ida.investigate"
    worker_definition = _IDA_WORKER_DEFINITION
    react_type = IDA_REACT_TYPE
    # 中文译文：你分析原生可执行文件（PE、ELF 或 Mach-O）。
    domain_role = "You analyze a native executable (PE, ELF or Mach-O)."
    tools = IDA_INVESTIGATE_TOOLS

    parse_pe_file_info = staticmethod(parse_pe_file_info)
    parse_elf_file_info = staticmethod(parse_elf_file_info)
    parse_mach_o_file_info = staticmethod(parse_mach_o_file_info)
    preview_member = staticmethod(preview_native_member)

    async def build_first_turn(self) -> dict[str, object]:
        return await build_investigate_first_turn(self.task_id)


class IdaNativeAotUnit(IdaInvestigateUnit):
    unit_id = "ida.nativeaot"
    # 中文译文：你分析由 .NET 提前编译为原生代码的程序。
    domain_role = "You analyze a program compiled ahead of time from .NET into native code."


class IdaRawCodeUnit(ReactAnalysisUnit):
    unit_id = "ida.raw_code"
    worker_definition = _IDA_WORKER_DEFINITION
    react_type = IDA_REACT_TYPE
    # 中文译文：你分析没有文件格式的机器码（shellcode），其它代码将它放入内存并跳转到其中执行。
    domain_role = "You analyze a piece of machine code without a file format (shellcode), which other code places in memory and jumps into."
    tools = IDA_RAW_CODE_TOOLS

    parse_binary_file_info = staticmethod(parse_binary_file_info)
    preview_member = staticmethod(preview_raw_code_member)

    async def build_first_turn(self) -> dict[str, object]:
        return await build_raw_code_first_turn(self.task_id)

