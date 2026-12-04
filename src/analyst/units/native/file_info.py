# 原生格式与通用二进制的基础解析静态方法（docs/modules/L4-units/native/formats/parse.md「基础信息解析静态方法」）。
import analyst.core.runtime.state as state
from analyst.core.classify.contract import PE_PACKAGE_FAMILIES
from analyst.core.classify.identification import DIEC_PACKER_VALUE_TYPES, list_subject_detects
from analyst.core.contract import Diagnostic, StageId
from analyst.units.file_info import parse_file_info

_FORMATS = "analyst.units.native.formats"
_PE_KEYS = frozenset({"base_address", "sections", "entry_points", "imports", "exports", "resources", "overlay",
                      "language"})
_ELF_KEYS = frozenset({"file_type", "sections", "segments", "entry_points", "dependencies", "imports", "exports",
                       "language"})
_MACH_O_KEYS = frozenset({"slices"})
_BINARY_KEYS = frozenset({"strings"})


def is_packed(stage: dict) -> bool:
    """DIEC 主体识别出壳或保护器：正文是打包载荷，字符串留给脱壳后的形态采集。"""
    return "diec_report" in stage and any(value["type"] in DIEC_PACKER_VALUE_TYPES
                                          for detect in list_subject_detects(stage["diec_report"])
                                          for value in detect["values"])


async def parse_pe_file_info(stage_id: StageId) -> list[Diagnostic]:
    stage = state.g_file_graph.get_stage(stage_id)
    # 安装器、SFX 与加壳对象的正文是打包载荷，不扫描字符串。
    collect_text = stage["family"] not in PE_PACKAGE_FAMILIES and not is_packed(stage)
    function = "parse_pe_infos_with_strings" if collect_text else "parse_pe_infos"
    return await parse_file_info(stage_id, f"{_FORMATS}.pe:{function}", _PE_KEYS)


async def parse_elf_file_info(stage_id: StageId) -> list[Diagnostic]:
    stage = state.g_file_graph.get_stage(stage_id)
    function = "parse_elf_infos" if is_packed(stage) else "parse_elf_infos_with_strings"
    return await parse_file_info(stage_id, f"{_FORMATS}.elf:{function}", _ELF_KEYS)


async def parse_mach_o_file_info(stage_id: StageId) -> list[Diagnostic]:
    stage = state.g_file_graph.get_stage(stage_id)
    function = "parse_mach_o_infos" if is_packed(stage) else "parse_mach_o_infos_with_strings"
    return await parse_file_info(stage_id, f"{_FORMATS}.mach_o:{function}", _MACH_O_KEYS)


async def parse_binary_file_info(stage_id: StageId) -> list[Diagnostic]:
    return await parse_file_info(stage_id, f"{_FORMATS}.raw_strings:scan_strings", _BINARY_KEYS)

