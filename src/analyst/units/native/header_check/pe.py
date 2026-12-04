import itertools
import mmap

import analyst.core.runtime.state as state
from analyst.core.contract import StageId
from analyst.units.native.pe_image import parse_pe_headers


async def check_pe_header(stage_id: StageId) -> None:
    """按规范有界解析当前字节的 PE 头：撞上第一条阻断不变量即单独成表，闭合时逐条查互不阻断的几项。"""
    stage = state.g_file_graph.get_stage(stage_id)
    stage_size = stage["size"]
    with (state.g_content_dir / stage["relative_path"]).open("rb") as content_file, \
            mmap.mmap(content_file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        parsed = parse_pe_headers(data, 0, stage_size)
    if not parsed["status"]:
        await state.g_file_graph.save_stage_file_view(stage_id, {"header_defects": [parsed["defect"]]})
        return
    header_defects = []
    entrypoint_rva = parsed["entrypoint_rva"]
    if entrypoint_rva > 0 and not any(
            section["virtual_address"] <= entrypoint_rva < section["virtual_address"] + section["raw_size"]
            for section in parsed["sections"]):
        header_defects.append(f"entrypoint_unmapped: AddressOfEntryPoint=0x{entrypoint_rva:x} does not map into any section's raw data")
    raw_sections = sorted((section for section in parsed["sections"] if section["raw_size"] > 0),
                          key=lambda section: section["raw_offset"])
    for previous, section in itertools.pairwise(raw_sections):
        if section["raw_offset"] < previous["raw_offset"] + previous["raw_size"]:
            header_defects.append(f"section_raw_overlap: raw range of section {section['name']!r} starts at 0x{section['raw_offset']:x}, "
                                  f"inside the raw range of previous section {previous['name']!r}")
    if raw_sections and raw_sections[0]["raw_offset"] < parsed["size_of_headers"]:
        header_defects.append(f"section_raw_covers_headers: first section with non-empty raw data {raw_sections[0]['name']!r} starts at "
                              f"0x{raw_sections[0]['raw_offset']:x}, inside SizeOfHeaders=0x{parsed['size_of_headers']:x}")
    if parsed.get("certificate_end", 0) > stage_size:
        header_defects.append(f"certificate_table_past_end: range declared by the security directory ends at 0x{parsed['certificate_end']:x}, "
                              f"past end of file ({stage_size} bytes)")
    await state.g_file_graph.save_stage_file_view(stage_id, {"header_defects": header_defects})
