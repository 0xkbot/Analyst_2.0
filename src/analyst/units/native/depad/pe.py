import math
import mmap
import struct

import analyst.core.runtime.state as state
from analyst.core.contract import StageId, TaskId
from analyst.core.graph.contract import EDGE_KIND_ADVANCE
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_EDGE
from analyst.units.native.advance import build_preparation_workspace_path, publish_advance, read_target_path
from analyst.units.native.pe_image import parse_pe_headers, write_regions

_DEPAD_SECTION_MIN_BYTES = 8 * 1024 * 1024
_DEPAD_MIN_REMOVED_BYTES = 8 * 1024 * 1024
_ZERO_ENTROPY_MAX = 1.0               # bit/byte
_ZERO_SCAN_CHUNK_BYTES = 1 << 20


def _is_low_entropy(data: mmap.mmap, offset: int, size: int) -> bool:
    """Upper-bounds Shannon entropy from the zero-byte share (non-zero bytes counted as uniform over 255 values).
    Sampling would let the real code at a section head fill a fixed window; counting zeros per chunk runs at C speed."""
    end = offset + size
    zero_count = sum(data[start:min(start + _ZERO_SCAN_CHUNK_BYTES, end)].count(0)
                     for start in range(offset, end, _ZERO_SCAN_CHUNK_BYTES))
    shares = (zero_count / size, 1 - zero_count / size)
    entropy_bound = -sum(share * math.log2(share) for share in shares if share > 0) + shares[1] * math.log2(255)
    return entropy_bound <= _ZERO_ENTROPY_MAX


def _measure_without_trailing_zeros(data: mmap.mmap, offset: int, size: int) -> int:
    end = offset + size
    while end > offset:
        start = max(offset, end - _ZERO_SCAN_CHUNK_BYTES)
        kept = len(data[start:end].rstrip(b"\x00"))
        if kept:
            return start + kept - offset
        end = start
    return 0


async def depad_pe_body(producer: str, source_task_id: TaskId | None, stage_id: StageId) -> None:
    """截近零熵大节 raw 的尾零、顺移其后各节、重写节表、清空安全数据目录并丢弃尾部纯零 overlay；
    头部解析不闭合、节区不能唯一平移或未达阈值时不重写、不写字段。"""
    stage = state.g_file_graph.get_stage(stage_id)
    stage_size = stage["size"]
    depadded_path = build_preparation_workspace_path(stage_id, "depadded.bin")
    plan = {"status": False}
    with (state.g_content_dir / stage["relative_path"]).open("rb") as content_file, \
            mmap.mmap(content_file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        parsed = parse_pe_headers(data, 0, stage_size)
        if not parsed["status"]:
            return
        raw_sections = sorted((section for section in parsed["sections"] if section["raw_size"] > 0),
                              key=lambda section: section["raw_offset"])
        # Depad: VirtualSize / SizeOfImage stay untouched: the loader still zero-fills the trimmed tail, so the mapping is identical.
        previous_end = parsed["header_end"]
        for section in raw_sections:
            if section["raw_offset"] < previous_end:
                break
            previous_end = section["raw_offset"] + section["raw_size"]
        else:
            alignment = max(parsed["file_alignment"], 1)
            cursor = raw_sections[0]["raw_offset"] if raw_sections else previous_end
            layout = []
            is_trimmed = False
            for section in raw_sections:
                section_size = section["raw_size"]
                if section_size >= _DEPAD_SECTION_MIN_BYTES and _is_low_entropy(data, section["raw_offset"], section_size):
                    content_size = _measure_without_trailing_zeros(data, section["raw_offset"], section_size)
                    section_size = min(section_size, -(-content_size // alignment) * alignment)
                    is_trimmed = True
                layout.append({"entry_offset": section["entry_offset"], "source_offset": section["raw_offset"],
                               "new_size": section_size, "target_offset": cursor})
                cursor += section_size
            overlay_size = _measure_without_trailing_zeros(data, previous_end, stage_size - previous_end)
            new_size = cursor + overlay_size
            if is_trimmed and stage_size - new_size >= _DEPAD_MIN_REMOVED_BYTES:
                plan = {"status": True, "new_size": new_size}
                header = bytearray(data[:layout[0]["source_offset"]])
                for entry in layout:
                    # IMAGE_SECTION_HEADER: SizeOfRawData at +16, PointerToRawData at +20.
                    struct.pack_into("<II", header, entry["entry_offset"] + 16, entry["new_size"], entry["target_offset"])
                if "security_field_offset" in parsed:
                    # Moved sections invalidate the certificate offset; the stale signature bytes become an inert tail.
                    struct.pack_into("<II", header, parsed["security_field_offset"], 0, 0)
                write_regions(data, bytes(header), [*((entry["source_offset"], entry["new_size"]) for entry in layout),
                                                     (previous_end, overlay_size)], depadded_path)
    if not plan["status"]:
        return
    fields: dict[str, object] = {"removed_bytes": stage_size - plan["new_size"]}
    stage_result = await publish_advance(source_task_id, stage, depadded_path, "depadded", "file_pumping_removal",
                                         "Body with padding removed", producer)
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE and stage_result["edge"]["kind"] == EDGE_KIND_ADVANCE:
        fields["normalized_file_path"] = read_target_path(stage_result)
    else:
        fields["normalization_detail"] = "Depadded body not registered as a new file"
    await state.g_file_graph.save_stage_file_view(stage_id, fields)
