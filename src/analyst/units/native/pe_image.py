"""有界 PE 头解析与按范围写出：头部检查、内嵌 PE 候选校验、载荷与去填充主体写出共用。
有界解析由本包自己拥有，不改用 pefile：后者不能在文件中段的偏移上解析候选 PE 而不先复制剩余字节，也会自行修补畸形头。"""
import mmap
import struct
from pathlib import Path

_DOS_HEADER_BYTES = 0x40
_MAX_HEADER_BYTES = 1 << 20           # far above a 96-section header; stops pathological e_lfanew / SizeOfOptionalHeader
_MAX_SECTIONS = 96
_SECTION_ENTRY_BYTES = 40
_DATA_DIRECTORY_ENTRY_BYTES = 8
_DATA_DIRECTORY_LIMIT = 16
_PE32_MAGIC = 0x10B
_PE32PLUS_MAGIC = 0x20B
_SECURITY_DIRECTORY_INDEX = 4         # the only standard directory addressed by file offset rather than RVA
_CHARACTERISTICS_DLL = 0x2000


def parse_pe_headers(data: mmap.mmap, offset: int, limit: int) -> dict[str, object]:  # Result
    """Parses from absolute offset up to the section table; limit is the absolute end of the bytes.
    entry_offset, header_end and security_field_offset are absolute; raw_offset / virtual_address / structural_end are
    coordinates of this PE. False carries the first broken invariant, after which later fields cannot be located."""
    if offset + _DOS_HEADER_BYTES > limit or data[offset:offset + 2] != b"MZ":
        return {"status": False, "defect": "pe_signature_unreachable: these bytes do not start with a complete MZ header"}
    pe_header_offset, = struct.unpack_from("<I", data, offset + 0x3C)
    coff_offset = offset + pe_header_offset + 4
    if (not _DOS_HEADER_BYTES <= pe_header_offset <= _MAX_HEADER_BYTES or coff_offset > limit
            or data[coff_offset - 4:coff_offset] != b"PE\x00\x00"):
        return {"status": False, "defect": f"pe_signature_unreachable: no PE\\0\\0 signature at e_lfanew=0x{pe_header_offset:x}"}
    if coff_offset + 20 > limit:
        return {"status": False, "defect": "coff_header_truncated: COFF file header lies outside the file"}
    section_count, = struct.unpack_from("<H", data, coff_offset + 2)
    size_of_optional_header, characteristics = struct.unpack_from("<HH", data, coff_offset + 16)
    if not 0 < section_count <= _MAX_SECTIONS:
        return {"status": False,
                "defect": f"section_count_out_of_range: NumberOfSections={section_count} outside (0, {_MAX_SECTIONS}]"}
    optional_offset = coff_offset + 20
    if optional_offset + 2 > limit:
        return {"status": False, "defect": "optional_header_truncated: optional header magic lies outside the file"}
    optional_magic, = struct.unpack_from("<H", data, optional_offset)
    if optional_magic not in (_PE32_MAGIC, _PE32PLUS_MAGIC):
        return {"status": False, "defect": "optional_header_magic_invalid: optional header magic is not PE32 / PE32+"}
    directory_base = optional_offset + (96 if optional_magic == _PE32_MAGIC else 112)
    if directory_base > limit:
        return {"status": False, "defect": "optional_header_truncated: fixed part of the optional header lies outside the file"}
    entrypoint_rva, = struct.unpack_from("<I", data, optional_offset + 16)
    file_alignment, = struct.unpack_from("<I", data, optional_offset + 36)
    size_of_headers, = struct.unpack_from("<I", data, optional_offset + 60)
    directory_count, = struct.unpack_from("<I", data, directory_base - 4)
    if directory_count > _DATA_DIRECTORY_LIMIT:
        return {"status": False, "defect": f"data_directory_count_out_of_range: NumberOfRvaAndSizes={directory_count} "
                                           f"exceeds the specification limit {_DATA_DIRECTORY_LIMIT}"}
    if size_of_optional_header < directory_base - optional_offset + directory_count * _DATA_DIRECTORY_ENTRY_BYTES:
        return {"status": False, "defect": f"optional_header_size_inconsistent: SizeOfOptionalHeader={size_of_optional_header} "
                                           f"cannot hold {directory_count} data directories"}
    table_offset = optional_offset + size_of_optional_header
    header_end = table_offset + section_count * _SECTION_ENTRY_BYTES
    if header_end > limit or header_end - offset > _MAX_HEADER_BYTES:
        return {"status": False, "defect": f"section_table_truncated: section table ({section_count} entries, starting at 0x{table_offset - offset:x})"
                                           " lies outside the file"}
    sections = []
    for index in range(section_count):
        entry_offset = table_offset + index * _SECTION_ENTRY_BYTES
        name = data[entry_offset:entry_offset + 8].split(b"\x00", 1)[0].decode("utf-8", "replace")
        virtual_address, raw_size, raw_offset = struct.unpack_from("<III", data, entry_offset + 12)
        if raw_size > 0 and offset + raw_offset + raw_size > limit:
            return {"status": False, "defect": f"section_raw_past_end: raw range [0x{raw_offset:x}, "
                                               f"0x{raw_offset + raw_size:x}) of section {name!r} extends past end of file"}
        sections.append({"name": name, "virtual_address": virtual_address, "raw_offset": raw_offset,
                         "raw_size": raw_size, "entry_offset": entry_offset})
    parsed = {"status": True, "sections": sections, "header_end": header_end, "size_of_headers": size_of_headers,
              "file_alignment": file_alignment, "entrypoint_rva": entrypoint_rva,
              "is_dll": bool(characteristics & _CHARACTERISTICS_DLL),
              "structural_end": max([header_end - offset, size_of_headers]
                                    + [section["raw_offset"] + section["raw_size"] for section in sections])}
    if directory_count > _SECURITY_DIRECTORY_INDEX:
        # SizeOfOptionalHeader consistency plus an in-bounds section table keep this entry inside the bytes.
        parsed["security_field_offset"] = directory_base + _SECURITY_DIRECTORY_INDEX * _DATA_DIRECTORY_ENTRY_BYTES
        certificate_offset, certificate_size = struct.unpack_from("<II", data, parsed["security_field_offset"])
        if certificate_offset > 0 and certificate_size > 0:
            # The certificate table sits outside every section by file offset, so it belongs to this PE's extent.
            parsed["certificate_end"] = certificate_offset + certificate_size
            parsed["structural_end"] = max(parsed["structural_end"], parsed["certificate_end"])
    return parsed


def write_regions(data: mmap.mmap, head: bytes, regions: list[tuple[int, int]], target_path: Path) -> None:
    with target_path.open("wb") as target_file, memoryview(data) as view:
        target_file.write(head)
        for region_offset, region_size in regions:
            target_file.write(view[region_offset:region_offset + region_size])
