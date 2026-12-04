import uuid
import zlib
from pathlib import Path

from analyst.core.classify.identification import FAMILY_GPT
from analyst.core.llm.prompt import render_tsv_rows
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_FILE

_SECTOR_BYTES = 512
# 分区与空隙按字节范围复制；与磁盘镜像的单文件物理线一致。
_MAX_REGION_BYTES = 1 << 30
_MAX_LOGICAL_PARTITIONS = 128
_MAX_GPT_ENTRIES = 1024
_MAX_GPT_ENTRY_BYTES = 4096
_BOOT_CODE_BYTES = 440
_COPY_CHUNK_BYTES = 1 << 20
_EXTENDED_TYPES = frozenset({0x05, 0x0F, 0x85})
_MBR_TYPE_NAMES = {
    0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Extended", 0x06: "FAT16", 0x07: "NTFS / exFAT / HPFS", 0x0B: "FAT32 CHS",
    0x0C: "FAT32 LBA", 0x0E: "FAT16 LBA", 0x0F: "Extended LBA", 0x27: "Windows recovery", 0x82: "Linux swap",
    0x83: "Linux", 0x85: "Linux extended", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xA6: "OpenBSD", 0xAF: "Apple HFS / HFS+",
    0xEE: "GPT protective", 0xEF: "EFI system", 0xFD: "Linux RAID",
}
_GPT_TYPE_NAMES = {uuid.UUID(text): name for text, name in (
    ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "EFI system"),
    ("21686148-6449-6e6f-744e-656564454649", "BIOS boot"),
    ("e3c9e316-0b5c-4db8-817d-f92df00215ae", "Microsoft reserved"),
    ("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "Microsoft basic data"),
    ("de94bba4-06d1-4d40-a16a-bfd50179d6ac", "Windows recovery"),
    ("0fc63daf-8483-4772-8e79-3d69d8477de4", "Linux filesystem"),
    ("0657fd6d-a4ab-43c4-84e5-0933c84b4f4f", "Linux swap"),
    ("e6d6d379-f507-44c2-a23c-238f2a3df928", "Linux LVM"),
    ("a19d880f-05fc-4d3b-a006-743f0f84911e", "Linux RAID"),
    ("48465300-0000-11aa-aa11-00306543ecac", "Apple HFS+"),
    ("7c3457ef-0000-11aa-aa11-00306543ecac", "Apple APFS"),
)}


def read_partition_table(content_path: str, family: str, member_root: str, output_dir: str) -> dict:
    """函数 worker 入口：解析 MBR / GPT 分区表，把分区、引导代码与首个分区前的空隙按字节范围写到 output_dir，并渲染分区表文本。

    返回 {regions, observations}；region 为 {member_path, kind, description, file_offset?, size?, data_path?, detail?}，
    分区表文本是 kind=control_script 的最后一项。
    """
    output = Path(output_dir)
    with open(content_path, "rb") as content:
        file_size = content.seek(0, 2)
        content.seek(0)
        boot_sector = content.read(_SECTOR_BYTES)
        layout = _read_gpt(content, boot_sector, file_size) if family == FAMILY_GPT else _read_mbr(content, boot_sector, file_size)
        regions, observations = [], layout["observations"]
        lines = [f"Partition scheme: {layout['scheme']}", f"Sector size (bytes): {_SECTOR_BYTES}", *layout["header_lines"],
                 f"Members are relative to {member_root}/"]

        if any(boot_sector[:_BOOT_CODE_BYTES]):
            (output / "boot_code.bin").write_bytes(boot_sector[:_BOOT_CODE_BYTES])
            regions.append({"member_path": "boot_code.bin", "kind": MEMBER_KIND_FILE, "file_offset": 0, "size": _BOOT_CODE_BYTES,
                            "description": "boot code area of the MBR sector", "data_path": str(output / "boot_code.bin")})
            lines.append(f"Boot code: file offset 0x0, {_BOOT_CODE_BYTES} bytes; member boot_code.bin")
        else:
            lines.append("Boot code: all zero; not extracted")

        in_file_starts = [partition["file_offset"] for partition in layout["partitions"] if partition["file_offset"] < file_size]
        gap_start = layout["table_end"]
        gap_end = min([*in_file_starts, file_size])
        if gap_end > gap_start:
            gap_name = f"gap_0x{gap_start:x}.bin"
            gap_size = gap_end - gap_start
            if gap_size > _MAX_REGION_BYTES:
                observations.append(f"the {gap_size}-byte gap before the first partition exceeds {_MAX_REGION_BYTES} bytes and was not extracted")
                lines.append(f"Gap before the first partition: file offset 0x{gap_start:x}, {gap_size} bytes; larger than {_MAX_REGION_BYTES} bytes, not extracted")
            elif _copy_region(content, gap_start, gap_size, output / gap_name):
                regions.append({"member_path": gap_name, "kind": MEMBER_KIND_FILE, "file_offset": gap_start, "size": gap_size,
                                "description": "bytes between the partition table and the first partition",
                                "data_path": str(output / gap_name)})
                lines.append(f"Gap before the first partition: file offset 0x{gap_start:x}, {gap_size} bytes; member {gap_name}")
            else:
                (output / gap_name).unlink()
                lines.append(f"Gap before the first partition: file offset 0x{gap_start:x}, {gap_size} bytes; all zero, not extracted")

        rows = []
        for partition in layout["partitions"]:
            if partition["is_container"]:
                rows.append([*partition["cells"], "extended partition; its logical partitions are listed separately"])
                continue
            member_path = f"partition_{partition['index']}.img"
            region = {"member_path": member_path, "kind": MEMBER_KIND_FILE, "file_offset": partition["file_offset"],
                      "size": partition["size"], "description": f"partition {partition['index']} of the {layout['scheme']} partition table"}
            available = min(partition["size"], file_size - partition["file_offset"])
            if partition["file_offset"] >= file_size:
                region["detail"] = "partition starts beyond the end of the file; not extracted"
            elif partition["size"] > _MAX_REGION_BYTES:
                region["detail"] = f"partition larger than {_MAX_REGION_BYTES} bytes; not extracted"
            else:
                _copy_region(content, partition["file_offset"], available, output / member_path)
                region["data_path"] = str(output / member_path)
                if available < partition["size"]:
                    region["detail"] = f"partition extends past the end of the file; only the first {available} bytes are present"
            regions.append(region)
            rows.append([*partition["cells"], member_path if "detail" not in region else f"{member_path} ({region['detail']})"])
        if rows:
            columns = layout["columns"]
            lines += ["", "\t".join(columns), *render_tsv_rows(
                (dict(zip(columns, row, strict=False)) for row in rows), columns)]
        else:
            lines += ["", "No partition entries"]
        lines += [f"Not obtained: {observation}" for observation in observations]

    (output / "partition_table.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    regions.append({"member_path": "partition_table.txt", "kind": MEMBER_KIND_CONTROL_SCRIPT,
                    "description": f"{layout['scheme']} partition table rendered as text", "data_path": str(output / "partition_table.txt")})
    return {"regions": regions, "observations": observations}


def _read_mbr(content, boot_sector: bytes, file_size: int) -> dict:
    partitions, observations = [], []
    entries = [boot_sector[446 + 16 * index:462 + 16 * index] for index in range(4)]
    for index, entry in enumerate(entries, 1):
        if entry[4]:
            partitions.append(_build_mbr_partition(index, entry, 0))
    extended = next((entry for entry in entries if entry[4] in _EXTENDED_TYPES), None)
    if extended is not None:
        # EBR 链：每个 EBR 的首项是逻辑分区（相对本 EBR），次项指向下一个 EBR（相对扩展分区起点）。
        extended_start = int.from_bytes(extended[8:12], "little")
        record_lba, seen_lbas = extended_start, set()
        for logical_index in range(5, 5 + _MAX_LOGICAL_PARTITIONS):
            if record_lba in seen_lbas:
                observations.append(f"the extended boot record chain loops back to LBA {record_lba}; later logical partitions were not listed")
                break
            seen_lbas.add(record_lba)
            content.seek(record_lba * _SECTOR_BYTES)
            record = content.read(_SECTOR_BYTES)
            if len(record) < _SECTOR_BYTES or record[510:512] != b"\x55\xaa":
                observations.append(f"the extended boot record at LBA {record_lba} is not readable; later logical partitions were not listed")
                break
            if record[446 + 4]:
                partitions.append(_build_mbr_partition(logical_index, record[446:462], record_lba))
            next_entry = record[462:478]
            if next_entry[4] not in _EXTENDED_TYPES:
                break
            record_lba = extended_start + int.from_bytes(next_entry[8:12], "little")
        else:
            observations.append(f"more than {_MAX_LOGICAL_PARTITIONS} logical partitions; the rest were not listed")
    return {"scheme": "MBR", "header_lines": [f"Disk signature: 0x{int.from_bytes(boot_sector[440:444], 'little'):08x}"],
            "columns": ["#", "Status", "Type", "Start LBA", "File offset", "Sectors", "Size (bytes)", "Member"],
            "partitions": partitions, "observations": observations, "table_end": _SECTOR_BYTES}


def _build_mbr_partition(index: int, entry: bytes, base_lba: int) -> dict:
    partition_type = entry[4]
    start_lba = base_lba + int.from_bytes(entry[8:12], "little")
    sector_count = int.from_bytes(entry[12:16], "little")
    type_name = f"0x{partition_type:02X}" + (f" {_MBR_TYPE_NAMES[partition_type]}" if partition_type in _MBR_TYPE_NAMES else "")
    status = "active" if entry[0] == 0x80 else f"0x{entry[0]:02X}"
    return {"index": index, "is_container": partition_type in _EXTENDED_TYPES,
            "file_offset": start_lba * _SECTOR_BYTES, "size": sector_count * _SECTOR_BYTES,
            "cells": [str(index), status, type_name, str(start_lba), f"0x{start_lba * _SECTOR_BYTES:x}", str(sector_count),
                      str(sector_count * _SECTOR_BYTES)]}


def _read_gpt(content, boot_sector: bytes, file_size: int) -> dict:
    observations = []
    content.seek(_SECTOR_BYTES)
    header_sector = content.read(_SECTOR_BYTES)
    header_size = int.from_bytes(header_sector[12:16], "little")
    header = bytearray(header_sector[:header_size])
    header[16:20] = bytes(4)
    header_crc = "valid" if zlib.crc32(header) == int.from_bytes(header_sector[16:20], "little") else "invalid"
    entries_lba = int.from_bytes(header_sector[72:80], "little")
    entry_count = int.from_bytes(header_sector[80:84], "little")
    entry_size = int.from_bytes(header_sector[84:88], "little")
    header_lines = [
        f"Protective MBR: partition type 0x{boot_sector[450]:02X}",
        f"Disk GUID: {uuid.UUID(bytes_le=bytes(header_sector[56:72]))}",
        f"Usable LBA: {int.from_bytes(header_sector[40:48], 'little')}-{int.from_bytes(header_sector[48:56], 'little')}",
        f"Partition entries: {entry_count} x {entry_size} bytes at LBA {entries_lba}",
        f"Header CRC32: {header_crc}"]
    partitions = []
    table_end = 2 * _SECTOR_BYTES
    if entry_size < 128 or entry_size > _MAX_GPT_ENTRY_BYTES or entry_size % 8:
        observations.append(f"partition entry size {entry_size} is outside the GPT range; entries were not read")
    else:
        read_count = min(entry_count, _MAX_GPT_ENTRIES)
        if read_count < entry_count:
            observations.append(f"{entry_count} partition entries declared; only the first {read_count} were read")
        content.seek(entries_lba * _SECTOR_BYTES)
        array = content.read(read_count * entry_size)
        if read_count == entry_count and len(array) == read_count * entry_size:
            array_crc = "valid" if zlib.crc32(array) == int.from_bytes(header_sector[88:92], "little") else "invalid"
            header_lines.append(f"Partition entry array CRC32: {array_crc}")
        if len(array) < read_count * entry_size:
            observations.append("the partition entry array extends past the end of the file; the missing entries were not read")
        table_end = entries_lba * _SECTOR_BYTES + -(-read_count * entry_size // _SECTOR_BYTES) * _SECTOR_BYTES
        for index in range(len(array) // entry_size):
            entry = array[index * entry_size:(index + 1) * entry_size]
            if not any(entry[:16]):
                continue
            type_guid = uuid.UUID(bytes_le=bytes(entry[:16]))
            first_lba = int.from_bytes(entry[32:40], "little")
            last_lba = int.from_bytes(entry[40:48], "little")
            size = (last_lba - first_lba + 1) * _SECTOR_BYTES if last_lba >= first_lba else 0
            name = entry[56:128].decode("utf-16-le", "backslashreplace").split("\x00", 1)[0]
            partitions.append({"index": index + 1, "is_container": False, "file_offset": first_lba * _SECTOR_BYTES, "size": size, "cells": [
                str(index + 1), _GPT_TYPE_NAMES.get(type_guid, ""), str(type_guid), str(uuid.UUID(bytes_le=bytes(entry[16:32]))),
                str(first_lba), str(last_lba), f"0x{first_lba * _SECTOR_BYTES:x}", str(size),
                f"0x{int.from_bytes(entry[48:56], 'little'):016x}", name]})
    return {"scheme": "GPT", "header_lines": header_lines, "partitions": partitions, "observations": observations,
            "table_end": table_end,
            "columns": ["#", "Type", "Type GUID", "Unique GUID", "First LBA", "Last LBA", "File offset", "Size (bytes)",
                        "Attributes", "Name", "Member"]}


def _copy_region(content, offset: int, size: int, target: Path) -> bool:
    """把源文件 [offset, offset+size) 复制到 target，返回其中是否有非零字节。"""
    has_content = False
    content.seek(offset)
    with target.open("wb") as output:
        remaining = size
        while remaining:
            chunk = content.read(min(remaining, _COPY_CHUNK_BYTES))
            if not chunk:
                break
            has_content = has_content or any(chunk)
            output.write(chunk)
            remaining -= len(chunk)
    return has_content
