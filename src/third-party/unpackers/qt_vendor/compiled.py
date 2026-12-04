"""程序内编译的 Qt 资源：rcc 生成的 qt_resource_data / qt_resource_name / qt_resource_struct 三个数组。
qRegisterResourceData 运行时才把三者关联起来，字节里只有数组本身。三者在只读数据中首尾相接、名称表居中：
MSVC 依次为数据、名称、树，GCC 依次为树、名称、数据，相邻间隔是小于 32 字节的对齐填充。
定位只采用唯一解：树能走通，每条名称通过 qt_hash 校验，数据记录首尾相接（rcc 对相同内容只写一条记录），压缩记录声明可读。"""

import re
import struct

import numpy as np

from .quota import MemberQuota
from .rcc import (
    COMPRESSION_NAMES,
    ENTRY_SIZE_TIMESTAMPED,
    ENTRY_SIZE_V1,
    RCC_DIRECTORY,
    _FormatError,
    compute_qt_hash,
    expand_record,
    measure_record,
    read_name,
    read_tree,
    resolve_entries,
)

# 树根：名称偏移 0、目录标志、任意子项数、首子项 1。
_ROOT_PATTERN = re.compile(rb"\x00\x00\x00\x00\x00\x02(?=[\x00-\xff]{4}\x00\x00\x00\x01)")
_ALIGNMENT = 32
_MAX_NAME_RECORD_BYTES = 6 + 2 * 0xFFFF
# 向前找数据表末条记录时每次向量化读取的窗口。
_SCAN_CHUNK_BYTES = 2 * 1024 * 1024


def extract_compiled_resources(data: bytes, limits: dict) -> dict:  # QtCompiledResources
    resources = []
    quota = MemberQuota(limits)
    for match in _ROOT_PATTERN.finditer(data):
        located = _locate_tables(data, match.start())
        if not located["status"]:
            continue
        for entry in resolve_entries(data, located["entries"], located["names_offset"], located["data_offset"]):
            resource_path = f":/{entry['path']}"
            resource = {"resource_path": resource_path, "file_offset": entry["record_offset"], "stored_size": entry["stored_size"]}
            compression = entry["flags"] & ~RCC_DIRECTORY
            if compression in COMPRESSION_NAMES:
                resource["compression"] = COMPRESSION_NAMES[compression]
            stored = data[entry["record_offset"]:entry["record_offset"] + entry["stored_size"]]
            measured = measure_record(stored, entry["flags"])
            if not measured["status"]:
                resource["detail"] = measured["detail"]
                resources.append(resource)
                continue
            admitted = quota.admit(resource_path, measured["size"])
            if not admitted["status"]:
                resource["detail"] = admitted["detail"]
                resources.append(resource)
                continue
            expanded = expand_record(stored, entry["flags"], measured["size"])
            if expanded["status"]:
                resource["data"] = expanded["content"]
            else:
                resource["detail"] = expanded["detail"]
            resources.append(resource)
    return {"resources": resources}


def _locate_tables(data: bytes, tree_offset: int) -> dict:  # {status, entries, names_offset, data_offset}
    """逐个尝试树项长度；结构走不通、没有解或解不唯一都不交付。"""
    for entry_size in (ENTRY_SIZE_TIMESTAMPED, ENTRY_SIZE_V1):
        try:
            entries = read_tree(data, tree_offset, entry_size)
        except _FormatError:
            continue
        name_offsets = {entry["name_offsets"][-1] for entry in entries if entry["name_offsets"]}
        records = {}  # 数据记录相对偏移 → 标志
        for entry in entries:
            if "record" in entry:
                records.setdefault(entry["record"], entry["flags"])
        if not records:
            continue
        # 只有一条未压缩记录时没有可校验的结构，数据表起点不能唯一确定。
        if len(records) == 1 and not next(iter(records.values())) & ~RCC_DIRECTORY:
            continue
        last_name_offset = max(name_offsets)
        last_record_offset = max(records)
        solutions = []
        # MSVC：名称表末条止于树前的对齐间隔内，数据表末条止于名称表前的对齐间隔内。
        for last_name in range(tree_offset - 6, max(-1, tree_offset - _MAX_NAME_RECORD_BYTES - _ALIGNMENT), -1):
            if not 0 <= tree_offset - (last_name + 6 + 2 * struct.unpack_from(">H", data, last_name)[0]) < _ALIGNMENT:
                continue
            names_offset = last_name - last_name_offset
            if names_offset < 0 or not _match_names(data, names_offset, name_offsets)["status"]:
                continue
            for last_record in _find_record_ends(data, names_offset):
                data_offset = last_record - last_record_offset
                if data_offset >= 0 and _match_records(data, data_offset, records):
                    solutions.append({"names_offset": names_offset, "data_offset": data_offset})
        # GCC：名称表起于树后的对齐间隔内，数据表起于名称表后的对齐间隔内。
        tree_end = tree_offset + len(entries) * entry_size
        for names_offset in range(tree_end, min(tree_end + _ALIGNMENT, len(data))):
            matched = _match_names(data, names_offset, name_offsets)
            if not matched["status"]:
                continue
            for data_start in range(matched["end"], min(matched["end"] + _ALIGNMENT, len(data))):
                data_offset = data_start - min(records)
                if data_offset >= 0 and _match_records(data, data_offset, records):
                    solutions.append({"names_offset": names_offset, "data_offset": data_offset})
        if len(solutions) == 1:
            return {"status": True, "entries": entries, **solutions[0]}
        if solutions:
            return {"status": False}
    return {"status": False}


def _match_names(data: bytes, names_offset: int, name_offsets: set[int]) -> dict:  # {status, end}
    """每条名称非空、无控制字符且 qt_hash 与记录一致；end 是偏移最大那条记录的末端。"""
    end = names_offset
    for name_offset in name_offsets:
        try:
            record = read_name(data, names_offset + name_offset)
        except _FormatError:
            return {"status": False}
        name = record["name"]
        if not name or any(ord(character) < 0x20 for character in name):
            return {"status": False}
        if compute_qt_hash(name) != struct.unpack_from(">I", data, names_offset + name_offset + 2)[0]:
            return {"status": False}
        end = max(end, record["end"])
    return {"status": True, "end": end}


def _match_records(data: bytes, data_offset: int, records: dict[int, int]) -> bool:
    """记录首尾相接、都在字节内、压缩头可读；只读头部不解压，展开留给限额核对之后。"""
    offsets = sorted(records)
    for current, following in zip(offsets, [*offsets[1:], None], strict=True):
        position = data_offset + current
        if position > len(data) - 4:
            return False
        stored_size = struct.unpack_from(">I", data, position)[0]
        if position + 4 + stored_size > len(data) or (following is not None and current + 4 + stored_size != following):
            return False
        stored = data[position + 4:position + 4 + stored_size]
        if not measure_record(stored, records[current])["status"]:
            return False
    return True


def _find_record_ends(data: bytes, table_end: int) -> list[int]:
    """从 table_end 向前，交出所有满足「4 字节长度 + 正文」恰好止于 table_end 前对齐间隔内的记录起点。"""
    view = np.frombuffer(data, dtype=np.uint8)
    starts = []
    high = table_end - 4
    while high >= 0:
        low = max(0, high - _SCAN_CHUNK_BYTES)
        window = view[low:high + 4].astype(np.int64)
        lengths = (window[:-3] << 24) | (window[1:-2] << 16) | (window[2:-1] << 8) | window[3:]
        ends = lengths + np.arange(low, high + 1, dtype=np.int64) + 4
        starts.extend((np.nonzero((ends > table_end - _ALIGNMENT) & (ends <= table_end))[0] + low).tolist())
        high = low - 1
    return starts
