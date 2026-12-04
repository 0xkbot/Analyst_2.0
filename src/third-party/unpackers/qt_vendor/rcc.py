"""Qt 资源系统（rcc）的树、名称与数据记录。
格式取自 qtbase src/tools/rcc/rcc.cpp 与 src/corelib/io/qresource.cpp：三张表均为大端；树项为目录或文件，
名称记录是长度、qt_hash 与 UTF-16BE 名称，数据记录是 4 字节长度加正文。"""

import struct
import zlib

from backports import zstd

RCC_COMPRESSED_ZLIB = 0x01
RCC_DIRECTORY = 0x02
RCC_COMPRESSED_ZSTD = 0x04
COMPRESSION_NAMES = {RCC_COMPRESSED_ZLIB: "zlib", RCC_COMPRESSED_ZSTD: "zstd"}
# 版本 1 的树项 14 字节；版本 2 起每项另带 8 字节修改时间。
ENTRY_SIZE_V1 = 14
ENTRY_SIZE_TIMESTAMPED = 22


class _FormatError(Exception):
    """本库唯一的私有解析异常：这段字节按声明结构解析不下去。"""


def compute_qt_hash(name: str) -> int:
    """qresource.cpp 的 qt_hash：名称记录携带它，供定位时校验名称表。"""
    value = 0
    for character in name:
        value = ((value << 4) + ord(character)) & 0xFFFFFFFF
        value ^= (value & 0xF0000000) >> 23
        value &= 0x0FFFFFFF
    return value


def read_name(data: bytes, offset: int) -> dict:  # {name, end}
    if not 0 <= offset <= len(data) - 6:
        raise _FormatError(f"name record at 0x{offset:x} lies outside the bytes")
    length = struct.unpack_from(">H", data, offset)[0]
    end = offset + 6 + 2 * length
    if end > len(data):
        raise _FormatError(f"name record at 0x{offset:x} runs past the bytes")
    return {"name": data[offset + 6:end].decode("utf-16-be", "replace"), "end": end}


def read_tree(data: bytes, tree_offset: int, entry_size: int) -> list[dict]:
    """全部树项 [{name_offsets, flags, record?}]，含根与目录；name_offsets 是根以下各级名称在名称表内的偏移，
    record 只在文件项出现，是数据记录在数据表内的偏移。rcc 按层序写树：首子项总在父项之后，每项只有一个父项。"""
    entry_limit = (len(data) - tree_offset) // entry_size
    if entry_limit < 1:
        raise _FormatError(f"tree root at 0x{tree_offset:x} lies outside the bytes")
    entries = []
    claimed = {0}
    pending = [(0, [])]
    while pending:
        index, name_offsets = pending.pop()
        position = tree_offset + index * entry_size
        name_offset, flags = struct.unpack_from(">IH", data, position)
        if index:
            name_offsets = [*name_offsets, name_offset]
        entry = {"name_offsets": name_offsets, "flags": flags}
        if flags & RCC_DIRECTORY:
            child_count, first_child = struct.unpack_from(">II", data, position + 6)
            children = range(first_child, first_child + child_count)
            if first_child <= index or children.stop > entry_limit or any(child in claimed for child in children):
                raise _FormatError(f"children of tree entry {index} lie outside the tree or belong to another entry")
            claimed.update(children)
            pending.extend((child, name_offsets) for child in children)
        else:
            entry["record"] = struct.unpack_from(">I", data, position + 10)[0]
        entries.append(entry)
    return entries


def resolve_entries(data: bytes, entries: list[dict], names_offset: int, data_offset: int) -> list[dict]:
    """文件项 [{path, flags, record_offset, stored_size}]，按数据记录位置排序；record_offset 是记录正文起点。"""
    resolved = []
    for entry in entries:
        if entry["flags"] & RCC_DIRECTORY:
            continue
        path = "/".join(read_name(data, names_offset + name_offset)["name"] for name_offset in entry["name_offsets"])
        record = data_offset + entry["record"]
        if not 0 <= record <= len(data) - 4:
            raise _FormatError(f"data record of {path} lies outside the bytes")
        stored_size = struct.unpack_from(">I", data, record)[0]
        if record + 4 + stored_size > len(data):
            raise _FormatError(f"data record of {path} runs past the bytes")
        resolved.append({"path": path, "flags": entry["flags"], "record_offset": record + 4, "stored_size": stored_size})
    resolved.sort(key=lambda entry: entry["record_offset"])
    return resolved


def measure_record(stored: bytes, flags: int) -> dict:  # Result {status, size} | {status, detail}
    """记录展开后的长度：zlib 记录是 qCompress 的 4 字节大端原长加 zlib 流，zstd 记录是帧头声明原长的裸帧。
    只读头部，不解压；zlib 头（CM=8 且 CMF/FLG 能被 31 整除）是定位时区分候选记录起点的判据。"""
    compression = flags & ~RCC_DIRECTORY
    if compression == 0:
        return {"status": True, "size": len(stored)}
    if compression == RCC_COMPRESSED_ZLIB:
        if len(stored) < 6:
            return {"status": False, "detail": "zlib record is shorter than its length prefix and stream header"}
        if stored[4] & 0x0F != 8 or (stored[4] << 8 | stored[5]) % 31:
            return {"status": False, "detail": "zlib stream header is invalid"}
        return {"status": True, "size": struct.unpack_from(">I", stored)[0]}
    if compression == RCC_COMPRESSED_ZSTD:
        try:
            size = zstd.get_frame_info(stored).decompressed_size
        except Exception as error:
            return {"status": False, "detail": f"zstd frame header could not be read ({error})"}
        if size is None:
            return {"status": False, "detail": "zstd frame does not declare its content size"}
        return {"status": True, "size": size}
    return {"status": False, "detail": f"compression flags 0x{compression:x} are not supported"}


def expand_record(stored: bytes, flags: int, size: int) -> dict:  # Result {status, content} | {status, detail}
    """按 measure_record 给出的长度展开；多出或不足都不交出。"""
    compression = flags & ~RCC_DIRECTORY
    if compression == 0:
        return {"status": True, "content": stored}
    try:
        if compression == RCC_COMPRESSED_ZLIB:
            content = zlib.decompressobj().decompress(stored[4:], size + 1)
        else:
            content = zstd.ZstdDecompressor().decompress(stored, max_length=size + 1)
    except Exception as error:
        return {"status": False, "detail": f"{COMPRESSION_NAMES[compression]} stream could not be decompressed ({error})"}
    if len(content) != size:
        return {"status": False, "detail": f"decompressed {len(content)} bytes instead of the declared {size}"}
    return {"status": True, "content": content}
