"""NativeAOT PE 里 ResourceReader（`.resources`）只读 blob 的定位、结构校验与 ByteArray / Stream 载荷定位。

不解析 PE 头，也不还原 AOT 机器码；单个 magic 命中不代表资源存在，只有通过结构校验的 blob 才交出资源位置。
"""

import os
import struct
from typing import BinaryIO

_RESOURCES_MAGIC = b"\xce\xca\xef\xbe"
_SCAN_CHUNK = 1 << 20
_MAX_MAGIC_CANDIDATES = 32
_MAX_HEADER_SKIP = 64 * 1024
_MAX_RESOURCE_ENTRIES = 65_536
_MAX_RESOURCE_TYPES = 4_096
_MAX_NAME_BYTES = 4_096
_FILE_TYPE_CODES = frozenset({32, 33})   # ResourceTypeCode.ByteArray / Stream


class _InvalidResources(ValueError):
    """一个 magic 候选不是结构有效的 ResourceReader blob。"""


def locate_nativeaot_resources(path: str, max_scan_bytes: int) -> dict:  # NativeAotResources
    observations = []
    file_size = os.path.getsize(path)
    with open(path, "rb") as stream:
        offsets, scanned = _find_magic_offsets(stream, max_scan_bytes)
        if len(offsets) == _MAX_MAGIC_CANDIDATES:
            observations.append(f"ResourceReader magic candidates reached {_MAX_MAGIC_CANDIDATES}; file offsets after 0x{offsets[-1] + 1:x} were not scanned")
        elif scanned < file_size:
            observations.append(f"ResourceReader magic scan reached the {max_scan_bytes}-byte limit; "
                                f"{file_size - scanned} bytes from file offset 0x{scanned:x} were not scanned")
        resources = []
        invalid_candidates = 0
        for offset in offsets:
            try:
                resources.extend({"name": name, "file_offset": payload_offset, "size": payload_size}
                                 for name, payload_offset, payload_size in _parse_blob(stream, file_size, offset))
            except _InvalidResources:
                invalid_candidates += 1
        if offsets and invalid_candidates == len(offsets):
            observations.append(f"none of the {invalid_candidates} ResourceReader magic candidates passed structural validation; embedded resources were not obtained")
    return {"resources": resources, "observations": observations}


def _find_magic_offsets(stream: BinaryIO, scan_limit: int) -> tuple[list[int], int]:
    offsets = []
    tail = b""
    scanned = 0
    while scanned < scan_limit and len(offsets) < _MAX_MAGIC_CANDIDATES:
        chunk = stream.read(min(_SCAN_CHUNK, scan_limit - scanned))
        if not chunk:
            break
        window = tail + chunk
        position = window.find(_RESOURCES_MAGIC)
        while position >= 0 and len(offsets) < _MAX_MAGIC_CANDIDATES:
            offsets.append(scanned - len(tail) + position)
            position = window.find(_RESOURCES_MAGIC, position + 1)
        scanned += len(chunk)
        tail = window[-(len(_RESOURCES_MAGIC) - 1):]
    return offsets, scanned


def _parse_blob(stream: BinaryIO, file_size: int, start: int) -> list[tuple[str, int, int]]:
    stream.seek(start + len(_RESOURCES_MAGIC))
    if _read_unsigned(stream) not in (1, 2):
        raise _InvalidResources("unsupported ResourceManager header version")
    header_skip = _read_signed(stream)
    if not 0 <= header_skip <= _MAX_HEADER_SKIP or stream.tell() + header_skip > file_size:
        raise _InvalidResources("invalid ResourceManager header size")
    stream.seek(header_skip, 1)

    resource_version = _read_signed(stream)
    resource_count = _read_signed(stream)
    type_count = _read_signed(stream)
    if resource_version not in (1, 2):
        raise _InvalidResources("unsupported ResourceReader version")
    if not 0 <= resource_count <= _MAX_RESOURCE_ENTRIES:
        raise _InvalidResources("invalid resource count")
    if not 0 <= type_count <= _MAX_RESOURCE_TYPES:
        raise _InvalidResources("invalid resource type count")
    for _ in range(type_count):
        type_name_size = _read_7bit_int(stream)
        if type_name_size > _MAX_HEADER_SKIP:
            raise _InvalidResources("type name too large")
        _read_exact(stream, type_name_size)

    relative = stream.tell() - start
    stream.seek((8 - (relative & 7)) & 7, 1)
    _read_exact(stream, 4 * resource_count)   # name hash table
    positions = struct.unpack(f"<{resource_count}i", _read_exact(stream, 4 * resource_count))
    data_section_offset = _read_unsigned(stream)
    names_section = stream.tell()
    if start + data_section_offset >= file_size:
        raise _InvalidResources("data section outside file")

    named_offsets = []
    for position in positions:
        absolute = names_section + position
        if position < 0 or absolute >= file_size:
            raise _InvalidResources("name position outside file")
        stream.seek(absolute)
        name_size = _read_7bit_int(stream)
        if name_size > _MAX_NAME_BYTES or name_size % 2:
            raise _InvalidResources("invalid UTF-16 resource name length")
        name = _read_exact(stream, name_size).decode("utf-16le", errors="replace")
        named_offsets.append((name, _read_unsigned(stream)))

    entries = []
    for name, data_offset in named_offsets:
        absolute = start + data_section_offset + data_offset
        if absolute >= file_size:
            raise _InvalidResources("resource data offset outside file")
        stream.seek(absolute)
        if _read_7bit_int(stream) not in _FILE_TYPE_CODES:
            continue
        payload_size = _read_unsigned(stream)
        payload_offset = stream.tell()
        if payload_size == 0 or payload_offset + payload_size > file_size:
            raise _InvalidResources("file resource payload outside file")
        entries.append((name, payload_offset, payload_size))
    return entries


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise _InvalidResources("unexpected EOF")
    return data


def _read_unsigned(stream: BinaryIO) -> int:
    return int.from_bytes(_read_exact(stream, 4), "little", signed=False)


def _read_signed(stream: BinaryIO) -> int:
    return int.from_bytes(_read_exact(stream, 4), "little", signed=True)


def _read_7bit_int(stream: BinaryIO) -> int:
    value = 0
    shift = 0
    for _ in range(5):
        byte = _read_exact(stream, 1)[0]
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value
        shift += 7
    raise _InvalidResources("7-bit integer overflow")
