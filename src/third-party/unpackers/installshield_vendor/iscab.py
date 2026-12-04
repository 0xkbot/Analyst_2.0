"""InstallShield 压缩柜（ISc( 签名）：data1.hdr 给出目录、文件组与文件描述符，文件数据在 data<N>.cab 各卷。
格式参照 unshield（MIT），只实现主版本 6 及以上；按 v7—v30 的真实安装包与 unshield 1.5.1 的解包结果核对。"""

import hashlib
import struct
import zlib

_SIGNATURE = b"ISc("
_UINT32 = struct.Struct("<I")
# 签名、版本、卷信息、cab 描述符偏移与长度。
_COMMON = struct.Struct("<4sIIII")
# cab 描述符内：0xc 是文件表偏移，0x1c 起是目录数、文件数与描述符表偏移；0x3e 起是 71 个文件组链表头。
_DESCRIPTOR_COUNTS = struct.Struct("<I8xII")
_DESCRIPTOR_GROUP_SLOTS = 0x3E
_GROUP_SLOT_COUNT = 71
# 链表项：名字、描述符、下一项；文件组描述符：名字之后 0x12 字节是首末文件序号。
_OFFSET_LIST = struct.Struct("<III")
_GROUP = struct.Struct("<I18xii")
# 主版本 6 起每个文件描述符 0x57 字节。
_FILE = struct.Struct("<HQQQ16s16xIH12xIIBH")
_FLAG_SPLIT = 0x1
_FLAG_OBFUSCATED = 0x2
_FLAG_COMPRESSED = 0x4
_FLAG_INVALID = 0x8
_LINK_PREVIOUS = 0x1
# 压缩文件的数据是一串块：2 字节长度加一段 raw deflate，每块独立解开。
_CHUNK_LENGTH = struct.Struct("<H")
_MIN_MAJOR_VERSION = 6
_WIDE_STRING_MAJOR_VERSION = 17


class _FormatError(Exception):
    """本库唯一的私有解析异常：头文件按声明结构解析不下去。"""


def expand_iscab(header: bytes, volumes: dict[int, bytes], limits: dict) -> dict:  # {files: [{name, data}], observations}
    """header 是 data1.hdr 的字节，volumes 以卷号为键给出 data<N>.cab；limits 是本组还能交出的成员数与字节数。"""
    files: list[dict] = []
    observations: list[str] = []
    try:
        cabinet = _read_header(header)
    except _FormatError as error:
        observations.append(f"the cabinet header could not be parsed ({error}); none of its files were obtained")
        return {"files": files, "observations": observations}
    observations.extend(cabinet["observations"])
    total_bytes = 0
    grouped: set[int] = set()
    for group in cabinet["groups"]:
        for index in range(group["first"], group["last"] + 1):
            grouped.add(index)
            descriptor = cabinet["files"][index]
            if descriptor["flags"] & _FLAG_INVALID or not descriptor["name_offset"] or not descriptor["data_offset"]:
                continue
            path = "/".join(part for part in (group["name"], descriptor["directory"], descriptor["name"]) if part)
            if len(files) == limits["max_members"]:
                observations.append(f"{path}: the member limit max_members is reached; it and the files after it were not obtained")
                return {"files": files, "observations": observations}
            if descriptor["expanded_size"] > limits["max_member_bytes"]:
                observations.append(f"{path}: declared size {descriptor['expanded_size']} exceeds max_member_bytes={limits['max_member_bytes']}; not obtained")
                continue
            if total_bytes + descriptor["expanded_size"] > limits["max_total_bytes"]:
                observations.append(f"{path}: declared size {descriptor['expanded_size']} exceeds the remaining max_total_bytes quota "
                                    f"{limits['max_total_bytes'] - total_bytes}; not obtained")
                continue
            content = _read_file(cabinet["files"], index, volumes)
            if "detail" in content:
                observations.append(f"{path}: {content['detail']}; not obtained")
                continue
            total_bytes += len(content["data"])
            files.append({"name": path, "data": content["data"]})
    ungrouped = sum(1 for index, descriptor in enumerate(cabinet["files"]) if index not in grouped
                    and not descriptor["flags"] & _FLAG_INVALID and descriptor["name_offset"] and descriptor["data_offset"])
    if ungrouped:
        observations.append(f"{ungrouped} files stored in the cabinet belong to no file group and were not obtained")
    return {"files": files, "observations": observations}


def _read_header(header: bytes) -> dict:  # {groups, files, observations}
    signature, version, _, descriptor_offset, descriptor_size = _unpack(_COMMON, header, 0)
    if signature != _SIGNATURE:
        raise _FormatError("it does not start with the ISc( signature")
    if version >> 24 == 1:
        major_version = (version >> 12) & 0xF
    elif version >> 24 in (2, 4):
        major_version = (version & 0xFFFF) // 100
    else:
        raise _FormatError(f"version field 0x{version:08x} has no known layout")
    if major_version < _MIN_MAJOR_VERSION:
        raise _FormatError(f"major version {major_version} (version field 0x{version:08x}) is older than the supported layout")
    if not descriptor_size:
        raise _FormatError("it declares no cabinet descriptor")
    wide = major_version >= _WIDE_STRING_MAJOR_VERSION
    observations: list[str] = []

    def read_string(offset: int) -> str:
        """主版本 17 起字符串是 UTF-16LE，此前是没有代码页声明的单字节串；解不开的字节以反斜杠转义并说明。"""
        unit = 2 if wide else 1
        end = offset
        while True:
            if not 0 <= end <= len(header) - unit:
                raise _FormatError(f"a string at 0x{offset:x} runs past the header")
            if header[end:end + unit] == b"\0" * unit:
                break
            end += unit
        raw = header[offset:end]
        try:
            return raw.decode("utf-16-le" if wide else "ascii")
        except UnicodeDecodeError:
            text = raw.decode("utf-16-le" if wide else "ascii", "backslashreplace")
            observations.append(f"{text}: the name is not {'valid UTF-16' if wide else 'ASCII and declares no code page'}; "
                                "delivered with backslash escapes")
            return text

    file_table_offset, = _unpack(_UINT32, header, descriptor_offset + 0xC)
    directory_count, file_count, descriptor_table_offset = _unpack(_DESCRIPTOR_COUNTS, header, descriptor_offset + 0x1C)
    table_base = descriptor_offset + file_table_offset
    directories = [read_string(table_base + _unpack(_UINT32, header, table_base + 4 * index)[0]) for index in range(directory_count)]
    files = []
    for index in range(file_count):
        flags, expanded_size, compressed_size, data_offset, md5, name_offset, directory_index, link_previous, _, link_flags, volume = _unpack(
            _FILE, header, table_base + descriptor_table_offset + index * _FILE.size)
        if directory_index >= directory_count:
            raise _FormatError(f"file {index} names directory {directory_index} of {directory_count}")
        files.append({"flags": flags, "expanded_size": expanded_size, "compressed_size": compressed_size, "data_offset": data_offset,
                      "md5": md5, "name_offset": name_offset, "link_previous": link_previous, "link_flags": link_flags, "volume": volume,
                      "directory": directories[directory_index].replace("\\", "/").strip("/"),
                      "name": read_string(table_base + name_offset) if name_offset else ""})
    groups = []
    for slot in range(_GROUP_SLOT_COUNT):
        next_offset, = _unpack(_UINT32, header, descriptor_offset + _DESCRIPTOR_GROUP_SLOTS + 4 * slot)
        visited: set[int] = set()
        while next_offset:
            if next_offset in visited:
                raise _FormatError(f"file group list loops back to 0x{next_offset:x}")
            visited.add(next_offset)
            _, group_offset, next_offset = _unpack(_OFFSET_LIST, header, descriptor_offset + next_offset)
            name_offset, first, last = _unpack(_GROUP, header, descriptor_offset + group_offset)
            if first == -1:
                continue
            if not 0 <= first <= last < file_count:
                raise _FormatError(f"a file group spans files {first}..{last} of {file_count}")
            groups.append({"name": read_string(descriptor_offset + name_offset), "first": first, "last": last})
    return {"groups": groups, "files": files, "observations": observations}


def _read_file(files: list[dict], index: int, volumes: dict[int, bytes]) -> dict:  # {data} 或 {detail}
    visited = {index}
    descriptor = files[index]
    # 同内容文件只存一份，其余以 LINK_PREVIOUS 指向存放它的那一项。
    while descriptor["link_flags"] & _LINK_PREVIOUS:
        index = descriptor["link_previous"]
        if index >= len(files) or index in visited:
            return {"detail": f"its content link to file {index} does not reach a stored file"}
        visited.add(index)
        descriptor = files[index]
    if descriptor["flags"] & (_FLAG_SPLIT | _FLAG_OBFUSCATED):
        return {"detail": f"storage flags 0x{descriptor['flags']:x} (split across volumes or obfuscated) are not supported"}
    volume = volumes.get(descriptor["volume"])
    if volume is None:
        return {"detail": f"its data is in data{descriptor['volume']}.cab, which the package does not carry"}
    compressed = descriptor["flags"] & _FLAG_COMPRESSED
    stored_size = descriptor["compressed_size"] if compressed else descriptor["expanded_size"]
    start = descriptor["data_offset"]
    if start + stored_size > len(volume):
        return {"detail": f"its stored span 0x{start:x}+{stored_size} runs past the end of data{descriptor['volume']}.cab"}
    if compressed:
        chunks = []
        position = start
        end = start + stored_size
        expanded = 0
        while position < end:
            if position + _CHUNK_LENGTH.size > end:
                return {"detail": f"a compressed block header at 0x{position:x} runs past its stored span"}
            length, = _CHUNK_LENGTH.unpack_from(volume, position)
            position += _CHUNK_LENGTH.size
            if not length or position + length > end:
                return {"detail": f"a compressed block of {length} bytes at 0x{position:x} does not fit its stored span"}
            try:
                chunk = zlib.decompressobj(-zlib.MAX_WBITS).decompress(volume[position:position + length],
                                                                       descriptor["expanded_size"] - expanded + 1)
            except Exception as error:
                return {"detail": f"a compressed block at 0x{position:x} does not inflate ({type(error).__name__}: {error})"}
            position += length
            expanded += len(chunk)
            if expanded > descriptor["expanded_size"]:
                return {"detail": f"its blocks inflate beyond the declared size {descriptor['expanded_size']}"}
            chunks.append(chunk)
        data = b"".join(chunks)
    else:
        data = volume[start:start + stored_size]
    if len(data) != descriptor["expanded_size"]:
        return {"detail": f"it expands to {len(data)} bytes instead of the declared {descriptor['expanded_size']}"}
    if hashlib.md5(data).digest() != descriptor["md5"]:
        return {"detail": "its content does not match the MD5 in the cabinet header"}
    return {"data": data}


def _unpack(layout: struct.Struct, header: bytes, offset: int) -> tuple:
    if not 0 <= offset <= len(header) - layout.size:
        raise _FormatError(f"a {layout.size}-byte record at 0x{offset:x} lies outside the {len(header)}-byte header")
    return layout.unpack_from(header, offset)

