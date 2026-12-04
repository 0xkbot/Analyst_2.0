"""ZIP 中央目录读取：JAR / APK 与 OOXML 的函数 worker 共用，只依赖标准库。"""
import stat
import struct

from analyst.units.contract import (
    MEMBER_KIND_DIRECTORY,
    MEMBER_KIND_FILE,
    MEMBER_KIND_OTHER,
    MEMBER_KIND_SYMBOLIC_LINK,
)

_ZIP_END = struct.Struct("<4s4H2LH")
_ZIP64_LOCATOR = struct.Struct("<4sLQL")
_ZIP64_END = struct.Struct("<4sQ2H2L4Q")
_ZIP_CENTRAL = struct.Struct("<4s6H3L5H2L")
_ZIP_FLAG_ENCRYPTED = 0x0001
_ZIP_FLAG_UTF8 = 0x0800
_ZIP_HOST_UNIX = 3
_ZIP64_SENTINEL = 0xFFFFFFFF


def _decide_mode_kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return MEMBER_KIND_FILE
    if stat.S_ISDIR(mode):
        return MEMBER_KIND_DIRECTORY
    if stat.S_ISLNK(mode):
        return MEMBER_KIND_SYMBOLIC_LINK
    return MEMBER_KIND_OTHER


def read_zip_directory(data: bytes) -> dict[str, object]:  # Result
    """True → {archive_start, directory_position, entries, observations}；False → {detail}。
    entries 项为 {member, flags, method, compressed_size, local_offset}；member 是目录声明 {name, kind, size}，普通文件另有 encrypted，
    即 JAR / APK / OOXML 的 directory_entries 项。名称解不开的项不交付，由 observations 说明。
    取最后一个 EOCD；前置数据（自解压 stub、可执行外壳）的长度由目录实际位置与声明偏移之差得出。"""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 0xFFFF - _ZIP_END.size))
    if end < 0 or end + _ZIP_END.size > len(data):
        return {"status": False, "detail": "ZIP end of central directory record not found; ZIP directory not obtained"}
    entry_count, directory_size, directory_offset = _ZIP_END.unpack_from(data, end)[4:7]
    directory_end = end
    locator = end - _ZIP64_LOCATOR.size
    if locator >= _ZIP64_END.size and data[locator:locator + 4] == b"PK\x06\x07" \
            and data[locator - _ZIP64_END.size:locator - _ZIP64_END.size + 4] == b"PK\x06\x06":
        directory_end = locator - _ZIP64_END.size
        entry_count, directory_size, directory_offset = _ZIP64_END.unpack_from(data, directory_end)[7:10]
    elif entry_count == 0xFFFF or _ZIP64_SENTINEL in (directory_size, directory_offset):
        return {"status": False, "detail": "ZIP64 end of central directory record missing; ZIP directory not obtained"}
    directory_position = directory_end - directory_size
    if directory_position < 0:
        return {"status": False, "detail": "the ZIP directory size runs past the start of the file; ZIP directory not obtained"}
    entries, undecodable_count, read_count, position = [], 0, 0, directory_position
    while read_count < entry_count and position + _ZIP_CENTRAL.size <= directory_end \
            and data[position:position + 4] == b"PK\x01\x02":
        (_, made_by, _, flags, method, _, _, _, compressed_size, size, name_length, extra_length, comment_length,
         _, _, attributes, local_offset) = _ZIP_CENTRAL.unpack_from(data, position)
        name_start = position + _ZIP_CENTRAL.size
        extra = data[name_start + name_length:name_start + name_length + extra_length]
        position = name_start + name_length + extra_length + comment_length
        if position > directory_end:
            break
        read_count += 1
        zip64 = _apply_zip64_extra(extra, size, compressed_size, local_offset)
        size, compressed_size, local_offset = zip64["size"], zip64["compressed_size"], zip64["local_offset"]
        try:
            name = bytes(data[name_start:name_start + name_length]).decode("utf-8" if flags & _ZIP_FLAG_UTF8 else "cp437")
        except UnicodeDecodeError:
            undecodable_count += 1
            continue
        mode = attributes >> 16
        if made_by >> 8 == _ZIP_HOST_UNIX and stat.S_IFMT(mode):
            kind = _decide_mode_kind(mode)
        elif name.endswith("/") or attributes & stat.FILE_ATTRIBUTE_DIRECTORY:
            kind = MEMBER_KIND_DIRECTORY
        else:
            kind = MEMBER_KIND_FILE
        member = {"name": name, "kind": kind, "size": size}
        if kind == MEMBER_KIND_FILE:
            member["encrypted"] = bool(flags & _ZIP_FLAG_ENCRYPTED)
        entries.append({"member": member,
                        "flags": flags, "method": method, "compressed_size": compressed_size, "local_offset": local_offset})
    observations = []
    if undecodable_count:
        observations.append(f"The raw names of {undecodable_count} members cannot be decoded in the format's declared encoding; those member declarations not obtained")
    if read_count < entry_count:
        observations.append(f"ZIP central directory declares {entry_count} entries but only {read_count} were read; the remaining member declarations were not obtained")
    # 声明偏移与实际位置不符时按无前置数据读取，本地头签名核对会暴露错位。
    return {"status": True, "archive_start": max(0, directory_position - directory_offset),
            "directory_position": directory_position, "entries": entries, "observations": observations}


def _apply_zip64_extra(extra: bytes, size: int, compressed_size: int, local_offset: int) -> dict:  # {size, compressed_size, local_offset}
    position = 0
    while position + 4 <= len(extra):
        header_id, field_size = struct.unpack_from("<HH", extra, position)
        if header_id == 0x0001:
            # 只有被置为 0xFFFFFFFF 的字段才在扩展中按固定顺序出现。
            values = iter(struct.unpack_from(f"<{min(field_size, len(extra) - position - 4) // 8}Q", extra, position + 4))
            size = next(values, size) if size == _ZIP64_SENTINEL else size
            compressed_size = next(values, compressed_size) if compressed_size == _ZIP64_SENTINEL else compressed_size
            local_offset = next(values, local_offset) if local_offset == _ZIP64_SENTINEL else local_offset
            break
        position += 4 + field_size
    return {"size": size, "compressed_size": compressed_size, "local_offset": local_offset}
