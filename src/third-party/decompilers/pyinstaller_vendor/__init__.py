"""PyInstaller CArchive 与 PYZ 成员抽取；Python 代码成员恢复为带头部的原始 .pyc，不解释字节码。"""

import marshal
import struct
import zlib

_COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_COOKIE = struct.Struct("!8sIIii64s")
_TOC_ENTRY = struct.Struct("!IIIIBc")
_PYZ_MAGIC = b"PYZ\x00"

# CArchive 里的代码条目没有 .pyc 头，cookie 只记版本号；PYZ 自带解释器的精确 magic，不查此表。
_CANONICAL_MAGIC = {
    (2, 7): 0x0A0DF303, (3, 0): 0x0A0D0C3B, (3, 1): 0x0A0D0C4F, (3, 2): 0x0A0D0C6C,
    (3, 3): 0x0A0D0C9E, (3, 4): 0x0A0D0CEE, (3, 5): 0x0A0D0D17, (3, 6): 0x0A0D0D33,
    (3, 7): 0x0A0D0D42, (3, 8): 0x0A0D0D55, (3, 9): 0x0A0D0D61, (3, 10): 0x0A0D0D6F,
    (3, 11): 0x0A0D0DA7, (3, 12): 0x0A0D0DCB, (3, 13): 0x0A0D0DF4, (3, 14): 0x0A0D0E60,
}

# 's' 按 TOC 顺序执行，最后一条才是用户脚本，之前是 bootstrap 与运行时钩子。
# 小写 'z' 是 PYZ；大写 'Z' 是内嵌 zip/egg，按数据成员原样交出。'o' 是运行时选项，没有载荷。
_CODE_TYPECODES = frozenset("smM")
_SKIPPED_TYPECODES = frozenset("o")

# PYZ TOC 条目 typecode：0 模块、1 包、2 数据、3 命名空间包（只有元数据，没有文件可交）。
_PYZ_PACKAGE = 1
_PYZ_DATA = 2
_PYZ_NAMESPACE = 3

def extract_pyinstaller(data: bytes, limits: dict) -> dict:  # PyInstallerArchive
    members = []
    observations = []
    cookie_offset = data.rfind(_COOKIE_MAGIC)
    if cookie_offset < 0 or cookie_offset + _COOKIE.size > len(data):
        observations.append("CArchive: no complete PyInstaller CArchive cookie; the input is not a PyInstaller archive; no members extracted")
        return {"members": members, "observations": observations}
    units = _read_carchive_units(data, cookie_offset, observations)
    total_bytes = 0
    for position, unit in enumerate(units):
        body = unit["body"]
        complete = True
        if unit["compressed"]:
            inflater = zlib.decompressobj()
            try:
                body = memoryview(inflater.decompress(body, limits["max_member_bytes"] + 1))
            except Exception as error:
                observations.append(f"{unit['name']}: corrupt zlib stream; member not recovered: {type(error).__name__}: {error}")
                continue
            complete = inflater.eof and not inflater.unused_data
        if "expanded_length" in unit:
            complete = complete and len(body) == unit["expanded_length"]
        if len(body) > limits["max_member_bytes"]:
            observations.append(f"{unit['name']}: expanded bytes exceed max_member_bytes={limits['max_member_bytes']}; member not recovered")
            continue
        if not complete:
            observations.append(f"{unit['name']}: member byte stream truncated, zlib stream incomplete, or length differs from the TOC declaration; member not recovered")
            continue
        if unit["kind"] == "pyz":
            if body[:4] != _PYZ_MAGIC or len(body) < 12 or body[6:8] != b"\r\n":
                observations.append(f"{unit['name']}: invalid PYZ header magic; its modules not recovered")
                continue
            units.extend(_read_pyz_units(unit["name"], body, unit["version"], observations))
            continue
        member_data = bytes(body)
        # 早期 PyInstaller 存的代码条目已带 .pyc 头；裸 code object 的第 3、4 字节不会是 \r\n。
        if unit["kind"] == "code" and body[2:4] != b"\r\n":
            member_data = unit["header"] + member_data
        if len(members) >= limits["max_members"] or total_bytes + len(member_data) > limits["max_total_bytes"]:
            limit_name = "max_members" if len(members) >= limits["max_members"] else "max_total_bytes"
            observations.append(f"{unit['name']}: reached {limit_name}={limits[limit_name]}: {len(units) - position} remaining entries from this one on not recovered (each unexpanded PYZ counts as 1)")
            break
        total_bytes += len(member_data)
        members.append({"name": unit["name"], "data": member_data, "is_control": unit["kind"] == "code", "is_entry": unit["is_entry"]})
    return {"members": members, "observations": observations}


def _read_carchive_units(data: bytes, cookie_offset: int, observations: list) -> list[dict]:
    _magic, package_length, toc_offset, toc_length, python_version, _library = _COOKIE.unpack_from(data, cookie_offset)
    package_start = cookie_offset + _COOKIE.size - package_length
    if package_start < 0:
        observations.append(f"CArchive: package length {package_length} declared by the cookie extends before the input start; no members extracted")
        return []
    # 成员与 TOC 都只能落在 cookie 之前；越界切片自然变短，由长度校验判为截断。
    package = memoryview(data)[package_start:cookie_offset]
    toc = package[toc_offset:toc_offset + toc_length]
    if python_version >= 100:
        version = (python_version // 100, python_version % 100)
    elif python_version >= 10:
        version = (python_version // 10, python_version % 10)
    else:
        version = (3, python_version)
    entries = []
    cursor = 0
    while cursor < toc_length:
        entry_length = int.from_bytes(toc[cursor:cursor + 4], "big")
        if entry_length <= _TOC_ENTRY.size or cursor + entry_length > len(toc):
            observations.append(f"CArchive TOC: TOC truncated or invalid entry length at offset {cursor}; later entries not read")
            break
        _length, offset, stored_length, expanded_length, compression, typecode = _TOC_ENTRY.unpack_from(toc, cursor)
        name = bytes(toc[cursor + _TOC_ENTRY.size:cursor + entry_length]).rstrip(b"\x00").decode("utf-8", "replace")
        entries.append((name, typecode.decode("latin-1"), offset, stored_length, expanded_length, compression))
        cursor += entry_length
    entry_index = max((index for index, entry in enumerate(entries) if entry[1] == "s"), default=-1)
    canonical_magic = _CANONICAL_MAGIC.get(version)
    units = []
    for index, (name, typecode, offset, stored_length, expanded_length, compression) in enumerate(entries):
        if typecode in _SKIPPED_TYPECODES:
            continue
        unit = {"name": name, "kind": "data", "body": package[offset:offset + stored_length],
                "compressed": compression == 1, "expanded_length": expanded_length, "is_entry": index == entry_index}
        if typecode == "z":
            unit["kind"] = "pyz"
            unit["version"] = version
        elif typecode in _CODE_TYPECODES:
            if canonical_magic is None:
                observations.append(f"{name}: Python {version[0]}.{version[1]} recorded in the cookie has no known .pyc magic; code member not recovered")
                continue
            unit["kind"] = "code"
            unit["header"] = _build_pyc_header(struct.pack("<I", canonical_magic), version)
            unit["name"] = name + ".pyc" if typecode == "s" else _name_module(name, typecode == "M")
        units.append(unit)
    return units


def _read_pyz_units(pyz_name: str, blob: memoryview, version: tuple[int, int], observations: list) -> list[dict]:
    header = _build_pyc_header(bytes(blob[4:8]), version)
    toc_offset = struct.unpack_from(">I", blob, 8)[0]
    try:
        toc = marshal.loads(blob[toc_offset:])
    except Exception as error:
        observations.append(f"{pyz_name}: corrupt marshal data in PYZ TOC; its modules not recovered: {type(error).__name__}: {error}")
        return []
    # 新版 TOC 是 {name: (typecode, offset, length)}，旧版是 [(name, (typecode, offset, length))]；marshal 交出的类型由样本字节决定。
    entries = list(toc.items()) if type(toc) is dict else toc
    if type(entries) not in (list, tuple):
        observations.append(f"{pyz_name}: PYZ TOC is not an entry sequence; its modules not recovered")
        return []
    valid_entries = [entry for entry in entries if _is_pyz_entry(entry)]
    if len(valid_entries) < len(entries):
        observations.append(f"{pyz_name}: {len(entries) - len(valid_entries)} PYZ TOC entries have an unexpected shape; these entries not recovered")
    units = []
    for raw_name, (typecode, offset, length) in valid_entries:
        if typecode == _PYZ_NAMESPACE:
            continue
        # Python 2 解释器写的 marshal 字符串在 Python 3 里读成 bytes。
        name = raw_name.decode("utf-8", "replace") if type(raw_name) is bytes else raw_name
        unit = {"name": name, "kind": "data", "body": blob[offset:offset + length],
                "compressed": True, "is_entry": False}
        if typecode != _PYZ_DATA:
            unit["kind"] = "code"
            unit["header"] = header
            unit["name"] = _name_module(name, typecode == _PYZ_PACKAGE)
        units.append(unit)
    return units


def _is_pyz_entry(entry: object) -> bool:
    # typecode 只做相等比较，取值不认识时按模块交出，成员字节仍由 zlib 校验把关。
    return (type(entry) in (tuple, list) and len(entry) == 2 and type(entry[0]) in (str, bytes)
            and type(entry[1]) in (tuple, list) and len(entry[1]) == 3
            and type(entry[1][1]) is int and type(entry[1][2]) is int)


def _build_pyc_header(magic: bytes, version: tuple[int, int]) -> bytes:
    if version >= (3, 7):
        return magic + bytes(12)
    if version >= (3, 3):
        return magic + bytes(8)
    return magic + bytes(4)


def _name_module(dotted_name: str, is_package: bool) -> str:
    path = dotted_name.replace(".", "/")
    return path + "/__init__.pyc" if is_package else path + ".pyc"
