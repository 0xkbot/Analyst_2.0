"""InstallShield setup.exe：载荷在最后一节之后的附加数据区，前面可能有一段 NB10 CodeView 记录。成员表有四种：
"InstallShield\\0" 头（312 字节属性项）、"ISSetupStream\\0" 头（24 字节属性项加 UTF-16 名字）、ANSI 明文串与带文件数的
UTF-16 明文串（名称、目标、版本、长度四个串）。外壳格式参照 lifenjoiner/ISx（MIT）与 hifi/iss_extract，
按 2003—2026 年的真实安装包核对；载荷里的 InstallShield 压缩柜由 iscab 展开。"""

import re
import struct
import zlib

import numpy as np
import pefile

from .iscab import expand_iscab

_SIGNATURES = (b"InstallShield\0", b"ISSetupStream\0")
_HEADER = struct.Struct("<14sHI26x")
# "InstallShield\0" 的属性项：名字、加密标志、长度、inflate 标志。
_LEGACY_ENTRY = struct.Struct("<260sI4xI8xH30x")
# "ISSetupStream\0" 的属性项：名字字节数、加密标志、长度、inflate 标志；type 4 其后另有 24 字节。
_STREAM_ENTRY = struct.Struct("<II2xI8xH")
_STREAM_TYPES = (2, 3, 4)
_STREAM_TYPE_EXTRA = {4: 24}
_FILE_COUNT = struct.Struct("<I")
# NB10 CodeView 记录：签名与 12 字节之后是 NUL 结尾的 PDB 路径，再以 NUL 补齐到成员表。
_CODEVIEW_SIGNATURE = b"NB10"
_CODEVIEW_PATH_OFFSET = 16
_PLAIN_FIELD_LIMIT = 0x200
_PLAIN_VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")
_PLAIN_LENGTH = re.compile(r"[0-9]+")
# 加密：密钥是种子字节逐个异或这四字节；每字节循环左移 4 位后异或密钥再取反。
# 标志含 0x4 时密钥在每个 1024 字节块内从头开始，只含 0x2 时按整个成员连续取密钥。
_KEY_MASK = np.frombuffer(bytes([0x13, 0x35, 0x86, 0x07]), dtype=np.uint8)
_FLAG_BLOCK_KEY = 0x4
_FLAG_WHOLE_KEY = 0x2
_KEY_BLOCK_BYTES = 1024
_ROTATE_TABLE = bytes(((value << 4) | (value >> 4)) & 0xFF for value in range(256))
_CABINET_NAME = re.compile(r"(?i)data(\d+)\.(hdr|cab)")
_CABINET_SIGNATURE = b"ISc("
# 启动控制：InstallScript 与 Basic MSI 工程的 Setup.ini（[Startup] 节，ANSI 或 UTF-16LE），
# Suite / Advanced UI 工程的 Setup.xml（根元素 Setup，命名空间 installshield/<年份>/bootstrap）。
_LAUNCHER_SETTINGS_NAME = "setup.ini"
_LAUNCHER_STARTUP_SECTIONS = (b"[Startup]", "[Startup]".encode("utf-16-le"))
_SUITE_DEFINITION_NAME = "setup.xml"
_SUITE_DEFINITION_ROOT = re.compile(rb'<Setup\b[^>]*\bxmlns="installshield/\d+/bootstrap"')
_ESCAPED_NAME = {False: "the member name is not ASCII and declares no code page; delivered with backslash escapes",
                 True: "the member name is not valid UTF-16; delivered with backslash escapes"}


def extract_installshield(data: bytes, limits: dict) -> dict:  # InstallShieldExtraction
    members: list[dict] = []
    observations: list[str] = []
    extraction = {"members": members, "observations": observations}
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as error:
        observations.append(f"PE structure is corrupt ({type(error).__name__}: {error}); no members were obtained")
        return extraction
    start = max((section.PointerToRawData + section.SizeOfRawData for section in pe.sections), default=0)
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    security_index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    certificate_offset = directories[security_index].VirtualAddress if len(directories) > security_index else 0
    end = certificate_offset if start <= certificate_offset <= len(data) else len(data)
    if data[start:start + len(_CODEVIEW_SIGNATURE)] == _CODEVIEW_SIGNATURE:
        path_end = data.find(b"\0", start + _CODEVIEW_PATH_OFFSET, end)
        if path_end != -1:
            start = path_end
            while start < end and data[start] == 0:
                start += 1

    if data[start:start + len(_SIGNATURES[0])] in _SIGNATURES:
        table = _read_header_table(data, start, end)
    else:
        # 与 ISx 一样两种明文表都试：ANSI 表首项不成立时才按开头带文件数的 UTF-16 表读。
        table = _read_plain_table(data, start, end, False)
        if not table["entries"] and not table["observations"]:
            table = _read_plain_table(data, start, end, True)
    observations.extend(table["observations"])
    if not table["entries"]:
        if not table["observations"]:
            observations.append(f"no InstallShield member table at 0x{start:x}; no members were obtained")
        return extraction

    # 压缩柜的头与各卷按所在目录分组，展开后只交出柜内文件，柜文件本身不交出。
    cabinet_headers: dict[str, dict] = {}
    cabinet_volumes: dict[str, dict[int, bytes]] = {}
    total_bytes = 0
    for entry in table["entries"]:
        name = entry["name"]
        directory, _, base_name = name.rpartition("/")
        cabinet_name = _CABINET_NAME.fullmatch(base_name)
        if entry["length"] > limits["max_member_bytes"]:
            observations.append(f"{name}: declared size {entry['length']} exceeds max_member_bytes={limits['max_member_bytes']}; not recovered")
            continue
        # 压缩柜文件不作为成员交出，不占成员数与总额度；其余成员在读取前按声明长度核对。
        expansion_limit = limits["max_member_bytes"]
        if not cabinet_name:
            if len(members) == limits["max_members"]:
                observations.append(f"{name}: the member limit max_members is reached; it and the members after it were not recovered")
                break
            expansion_limit = min(expansion_limit, limits["max_total_bytes"] - total_bytes)
            if "inflate" not in entry and entry["length"] > expansion_limit:
                observations.append(f"{name}: declared size {entry['length']} exceeds the remaining max_total_bytes quota {expansion_limit}; not recovered")
                continue
        content = _decode_entry(data, entry, expansion_limit)
        if "detail" in content:
            observations.append(f"{name}: {content['detail']}; not recovered")
            continue
        if cabinet_name and content["data"].startswith(_CABINET_SIGNATURE):
            if cabinet_name.group(2).lower() == "hdr":
                cabinet_headers[directory] = {"name": name, "data": content["data"]}
            else:
                cabinet_volumes.setdefault(directory, {})[int(cabinet_name.group(1))] = content["data"]
            continue
        if cabinet_name and len(members) == limits["max_members"]:
            observations.append(f"{name}: the member limit max_members is reached; it and the members after it were not recovered")
            break
        if cabinet_name and total_bytes + len(content["data"]) > limits["max_total_bytes"]:
            observations.append(f"{name}: size {len(content['data'])} exceeds the remaining max_total_bytes quota "
                                f"{limits['max_total_bytes'] - total_bytes}; not recovered")
            continue
        total_bytes += len(content["data"])
        lowered_name = base_name.lower()
        is_control = ((lowered_name == _LAUNCHER_SETTINGS_NAME and any(section in content["data"] for section in _LAUNCHER_STARTUP_SECTIONS))
                      or (lowered_name == _SUITE_DEFINITION_NAME and _SUITE_DEFINITION_ROOT.search(content["data"]) is not None))
        members.append({"name": name, "data": content["data"], "is_control": is_control})

    for directory in sorted(cabinet_volumes.keys() - cabinet_headers.keys()):
        observations.append(f"{directory + '/' if directory else ''}data*.cab: the InstallShield cabinet volumes carry no separate header file; "
                            "their files were not obtained")
    for directory, header in cabinet_headers.items():
        expansion = expand_iscab(header["data"], cabinet_volumes.get(directory, {}), {
            "max_members": limits["max_members"] - len(members), "max_member_bytes": limits["max_member_bytes"],
            "max_total_bytes": limits["max_total_bytes"] - total_bytes})
        observations.extend(f"{header['name']}: {observation}" for observation in expansion["observations"])
        for file in expansion["files"]:
            total_bytes += len(file["data"])
            members.append({"name": f"{directory}/{file['name']}" if directory else file["name"], "data": file["data"], "is_control": False})
    return extraction


def _read_header_table(data: bytes, start: int, end: int) -> dict:  # {entries, observations}
    """条目为 {name, offset, length}，加密时另有 key_period（block 或 whole）与 seed，需要 inflate 时另有 inflate。"""
    entries: list[dict] = []
    observations: list[str] = []
    if end - start < _HEADER.size:
        observations.append(f"the member table header at 0x{start:x} runs past 0x{end:x}; no members were obtained")
        return {"entries": entries, "observations": observations}
    signature, count, stream_type = _HEADER.unpack_from(data, start)
    is_stream = signature == _SIGNATURES[1]
    if is_stream and stream_type not in _STREAM_TYPES:
        observations.append(f"ISSetupStream member table type {stream_type} at 0x{start:x} is not a known layout; no members were obtained")
        return {"entries": entries, "observations": observations}
    position = start + _HEADER.size
    for index in range(count):
        if is_stream:
            if position + _STREAM_ENTRY.size > end:
                observations.append(f"member table entry {index} at 0x{position:x} runs past 0x{end:x}; it and the {count - index - 1} entries after it were not obtained")
                return {"entries": entries, "observations": observations}
            name_bytes, flags, length, inflate = _STREAM_ENTRY.unpack_from(data, position)
            name_start = position + _STREAM_ENTRY.size + _STREAM_TYPE_EXTRA.get(stream_type, 0)
            position = name_start + name_bytes
            if position > end:
                observations.append(f"the name of member table entry {index} runs past 0x{end:x}; it and the {count - index - 1} entries after it were not obtained")
                return {"entries": entries, "observations": observations}
            decoded = _decode_name(data[name_start:position], True)
            # 密钥由名字的 UTF-8 派生；名字不是合法 UTF-16 时派生不出可信的密钥。
            seed = b"" if decoded["is_escaped"] else decoded["text"].rstrip("\0").encode("utf-8")
        else:
            if position + _LEGACY_ENTRY.size > end:
                observations.append(f"member table entry {index} at 0x{position:x} runs past 0x{end:x}; it and the {count - index - 1} entries after it were not obtained")
                return {"entries": entries, "observations": observations}
            raw_name, flags, length, inflate = _LEGACY_ENTRY.unpack_from(data, position)
            position += _LEGACY_ENTRY.size
            seed = raw_name.split(b"\0", 1)[0]
            decoded = _decode_name(seed, False)
        name = decoded["text"].rstrip("\0").replace("\\", "/")
        if decoded["is_escaped"]:
            observations.append(f"{name}: {_ESCAPED_NAME[is_stream]}")
        if position + length > end:
            observations.append(f"{name}: declared span 0x{position:x}+{length} runs past 0x{end:x}; it and the {count - index - 1} members after it were not obtained")
            return {"entries": entries, "observations": observations}
        entry = {"name": name, "offset": position, "length": length}
        if flags & (_FLAG_BLOCK_KEY | _FLAG_WHOLE_KEY):
            entry["key_period"] = "block" if flags & _FLAG_BLOCK_KEY else "whole"
            entry["seed"] = seed
        if inflate:
            entry["inflate"] = True
        entries.append(entry)
        position += length
    observations.extend(_check_table_end(data, position, end))
    return {"entries": entries, "observations": observations}


def _read_plain_table(data: bytes, start: int, end: int, wide: bool) -> dict:  # {entries, observations}
    """明文串表的每项是名称、目标、版本、长度四个 NUL 结尾的串，后接原样数据；成员名取目标（相对安装介质根的路径）。
    UTF-16 表开头 4 字节是文件数，读满文件数为止；ANSI 表读到下一项不再成立为止。首项不成立时不是这种表，不写观察。"""
    entries: list[dict] = []
    observations: list[str] = []
    unit = 2 if wide else 1
    terminator = b"\0" * unit
    position = start + _FILE_COUNT.size if wide else start
    count = _FILE_COUNT.unpack_from(data, start)[0] if wide and end - start >= _FILE_COUNT.size else 0
    while not wide or len(entries) < count:
        fields = []
        field_start = position
        for _ in range(4):
            field_end = position
            while field_end + unit <= end and field_end - position < _PLAIN_FIELD_LIMIT * unit and data[field_end:field_end + unit] != terminator:
                field_end += unit
            if field_end + unit > end or data[field_end:field_end + unit] != terminator:
                break
            fields.append(_decode_name(data[position:field_end], wide))
            position = field_end + unit
        if (len(fields) < 4 or not fields[1]["text"] or not _PLAIN_VERSION.fullmatch(fields[2]["text"])
                or not _PLAIN_LENGTH.fullmatch(fields[3]["text"])):
            position = field_start
            if wide and entries:
                observations.append(f"member table entry {len(entries)} at 0x{position:x} is not a name, target, version and length record; "
                                    f"it and the {count - len(entries) - 1} entries after it were not obtained")
                return {"entries": entries, "observations": observations}
            break
        name = fields[1]["text"].replace("\\", "/")
        if fields[1]["is_escaped"]:
            observations.append(f"{name}: {_ESCAPED_NAME[wide]}")
        length = int(fields[3]["text"])
        if position + length > end:
            observations.append(f"{name}: declared span 0x{position:x}+{length} runs past 0x{end:x}; it and the members after it were not obtained")
            return {"entries": entries, "observations": observations}
        entries.append({"name": name, "offset": position, "length": length})
        position += length
    if entries:
        observations.extend(_check_table_end(data, position, end))
    return {"entries": entries, "observations": observations}


def _check_table_end(data: bytes, position: int, end: int) -> list[str]:
    # 成员表之后到证书表或文件尾只有 NUL 补齐；其它内容不属于任何已读出的成员。
    if data[position:end].strip(b"\0"):
        return [f"0x{position:x}..0x{end:x} after the member table holds content that belongs to no member; it was not obtained"]
    return []


def _decode_name(raw: bytes, wide: bool) -> dict:  # {text, is_escaped}
    # 单字节名字没有代码页声明，只按 ASCII 读；解不开的字节以反斜杠转义交出。
    encoding = "utf-16-le" if wide else "ascii"
    try:
        return {"text": raw.decode(encoding), "is_escaped": False}
    except UnicodeDecodeError:
        return {"text": raw.decode(encoding, "backslashreplace"), "is_escaped": True}


def _decode_entry(data: bytes, entry: dict, max_bytes: int) -> dict:  # {data} 或 {detail}
    content = data[entry["offset"]:entry["offset"] + entry["length"]]
    if "key_period" in entry:
        if not entry["seed"]:
            return {"detail": "it is encrypted with a key derived from its name, and no usable name bytes are available"}
        key = np.frombuffer(entry["seed"], dtype=np.uint8) ^ np.resize(_KEY_MASK, len(entry["seed"]))
        period = key[np.arange(_KEY_BLOCK_BYTES) % len(key)] if entry["key_period"] == "block" else key
        content = (np.frombuffer(content.translate(_ROTATE_TABLE), dtype=np.uint8) ^ np.resize(~period, len(content))).tobytes()
    if "inflate" in entry:
        inflater = zlib.decompressobj()
        try:
            content = inflater.decompress(content, max_bytes + 1)
        except Exception as error:
            return {"detail": f"its zlib stream does not inflate ({type(error).__name__}: {error})"}
        if len(content) > max_bytes:
            return {"detail": f"it inflates beyond the {max_bytes}-byte limit (max_member_bytes or the remaining max_total_bytes quota)"}
        if not inflater.eof:
            return {"detail": "its zlib stream ends before the end marker"}
    return {"data": content}
