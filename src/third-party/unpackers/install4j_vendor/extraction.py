"""install4j Windows 安装器：exe4j 原生启动器的附加数据区依次是启动器配置、启动器文件与数据文件区。
配置区布局参照 Karsten Hahn 的 Exe4jConfigExtractor，数据文件区参照 aluigi 的 install4j.bms（QuickBMS）；
启动器文件区、附加语言表与数据文件的两种存放形式按 2007—2026 年的真实安装包核对。"""

import io
import lzma
import struct
import zipfile

import pefile

_CONFIGURATION_MAGIC = b"\xd5\x13\xe4\xe8"
# 魔数后的 dword：1 是安装器，其后另有 12 字节；0 是不带载荷的 exe4j 启动器；2010 年及以前的构建在这里直接是配置项数。
_TYPE_INSTALLER = 1
_TYPE_LAUNCHER = 0
_INSTALLER_HEADER_BYTES = 20
_LEGACY_HEADER_BYTES = 4
_COUNT = struct.Struct("<I")
_ENTRY = struct.Struct("<II")
# 配置项 2003 是启动器释放到临时目录的文件名，以 ; 分隔；文件区按这个顺序存放 {qword 长度, 逐字节异或 0x88 的内容}。
_LAUNCHER_FILES_KEY = 2003
_LAUNCHER_FILE_LENGTH = struct.Struct("<Q")
_LAUNCHER_XOR_TABLE = bytes(value ^ 0x88 for value in range(256))
# 数据文件区由 Java DataOutputStream 写出（大端）：先是全部 {writeUTF 名字, long 长度} 索引，再依次是各数据文件。
_DATA_MAGIC = b"\xe8\xe4\x13\xd5"
_DATA_COUNT = struct.Struct(">I")
_DATA_NAME_LENGTH = struct.Struct(">H")
_DATA_FILE_LENGTH = struct.Struct(">Q")
_ZIP_SIGNATURE = b"PK"
_PACK200_MAGIC = b"\xca\xfe\xd0\x0d"
_PACK_SUFFIX = ".pack"
_CONTROL_NAME = "i4jparams.conf"
_LAUNCHER_ROOT = "launcher/"
_INSTALLATION_ROOT = "installation/"


def extract_install4j(data: bytes, limits: dict) -> dict:  # Install4jExtraction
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
    if start + len(_CONFIGURATION_MAGIC) + _COUNT.size > end or data[start:start + len(_CONFIGURATION_MAGIC)] != _CONFIGURATION_MAGIC:
        observations.append(f"no install4j launcher configuration at 0x{start:x}; no members were obtained")
        return extraction
    configuration_type = _COUNT.unpack_from(data, start + len(_CONFIGURATION_MAGIC))[0]
    if configuration_type == _TYPE_LAUNCHER:
        observations.append("the configuration is that of a plain exe4j launcher, which carries no installer files; no members were obtained")
        return extraction
    position = start + (_INSTALLER_HEADER_BYTES if configuration_type == _TYPE_INSTALLER else _LEGACY_HEADER_BYTES)
    configuration = _read_entries(data, position, end)
    if not configuration["status"]:
        observations.append(f"the launcher configuration at 0x{position:x} runs past the payload end 0x{end:x}; no members were obtained")
        return extraction
    if _LAUNCHER_FILES_KEY not in configuration["entries"]:
        observations.append(f"the launcher configuration lists no launcher files (entry {_LAUNCHER_FILES_KEY}); no members were obtained")
        return extraction
    names_bytes = configuration["entries"][_LAUNCHER_FILES_KEY]
    try:
        names_text = names_bytes.decode("utf-8")
    except UnicodeDecodeError:
        names_text = names_bytes.decode("utf-8", "backslashreplace")
        observations.append("the launcher file list is not valid UTF-8; its names are delivered with backslash escapes")
    names = [name for name in names_text.split(";") if name]
    messages = _read_entries(data, configuration["position"], end)
    if not messages["status"]:
        observations.append(f"the message table at 0x{configuration['position']:x} runs past the payload end 0x{end:x}; no members were obtained")
        return extraction

    # Builds from 2011 on follow the default messages with a count of extra-language tables, older builds do not;
    # no header field tells them apart, so the reading whose launcher file chain lands on the data file area
    # (or on the payload end when there is none) is the one that holds.
    candidates = [messages["position"]]
    languages = _skip_language_tables(data, messages["position"], end)
    if languages["status"]:
        candidates.append(languages["position"])
    anchored = []
    for candidate in candidates:
        chain = _walk_launcher_files(data, candidate, len(names), end)
        if chain["status"] and (data[chain["position"]:chain["position"] + len(_DATA_MAGIC)] == _DATA_MAGIC
                                or not data[chain["position"]:end].strip(b"\0")):
            anchored.append(candidate)
    if len(anchored) != 1:
        observations.append(f"the {len(names)} launcher files after the message table do not end on the data file area or the payload end "
                            f"under exactly one reading of the language tables; no members were obtained")
        return extraction

    position = anchored[0]
    total_bytes = 0
    for index, name in enumerate(names):
        length = _LAUNCHER_FILE_LENGTH.unpack_from(data, position)[0]
        content_start = position + _LAUNCHER_FILE_LENGTH.size
        position = content_start + length
        member_name = _LAUNCHER_ROOT + name.replace("\\", "/")
        if len(members) == limits["max_members"]:
            observations.append(f"{member_name}: the member limit max_members is reached; it and the {len(names) - index - 1} launcher files after it "
                                "and all installation files were not recovered")
            return extraction
        if length > limits["max_member_bytes"]:
            observations.append(f"{member_name}: size {length} exceeds max_member_bytes={limits['max_member_bytes']}; not recovered")
            continue
        if total_bytes + length > limits["max_total_bytes"]:
            observations.append(f"{member_name}: size {length} exceeds the remaining max_total_bytes quota {limits['max_total_bytes'] - total_bytes}; not recovered")
            continue
        content = data[content_start:position].translate(_LAUNCHER_XOR_TABLE)
        is_pack200 = content.startswith(_PACK200_MAGIC)
        # The launcher unpacks X.jar.pack into X.jar; the member carries the name it runs under.
        if is_pack200 and member_name.endswith(_PACK_SUFFIX):
            member_name = member_name[:-len(_PACK_SUFFIX)]
        total_bytes += length
        members.append({"name": member_name, "data": content, "is_control": name == _CONTROL_NAME, "is_pack200": is_pack200})

    if data[position:position + len(_DATA_MAGIC)] != _DATA_MAGIC:
        observations.append("no data file area follows the launcher files; the installation files are not in this file")
        return extraction
    position += len(_DATA_MAGIC)
    if position + _DATA_COUNT.size > end:
        observations.append(f"the data file area at 0x{position:x} is cut off at the payload end; no installation files were obtained")
        return extraction
    count = _DATA_COUNT.unpack_from(data, position)[0]
    position += _DATA_COUNT.size
    index_entries = []
    for _ in range(count):
        if position + _DATA_NAME_LENGTH.size > end:
            break
        name_end = position + _DATA_NAME_LENGTH.size + _DATA_NAME_LENGTH.unpack_from(data, position)[0]
        if name_end + _DATA_FILE_LENGTH.size > end:
            break
        index_entries.append({"name": data[position + _DATA_NAME_LENGTH.size:name_end].decode("utf-8", "backslashreplace"),
                              "length": _DATA_FILE_LENGTH.unpack_from(data, name_end)[0]})
        position = name_end + _DATA_FILE_LENGTH.size
    if len(index_entries) != count:
        observations.append(f"the data file index declares {count} data files but runs past the payload end 0x{end:x}; no installation files were obtained")
        return extraction
    if count == 0:
        observations.append("the data file area lists no data files; the installation files are not in this file")
    for index, entry in enumerate(index_entries):
        if position + entry["length"] > end:
            observations.append(f"data file {entry['name']}: declared length {entry['length']} runs past the payload end 0x{end:x}; "
                                f"it and the {count - index - 1} data files after it were not obtained")
            break
        expansion = _expand_data_file(entry["name"], data[position:position + entry["length"]], limits, len(members), total_bytes)
        position += entry["length"]
        members.extend(expansion["members"])
        observations.extend(expansion["observations"])
        total_bytes += expansion["total_bytes"]
    else:
        if data[position:end].strip(b"\0"):
            observations.append(f"{end - position} bytes after the data files up to 0x{end:x} are not NUL padding and were not interpreted")
    return extraction


def _read_entries(data: bytes, position: int, end: int) -> dict:  # {status, position, entries}
    """{dword 项数, {dword 键, dword 长度, 内容}…}：启动器配置、默认消息表与附加语言表共用。"""
    entries: dict[int, bytes] = {}
    if position + _COUNT.size > end:
        return {"status": False, "position": position, "entries": entries}
    count = _COUNT.unpack_from(data, position)[0]
    position += _COUNT.size
    for _ in range(count):
        if position + _ENTRY.size > end:
            return {"status": False, "position": position, "entries": entries}
        key, length = _ENTRY.unpack_from(data, position)
        position += _ENTRY.size + length
        if position > end:
            return {"status": False, "position": position, "entries": entries}
        entries[key] = data[position - length:position]
    return {"status": True, "position": position, "entries": entries}


def _skip_language_tables(data: bytes, position: int, end: int) -> dict:  # {status, position}
    """{dword 表数, {dword 名长, 语言名, 消息表}…}。"""
    if position + _COUNT.size > end:
        return {"status": False, "position": position}
    count = _COUNT.unpack_from(data, position)[0]
    position += _COUNT.size
    for _ in range(count):
        if position + _COUNT.size > end:
            return {"status": False, "position": position}
        position += _COUNT.size + _COUNT.unpack_from(data, position)[0]
        table = _read_entries(data, position, end)
        if not table["status"]:
            return {"status": False, "position": position}
        position = table["position"]
    return {"status": True, "position": position}


def _walk_launcher_files(data: bytes, position: int, count: int, end: int) -> dict:  # {status, position}
    for _ in range(count):
        if position + _LAUNCHER_FILE_LENGTH.size > end:
            return {"status": False, "position": position}
        position += _LAUNCHER_FILE_LENGTH.size + _LAUNCHER_FILE_LENGTH.unpack_from(data, position)[0]
        if position > end:
            return {"status": False, "position": position}
    return {"status": True, "position": position}


def _expand_data_file(name: str, blob: bytes, limits: dict, member_count: int, total_bytes: int) -> dict:  # {members, observations, total_bytes}
    """一个数据文件是一个 ZIP，原样存放或包在 LZMA-alone 流里；成员是安装目录下的文件。"""
    members: list[dict] = []
    observations: list[str] = []
    expansion = {"members": members, "observations": observations, "total_bytes": 0}
    quota = limits["max_total_bytes"] - total_bytes
    if blob.startswith(_ZIP_SIGNATURE):
        archive_bytes = blob
    else:
        decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        try:
            archive_bytes = decompressor.decompress(blob, max_length=quota + 1)
        except lzma.LZMAError as error:
            observations.append(f"data file {name}: neither a ZIP archive nor a decodable LZMA stream ({error}); its installation files were not obtained")
            return expansion
        if len(archive_bytes) > quota:
            observations.append(f"data file {name}: expands beyond the remaining max_total_bytes quota {quota}; its installation files were not obtained")
            return expansion
        if not decompressor.eof:
            observations.append(f"data file {name}: the LZMA stream ends before its declared size; its installation files were not obtained")
            return expansion
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except Exception as error:
        observations.append(f"data file {name}: the ZIP archive cannot be opened ({type(error).__name__}: {error}); its installation files were not obtained")
        return expansion
    infos = [info for info in archive.infolist() if not info.filename.replace("\\", "/").endswith("/")]
    for index, info in enumerate(infos):
        member_name = _INSTALLATION_ROOT + info.filename.replace("\\", "/")
        if member_count + len(members) == limits["max_members"]:
            observations.append(f"{member_name}: the member limit max_members is reached; it and the {len(infos) - index - 1} files after it "
                                f"in data file {name} were not recovered")
            break
        if info.file_size > limits["max_member_bytes"]:
            observations.append(f"{member_name}: size {info.file_size} exceeds max_member_bytes={limits['max_member_bytes']}; not recovered")
            continue
        if expansion["total_bytes"] + info.file_size > quota:
            observations.append(f"{member_name}: size {info.file_size} exceeds the remaining max_total_bytes quota "
                                f"{quota - expansion['total_bytes']}; not recovered")
            continue
        try:
            content = archive.read(info)
        except Exception as error:
            observations.append(f"{member_name}: {type(error).__name__}: {error}; not recovered")
            continue
        expansion["total_bytes"] += len(content)
        members.append({"name": member_name, "data": content, "is_control": False, "is_pack200": content.startswith(_PACK200_MAGIC)})
    return expansion
