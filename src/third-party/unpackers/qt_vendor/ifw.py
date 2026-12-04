"""Qt Installer Framework：installerbase stub 之后追加的二进制数据。
布局取自 IFW 源码 src/libs/installer/binarycontent.cpp、binaryformat.cpp 与 fileio.cpp。"""

import struct
from xml.etree import ElementTree

from .quota import MemberQuota
from .rcc import ENTRY_SIZE_TIMESTAMPED, ENTRY_SIZE_V1, _FormatError, expand_record, measure_record, read_tree, resolve_entries

# BinaryContent::MagicCookie；运行时 findMagicCookie 只在文件尾 1 MiB 内向前找，Windows 签名证书接在 cookie 之后。
_MAGIC_COOKIE = struct.pack("<Q", 0xC2630A1C99D668F8)
_COOKIE_SEARCH_BYTES = 1024 * 1024
# cookie 结束处向前：cookie、marker、数据段总长、元数据资源数各 8 字节，operations 与集合索引范围各 16 字节，
# 两者之间是每个元数据资源一个范围。
_TRAILER_FIXED_BYTES = 64
_RANGE_BYTES = 16
_RCC_MAGIC = b"qres"
_METADATA_PREFIX = "metadata/"
_COMPONENTS_PREFIX = "components/"
_CONFIG_PATH = "installer-config/config.xml"
_UPDATES_PATH = "Updates.xml"


def extract_qt_ifw(data: bytes, limits: dict) -> dict:  # QtIfwExtraction
    members = []
    observations = []
    extraction = {"members": members, "observations": observations}
    cookie_offset = data.rfind(_MAGIC_COOKIE, max(0, len(data) - _COOKIE_SEARCH_BYTES))
    if cookie_offset < 0:
        observations.append("Qt Installer Framework magic cookie not found in the last 1 MiB; neither members nor control files were obtained")
        return extraction
    # BinaryContent::binaryLayout：范围以 stub 末端为基址，stub 末端是 cookie 结束处减数据段总长。
    content_end = cookie_offset + len(_MAGIC_COOKIE)
    try:
        metadata_count = _read_int64(data, content_end - 32)
        trailer_start = content_end - _TRAILER_FIXED_BYTES - metadata_count * _RANGE_BYTES
        if metadata_count < 0 or trailer_start < 0:
            raise _FormatError(f"metadata resource count {metadata_count} does not fit before the cookie")
        content_size = _read_int64(data, content_end - 24)
        executable_end = content_end - content_size
        if not 0 <= executable_end <= trailer_start:
            raise _FormatError(f"binary content size {content_size} does not fit in the file")
        collection_index = _read_range(data, trailer_start, executable_end)
        metadata_resources = [_read_range(data, trailer_start + _RANGE_BYTES * (index + 1), executable_end)
                              for index in range(metadata_count)]
    except _FormatError as error:
        observations.append(f"binary content trailer ending at 0x{content_end:x}: {error}; neither members nor control files were obtained")
        return extraction

    quota = MemberQuota(limits)
    for index, resource in enumerate(metadata_resources):
        if quota.full:
            break
        blob = data[resource["start"]:resource["start"] + resource["size"]]
        # rcc -binary：大端头给出版本与树、数据、名称三表的偏移。
        try:
            if blob[:4] != _RCC_MAGIC or len(blob) < 20:
                raise _FormatError("not a qres binary resource")
            version, tree_offset, data_offset, names_offset = struct.unpack_from(">4I", blob, 4)
            if not 1 <= version <= 3:
                raise _FormatError(f"unsupported qres version {version}")
            entry_size = ENTRY_SIZE_V1 if version == 1 else ENTRY_SIZE_TIMESTAMPED
            entries = resolve_entries(blob, read_tree(blob, tree_offset, entry_size), names_offset, data_offset)
        except _FormatError as error:
            observations.append(f"metadata resource {index} at 0x{resource['start']:x}: {error}; its files were not obtained")
            continue
        for entry in entries:
            name = _METADATA_PREFIX + entry["path"]
            stored = blob[entry["record_offset"]:entry["record_offset"] + entry["stored_size"]]
            measured = measure_record(stored, entry["flags"])
            if not measured["status"]:
                observations.append(f"{name}: {measured['detail']}; not obtained")
                continue
            admitted = quota.admit(name, measured["size"])
            if not admitted["status"]:
                observations.append(f"{name}: {admitted['detail']}")
                if quota.full:
                    break
                continue
            expanded = expand_record(stored, entry["flags"], measured["size"])
            if not expanded["status"]:
                observations.append(f"{name}: {expanded['detail']}; not obtained")
                continue
            members.append({"name": name, "data": expanded["content"]})

    # ResourceCollectionManager::read：索引是 (集合名, 集合段) 表，集合段是 (资源名, 资源范围) 表；索引读完才交出载荷。
    resources = []
    try:
        position = collection_index["start"]
        collection_count = _read_int64(data, position)
        position += 8
        if not 0 <= collection_count <= collection_index["size"] // (8 + _RANGE_BYTES):
            raise _FormatError(f"collection count {collection_count} does not fit in the index")
        for _ in range(collection_count):
            collection_name = _read_byte_array(data, position)
            position += 8 + len(collection_name)
            segment = _read_range(data, position, executable_end)
            position += _RANGE_BYTES
            cursor = segment["start"]
            resource_count = _read_int64(data, cursor)
            cursor += 8
            if not 0 <= resource_count <= segment["size"] // (8 + _RANGE_BYTES):
                raise _FormatError(f"resource count {resource_count} does not fit in collection segment 0x{segment['start']:x}")
            for _ in range(resource_count):
                resource_name = _read_byte_array(data, cursor)
                cursor += 8 + len(resource_name)
                resources.append({"name": f"{collection_name.decode('utf-8', 'replace')}/{resource_name.decode('utf-8', 'replace')}",
                                  **_read_range(data, cursor, executable_end)})
                cursor += _RANGE_BYTES
    except _FormatError as error:
        observations.append(f"component collection index: {error}; component payloads were not obtained")
        resources = []
    for resource in resources:
        if quota.full:
            break
        name = _COMPONENTS_PREFIX + resource["name"]
        admitted = quota.admit(name, resource["size"])
        if admitted["status"]:
            members.append({"name": name, "data": data[resource["start"]:resource["start"] + resource["size"]]})
        else:
            observations.append(f"{name}: {admitted['detail']}")

    # 控制身份只来自 config.xml 与 Updates.xml 的声明；二者本身总是控制成员。
    declaring_names = {_METADATA_PREFIX + _CONFIG_PATH, _METADATA_PREFIX + _UPDATES_PATH}
    control_names = set(declaring_names)
    for member in members:
        if member["name"] not in declaring_names:
            continue
        try:
            root = ElementTree.fromstring(member["data"])
        except Exception as error:
            observations.append(f"{member['name']} could not be parsed as XML ({error}); scripts it declares were not marked as control scripts")
            continue
        if member["name"] == _METADATA_PREFIX + _CONFIG_PATH:
            control_names.update(f"{_METADATA_PREFIX}installer-config/{element.text.strip()}"
                                 for element in root.iter("ControlScript") if element.text)
        else:
            for package in root.iter("PackageUpdate"):
                package_name = (package.findtext("Name") or "").strip()
                control_names.update(f"{_METADATA_PREFIX}{package_name}/{element.text.strip()}"
                                     for element in package.iter("Script") if package_name and element.text)
    # 控制成员是安装器携带的原文，原样交出字节。
    for member in members:
        member["is_control"] = member["name"] in control_names
    return extraction


def _read_int64(data: bytes, offset: int) -> int:
    if not 0 <= offset <= len(data) - 8:
        raise _FormatError(f"int64 at 0x{offset:x} lies outside the file")
    return struct.unpack_from("<q", data, offset)[0]


def _read_range(data: bytes, offset: int, base: int) -> dict:  # {start, size}
    start = base + _read_int64(data, offset)
    size = _read_int64(data, offset + 8)
    if start < 0 or size < 0 or start + size > len(data):
        raise _FormatError(f"range declared at 0x{offset:x} lies outside the file")
    return {"start": start, "size": size}


def _read_byte_array(data: bytes, offset: int) -> bytes:
    size = _read_int64(data, offset)
    if not 0 <= size <= len(data) - offset - 8:
        raise _FormatError(f"byte array at 0x{offset:x} runs past the file")
    return data[offset + 8:offset + 8 + size]
