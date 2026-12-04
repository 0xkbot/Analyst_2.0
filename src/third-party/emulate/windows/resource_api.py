import ntpath
import struct
from pathlib import Path

import pefile

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_INT32,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT16,
    TYPE_UINT32,
    TYPE_WIDE_TEXT,
    UNREADABLE_VALUE,
    declare_api,
    hex_text,
)
from emulate.guest import PERSONA_SYSTEM_DIRECTORY, normalize_module_name
from emulate.signatures import read_system_dll
from emulate.windows import file_api, memory_api

HANDLE_KIND_RESOURCE = "resource"
_ORDINAL_LIMIT = 0x10000
_MAX_NAME_CHARACTERS = 256


def install_resources(guest, module_name, image):
    """起跑前解析完宿主的资源树；guest 只看到模块名与按 type / name / language 查到的字节。"""
    entries = {}
    for type_entry in getattr(image, "DIRECTORY_ENTRY_RESOURCE", _EmptyDirectory()).entries:
        type_key = _directory_key(type_entry)
        for name_entry in getattr(type_entry, "directory", _EmptyDirectory()).entries:
            name_key = _directory_key(name_entry)
            for language_entry in getattr(name_entry, "directory", _EmptyDirectory()).entries:
                data = language_entry.data.struct
                entries[(type_key, name_key, language_entry.id)] = image.get_data(data.OffsetToData, data.Size)
    guest.resource_module = {"module_name": module_name, "entries": entries}


class _EmptyDirectory:
    entries = ()


def _directory_key(entry):
    return entry.id if entry.name is None else str(entry.name).upper()


def resource_identifier_text(character_width):
    """资源 type / name 在同一个参数位上既可能是字符串指针，也可能是小于 0x10000 的整数 ID：
    按 ID 渲染成 #<n>，不把一个可读的序号写成 <unreadable>。"""
    def format_value(guest, value):
        if value < _ORDINAL_LIMIT:
            return f"#{value}"
        text = guest.read_text(value, character_width, _MAX_NAME_CHARACTERS)
        return UNREADABLE_VALUE if text is None else f'"{text}"'
    return format_value


def _read_identifier(guest, value, character_width):
    if value < _ORDINAL_LIMIT:
        return value
    text = guest.read_text(value, character_width, _MAX_NAME_CHARACTERS)
    if text is None:
        return None
    return int(text[1:]) if text.startswith("#") and text[1:].isdigit() else text.upper()


def _find_resource(guest, hModule, name_key, type_key, language):
    if guest.resource_module is None:
        guest.record_coverage_gap("no resource host is available for this emulation")
        return 0
    if name_key is None or type_key is None:
        return 0
    for (entry_type, entry_name, entry_language), content in guest.resource_module["entries"].items():
        if entry_type == type_key and entry_name == name_key and (language == 0 or entry_language == language):
            return guest.create_handle({"kind": HANDLE_KIND_RESOURCE, "content": content, "address": 0})
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_ANSI_TEXT, resource_identifier_text(1)),
              (TYPE_ANSI_TEXT, resource_identifier_text(1))))
def FindResourceA(guest, hModule, lpName, lpType):
    return _find_resource(guest, hModule, _read_identifier(guest, lpName, 1), _read_identifier(guest, lpType, 1), 0)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_WIDE_TEXT, resource_identifier_text(2)),
              (TYPE_WIDE_TEXT, resource_identifier_text(2))))
def FindResourceW(guest, hModule, lpName, lpType):
    return _find_resource(guest, hModule, _read_identifier(guest, lpName, 2), _read_identifier(guest, lpType, 2), 0)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_ANSI_TEXT, resource_identifier_text(1)),
              (TYPE_ANSI_TEXT, resource_identifier_text(1)), (TYPE_UINT16, hex_text)))
def FindResourceExA(guest, hModule, lpType, lpName, wLanguage):
    return _find_resource(guest, hModule, _read_identifier(guest, lpName, 1), _read_identifier(guest, lpType, 1),
                          wLanguage)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_WIDE_TEXT, resource_identifier_text(2)),
              (TYPE_WIDE_TEXT, resource_identifier_text(2)), (TYPE_UINT16, hex_text)))
def FindResourceExW(guest, hModule, lpType, lpName, wLanguage):
    return _find_resource(guest, hModule, _read_identifier(guest, lpName, 2), _read_identifier(guest, lpType, 2),
                          wLanguage)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text)))
def SizeofResource(guest, hModule, hResInfo):
    record = guest.find_handle(hResInfo, HANDLE_KIND_RESOURCE)
    return 0 if record is None else len(record["content"])


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text)))
def LoadResource(guest, hModule, hResInfo):
    return hResInfo if guest.find_handle(hResInfo, HANDLE_KIND_RESOURCE) is not None else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_INTPTR, hex_text),))
def LockResource(guest, hResData):
    """资源字节复制到 guest 堆再交出地址；绝不把宿主映射或解释器 buffer 的地址交给 guest。"""
    record = guest.find_handle(hResData, HANDLE_KIND_RESOURCE)
    if record is None:
        return 0
    if record["address"]:
        return record["address"]
    address = memory_api.HeapAlloc(guest, guest.heap_base, 0, len(record["content"]))
    if not address or not guest.write_memory(address, record["content"]):
        return 0
    record["address"] = address
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def FreeResource(guest, hResData):
    return 1


def _version_resource(guest, filename):
    if filename is None:
        guest.last_error = 87
        return {"status": False}
    normalized = file_api.normalize_guest_path(filename, guest.filesystem["cwd"])
    path = guest.filesystem["entries"].get(normalized)
    if path is not None:
        content = Path(path).read_bytes()
    elif ntpath.basename(filename) == filename or normalized == \
            file_api.normalize_guest_path(ntpath.join(PERSONA_SYSTEM_DIRECTORY, ntpath.basename(filename)), ""):
        source = read_system_dll(guest.architecture, normalize_module_name(ntpath.basename(filename)))
        if not source["status"]:
            guest.last_error = 2
            return {"status": False}
        content = source["content"]
    else:
        guest.last_error = 2
        return {"status": False}
    image = None
    try:
        image = pefile.PE(data=content, fast_load=True)
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        types = getattr(image, "DIRECTORY_ENTRY_RESOURCE", _EmptyDirectory()).entries
        version = next((node for node in types if node.id == 16), None)
        if version is not None and version.directory.entries:
            languages = version.directory.entries[0].directory.entries
            if languages:
                language = next((node for node in languages if node.id == 0x409), languages[0])
                data = language.data.struct
                blob = image.get_data(data.OffsetToData, data.Size)
                if len(blob) == data.Size:
                    return {"status": True, "data": blob}
    except pefile.PEFormatError:
        guest.last_error = 193
        return {"status": False}
    finally:
        if image is not None:
            image.close()
    guest.last_error = 1813
    return {"status": False}


def _version_size(guest, filename, output):
    resource = _version_resource(guest, filename)
    if not resource["status"]:
        return 0
    blob = resource["data"]
    if output:
        if not guest.can_write_memory(output, 4):
            guest.last_error = 998
            return 0
        guest.write_memory(output, bytes(4))
    return len(blob)


@declare_api("version", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text)))
def GetFileVersionInfoSizeA(guest, lptstrFilename, lpdwHandle):
    return _version_size(guest, guest.read_text(lptstrFilename, 1, 32768), lpdwHandle)


@declare_api("version", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text)))
def GetFileVersionInfoSizeW(guest, lptstrFilename, lpdwHandle):
    return _version_size(guest, guest.read_text(lptstrFilename, 2, 32768), lpdwHandle)


def _get_version_info(guest, filename, count, output):
    resource = _version_resource(guest, filename)
    if not resource["status"]:
        return 0
    blob = resource["data"]
    size = min(count, len(blob))
    if not size or not guest.can_write_memory(output, size):
        guest.last_error = 87 if not size else 998
        return 0
    guest.write_memory(output, blob[:size])
    return 1


@declare_api("version", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def GetFileVersionInfoA(guest, lptstrFilename, dwHandle, dwLen, lpData):
    return _get_version_info(guest, guest.read_text(lptstrFilename, 1, 32768), dwLen, lpData)


@declare_api("version", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def GetFileVersionInfoW(guest, lptstrFilename, dwHandle, dwLen, lpData):
    return _get_version_info(guest, guest.read_text(lptstrFilename, 2, 32768), dwLen, lpData)


def _query_version_value(guest, block, subblock, output, output_size):
    if not guest.can_write_memory(output, guest.pointer_size) or not guest.can_write_memory(output_size, 4):
        guest.last_error = 998
        return 0
    if subblock != "\\":
        guest.unsupported_api = "VerQueryValue only models the fixed version root"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    header = guest.read_memory(block, 6)
    if header is None:
        guest.last_error = 13
        return 0
    length, value_length, kind = struct.unpack("<HHH", header)
    raw = guest.read_memory(block, length) if length >= 6 else None
    if raw is None or kind != 0 or value_length != 52:
        guest.last_error = 13
        return 0
    end = next((offset for offset in range(6, length - 1, 2) if raw[offset:offset + 2] == b"\0\0"), None)
    if end is None or raw[6:end] != "VS_VERSION_INFO".encode("utf-16-le"):
        guest.last_error = 13
        return 0
    value_offset = (end + 5) & ~3
    if value_offset + 52 > length or raw[value_offset:value_offset + 4] != b"\xbd\x04\xef\xfe":
        guest.last_error = 13
        return 0
    guest.write_pointer(output, block + value_offset)
    guest.write_memory(output_size, struct.pack("<I", 52))
    return 1


@declare_api("version", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def VerQueryValueA(guest, pBlock, lpSubBlock, lplpBuffer, puLen):
    return _query_version_value(guest, pBlock, guest.read_text(lpSubBlock, 1, 32768), lplpBuffer, puLen)


@declare_api("version", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def VerQueryValueW(guest, pBlock, lpSubBlock, lplpBuffer, puLen):
    return _query_version_value(guest, pBlock, guest.read_text(lpSubBlock, 2, 32768), lplpBuffer, puLen)
