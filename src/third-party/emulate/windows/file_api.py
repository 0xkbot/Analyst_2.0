import ntpath
import os
import struct
import tempfile

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_BOOL8,
    TYPE_INT32,
    TYPE_INT64,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT32,
    TYPE_WIDE_TEXT,
    ansi_text,
    decimal_text,
    declare_api,
    enumeration_text,
    flags_text,
    hex_text,
    pointer_target_text,
)
from emulate.guest import (
    HANDLE_KIND_CONSOLE,
    HANDLE_KIND_DEVICE,
    HANDLE_KIND_EVENT,
    HANDLE_KIND_MAPPING,
    PERSONA_PROFILE_DIRECTORY,
    PERSONA_PROGRAM_DATA_DIRECTORY,
    PERSONA_ROAMING_DIRECTORY,
    PERSONA_SYSTEM_DIRECTORY,
    PERSONA_TEMP_DIRECTORY,
    PERSONA_WINDOWS_DIRECTORY,
)
from emulate.protocol import (
    EMULATION_FILE_RESOLUTION_CREATED,
    EMULATION_FILE_RESOLUTION_HANDLE_EXHAUSTED,
    EMULATION_FILE_RESOLUTION_NAME,
    EMULATION_FILE_RESOLUTION_PATH,
    EMULATION_FILE_RESOLUTION_UNRESOLVED,
)
from emulate.windows import console_api, device_api, string_api

HANDLE_KIND_FILE = "file"

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_READ_DATA = 1
FILE_WRITE_DATA = 2
FILE_APPEND_DATA = 4
_DELETE = 0x10000
_SYNCHRONIZE = 0x100000
_SHARED_FILE_ACCESS = FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | 0x20 | _DELETE
_FILE_SUPERSEDE, _FILE_OPEN, _FILE_CREATE, _FILE_OPEN_IF, _FILE_OVERWRITE, _FILE_OVERWRITE_IF = range(6)
_FILE_OPENED, _FILE_CREATED, _FILE_OVERWRITTEN = 1, 2, 3
_STATUS_ACCESS_VIOLATION = 0xC0000005
_STATUS_INVALID_HANDLE = 0xC0000008
_STATUS_INVALID_PARAMETER = 0xC000000D
_STATUS_END_OF_FILE = 0xC0000011
_STATUS_ACCESS_DENIED = 0xC0000022
_STATUS_OBJECT_NAME_INVALID = 0xC0000033
_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
_STATUS_OBJECT_NAME_COLLISION = 0xC0000035
_STATUS_SHARING_VIOLATION = 0xC0000043
_STATUS_NOT_SUPPORTED = 0xC00000BB
_WIN32_FILE_ERRORS = {_STATUS_ACCESS_VIOLATION: 998, _STATUS_INVALID_HANDLE: 6, _STATUS_INVALID_PARAMETER: 87,
                      _STATUS_END_OF_FILE: 38, _STATUS_ACCESS_DENIED: 5, _STATUS_OBJECT_NAME_INVALID: 123,
                      _STATUS_OBJECT_NAME_NOT_FOUND: 2, _STATUS_OBJECT_NAME_COLLISION: 80,
                      _STATUS_SHARING_VIOLATION: 32, _STATUS_NOT_SUPPORTED: 50, 0xC000011F: 4,
                      0xC0000103: 267, 0xC0000079: 1338, 0xC000003B: 161}
_ACCESS_SYMBOLS = {GENERIC_READ: "GENERIC_READ", GENERIC_WRITE: "GENERIC_WRITE"}
CREATE_NEW = 1
CREATE_ALWAYS = 2
OPEN_EXISTING = 3
OPEN_ALWAYS = 4
TRUNCATE_EXISTING = 5
_DISPOSITION_SYMBOLS = {CREATE_NEW: "CREATE_NEW", CREATE_ALWAYS: "CREATE_ALWAYS", OPEN_EXISTING: "OPEN_EXISTING",
                        OPEN_ALWAYS: "OPEN_ALWAYS", TRUNCATE_EXISTING: "TRUNCATE_EXISTING"}
_NATIVE_DISPOSITIONS = {CREATE_NEW: _FILE_CREATE, CREATE_ALWAYS: _FILE_OVERWRITE_IF,
                        OPEN_EXISTING: _FILE_OPEN, OPEN_ALWAYS: _FILE_OPEN_IF, TRUNCATE_EXISTING: _FILE_OVERWRITE}

INVALID_HANDLE_VALUE = -1
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
INVALID_SET_FILE_POINTER = 0xFFFFFFFF
FILE_ATTRIBUTE_NORMAL = 0x00000080
ERROR_FILE_NOT_FOUND = 2
_FILE_BEGIN, _FILE_CURRENT, _FILE_END = 0, 1, 2
_SEEK_SYMBOLS = {_FILE_BEGIN: "FILE_BEGIN", _FILE_CURRENT: "FILE_CURRENT", _FILE_END: "FILE_END"}
_MAX_OPEN_FILES = 256
_MAX_PATH_CHARACTERS = 1024

_ACCESS = (TYPE_UINT32, flags_text(_ACCESS_SYMBOLS))
_DISPOSITION = (TYPE_UINT32, enumeration_text(_DISPOSITION_SYMBOLS))



@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ())
def AreFileApisANSI(guest):
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT32, decimal_text),))
def SetHandleCount(guest, uNumber):
    return uNumber


def normalize_guest_path(path, cwd):
    """归一到大写的完整 guest 路径，作为投影表的查找键。"""
    return _full_guest_path(path, cwd).upper()


def _full_guest_path(path, cwd):
    """保留大小写的完整 guest 路径：相对路径按 cwd 拼接，\\\\?\\ 前缀与 . / .. 折掉。"""
    text = path.replace("/", "\\").removeprefix("\\\\?\\").removeprefix("\\??\\")
    if text.upper().startswith("\\DEVICE\\HARDDISKVOLUME1\\"):
        text = "C:\\" + text[len("\\Device\\HarddiskVolume1\\"):]
    if not ntpath.isabs(text) and ":" not in text[:2]:
        text = ntpath.join(cwd, text)
    return ntpath.normpath(text)


def install_projection(guest, filesystem, host_files_dir, content_path):
    """只登记路径路由：这里不打开、不预读任何宿主副本，也不为登记路径建立 guest 内存。

    module_path 按契约就是被仿真这份字节在 guest 里的完整路径，所以它直接登记到 content_path——
    样本「打开自己」是常见写法，调用方不必把这条对应关系再抄进 entries。"""
    guest.filesystem["cwd"] = filesystem["cwd"]
    guest.filesystem["module_path"] = filesystem["module_path"]
    guest.filesystem["host_files_dir"] = host_files_dir
    module_key = normalize_guest_path(filesystem["module_path"], filesystem["cwd"])
    guest.filesystem["entries"][module_key] = content_path
    guest.filesystem["names"][ntpath.basename(module_key)] = content_path
    for entry in filesystem["entries"]:
        register_projected_file(guest, entry["guest_path"], entry["host_path"])


def register_projected_file(guest, guest_path, host_path):
    """登记一条 guest 路径到宿主副本的投影；按文件名兜底时先登记者优先。"""
    key = normalize_guest_path(guest_path, guest.filesystem["cwd"])
    guest.filesystem["entries"][key] = host_path
    guest.filesystem["names"].setdefault(ntpath.basename(key), host_path)


def _record_request(guest, api_name, guest_path, resolution):
    guest.file_requests.append({"api": api_name, "guest_path": guest_path, "resolution": resolution})


def _create_host_copy(guest):
    directory = guest.filesystem["host_files_dir"]
    descriptor, host_path = tempfile.mkstemp(prefix="created_", dir=directory)
    os.close(descriptor)
    return host_path


def _file_access(access):
    mapped = access & 0x0FFFFFFF
    for flag, rights in ((GENERIC_READ, 0x120089), (GENERIC_WRITE, 0x120116),
                         (0x20000000, 0x1200A0), (0x10000000, 0x1F01FF)):
        if access & flag:
            mapped |= rights
    return mapped


def _file_not_supported(guest, detail):
    guest.record_coverage_gap(detail)
    return _STATUS_NOT_SUPPORTED


def _file_error(guest, status):
    guest.last_error = _WIN32_FILE_ERRORS[status]


def file_share_conflict(record, access, share):
    if not access & _SHARED_FILE_ACCESS or not record["access"] & _SHARED_FILE_ACCESS:
        return False
    return any(access & rights and not record["share"] & bit or record["access"] & rights and not share & bit
               for rights, bit in ((FILE_READ_DATA | 0x20, 1), (FILE_WRITE_DATA | FILE_APPEND_DATA, 2), (_DELETE, 4)))


def _open_file_state(guest, api_name, guest_path, access, disposition, share, synchronous, inherit=False):
    """The sole file-open operation; both API layers consume its handle and creation information."""
    if not guest_path:
        _record_request(guest, api_name, "", EMULATION_FILE_RESOLUTION_UNRESOLVED)
        return {"status": _STATUS_OBJECT_NAME_INVALID, "information": 0}
    if disposition not in range(6) or share & ~7 or access & ~0x1F01FF:
        return {"status": _STATUS_INVALID_PARAMETER, "information": 0}
    native = guest_path.upper()
    if native in ("\\DEVICE\\KSECDD", "\\\\.\\KSECDD", "\\??\\KSECDD", "\\DEVICE\\CNG", "\\\\.\\CNG", "\\??\\CNG"):
        return device_api.open_device(guest, guest_path, access, disposition, share, synchronous, inherit)
    if native.startswith("\\\\.\\") or native.startswith("\\??\\") and not ntpath.splitdrive(guest_path[4:])[0] \
            or native.startswith("\\DEVICE\\") and not native.startswith("\\DEVICE\\HARDDISKVOLUME1\\"):
        _record_request(guest, api_name, guest_path, EMULATION_FILE_RESOLUTION_UNRESOLVED)
        return {"status": _STATUS_OBJECT_NAME_NOT_FOUND, "information": 0}
    normalized = normalize_guest_path(guest_path, guest.filesystem["cwd"])
    file_path = _full_guest_path(guest_path, guest.filesystem["cwd"])
    if sum(1 for record in guest.handles.values() if record["kind"] == HANDLE_KIND_FILE) >= _MAX_OPEN_FILES:
        _record_request(guest, api_name, guest_path, EMULATION_FILE_RESOLUTION_HANDLE_EXHAUSTED)
        return {"status": 0xC000011F, "information": 0}
    host_path = guest.filesystem["entries"].get(normalized)
    resolution = EMULATION_FILE_RESOLUTION_PATH
    if host_path is None and disposition == _FILE_OPEN and not access & (FILE_WRITE_DATA | FILE_APPEND_DATA | _DELETE):
        host_path = guest.filesystem["names"].get(ntpath.basename(normalized))
        resolution = EMULATION_FILE_RESOLUTION_NAME
    exists = host_path is not None
    if not exists and disposition in (_FILE_OPEN, _FILE_OVERWRITE):
        _record_request(guest, api_name, guest_path, EMULATION_FILE_RESOLUTION_UNRESOLVED)
        return {"status": _STATUS_OBJECT_NAME_NOT_FOUND, "information": 5}
    if exists and disposition == _FILE_CREATE:
        _record_request(guest, api_name, guest_path, resolution)
        return {"status": _STATUS_OBJECT_NAME_COLLISION, "information": 4}
    if exists and disposition == _FILE_SUPERSEDE and not access & _DELETE \
            or disposition in (_FILE_OVERWRITE, _FILE_OVERWRITE_IF) and not access & FILE_WRITE_DATA:
        _record_request(guest, api_name, guest_path, resolution)
        return {"status": _STATUS_ACCESS_DENIED, "information": 0}
    for record in guest.handles.values():
        if record["kind"] != HANDLE_KIND_FILE or record["host_path"] != host_path:
            continue
        if file_share_conflict(record, access, share):
            _record_request(guest, api_name, guest_path, resolution)
            return {"status": _STATUS_SHARING_VIOLATION, "information": 0}
    if not exists or disposition == _FILE_SUPERSEDE:
        projected = guest.written_paths[normalized]["projected"] if normalized in guest.written_paths else exists
        previous_path = host_path
        host_path = _create_host_copy(guest)
        guest.filesystem["entries"][normalized] = host_path
        basename = ntpath.basename(normalized)
        if exists and guest.filesystem["names"].get(basename) == previous_path:
            guest.filesystem["names"][basename] = host_path
        else:
            guest.filesystem["names"].setdefault(basename, host_path)
        guest.written_paths[normalized] = {"host_path": host_path, "guest_path": file_path, "projected": projected}
        if not exists:
            resolution = EMULATION_FILE_RESOLUTION_CREATED
    elif disposition in (_FILE_OVERWRITE, _FILE_OVERWRITE_IF):
        sections = [record["object"] for record in guest.handles.values() if record["kind"] == HANDLE_KIND_MAPPING]
        sections.extend(region["section"] for region in guest.regions if "section" in region)
        if any("file_record" in section and section["file_record"]["host_path"] == host_path for section in sections):
            return {"status": _file_not_supported(guest, "truncating a file with live Section objects or views is not modelled"),
                    "information": 0}
        with open(host_path, "wb"):
            pass
        guest.written_paths.setdefault(normalized, {"host_path": host_path, "guest_path": file_path,
                                                    "projected": True})
    _record_request(guest, api_name, guest_path, resolution)
    handle = guest.create_handle({"kind": HANDLE_KIND_FILE, "host_path": host_path, "guest_path": file_path,
                                  "normalized": normalized, "access": access, "offset": 0, "share": share,
                                  "synchronous": synchronous, "inherit": inherit})
    information = _FILE_CREATED if not exists else 0 if disposition == _FILE_SUPERSEDE else \
        _FILE_OVERWRITTEN if disposition in (_FILE_OVERWRITE, _FILE_OVERWRITE_IF) else _FILE_OPENED
    return {"status": 0, "handle": handle, "information": information}


def _open_file(guest, api_name, guest_path, access, disposition, share=3, synchronous=True, inherit=False):
    if disposition not in _NATIVE_DISPOSITIONS:
        guest.last_error = 87
        return INVALID_HANDLE_VALUE
    rights = _file_access(access) | (_SYNCHRONIZE if synchronous else 0)
    result = _open_file_state(guest, api_name, guest_path, rights, _NATIVE_DISPOSITIONS[disposition],
                              share, synchronous, inherit)
    if result["status"]:
        _file_error(guest, result["status"])
        return INVALID_HANDLE_VALUE
    if disposition in (CREATE_ALWAYS, OPEN_ALWAYS):
        guest.last_error = 0 if result["information"] == _FILE_CREATED else 183
    return result["handle"]


def _create_file(guest, name, path, access, share, attributes, disposition, flags, template):
    security = read_security_attributes(guest, attributes)
    if not security["status"]:
        return INVALID_HANDLE_VALUE
    if template or flags & ~0xDA200080:
        _file_error(guest, _file_not_supported(guest, "CreateFile template, attributes or file options are not modelled"))
        return INVALID_HANDLE_VALUE
    return _open_file(guest, name, path, access, disposition, share, not bool(flags & 0x40000000), security["inherit"])


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_ANSI_TEXT, None), _ACCESS, (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), _DISPOSITION,
              (TYPE_UINT32, hex_text), (TYPE_INTPTR, hex_text)))
def CreateFileA(guest, lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition,
                dwFlagsAndAttributes, hTemplateFile):
    return _create_file(guest, "CreateFileA", guest.read_text(lpFileName, 1, _MAX_PATH_CHARACTERS), dwDesiredAccess,
                        dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_WIDE_TEXT, None), _ACCESS, (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), _DISPOSITION,
              (TYPE_UINT32, hex_text), (TYPE_INTPTR, hex_text)))
def CreateFileW(guest, lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition,
                dwFlagsAndAttributes, hTemplateFile):
    return _create_file(guest, "CreateFileW", guest.read_text(lpFileName, 2, _MAX_PATH_CHARACTERS), dwDesiredAccess,
                        dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile)


def _file_position(record, offset, writing):
    if record is None:
        return {"status": _STATUS_INVALID_HANDLE}
    required = FILE_WRITE_DATA | FILE_APPEND_DATA if writing else FILE_READ_DATA
    if not record["access"] & required:
        return {"status": _STATUS_ACCESS_DENIED}
    append = writing and record["access"] & FILE_APPEND_DATA and not record["access"] & FILE_WRITE_DATA
    if offset is None or offset == -2:
        if not record["synchronous"] and not append:
            return {"status": _STATUS_INVALID_PARAMETER}
        position = record["offset"]
    elif offset == -1 and writing:
        position = os.path.getsize(record["host_path"])
    elif offset < 0:
        return {"status": _STATUS_INVALID_PARAMETER}
    else:
        position = offset
    if append:
        position = os.path.getsize(record["host_path"])
    return {"status": 0, "position": position}


def _read_file_bytes(record, length, offset=None):
    location = _file_position(record, offset, False)
    if location["status"]:
        return location
    with open(record["host_path"], "rb") as stream:
        stream.seek(location["position"])
        content = stream.read(length)
    if length and not content:
        return {"status": _STATUS_END_OF_FILE, "count": 0, "data": b""}
    if record["synchronous"]:
        record["offset"] = location["position"] + len(content)
    return {"status": 0, "count": len(content), "data": content}


def _write_file_bytes(guest, record, content, offset=None):
    location = _file_position(record, offset, True)
    if location["status"]:
        return location
    position = location["position"]
    with open(record["host_path"], "r+b") as stream:
        stream.seek(position)
        if content:
            stream.write(content)
    if content:
        guest.record_file_write(record["host_path"], position, len(content))
        _touch_explicit_metadata(guest, record, (2, 3))
        guest.written_paths.setdefault(record["normalized"], {"host_path": record["host_path"],
                                                              "guest_path": record["guest_path"], "projected": True})
    if record["synchronous"]:
        record["offset"] = position + len(content)
    return {"status": 0, "count": len(content)}


def _transfer_file(guest, record, buffer, length, offset, writing):
    if writing:
        content = guest.read_memory(buffer, length) if length else b""
        if content is None:
            return {"status": _STATUS_ACCESS_VIOLATION}
        return _write_file_bytes(guest, record, content, offset)
    if length and not guest.can_write_memory(buffer, length):
        return {"status": _STATUS_ACCESS_VIOLATION}
    result = _read_file_bytes(record, length, offset)
    if not result["status"] and result["data"]:
        guest.write_memory(buffer, result["data"])
        _touch_explicit_metadata(guest, record, (1,))
    return result


def _write_io_status(guest, address, status, information):
    guest.write_memory(address, struct.pack("<I", status))
    guest.write_pointer(address + guest.pointer_size, information)


def _file_event(guest, handle):
    if not handle:
        return {"status": 0}
    return guest.resolve_object_handle(handle, HANDLE_KIND_EVENT, 2)


def _win32_file_io(guest, handle, buffer, length, count_pointer, overlapped, writing):
    offset = None
    event = {"status": 0}
    if overlapped:
        width = guest.pointer_size
        raw = guest.read_memory(overlapped, 3 * width + 8)
        if raw is None or not guest.can_write_memory(overlapped, 2 * width):
            guest.last_error = 998
            return 0
        offset = int.from_bytes(raw[2 * width:2 * width + 8], "little", signed=True)
        event = _file_event(guest, int.from_bytes(raw[2 * width + 8:], "little") & ~1)
    if event["status"]:
        _file_error(guest, event["status"])
        return 0
    result = _transfer_file(guest, guest.find_handle(handle, HANDLE_KIND_FILE), buffer, length, offset, writing)
    status = result["status"]
    if "count" in result:
        if count_pointer:
            guest.write_memory(count_pointer, struct.pack("<I", result["count"]))
        if overlapped:
            guest.write_pointer(overlapped, status)
            guest.write_pointer(overlapped + guest.pointer_size, result["count"])
        if "object" in event:
            event["object"]["signaled"] = True
    if status == _STATUS_END_OF_FILE and not overlapped:
        return 1
    if status:
        _file_error(guest, status)
        return 0
    return 1


def _clear_io_count(guest, address):
    if address:
        if not guest.can_write_memory(address, 4):
            guest.last_error = 998
            return False
        guest.write_memory(address, bytes(4))
    return True


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text)))
def ReadFile(guest, hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped):
    if not _clear_io_count(guest, lpNumberOfBytesRead):
        return 0
    record = guest.find_handle(hFile, HANDLE_KIND_FILE)
    if record is None:
        console = guest.find_handle(hFile, HANDLE_KIND_CONSOLE)
        if console is not None and not console["access"] & 1:
            guest.last_error = 5
        elif console is not None and console["object"]["input"]:
            guest.unsupported_api = "interactive console input is not modelled"
            guest.record_coverage_gap(guest.unsupported_api)
        else:
            guest.last_error = 6
        return 0
    return _win32_file_io(guest, hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped, False)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text)))
def WriteFile(guest, hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped):
    """写只落到本次调用目录里的隔离副本。一次写入要么整份成功，要么失败并记覆盖缺口，不留残缺产物。"""
    if not _clear_io_count(guest, lpNumberOfBytesWritten):
        return 0
    record = guest.find_handle(hFile, HANDLE_KIND_FILE)
    if record is None:
        if guest.find_handle(hFile, HANDLE_KIND_CONSOLE) is None:
            guest.last_error = 6
            return 0
        if lpOverlapped:
            guest.unsupported_api = "overlapped console output is not modelled"
            guest.record_coverage_gap(guest.unsupported_api)
            return 0
        return console_api.write_console_bytes(guest, hFile, lpBuffer, nNumberOfBytesToWrite,
                                               lpNumberOfBytesWritten, 1)
    return _win32_file_io(guest, hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped, True)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def GetFileSize(guest, hFile, lpFileSizeHigh):
    record = guest.find_handle(hFile, HANDLE_KIND_FILE)
    if record is None:
        return INVALID_FILE_ATTRIBUTES
    size = os.path.getsize(record["host_path"])
    if lpFileSizeHigh:
        guest.write_memory(lpFileSizeHigh, struct.pack("<I", size >> 32))
    return size & 0xFFFFFFFF


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def GetFileSizeEx(guest, hFile, lpFileSize):
    record = guest.find_handle(hFile, HANDLE_KIND_FILE)
    if record is None:
        return 0
    return 1 if guest.write_memory(lpFileSize, struct.pack("<Q", os.path.getsize(record["host_path"]))) else 0


def _move_pointer(guest, record, distance, method, maximum=0x7FFFFFFFFFFFFFFF):
    if record is None:
        return {"status": _STATUS_INVALID_HANDLE}
    if method not in _SEEK_SYMBOLS:
        return {"status": _STATUS_INVALID_PARAMETER}
    size = os.path.getsize(record["host_path"])
    origin = {_FILE_BEGIN: 0, _FILE_CURRENT: record["offset"], _FILE_END: size}[method]
    position = origin + distance
    if position < 0 or position > maximum:
        return {"status": _STATUS_INVALID_PARAMETER, "position": position}
    record["offset"] = position
    return {"status": 0, "position": position}


def _win32_seek_error(guest, result):
    guest.last_error = 131 if result.get("position", 0) < 0 else _WIN32_FILE_ERRORS[result["status"]]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, enumeration_text(_SEEK_SYMBOLS))))
def SetFilePointer(guest, hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod):
    record = guest.find_handle(hFile, HANDLE_KIND_FILE)
    if lpDistanceToMoveHigh and not guest.can_write_memory(lpDistanceToMoveHigh, 4):
        guest.last_error = 998
        return INVALID_SET_FILE_POINTER
    high = guest.read_memory(lpDistanceToMoveHigh, 4) if lpDistanceToMoveHigh else None
    if lpDistanceToMoveHigh and high is None:
        guest.last_error = 998
        return INVALID_SET_FILE_POINTER
    # 没给高位时低 32 位本身是有符号距离；给了高位时高位有符号、低位无符号。
    distance = struct.unpack("<i", struct.pack("<I", lDistanceToMove))[0] if high is None \
        else (int.from_bytes(high, "little", signed=True) << 32) | lDistanceToMove
    result = _move_pointer(guest, record, distance, dwMoveMethod,
                           0xFFFFFFFF if high is None else 0x7FFFFFFFFFFFFFFF)
    if result["status"]:
        _win32_seek_error(guest, result)
        return INVALID_SET_FILE_POINTER
    offset = result["position"]
    if lpDistanceToMoveHigh:
        guest.write_memory(lpDistanceToMoveHigh, struct.pack("<I", offset >> 32))
    if offset & 0xFFFFFFFF == 0xFFFFFFFF:
        guest.last_error = 0
    return offset & 0xFFFFFFFF


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INT64, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, enumeration_text(_SEEK_SYMBOLS))))
def SetFilePointerEx(guest, hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod):
    record = guest.find_handle(hFile, HANDLE_KIND_FILE)
    if lpNewFilePointer and not guest.can_write_memory(lpNewFilePointer, 8):
        guest.last_error = 998
        return 0
    distance = struct.unpack("<q", struct.pack("<Q", liDistanceToMove))[0]
    result = _move_pointer(guest, record, distance, dwMoveMethod)
    if result["status"]:
        _win32_seek_error(guest, result)
        return 0
    if lpNewFilePointer:
        guest.write_memory(lpNewFilePointer, struct.pack("<Q", result["position"]))
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, decimal_text), (TYPE_UINT32, hex_text)))
def NtSetInformationFile(guest, FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass):
    record = guest.find_handle(FileHandle, HANDLE_KIND_FILE)
    if record is None:
        return _STATUS_INVALID_HANDLE
    if not guest.can_write_memory(IoStatusBlock, 2 * guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    if FileInformationClass == 4:
        if not record["access"] & 0x100:  # FILE_WRITE_ATTRIBUTES
            return _STATUS_ACCESS_DENIED
        if Length < 40:
            return 0xC0000004
        raw = guest.read_memory(FileInformation, 40)
        if raw is None:
            return _STATUS_ACCESS_VIOLATION
        times = struct.unpack_from("<4q", raw)
        attributes = struct.unpack_from("<I", raw, 32)[0]
        if any(value < -1 for value in times):
            return _STATUS_INVALID_PARAMETER
        if any(value == -1 for value in times) or attributes & ~0xA6:
            return _file_not_supported(guest, "timestamp suppression and file storage/access attribute changes are not modelled")
        current = read_basic_metadata(guest, record["host_path"])
        current["times"] = tuple(value or previous for value, previous in zip(times, current["times"], strict=True))
        if attributes:
            current["attributes"] = attributes & ~FILE_ATTRIBUTE_NORMAL or FILE_ATTRIBUTE_NORMAL
        guest.filesystem.setdefault("metadata", {})[record["host_path"]] = current
        _write_io_status(guest, IoStatusBlock, 0, 0)
        return 0
    if FileInformationClass != 14:
        return _file_not_supported(guest, f"file set-information class {FileInformationClass} is not modelled")
    if Length < 8:
        return 0xC0000004
    raw = guest.read_memory(FileInformation, 8)
    if raw is None:
        return _STATUS_ACCESS_VIOLATION
    if not record["access"] & (FILE_READ_DATA | FILE_WRITE_DATA):
        return _STATUS_ACCESS_DENIED
    if not record["synchronous"]:
        return _STATUS_INVALID_PARAMETER
    result = _move_pointer(guest, record, int.from_bytes(raw, "little", signed=True), _FILE_BEGIN)
    _write_io_status(guest, IoStatusBlock, result["status"], 0)
    return result["status"]


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, decimal_text), (TYPE_UINT32, hex_text)))
def ZwSetInformationFile(guest, FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass):
    return NtSetInformationFile(guest, FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass)


def _read_path_metadata(guest, api_name, guest_path):
    # Attribute queries do not use basename fallback: the complete guest path must exist.
    if guest_path is None:
        _record_request(guest, api_name, "", EMULATION_FILE_RESOLUTION_UNRESOLVED)
        guest.last_error = 87
        return {"status": False}
    normalized = normalize_guest_path(guest_path, guest.filesystem["cwd"])
    host_path = guest.filesystem["entries"].get(normalized)
    if host_path is None:
        _record_request(guest, api_name, guest_path, EMULATION_FILE_RESOLUTION_UNRESOLVED)
        guest.last_error = ERROR_FILE_NOT_FOUND
        return {"status": False}
    try:
        metadata = os.stat(host_path)
    except FileNotFoundError:
        _record_request(guest, api_name, guest_path, EMULATION_FILE_RESOLUTION_UNRESOLVED)
        guest.last_error = ERROR_FILE_NOT_FOUND
        return {"status": False}
    _record_request(guest, api_name, guest_path, EMULATION_FILE_RESOLUTION_PATH)
    basic = read_basic_metadata(guest, host_path)
    return {"status": True, **basic, "metadata": metadata}


def read_basic_metadata(guest, host_path):
    """File identity owns explicit guest timestamps/attributes across opens and aliases."""
    explicit = guest.filesystem.get("metadata", {}).get(host_path)
    if explicit is not None:
        return dict(explicit)
    metadata = os.stat(host_path)
    epoch = 116444736000000000
    return {"times": (epoch + metadata.st_ctime_ns // 100, epoch + metadata.st_atime_ns // 100,
                      epoch + metadata.st_mtime_ns // 100, epoch + metadata.st_mtime_ns // 100),
            "attributes": FILE_ATTRIBUTE_NORMAL}


def _touch_explicit_metadata(guest, record, indexes):
    metadata = guest.filesystem.get("metadata", {}).get(record["host_path"])
    if metadata is not None:
        times = list(metadata["times"])
        for index in indexes:
            times[index] = guest.system_file_time()
        metadata["times"] = tuple(times)


def _file_attributes(guest, api_name, guest_path):
    result = _read_path_metadata(guest, api_name, guest_path)
    return result["attributes"] if result["status"] else INVALID_FILE_ATTRIBUTES


def _get_file_attributes_ex(guest, name_address, info_level, output, width):
    if info_level != 0:
        guest.last_error = 87
        return 0
    if not guest.can_write_memory(output, 36):
        guest.last_error = 998
        return 0
    name = guest.read_text(name_address, width, _MAX_PATH_CHARACTERS)
    result = _read_path_metadata(guest, "GetFileAttributesExW" if width == 2 else "GetFileAttributesExA", name)
    if not result["status"]:
        return 0
    metadata = result["metadata"]
    # The guest sees its isolated projection, including that copy's timestamps.
    content = struct.pack("<IQQQII", result["attributes"], *result["times"][:3],
                          metadata.st_size >> 32, metadata.st_size & 0xFFFFFFFF)
    guest.write_memory(output, content)
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, ansi_text), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def GetFileAttributesExA(guest, lpFileName, fInfoLevelId, lpFileInformation):
    return _get_file_attributes_ex(guest, lpFileName, fInfoLevelId, lpFileInformation, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def GetFileAttributesExW(guest, lpFileName, fInfoLevelId, lpFileInformation):
    return _get_file_attributes_ex(guest, lpFileName, fInfoLevelId, lpFileInformation, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_ANSI_TEXT, None),))
def GetFileAttributesA(guest, lpFileName):
    return _file_attributes(guest, "GetFileAttributesA", guest.read_text(lpFileName, 1, _MAX_PATH_CHARACTERS))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_WIDE_TEXT, None),))
def GetFileAttributesW(guest, lpFileName):
    return _file_attributes(guest, "GetFileAttributesW", guest.read_text(lpFileName, 2, _MAX_PATH_CHARACTERS))


def _copy_path(guest, text, lpBuffer, nBufferLength, character_width):
    """路径族共同的返回约定：放得下返回不含 NUL 的长度，放不下返回所需字符数（含 NUL）且不写。"""
    if nBufferLength <= len(text):
        return len(text) + 1
    return len(text) if guest.write_text(lpBuffer, text, character_width) else 0


def _current_directory(guest, nBufferLength, lpBuffer, character_width):
    return _copy_path(guest, guest.filesystem["cwd"], lpBuffer, nBufferLength, character_width)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def GetCurrentDirectoryA(guest, nBufferLength, lpBuffer):
    return _current_directory(guest, nBufferLength, lpBuffer, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def GetCurrentDirectoryW(guest, nBufferLength, lpBuffer):
    return _current_directory(guest, nBufferLength, lpBuffer, 2)


# ── 系统路径：固定 persona 的目录与按 cwd 展开的完整路径。样本常拿它们拼投放路径，空串会让后续路径整体错位 ──

_SHGFP_CSIDL_MASK = 0xFF
_S_OK = 0x00000000
_E_FAIL = 0x80004005
_FOLDER_PATHS = {
    0x05: f"{PERSONA_PROFILE_DIRECTORY}\\Documents",
    0x07: f"{PERSONA_ROAMING_DIRECTORY}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    0x10: f"{PERSONA_PROFILE_DIRECTORY}\\Desktop",
    0x1A: PERSONA_ROAMING_DIRECTORY,
    0x1C: f"{PERSONA_PROFILE_DIRECTORY}\\AppData\\Local",
    0x23: PERSONA_PROGRAM_DATA_DIRECTORY,
    0x24: PERSONA_WINDOWS_DIRECTORY,
    0x25: PERSONA_SYSTEM_DIRECTORY,
    0x26: "C:\\Program Files",
    0x28: PERSONA_PROFILE_DIRECTORY,
}
_FOLDER_SYMBOLS = {0x05: "CSIDL_PERSONAL", 0x07: "CSIDL_STARTUP", 0x10: "CSIDL_DESKTOPDIRECTORY",
                   0x1A: "CSIDL_APPDATA", 0x1C: "CSIDL_LOCAL_APPDATA", 0x23: "CSIDL_COMMON_APPDATA",
                   0x24: "CSIDL_WINDOWS", 0x25: "CSIDL_SYSTEM", 0x26: "CSIDL_PROGRAM_FILES",
                   0x28: "CSIDL_PROFILE"}


def _folder_text(guest, value):
    name = _FOLDER_SYMBOLS.get(value & _SHGFP_CSIDL_MASK)
    flags = value & ~_SHGFP_CSIDL_MASK
    if name is None:
        return hex_text(guest, value)
    return f"{name}|{hex_text(guest, flags)}" if flags else name


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetSystemDirectoryA(guest, lpBuffer, uSize):
    return _copy_path(guest, PERSONA_SYSTEM_DIRECTORY, lpBuffer, uSize, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetSystemDirectoryW(guest, lpBuffer, uSize):
    return _copy_path(guest, PERSONA_SYSTEM_DIRECTORY, lpBuffer, uSize, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetWindowsDirectoryW(guest, lpBuffer, uSize):
    return _copy_path(guest, PERSONA_WINDOWS_DIRECTORY, lpBuffer, uSize, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetWindowsDirectoryA(guest, lpBuffer, uSize):
    return _copy_path(guest, PERSONA_WINDOWS_DIRECTORY, lpBuffer, uSize, 1)


@declare_api("shell32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INT32, _folder_text), (TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
@declare_api("shfolder", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INT32, _folder_text), (TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
def SHGetFolderPathA(guest, hwnd, csidl, hToken, dwFlags, pszPath):
    return _folder_path(guest, csidl, hToken, dwFlags, pszPath, 1)


@declare_api("shell32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INT32, _folder_text), (TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
@declare_api("shfolder", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INT32, _folder_text), (TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
def SHGetFolderPathW(guest, hwnd, csidl, hToken, dwFlags, pszPath):
    return _folder_path(guest, csidl, hToken, dwFlags, pszPath, 2)


def _folder_path(guest, csidl, token, flags, output, width):
    if flags not in (0, 1) or csidl & ~0xC0FF:
        return 0x80070057
    if token:
        guest.unsupported_api = "SHGetFolderPath for a different access token is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return _E_FAIL
    path = _FOLDER_PATHS.get(csidl & _SHGFP_CSIDL_MASK)
    if path is None:
        guest.record_coverage_gap(f"SHGetFolderPath folder {hex_text(guest, csidl & _SHGFP_CSIDL_MASK)} is not in the persona")
        return _E_FAIL
    if not guest.can_write_memory(output, (len(path) + 1) * width):
        return _E_FAIL
    return _S_OK if guest.write_text(output, path, width) else _E_FAIL


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text)))
def GetFullPathNameW(guest, lpFileName, nBufferLength, lpBuffer, lpFilePart):
    return _get_full_path_name(guest, lpFileName, nBufferLength, lpBuffer, lpFilePart, 2)


def _get_full_path_name(guest, name_address, capacity, output, file_part, width):
    name = guest.read_text(name_address, width, _MAX_PATH_CHARACTERS)
    if not name:
        guest.last_error = 87
        return 0
    full = _full_guest_path(name, guest.filesystem["cwd"])
    if capacity > len(full) and (not guest.can_write_memory(output, (len(full) + 1) * width)
                                or file_part and not guest.can_write_memory(file_part, guest.pointer_size)):
        guest.last_error = 998
        return 0
    written = _copy_path(guest, full, output, capacity, width)
    if written == len(full) and file_part:
        tail = len(full) - len(ntpath.basename(full))
        guest.write_pointer(file_part, output + width * tail if tail < len(full) else 0)
    return written


def _dos_path_to_nt(guest, dos_name, output, file_part, relative_name):
    if not guest.can_write_memory(output, 2 * guest.pointer_size) \
            or file_part and not guest.can_write_memory(file_part, guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    if relative_name:
        return _file_not_supported(guest, "relative NT path directory references are not modelled")
    name = guest.read_text(dos_name, 2, 32768)
    if not name:
        return _STATUS_OBJECT_NAME_INVALID
    path = _full_guest_path(name, guest.filesystem["cwd"])
    drive, tail = ntpath.splitdrive(path)
    if not drive or not tail.startswith("\\"):
        return _file_not_supported(guest, "NT path conversion requires a resolved absolute DOS path")
    native = "\\??\\UNC\\" + path[2:] if path.startswith("\\\\") else "\\??\\" + path
    result = string_api.allocate_unicode_string(guest, output, native)
    if result["status"]:
        return result["status"]
    address = result["buffer"]
    if file_part:
        prefix = native[:-len(ntpath.basename(native))] if ntpath.basename(native) else native
        guest.write_pointer(file_part, address + len(prefix.encode("utf-16-le")) if ntpath.basename(native) else 0)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlDosPathNameToNtPathName_U(guest, DosFileName, NtFileName, FilePart, RelativeName):
    return int(_dos_path_to_nt(guest, DosFileName, NtFileName, FilePart, RelativeName) == 0)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlDosPathNameToNtPathName_U_WithStatus(guest, DosFileName, NtFileName, FilePart, RelativeName):
    return _dos_path_to_nt(guest, DosFileName, NtFileName, FilePart, RelativeName)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def GetFullPathNameA(guest, lpFileName, nBufferLength, lpBuffer, lpFilePart):
    return _get_full_path_name(guest, lpFileName, nBufferLength, lpBuffer, lpFilePart, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def GetTempPathA(guest, nBufferLength, lpBuffer):
    """临时目录按真机带结尾分隔符返回：样本直接在后面拼文件名。"""
    return _copy_path(guest, PERSONA_TEMP_DIRECTORY + "\\", lpBuffer, nBufferLength, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetLongPathNameA(guest, lpszShortPath, lpszLongPath, cchBuffer):
    """persona 里没有 8.3 短名，长名就是原文；但它要求路径存在，存在性与属性查询同口径，只认完整路径投影。"""
    path = guest.read_text(lpszShortPath, 1, _MAX_PATH_CHARACTERS)
    if path is None or _file_attributes(guest, "GetLongPathNameA", path) == INVALID_FILE_ATTRIBUTES:
        return 0
    return _copy_path(guest, path, lpszLongPath, cchBuffer, 1)


_FILE_TYPE_UNKNOWN = 0
_FILE_TYPE_DISK = 1
_FILE_TYPE_CHAR = 2
_ERROR_INVALID_HANDLE = 6


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_INTPTR, hex_text),))
def GetFileType(guest, hFile):
    """FILE_TYPE_UNKNOWN 就是失败：CRT 的 _open 据它关掉刚打开的句柄，所以不能走返回 0 的回退。
    投影文件是磁盘文件，标准句柄是字符设备，其余句柄按无效句柄失败。"""
    record = guest.handles.get(hFile)
    if record is not None and record["kind"] == HANDLE_KIND_FILE:
        return _FILE_TYPE_DISK
    if record is not None and record["kind"] == HANDLE_KIND_CONSOLE:
        return _FILE_TYPE_CHAR
    guest.last_error = _ERROR_INVALID_HANDLE
    return _FILE_TYPE_UNKNOWN


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetShortPathNameA(guest, lpszLongPath, lpszShortPath, cchBuffer):
    """persona 里没有 8.3 短名，短名就是原文；与 GetLongPathNameA 同口径要求路径在完整路径投影里存在。"""
    path = guest.read_text(lpszLongPath, 1, _MAX_PATH_CHARACTERS)
    if path is None or _file_attributes(guest, "GetShortPathNameA", path) == INVALID_FILE_ATTRIBUTES:
        return 0
    return _copy_path(guest, path, lpszShortPath, cchBuffer, 1)


_TEMP_FILE_NUMBER_MASK = 0xFFFF


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None), (TYPE_UINT32, hex_text), (TYPE_POINTER, ansi_text)))
def GetTempFileNameA(guest, lpPathName, lpPrefixString, uUnique, lpTempFileName):
    """按真机格式拼 `目录\\前缀前三个字符 + 十六进制序号.TMP`，返回所用序号。uUnique 为 0 时取 guest 内递增的序号；
    只生成名字、不建文件——随后的 CreateFile 才在 guest 文件面落地。"""
    directory = guest.read_text(lpPathName, 1, _MAX_PATH_CHARACTERS)
    prefix = guest.read_text(lpPrefixString, 1, _MAX_PATH_CHARACTERS) if lpPrefixString else ""
    if directory is None or prefix is None:
        return 0
    number = uUnique & _TEMP_FILE_NUMBER_MASK
    if not number:
        number = guest.temp_file_number
        guest.temp_file_number = guest.temp_file_number % _TEMP_FILE_NUMBER_MASK + 1
    separator = "" if directory.endswith("\\") else "\\"
    return number if guest.write_text(lpTempFileName, f"{directory}{separator}{prefix[:3]}{number:X}.TMP", 1) else 0


# ── 目录枚举：投影只是路径路由表，不提供目录清单。按真机「没有匹配」作答并记覆盖缺口，
#    而不是让回退报成功——FindNextFile 恒成功会把枚举循环变成死循环 ──

_ERROR_NO_MORE_FILES = 18


def _find_first_file(guest, api_name, pattern):
    _record_request(guest, api_name, pattern or "", EMULATION_FILE_RESOLUTION_UNRESOLVED)
    guest.record_coverage_gap("directory enumeration is not modelled: FindFirstFile reports no match")
    guest.last_error = ERROR_FILE_NOT_FOUND
    return INVALID_HANDLE_VALUE


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text)))
def FindFirstFileA(guest, lpFileName, lpFindFileData):
    return _find_first_file(guest, "FindFirstFileA", guest.read_text(lpFileName, 1, _MAX_PATH_CHARACTERS))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text)))
def FindFirstFileW(guest, lpFileName, lpFindFileData):
    return _find_first_file(guest, "FindFirstFileW", guest.read_text(lpFileName, 2, _MAX_PATH_CHARACTERS))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def FindNextFileA(guest, hFindFile, lpFindFileData):
    guest.last_error = _ERROR_NO_MORE_FILES
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def FindNextFileW(guest, hFindFile, lpFindFileData):
    guest.last_error = _ERROR_NO_MORE_FILES
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def FindClose(guest, hFindFile):
    """FindFirstFile 从不交出枚举句柄，所以任何句柄都不是有效的查找句柄。"""
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def CloseHandle(guest, hObject):
    return int(guest.close_handle(hObject))


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def NtClose(guest, Handle):
    return 0 if guest.close_handle(Handle) else 0xC0000235 if guest.last_error == 5 else 0xC0000008


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def ZwClose(guest, Handle):
    return 0 if guest.close_handle(Handle) else 0xC0000235 if guest.last_error == 5 else 0xC0000008


def read_security_attributes(guest, address):
    if not address:
        return {"status": True, "inherit": False}
    size = 24 if guest.pointer_size == 8 else 12
    raw = guest.read_memory(address, size)
    if raw is None or int.from_bytes(raw[:4], "little") != size:
        guest.last_error = 87
        return {"status": False}
    descriptor = int.from_bytes(raw[guest.pointer_size:2 * guest.pointer_size], "little")
    if descriptor:
        status = _default_security_descriptor(guest, descriptor)
        if status:
            _file_error(guest, status)
            return {"status": False}
    return {"status": True, "inherit": bool(int.from_bytes(raw[2 * guest.pointer_size:2 * guest.pointer_size + 4], "little"))}


def _default_security_descriptor(guest, address):
    content = guest.read_memory(address, 5 * guest.pointer_size)
    if content is None or content[0] != 1:
        return 0xC0000079
    control = int.from_bytes(content[2:4], "little")
    if control & ~0xC or any(content[guest.pointer_size:4 * guest.pointer_size]) \
            or control & 4 and any(content[4 * guest.pointer_size:]):
        return _file_not_supported(guest, "kernel-object ACLs, SIDs and relative security descriptors are not modelled")
    return 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def InitializeSecurityDescriptor(guest, pSecurityDescriptor, dwRevision):
    if dwRevision != 1:
        guest.last_error = 1305
        return 0
    size = 5 * guest.pointer_size
    if not guest.can_write_memory(pSecurityDescriptor, size):
        guest.last_error = 998
        return 0
    guest.write_memory(pSecurityDescriptor, b"\x01" + bytes(size - 1))
    return 1


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, hex_text)))
def SetSecurityDescriptorDacl(guest, pSecurityDescriptor, bDaclPresent, pDacl, bDaclDefaulted):
    size = 5 * guest.pointer_size
    raw = guest.read_memory(pSecurityDescriptor, size)
    if raw is None or not guest.can_write_memory(pSecurityDescriptor, size):
        guest.last_error = 998
        return 0
    control = int.from_bytes(raw[2:4], "little")
    if raw[0] != 1 or control & 0x8000:
        guest.last_error = 1338
        return 0
    control = (control & ~0xC) | (4 | (8 if bDaclDefaulted else 0) if bDaclPresent else 0)
    guest.write_memory(pSecurityDescriptor + 2, struct.pack("<H", control))
    if bDaclPresent:
        guest.write_pointer(pSecurityDescriptor + 4 * guest.pointer_size, pDacl)
    return 1


def read_object_attributes(guest, address):
    width = guest.pointer_size
    raw = guest.read_memory(address, 6 * width)
    if raw is None:
        return {"status": 0xC0000005}
    if int.from_bytes(raw[:4], "little") != 6 * width:
        return {"status": 0xC000000D}
    root = int.from_bytes(raw[width:2 * width], "little")
    name_address = int.from_bytes(raw[2 * width:3 * width], "little")
    attributes = int.from_bytes(raw[3 * width:3 * width + 4], "little")
    result = {"status": 0, "root": root, "attributes": attributes,
              "security_descriptor": int.from_bytes(raw[4 * width:5 * width], "little"),
              "security_qos": int.from_bytes(raw[5 * width:6 * width], "little")}
    if not name_address:
        return result
    descriptor = guest.read_memory(name_address, 2 * width)
    if descriptor is None:
        return {"status": 0xC0000005}
    length, maximum = struct.unpack_from("<HH", descriptor)
    if length % 2 or length > maximum:
        return {"status": 0xC000000D}
    buffer = int.from_bytes(descriptor[width:2 * width], "little")
    if not length:
        return {"status": 0xC0000033}
    encoded = guest.read_memory(buffer, length)
    if encoded is None:
        return {"status": 0xC0000005}
    try:
        path = encoded.decode("utf-16-le")
    except UnicodeError:
        return {"status": 0xC0000033}
    if "\0" in path:
        return {"status": 0xC0000033}
    result["path"] = path
    return result


def object_attributes_text(guest, value):
    result = read_object_attributes(guest, value)
    if result["status"]:
        return f"{hex(value)}-><unreadable>"
    name = repr(result["path"]) if "path" in result else "<unnamed>"
    return (f"{hex(value)}->name={name}, RootDirectory={hex(result['root'])}, "
            f"Attributes={hex(result['attributes'])}")


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def NtOpenFile(guest, FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions):
    return _native_open_file(guest, "NtOpenFile", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                              0, 0, ShareAccess, _FILE_OPEN, OpenOptions, 0, 0)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def ZwOpenFile(guest, FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions):
    return _native_open_file(guest, "ZwOpenFile", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                              0, 0, ShareAccess, _FILE_OPEN, OpenOptions, 0, 0)


_NT_CREATE_FILE_PARAMETERS = ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
                              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
                              (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text),
                              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text))


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _NT_CREATE_FILE_PARAMETERS)
def NtCreateFile(guest, FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
                 FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength):
    return _native_open_file(guest, "NtCreateFile", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                              AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _NT_CREATE_FILE_PARAMETERS)
def ZwCreateFile(guest, FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
                 FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength):
    return _native_open_file(guest, "ZwCreateFile", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                              AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength)


def _native_open_file(guest, name, output, access, attributes, io_status, allocation,
                      file_attributes, share, disposition, options, ea_buffer, ea_length):
    if not guest.can_write_memory(output, guest.pointer_size) or not guest.can_write_memory(io_status, 2 * guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    allocated = guest.read_memory(allocation, 8) if allocation else bytes(8)
    if allocated is None:
        return _STATUS_ACCESS_VIOLATION
    if int.from_bytes(allocated, "little", signed=True) < 0 or disposition not in range(6) or share & ~7 \
            or options & 0x30 == 0x30:
        return _STATUS_INVALID_PARAMETER
    rights = _file_access(access)
    if options & 0x30 and not rights & _SYNCHRONIZE:
        return _STATUS_INVALID_PARAMETER
    if ea_length and not ea_buffer:
        return _STATUS_INVALID_PARAMETER
    if options & 0x20000 and not share & 1:
        return _file_not_supported(guest, "FILE_DISALLOW_EXCLUSIVE without FILE_SHARE_READ requires an ACL policy")
    if ea_length or options & ~0x22C876 or file_attributes & ~FILE_ATTRIBUTE_NORMAL:
        return _file_not_supported(guest, name + " directory, EA, unbuffered, deletion or attribute options are not modelled")
    object_name = read_object_attributes(guest, attributes)
    if object_name["status"]:
        return object_name["status"]
    if "path" not in object_name:
        return _STATUS_OBJECT_NAME_INVALID
    if object_name["attributes"] & ~0x42:
        return _file_not_supported(guest, name + " custom object attributes or security QoS are not modelled")
    if object_name["security_qos"]:
        qos = guest.read_memory(object_name["security_qos"], 12)
        if qos is None:
            return _STATUS_ACCESS_VIOLATION
        size, level, tracking, effective = struct.unpack_from("<IIBB", qos)
        if size != 12 or level > 3 or tracking > 1 or effective > 1:
            return _STATUS_INVALID_PARAMETER
        # QoS controls impersonation by a remote server. The shared open service
        # below admits only isolated regular files, with no server impersonation.
    if object_name["security_descriptor"]:
        status = _default_security_descriptor(guest, object_name["security_descriptor"])
        if status:
            return status
    path = object_name["path"]
    if object_name["root"]:
        parent = guest.find_handle(object_name["root"], HANDLE_KIND_FILE)
        return _STATUS_INVALID_HANDLE if parent is None else 0xC0000103
    if not path.startswith("\\"):
        return 0xC000003B
    result = _open_file_state(guest, name, path, rights, disposition, share,
                              bool(options & 0x30), bool(object_name["attributes"] & 2))
    _write_io_status(guest, io_status, result["status"], result["information"])
    if not result["status"]:
        guest.write_pointer(output, result["handle"])
    return result["status"]


_NT_FILE_IO_PARAMETERS = ((TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text),
                          (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
                          (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text))


def _native_file_io(guest, handle, event_handle, apc, context, io_status, buffer, length, byte_offset, key, writing):
    if not guest.can_write_memory(io_status, 2 * guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    if guest.find_handle(handle, HANDLE_KIND_DEVICE) is not None:
        _write_io_status(guest, io_status, 0xC0000010, 0)
        return 0xC0000010
    raw = guest.read_memory(byte_offset, 8) if byte_offset else None
    if byte_offset and raw is None:
        return _STATUS_ACCESS_VIOLATION
    offset = int.from_bytes(raw, "little", signed=True) if raw is not None else None
    lock_key = guest.read_memory(key, 4) if key else bytes(4)
    if lock_key is None:
        return _STATUS_ACCESS_VIOLATION
    if apc or context or any(lock_key):
        return _file_not_supported(guest, "file I/O APCs, completion contexts and lock keys are not modelled")
    event = _file_event(guest, event_handle)
    if event["status"]:
        return event["status"]
    result = _transfer_file(guest, guest.find_handle(handle, HANDLE_KIND_FILE), buffer, length, offset, writing)
    if "count" in result:
        _write_io_status(guest, io_status, result["status"], result["count"])
        if "object" in event:
            event["object"]["signaled"] = True
    return result["status"]


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _NT_FILE_IO_PARAMETERS)
def NtReadFile(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key):
    return _native_file_io(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                            Length, ByteOffset, Key, False)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _NT_FILE_IO_PARAMETERS)
def ZwReadFile(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key):
    return _native_file_io(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                            Length, ByteOffset, Key, False)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _NT_FILE_IO_PARAMETERS)
def NtWriteFile(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key):
    return _native_file_io(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                            Length, ByteOffset, Key, True)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _NT_FILE_IO_PARAMETERS)
def ZwWriteFile(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key):
    return _native_file_io(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
                            Length, ByteOffset, Key, True)


def collect_written_files(guest):
    """收尾只枚举本次改写或新建的路径，把最终内容整份交回。"""
    written = []
    for record in guest.written_paths.values():
        with open(record["host_path"], "rb") as handle:
            written.append({"guest_path": record["guest_path"], "projected": record["projected"],
                            "content": handle.read()})
    return written


def _query_file(guest, handle, io_status, output, length, information_class, volume=False):
    if guest.find_handle(handle, HANDLE_KIND_DEVICE) is not None:
        guest.record_coverage_gap("device file/volume information is not modelled")
        return _STATUS_NOT_SUPPORTED
    record = guest.find_handle(handle, HANDLE_KIND_FILE)
    if record is None:
        return _STATUS_INVALID_HANDLE
    if not guest.can_write_memory(io_status, 2 * guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    if volume:
        if information_class != 4:  # FileFsDeviceInformation
            guest.record_coverage_gap(f"native volume information class {information_class} is not modelled")
            return 0xC0000003
        content = struct.pack("<II", 7, 0x20)  # FILE_DEVICE_DISK, FILE_DEVICE_IS_MOUNTED
    elif information_class == 4:  # FileBasicInformation
        if not record["access"] & 0x80:  # FILE_READ_ATTRIBUTES
            return 0xC0000022
        metadata = read_basic_metadata(guest, record["host_path"])
        content = struct.pack("<4QI4x", *metadata["times"], metadata["attributes"])
    elif information_class == 5:  # FileStandardInformation
        size = os.path.getsize(record["host_path"])
        content = struct.pack("<qqIBB2x", (size + 4095) & ~4095, size, 1, 0, 0)
    elif information_class == 14:  # FilePositionInformation, same cursor as ReadFile/NtReadFile
        content = struct.pack("<q", record["offset"])
    elif information_class == 16:  # FileModeInformation
        content = struct.pack("<I", 0x20 if record["synchronous"] else 0)
    elif information_class == 6:  # FileInternalInformation: no invented filesystem identity
        return _STATUS_NOT_SUPPORTED
    else:
        guest.record_coverage_gap(f"native file information class {information_class} is not modelled")
        return 0xC0000003
    if length < len(content):
        return 0xC0000004
    if not guest.can_write_memory(output, len(content)):
        return _STATUS_ACCESS_VIOLATION
    guest.write_memory(output, content)
    _write_io_status(guest, io_status, 0, len(content))
    return 0



_FILE_QUERY_PARAMETERS = ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
                          (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text))



@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _FILE_QUERY_PARAMETERS)
def NtQueryInformationFile(guest, FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass):
    return _query_file(guest, FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass)



@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, _FILE_QUERY_PARAMETERS)
def NtQueryVolumeInformationFile(guest, FileHandle, IoStatusBlock, FsInformation, Length, FsInformationClass):
    return _query_file(guest, FileHandle, IoStatusBlock, FsInformation, Length, FsInformationClass, True)



@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtQueryAttributesFile(guest, ObjectAttributes, FileInformation):
    return _query_attributes(guest, ObjectAttributes, FileInformation, False)



@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtQueryFullAttributesFile(guest, ObjectAttributes, FileInformation):
    return _query_attributes(guest, ObjectAttributes, FileInformation, True)



def _query_attributes(guest, attributes, output, full):
    object_name = read_object_attributes(guest, attributes)
    if object_name["status"]:
        return object_name["status"]
    if object_name.get("root") or not object_name.get("path"):
        return _STATUS_NOT_SUPPORTED
    size = 56 if full else 40
    if not guest.can_write_memory(output, size):
        return _STATUS_ACCESS_VIOLATION
    result = _read_path_metadata(guest, "NtQueryFullAttributesFile" if full else "NtQueryAttributesFile",
                                           object_name["path"])
    if not result["status"]:
        return 0xC0000034
    metadata = result["metadata"]
    times = result["times"]
    content = struct.pack("<4QqqI4x", *times, (metadata.st_size + 4095) & ~4095, metadata.st_size, result["attributes"]) if full \
        else struct.pack("<4QI4x", *times, result["attributes"])
    guest.write_memory(output, content)
    return 0
