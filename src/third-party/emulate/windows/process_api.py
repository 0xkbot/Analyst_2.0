import ntpath
import struct

from emulate.configuration import registry_children, registry_value, value_bytes
from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_BOOL8,
    TYPE_INT32,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT8,
    TYPE_UINT32,
    TYPE_UINT64,
    TYPE_UINTPTR,
    TYPE_VOID,
    TYPE_WIDE_TEXT,
    UNREADABLE_VALUE,
    ansi_text,
    decimal_text,
    declare_api,
    declare_data_export,
    dword_target_text,
    enumeration_text,
    hex_text,
    pointer_target_text,
    wide_text,
)
from emulate.guest import (
    HANDLE_KIND_EVENT,
    HANDLE_KIND_PROCESS,
    HANDLE_KIND_SEMAPHORE,
    HANDLE_KIND_THREAD,
    MODULE_LOAD_STATE_READY,
    PAGE_SIZE,
    PERSONA_CODE_PAGE,
    PERSONA_COMPUTER_NAME,
    PERSONA_DISPLAY_DEVICE_ID,
    PERSONA_DISPLAY_NAME,
    PERSONA_INTEGRITY_SID,
    PERSONA_KEYBOARD,
    PERSONA_LANGUAGE_ID,
    PERSONA_OEM_CODE_PAGE,
    PERSONA_PHYSICAL_MEMORY_BYTES,
    PERSONA_PLATFORM_ID,
    PERSONA_PROCESS_ID,
    PERSONA_PROCESSOR_COUNT,
    PERSONA_PROFILE_DIRECTORY,
    PERSONA_PROGRAM_DATA_DIRECTORY,
    PERSONA_ROAMING_DIRECTORY,
    PERSONA_TEMP_DIRECTORY,
    PERSONA_TOKEN_ELEVATED,
    PERSONA_TOKEN_ELEVATION_TYPE,
    PERSONA_TOKEN_GROUPS,
    PERSONA_USER_NAME,
    PERSONA_USER_SID,
    PERSONA_WINDOWS_DIRECTORY,
    PROCESS_STATE_RUNNING,
    THREAD_STATE_QUEUED,
    THREAD_STATE_TERMINATED,
    map_object_access,
)
from emulate.windows import file_api, memory_api, string_api

HANDLE_KIND_ETW_PROVIDER = "etw_provider"
_HANDLE_KIND_ETW_CLASS = "etw_class"
_HANDLE_KIND_REGISTRY_KEY = "registry_key"
_HANDLE_KIND_DEBUG_OBJECT = "debug_object"

_STATUS_SUCCESS = 0x00000000
_STATUS_INVALID_INFO_CLASS = 0xC0000003
_THREAD_HIDE_FROM_DEBUGGER = 17
_THREAD_LOCAL_SLOTS = 64
_TLS_SLOTS_OFFSETS = {4: 0xE10, 8: 0x1480}
_ALLOCATION_GRANULARITY = 0x10000
_MINIMUM_USER_ADDRESS = 0x10000
_MAXIMUM_USER_ADDRESSES = {4: 0x7FFEFFFF, 8: 0x7FFFFFFEFFFF}
_FIRMWARE_PROVIDER_FIRM = 0x4649524D
_PROCESSOR_ARCHITECTURE_INTEL = 0
_PROCESS_DEBUG_PORT = 7
_PROCESS_DEBUG_OBJECT_HANDLE = 30
_PROCESS_DEBUG_FLAGS = 31
_PROCESS_INFORMATION_SYMBOLS = {0: "ProcessBasicInformation", _PROCESS_DEBUG_PORT: "ProcessDebugPort",
                                _PROCESS_DEBUG_OBJECT_HANDLE: "ProcessDebugObjectHandle",
                                _PROCESS_DEBUG_FLAGS: "ProcessDebugFlags"}
ENVIRONMENT_VALUES = {
    "COMPUTERNAME": PERSONA_COMPUTER_NAME, "USERNAME": PERSONA_USER_NAME,
    "SYSTEMROOT": PERSONA_WINDOWS_DIRECTORY, "WINDIR": PERSONA_WINDOWS_DIRECTORY,
    "TEMP": PERSONA_TEMP_DIRECTORY, "TMP": PERSONA_TEMP_DIRECTORY,
    "APPDATA": PERSONA_ROAMING_DIRECTORY, "PROGRAMDATA": PERSONA_PROGRAM_DATA_DIRECTORY,
    "USERPROFILE": PERSONA_PROFILE_DIRECTORY, "NUMBER_OF_PROCESSORS": str(PERSONA_PROCESSOR_COUNT),
}


def _thread_local_slot(guest, index):
    """TlsAlloc 的槽位是 TEB 内联的 TlsSlots 数组，与静态 TLS 用的 ThreadLocalStoragePointer 是两回事。"""
    if index >= _THREAD_LOCAL_SLOTS:
        return 0
    return guest.thread_environment_block + _TLS_SLOTS_OFFSETS[guest.pointer_size] + index * guest.pointer_size


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ())
def GetCurrentProcess(guest):
    return (1 << (guest.pointer_size * 8)) - 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ())
def GetCurrentThread(guest):
    return (1 << (guest.pointer_size * 8)) - 2


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetCurrentProcessId(guest):
    return PERSONA_PROCESS_ID


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, pointer_target_text)))
def GetProcessAffinityMask(guest, hProcess, lpProcessAffinityMask, lpSystemAffinityMask):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 0x400)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if not guest.can_write_memory(lpProcessAffinityMask, guest.pointer_size) \
            or not guest.can_write_memory(lpSystemAffinityMask, guest.pointer_size):
        guest.record_coverage_gap("GetProcessAffinityMask outputs are not writable")
        guest.last_error = 998
        return 0
    mask = (1 << PERSONA_PROCESSOR_COUNT) - 1
    return int(guest.write_pointer(lpProcessAffinityMask, mask) and guest.write_pointer(lpSystemAffinityMask, mask))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_UINTPTR, hex_text)))
def SetThreadAffinityMask(guest, hThread, dwThreadAffinityMask):
    resolved = guest.resolve_object_handle(hThread, HANDLE_KIND_THREAD, 0x20)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if not dwThreadAffinityMask or dwThreadAffinityMask & ~((1 << PERSONA_PROCESSOR_COUNT) - 1):
        guest.last_error = 87
        return 0
    previous = resolved["object"]["affinity"]
    resolved["object"]["affinity"] = dwThreadAffinityMask
    return previous


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetCurrentThreadId(guest):
    return guest.current_thread_id


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtQueryWnfStateData(guest, StateName, TypeId, ExplicitScope, ChangeStamp, Buffer, BufferSize):
    # Optional startup policy notification. No state body or change stamp is
    # supplied by this profile; preserve caller outputs on transport failure.
    guest.record_coverage_gap("WNF state input is unavailable")
    return 0xC00000BB


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def NtQueryWnfStateNameInformation(guest, StateName, NameInfoClass, ExplicitScope, Buffer, BufferLength):
    guest.record_coverage_gap("WNF state-name input is unavailable")
    return 0xC00000BB


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, pointer_target_text)))
def NtOpenProcessToken(guest, ProcessHandle, DesiredAccess, TokenHandle):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 0x400)
    if resolved["status"]:
        return resolved["status"]
    if not guest.can_write_memory(TokenHandle, guest.pointer_size):
        return 0xC0000005
    guest.record_coverage_gap("opening primary token handles is not supported; no token object was fabricated")
    return 0xC00000BB


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetLastError(guest):
    return guest.last_error


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, decimal_text),))
def SetLastError(guest, dwErrCode):
    guest.last_error = dwErrCode
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ())
def IsDebuggerPresent(guest):
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def NtQueryDebugFilterState(guest, ComponentId, Level):
    guest.record_coverage_gap("kernel debug-print filter state is unavailable")
    return 0xC00000BB


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def NtCreateDebugObject(guest, DebugObjectHandle, DesiredAccess, ObjectAttributes, Flags):
    if not guest.can_write_memory(DebugObjectHandle, guest.pointer_size):
        return 0xC0000005
    if Flags & ~1:
        return 0xC000000D
    if DesiredAccess & ~0x1F000F:
        guest.record_coverage_gap("NtCreateDebugObject access mask is not modelled")
        return 0xC0000022
    if ObjectAttributes:
        attributes = file_api.read_object_attributes(guest, ObjectAttributes)
        if attributes["status"]:
            return attributes["status"]
        if "path" in attributes or attributes["root"] or attributes["attributes"] \
                or attributes["security_descriptor"] or attributes["security_qos"]:
            guest.record_coverage_gap("NtCreateDebugObject only models anonymous objects with default security")
            return 0xC00000BB
    # Owning an unattached object does not give this process a debug port or change the PEB.
    handle = guest.create_handle({"kind": _HANDLE_KIND_DEBUG_OBJECT, "access": DesiredAccess,
                                  "kill_on_close": bool(Flags & 1)})
    guest.write_pointer(DebugObjectHandle, handle)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def ZwCreateDebugObject(guest, DebugObjectHandle, DesiredAccess, ObjectAttributes, Flags):
    return NtCreateDebugObject(guest, DebugObjectHandle, DesiredAccess, ObjectAttributes, Flags)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, dword_target_text)))
def NtQueryObject(guest, Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength):
    record = guest.handles.get(Handle)
    if record is None:
        mask = (1 << (8 * guest.pointer_size)) - 1
        kind = HANDLE_KIND_THREAD if Handle & mask == mask - 1 else HANDLE_KIND_PROCESS
        resolved = guest.resolve_object_handle(Handle, kind)
        if resolved["status"]:
            return resolved["status"]
        record = {"kind": kind, "object": resolved["object"]}
    if record["kind"] not in (_HANDLE_KIND_DEBUG_OBJECT, HANDLE_KIND_THREAD, HANDLE_KIND_EVENT,
                              HANDLE_KIND_PROCESS, HANDLE_KIND_SEMAPHORE) or ObjectInformationClass != 2:
        guest.record_coverage_gap("NtQueryObject only models type information for debug, thread, process, event and semaphore objects")
        return 0xC00000BB
    if ReturnLength and not guest.can_write_memory(ReturnLength, 4):
        return 0xC0000005
    name = {"debug_object": "DebugObject", HANDLE_KIND_THREAD: "Thread", HANDLE_KIND_EVENT: "Event",
            HANDLE_KIND_PROCESS: "Process", HANDLE_KIND_SEMAPHORE: "Semaphore"}[record["kind"]].encode("utf-16-le")
    structure_size = 104 if guest.pointer_size == 8 else 96
    length = structure_size + len(name) + 2
    if ObjectInformationLength < length:
        if ReturnLength:
            guest.write_memory(ReturnLength, struct.pack("<I", length))
        return 0xC0000004
    if not guest.can_write_memory(ObjectInformation, length):
        return 0xC0000005
    content = bytearray(length)
    struct.pack_into("<HH", content, 0, len(name), len(name) + 2)
    content[guest.pointer_size:2 * guest.pointer_size] = (ObjectInformation + structure_size).to_bytes(
        guest.pointer_size, "little")
    objects = [item for item in guest.handles.values() if item["kind"] == record["kind"]]
    identities = {id(item.get("object", item)) for item in objects}
    if record["kind"] == HANDLE_KIND_THREAD:
        identities.update(id(thread) for thread in guest.threads.values() if thread["state"] != THREAD_STATE_TERMINATED)
    elif record["kind"] == HANDLE_KIND_PROCESS:
        identities.add(id(guest.process_object))
    struct.pack_into("<II", content, 2 * guest.pointer_size, len(identities), len(objects))
    content[structure_size:structure_size + len(name)] = name
    guest.write_memory(ObjectInformation, bytes(content))
    if ReturnLength:
        guest.write_memory(ReturnLength, struct.pack("<I", length))
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, dword_target_text)))
def ZwQueryObject(guest, Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength):
    return NtQueryObject(guest, Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def CheckRemoteDebuggerPresent(guest, hProcess, pbDebuggerPresent):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 0x400)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if not guest.can_write_memory(pbDebuggerPresent, 4):
        guest.last_error = 998
        return 0
    return 1 if guest.write_memory(pbDebuggerPresent, struct.pack("<I", 0)) else 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, enumeration_text(_PROCESS_INFORMATION_SYMBOLS)),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def NtQueryInformationProcess(guest, ProcessHandle, ProcessInformationClass, ProcessInformation,
                              ProcessInformationLength, ReturnLength):
    """当前进程的 PEB/PID/亲和掩码与调试查询共用固定 guest 状态。"""
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 1024)
    if resolved["status"]:
        return resolved["status"]
    if ProcessInformationClass == 0:
        content = struct.pack("<I4xQQi4xQQ" if guest.pointer_size == 8 else "<IIIiII",
                              0x103, guest.process_environment_block, (1 << PERSONA_PROCESSOR_COUNT) - 1,
                              8, PERSONA_PROCESS_ID, 0)
    elif ProcessInformationClass == 26:  # ProcessWow64Information; actual guest PEB32, never a fabricated PEB64.
        content = (guest.process_environment_block if guest.pointer_size == 4 else 0).to_bytes(guest.pointer_size, "little")
    elif ProcessInformationClass == 36:  # ProcessCookie; native pointer encoding
        content = struct.pack("<I", guest.process_object.setdefault("pointer_cookie", 0x6D2B79F5))
    elif ProcessInformationClass == _PROCESS_DEBUG_FLAGS:
        content = struct.pack("<I", 1)
    elif ProcessInformationClass in (_PROCESS_DEBUG_PORT, _PROCESS_DEBUG_OBJECT_HANDLE):
        content = bytes(guest.pointer_size)
    else:
        guest.record_coverage_gap(f"NtQueryInformationProcess class {ProcessInformationClass} is not modelled")
        return _STATUS_INVALID_INFO_CLASS
    if guest.pointer_size == 8 and ProcessInformationClass == _PROCESS_DEBUG_OBJECT_HANDLE \
            and ProcessInformationLength and ProcessInformation % 4:
        return 0x80000002
    if ReturnLength and not guest.can_write_memory(ReturnLength, 4):
        return 0xC0000005
    if ProcessInformationLength != len(content):
        if ReturnLength:
            guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
        return 0xC0000004
    if not guest.can_write_memory(ProcessInformation, len(content)):
        return 0xC0000005
    guest.write_memory(ProcessInformation, content)
    if ReturnLength:
        guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
    # VMP aliases ReturnLength with ProcessInformation. Preserve native write order:
    # the output handle is zero, then the ULONG length overwrites its low half.
    return 0xC0000353 if ProcessInformationClass == _PROCESS_DEBUG_OBJECT_HANDLE else _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def NtSetInformationProcess(guest, ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 1024)
    if resolved["status"]:
        return resolved["status"]
    if ProcessInformationClass == 40:
        size = 8 + guest.pointer_size
        if ProcessInformationLength != size:
            return 0xC0000004
        raw = guest.read_memory(ProcessInformation, size)
        if raw is None:
            return 0xC0000005
        if struct.unpack("<IIQ" if guest.pointer_size == 8 else "<III", raw) == (0, 0, 0):
            # No instrumentation callback is installed in the persona; disabling it is effective already.
            return 0
    guest.record_coverage_gap(f"NtSetInformationProcess class {ProcessInformationClass} or non-null callback is not modelled")
    return 0xC00000BB


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtQuerySystemInformation(guest, SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength):
    if SystemInformationClass in (0, 62, 114):
        pages = PERSONA_PHYSICAL_MEMORY_BYTES // PAGE_SIZE
        values = (0, 156250, PAGE_SIZE, pages, 0, pages - 1, _ALLOCATION_GRANULARITY,
                  _MINIMUM_USER_ADDRESS, _MAXIMUM_USER_ADDRESSES[4 if SystemInformationClass == 62 else 8 if SystemInformationClass == 114 else guest.pointer_size],
                  (1 << PERSONA_PROCESSOR_COUNT) - 1, PERSONA_PROCESSOR_COUNT)
        content = struct.pack("<7I4xQQQB7x" if guest.pointer_size == 8 else "<10IB3x", *values)
    elif SystemInformationClass == 35:
        content = b"\0\1"
    elif SystemInformationClass == 76:
        if SystemInformationLength < 16:
            return 0xC0000004
        raw = guest.read_memory(SystemInformation, 16)
        if raw is None:
            return 0xC0000005
        provider, action, table, size = struct.unpack("<4I", raw)
        if action not in (0, 1) or size > SystemInformationLength - 16:
            return 0xC000000D
        # Raw legacy BIOS memory is unavailable on the fixed UEFI persona.
        if provider == _FIRMWARE_PROVIDER_FIRM:
            return 0xC0000002
        guest.record_coverage_gap(f"firmware provider {provider:#x} table {table:#x} has no supplied persona data")
        return 0xC00000BB
    else:
        guest.record_coverage_gap(f"NtQuerySystemInformation class {SystemInformationClass} is not modelled")
        return _STATUS_INVALID_INFO_CLASS
    if ReturnLength and not guest.can_write_memory(ReturnLength, 4):
        return 0xC0000005
    if ReturnLength:
        guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
    if SystemInformationLength < len(content):
        return 0xC0000004
    if not guest.can_write_memory(SystemInformation, len(content)):
        return 0xC0000005
    guest.write_memory(SystemInformation, content)
    return _STATUS_SUCCESS


@declare_data_export("ntdll")
def NlsAnsiCodePage(guest):
    return struct.pack("<H", PERSONA_CODE_PAGE)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def EnumSystemFirmwareTables(guest, FirmwareTableProviderSignature, pFirmwareTableEnumBuffer, BufferSize):
    if FirmwareTableProviderSignature == _FIRMWARE_PROVIDER_FIRM:
        guest.last_error = 1  # ERROR_INVALID_FUNCTION: FIRM is unavailable on UEFI.
    else:
        guest.record_coverage_gap(f"firmware provider {FirmwareTableProviderSignature:#x} has no supplied persona data")
        guest.last_error = 50  # ERROR_NOT_SUPPORTED, not a successful empty enumeration.
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, enumeration_text(_PROCESS_INFORMATION_SYMBOLS)),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def ZwQueryInformationProcess(guest, ProcessHandle, ProcessInformationClass, ProcessInformation,
                              ProcessInformationLength, ReturnLength):
    return NtQueryInformationProcess(guest, ProcessHandle, ProcessInformationClass, ProcessInformation,
                                     ProcessInformationLength, ReturnLength)


def _write_system_information(guest, lpSystemInfo):
    if guest.pointer_size == 4:
        content = struct.pack("<IIIIIIIIHH", _PROCESSOR_ARCHITECTURE_INTEL, PAGE_SIZE,
                              _MINIMUM_USER_ADDRESS, _MAXIMUM_USER_ADDRESSES[4], (1 << PERSONA_PROCESSOR_COUNT) - 1,
                              PERSONA_PROCESSOR_COUNT, 586, _ALLOCATION_GRANULARITY, 6, 0x9702)
    else:
        content = struct.pack("<IIQQQIIIHH", 9, PAGE_SIZE, _MINIMUM_USER_ADDRESS, _MAXIMUM_USER_ADDRESSES[8],
                              (1 << PERSONA_PROCESSOR_COUNT) - 1, PERSONA_PROCESSOR_COUNT, 8664,
                              _ALLOCATION_GRANULARITY, 6, 0x9702)
    guest.write_memory(lpSystemInfo, content)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetSystemInfo(guest, lpSystemInfo):
    _write_system_information(guest, lpSystemInfo)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetNativeSystemInfo(guest, lpSystemInfo):
    _write_system_information(guest, lpSystemInfo)
    return None


def _enumerate_display_adapter(guest, device, index, address, flags, character_width):
    if device or flags:
        guest.unsupported_api = "display monitor/interface enumeration is not modelled; only the persona adapter is available"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if index:
        return 0
    size = 8 + 416 * character_width
    raw = guest.read_memory(address, 4)
    if raw is None or int.from_bytes(raw, "little") != size or not guest.can_write_memory(address, size):
        guest.last_error = 87
        return 0
    content = bytearray(size)
    struct.pack_into("<I", content, 0, size)
    encoding = "ascii" if character_width == 1 else "utf-16-le"
    for offset, text in ((4, "\\\\.\\DISPLAY1"), (4 + 32 * character_width, PERSONA_DISPLAY_NAME),
                         (8 + 160 * character_width, PERSONA_DISPLAY_DEVICE_ID)):
        encoded = text.encode(encoding)
        content[offset:offset + len(encoded)] = encoded
    struct.pack_into("<I", content, 4 + 160 * character_width, 5)
    guest.write_memory(address, bytes(content))
    return 1


@declare_api("user32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def EnumDisplayDevicesA(guest, lpDevice, iDevNum, lpDisplayDevice, dwFlags):
    return _enumerate_display_adapter(guest, lpDevice, iDevNum, lpDisplayDevice, dwFlags, 1)


@declare_api("user32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def EnumDisplayDevicesW(guest, lpDevice, iDevNum, lpDisplayDevice, dwFlags):
    return _enumerate_display_adapter(guest, lpDevice, iDevNum, lpDisplayDevice, dwFlags, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def GlobalMemoryStatusEx(guest, lpBuffer):
    total = PERSONA_PHYSICAL_MEMORY_BYTES
    content = struct.pack("<IIQQQQQQQ", 64, 30, total, total // 2, total * 2, total, 1 << 47, 1 << 46, 0)
    return 1 if guest.write_memory(lpBuffer, content) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetVersion(guest):
    """低字是主次版本、高字是 build；三者必须与 KUSER_SHARED_DATA 里的同一套 persona 对得上。"""
    return (guest.windows_version[2] << 16) | (guest.windows_version[1] << 8) | guest.windows_version[0]


_OSVERSIONINFOA_BYTES = 0x94
_OSVERSIONINFOEXA_BYTES = 0x9C
_VER_NT_WORKSTATION = 1
_ERROR_INSUFFICIENT_BUFFER = 122


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def GetVersionExA(guest, lpVersionInformation):
    """与 GetVersion 同一套 persona；调用方先填 dwOSVersionInfoSize，只认 A 版两种结构长度，CSD 串为空。"""
    raw = guest.read_memory(lpVersionInformation, 4)
    size = None if raw is None else struct.unpack("<I", raw)[0]
    if size not in (_OSVERSIONINFOA_BYTES, _OSVERSIONINFOEXA_BYTES):
        guest.last_error = _ERROR_INSUFFICIENT_BUFFER
        return 0
    content = struct.pack("<IIIII128s", size, *guest.windows_version,
                          PERSONA_PLATFORM_ID, b"")
    if size == _OSVERSIONINFOEXA_BYTES:
        content += struct.pack("<HHHBB", 0, 0, 0, _VER_NT_WORKSTATION, 0)
    return 1 if guest.write_memory(lpVersionInformation, content) else 0


def _write_version_information_wide(guest, address):
    raw = guest.read_memory(address, 4)
    size = None if raw is None else int.from_bytes(raw, "little")
    if size not in (276, 284):
        return 0xC000000D
    content = struct.pack("<IIIII256s", size, *guest.windows_version,
                          PERSONA_PLATFORM_ID, b"")
    if size == 284:
        content += struct.pack("<HHHBB", 0, 0, 0, _VER_NT_WORKSTATION, 0)
    return 0 if guest.write_memory(address, content) else 0xC0000005


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def GetVersionExW(guest, lpVersionInformation):
    status = _write_version_information_wide(guest, lpVersionInformation)
    if status:
        guest.last_error = 87 if status == 0xC000000D else 998
    return int(status == 0)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlGetVersion(guest, lpVersionInformation):
    return _write_version_information_wide(guest, lpVersionInformation)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def NtSetInformationThread(guest, ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength):
    resolved = guest.resolve_object_handle(ThreadHandle, HANDLE_KIND_THREAD, 0x20)
    if resolved["status"]:
        return resolved["status"]
    if ThreadInformationClass == _THREAD_HIDE_FROM_DEBUGGER:
        if ThreadInformationLength != 0:
            return 0xC0000004
        resolved["object"]["hidden"] = True
        return 0
    if ThreadInformationClass == 4:  # ThreadAffinityMask shares state with the Win32 affinity API.
        if ThreadInformationLength != guest.pointer_size:
            return 0xC0000004
        mask = guest.read_pointer(ThreadInformation)
        if mask is None:
            return 0xC0000005
        if not mask or mask & ~((1 << PERSONA_PROCESSOR_COUNT) - 1):
            return 0xC000000D
        resolved["object"]["affinity"] = mask
        return 0
    guest.record_coverage_gap(f"NtSetInformationThread information class {ThreadInformationClass} is not modelled")
    return 0xC0000003


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, decimal_text), (TYPE_POINTER, dword_target_text)))
def NtQueryInformationThread(guest, ThreadHandle, ThreadInformationClass, ThreadInformation,
                             ThreadInformationLength, ReturnLength):
    resolved = guest.resolve_object_handle(ThreadHandle, HANDLE_KIND_THREAD, 0x40)
    if resolved["status"]:
        return resolved["status"]
    thread = resolved["object"]
    if ThreadInformationClass == 0:
        content = struct.pack("<I4xQQQQii" if guest.pointer_size == 8 else "<IIIIIii", thread["exit_code"],
                              thread.get("teb", 0),
                              PERSONA_PROCESS_ID, thread["id"], thread["affinity"], 8, 8)
    elif ThreadInformationClass == _THREAD_HIDE_FROM_DEBUGGER:
        content = bytes([thread["hidden"]])
    else:
        guest.record_coverage_gap(f"NtQueryInformationThread class {ThreadInformationClass} is not modelled")
        return _STATUS_INVALID_INFO_CLASS
    if ReturnLength and not guest.can_write_memory(ReturnLength, 4):
        return 0xC0000005
    if ThreadInformationLength != len(content):
        if ReturnLength:
            guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
        return 0xC0000004
    if not guest.can_write_memory(ThreadInformation, len(content)):
        return 0xC0000005
    guest.write_memory(ThreadInformation, content)
    if ReturnLength:
        guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
    return _STATUS_SUCCESS


_COMPUTER_NAME_KEY = "\\registry\\machine\\system\\currentcontrolset\\control\\computername\\computername"
_REGISTRY_ROOTS = {0x80000000: "\\registry\\machine\\software\\classes", 0x80000001: "\\registry\\user\\" + PERSONA_USER_SID.lower(),
                    0x80000002: "\\registry\\machine", 0x80000003: "\\registry\\user"}


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlFormatCurrentUserKeyPath(guest, CurrentUserKeyPath):
    return string_api.allocate_unicode_string(guest, CurrentUserKeyPath, _REGISTRY_ROOTS[0x80000001])["status"]


def _registry_path(guest, handle):
    root = _REGISTRY_ROOTS.get(handle & 0xFFFFFFFF)
    if root is not None:
        return root
    record = guest.find_handle(handle, _HANDLE_KIND_REGISTRY_KEY)
    return None if record is None else record["path"]


def _registry_key_exists(guest, path):
    return path in guest.registry_values or bool(registry_children(guest, path)) \
        or _COMPUTER_NAME_KEY == path or _COMPUTER_NAME_KEY.startswith(path + "\\")


def _open_registry_path(guest, path, access):
    rights = access & ~0xA0000000
    if access & 0xA0000000:
        rights |= 0x20019
    if rights & ~0x20319:
        return {"status": 0xC0000022}
    canonical = path.rstrip("\\").lower()
    if not _registry_key_exists(guest, canonical):
        guest.record_coverage_gap(f"registry key {path} has no supplied persona data")
        return {"status": 0xC0000034}
    return {"status": 0, "handle": guest.create_handle({"kind": _HANDLE_KIND_REGISTRY_KEY, "path": canonical})}


def _registry_value(guest, path, name):
    value = registry_value(guest, path, name)
    if value is not None:
        return {"status": 0, **value}
    if path != _COMPUTER_NAME_KEY or name.lower() != "computername":
        guest.record_coverage_gap(f"registry value {path}\\{name} has no supplied persona data")
        return {"status": 0xC0000034}
    return {"status": 0, "type": 1, "data": (PERSONA_COMPUTER_NAME + "\0").encode("utf-16-le")}


def _open_registry_key(guest, handle, name, options, access, output):
    parent = _registry_path(guest, handle)
    if parent is None:
        return 6
    if name is None or options:
        return 87
    if not guest.can_write_memory(output, guest.pointer_size):
        return 998
    result = _open_registry_path(guest, parent + ("\\" + name if name else ""), access)
    if result["status"]:
        return 5 if result["status"] == 0xC0000022 else 2
    guest.write_pointer(output, result["handle"])
    return 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_ANSI_TEXT, None), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
def RegOpenKeyExA(guest, hKey, lpSubKey, ulOptions, samDesired, phkResult):
    return _open_registry_key(guest, hKey, guest.read_text(lpSubKey, 1, 32768) if lpSubKey else "",
                               ulOptions, samDesired, phkResult)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_WIDE_TEXT, None), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
def RegOpenKeyExW(guest, hKey, lpSubKey, ulOptions, samDesired, phkResult):
    return _open_registry_key(guest, hKey, guest.read_text(lpSubKey, 2, 32768) if lpSubKey else "",
                               ulOptions, samDesired, phkResult)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def RegCloseKey(guest, hKey):
    if hKey & 0xFFFFFFFF in _REGISTRY_ROOTS:
        return 0
    if guest.find_handle(hKey, _HANDLE_KIND_REGISTRY_KEY) is None:
        return 6
    return 0 if guest.close_handle(hKey) else 5


def _enum_registry_key(guest, handle, index, output, count, width):
    path = _registry_path(guest, handle)
    if path is None:
        return 6
    prefix = path + "\\"
    names = [_COMPUTER_NAME_KEY[len(prefix):].split("\\", 1)[0]] if _COMPUTER_NAME_KEY.startswith(prefix) else []
    names = list(dict.fromkeys([*names, *registry_children(guest, path)]))
    if index >= len(names):
        return 259
    name = names[index]
    if count <= len(name):
        return 234
    if not guest.can_write_memory(output, (len(name) + 1) * width):
        return 998
    guest.write_text(output, name, width)
    return 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def RegEnumKeyA(guest, hKey, dwIndex, lpName, cchName):
    return _enum_registry_key(guest, hKey, dwIndex, lpName, cchName, 1)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def RegEnumKeyW(guest, hKey, dwIndex, lpName, cchName):
    return _enum_registry_key(guest, hKey, dwIndex, lpName, cchName, 2)


def _query_registry_value(guest, handle, name, reserved, output_type, output, size_pointer, width):
    path = _registry_path(guest, handle)
    if path is None:
        return 6
    if reserved or name is None or output and not size_pointer:
        return 87
    value = _registry_value(guest, path, name)
    if value["status"]:
        return 2
    data = value_bytes(value, width)
    capacity = guest.read_memory(size_pointer, 4) if size_pointer else None
    if size_pointer and (capacity is None or not guest.can_write_memory(size_pointer, 4)) \
            or output_type and not guest.can_write_memory(output_type, 4):
        return 998
    count = int.from_bytes(capacity, "little") if capacity is not None else 0
    if output and count >= len(data) and not guest.can_write_memory(output, len(data)):
        return 998
    if output_type:
        guest.write_memory(output_type, struct.pack("<I", value["type"]))
    if size_pointer:
        guest.write_memory(size_pointer, struct.pack("<I", len(data)))
    if output and count < len(data):
        return 234
    if output:
        guest.write_memory(output, data)
    return 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RegQueryValueExA(guest, hKey, lpValueName, lpReserved, lpType, lpData, lpcbData):
    name = guest.read_text(lpValueName, 1, 32768) if lpValueName else ""
    return _query_registry_value(guest, hKey, name, lpReserved, lpType, lpData, lpcbData, 1)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RegQueryValueExW(guest, hKey, lpValueName, lpReserved, lpType, lpData, lpcbData):
    name = guest.read_text(lpValueName, 2, 32768) if lpValueName else ""
    return _query_registry_value(guest, hKey, name, lpReserved, lpType, lpData, lpcbData, 2)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtOpenKey(guest, KeyHandle, DesiredAccess, ObjectAttributes):
    if not guest.can_write_memory(KeyHandle, guest.pointer_size):
        return 0xC0000005
    attributes = file_api.read_object_attributes(guest, ObjectAttributes)
    if attributes["status"]:
        return attributes["status"]
    if "path" not in attributes:
        return 0xC0000033
    if attributes["attributes"] & ~0x42 or attributes["security_descriptor"] or attributes["security_qos"]:
        guest.record_coverage_gap("registry custom object attributes and security are not modelled")
        return 0xC00000BB
    path, root = attributes["path"], attributes["root"]
    if root:
        parent = guest.find_handle(root, _HANDLE_KIND_REGISTRY_KEY)
        if parent is None:
            return 0xC0000008
        path = parent["path"] + "\\" + path
    result = _open_registry_path(guest, path, DesiredAccess)
    if result["status"]:
        return result["status"]
    guest.write_pointer(KeyHandle, result["handle"])
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text), (TYPE_POINTER, dword_target_text)))
def NtQueryValueKey(guest, KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength):
    key = guest.find_handle(KeyHandle, _HANDLE_KIND_REGISTRY_KEY)
    if key is None:
        return 0xC0000008
    raw_length = guest.read_memory(ValueName, 2)
    buffer = guest.read_pointer(ValueName + guest.pointer_size)
    if raw_length is None or buffer is None:
        return 0xC0000005
    raw = guest.read_memory(buffer, int.from_bytes(raw_length, "little"))
    if raw is None:
        return 0xC0000005
    try:
        name = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return 0xC0000033
    value = _registry_value(guest, key["path"], name)
    if value["status"]:
        return value["status"]
    data = value_bytes(value)
    if KeyValueInformationClass == 0:
        header_size = 12
        content = struct.pack("<III", 0, value["type"], len(raw)) + raw
    elif KeyValueInformationClass == 1:
        header_size = 20
        offset = (20 + len(raw) + 3) & ~3
        content = struct.pack("<IIIII", 0, value["type"], offset, len(data), len(raw)) + raw + bytes(offset - 20 - len(raw)) + data
    elif KeyValueInformationClass == 2:
        header_size = 12
        content = struct.pack("<III", 0, value["type"], len(data)) + data
    else:
        guest.record_coverage_gap(f"NtQueryValueKey information class {KeyValueInformationClass} is not modelled")
        return _STATUS_INVALID_INFO_CLASS
    if not guest.can_write_memory(ResultLength, 4):
        return 0xC0000005
    guest.write_memory(ResultLength, struct.pack("<I", len(content)))
    if Length < header_size:
        return 0xC0000023
    count = min(Length, len(content))
    if not guest.can_write_memory(KeyValueInformation, count):
        return 0xC0000005
    guest.write_memory(KeyValueInformation, content[:count])
    return _STATUS_SUCCESS if Length >= len(content) else 0x80000005


_TOKEN_USER = 1
_TOKEN_GROUPS = 2
_TOKEN_ELEVATION_TYPE = 18
_TOKEN_ELEVATION = 20
_TOKEN_INTEGRITY_LEVEL = 25
_TOKEN_INFORMATION_SYMBOLS = {_TOKEN_USER: "TokenUser", _TOKEN_GROUPS: "TokenGroups",
                              _TOKEN_ELEVATION_TYPE: "TokenElevationType", _TOKEN_ELEVATION: "TokenElevation",
                              _TOKEN_INTEGRITY_LEVEL: "TokenIntegrityLevel"}
_SE_GROUP_ENABLED = 0x4
_SE_GROUP_INTEGRITY = 0x20
_ERROR_INVALID_PARAMETER = 87


def _sid_bytes(text):
    """S-1-<权威>-<子权限...> 的二进制形：修订号、子权限数、6 字节大端权威、小端子权限。"""
    _, revision, authority, *sub_authorities = text.split("-")
    return struct.pack(f"<BB6s{len(sub_authorities)}I", int(revision), len(sub_authorities),
                       int(authority).to_bytes(6, "big"), *map(int, sub_authorities))


def _read_sid(guest, address):
    header = guest.read_memory(address, 2) if address else None
    return None if header is None else guest.read_memory(address, 8 + 4 * header[1])


def _sid_text(guest, value):
    sid = _read_sid(guest, value)
    if sid is None:
        return hex_text(guest, value)
    sub_authorities = struct.unpack(f"<{sid[1]}I", sid[8:])
    return f"{hex_text(guest, value)}->S-{sid[0]}-{int.from_bytes(sid[2:8], 'big')}" + "".join(
        f"-{sub_authority}" for sub_authority in sub_authorities)


def _sid_and_attributes_block(guest, address, prefix, entries):
    """SID_AND_ATTRIBUTES 数组（PSID 加按指针宽度对齐的 Attributes）接在 prefix 之后，各 SID 依次放在同一缓冲的数组之后。"""
    sids = [_sid_bytes(text) for text, _ in entries]
    sid_address = address + len(prefix) + 2 * guest.pointer_size * len(entries)
    array = b""
    for sid, (_, attributes) in zip(sids, entries, strict=True):
        array += sid_address.to_bytes(guest.pointer_size, "little") + attributes.to_bytes(guest.pointer_size, "little")
        sid_address += len(sid)
    return prefix + array + b"".join(sids)


def _token_information(guest, information_class, address):
    if information_class == 29:  # TokenIsAppContainer: the existing persona is an ordinary desktop process.
        return struct.pack("<I", int(guest.process_object.get("app_container", False)))
    if information_class == _TOKEN_USER:
        return _sid_and_attributes_block(guest, address, b"", ((PERSONA_USER_SID, 0),))
    if information_class == _TOKEN_GROUPS:
        count = len(PERSONA_TOKEN_GROUPS).to_bytes(guest.pointer_size, "little")
        return _sid_and_attributes_block(guest, address, count, PERSONA_TOKEN_GROUPS)
    if information_class == _TOKEN_ELEVATION_TYPE:
        return struct.pack("<I", PERSONA_TOKEN_ELEVATION_TYPE)
    if information_class == _TOKEN_ELEVATION:
        return struct.pack("<I", PERSONA_TOKEN_ELEVATED)
    if information_class == _TOKEN_INTEGRITY_LEVEL:
        return _sid_and_attributes_block(guest, address, b"", ((PERSONA_INTEGRITY_SID, _SE_GROUP_INTEGRITY),))
    return None


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, enumeration_text(_TOKEN_INFORMATION_SYMBOLS)),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text), (TYPE_POINTER, dword_target_text)))
def GetTokenInformation(guest, TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength,
                        ReturnLength):
    """任何令牌句柄都回答 persona 令牌；未建模的信息类按无效参数失败。容量不足时只写所需长度，样本据此分配后再调一次。"""
    content = _token_information(guest, TokenInformationClass & 0xFFFFFFFF, TokenInformation)
    if content is None:
        guest.last_error = _ERROR_INVALID_PARAMETER
        return 0
    guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
    if (TokenInformationLength & 0xFFFFFFFF) < len(content):
        guest.last_error = _ERROR_INSUFFICIENT_BUFFER
        return 0
    return 1 if guest.write_memory(TokenInformation, content) else 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT8, decimal_text), *((TYPE_UINT32, decimal_text),) * 8,
              (TYPE_POINTER, pointer_target_text)))
def AllocateAndInitializeSid(guest, pIdentifierAuthority, nSubAuthorityCount, nSubAuthority0, nSubAuthority1,
                             nSubAuthority2, nSubAuthority3, nSubAuthority4, nSubAuthority5, nSubAuthority6,
                             nSubAuthority7, pSid):
    authority = guest.read_memory(pIdentifierAuthority, 6)
    count = nSubAuthorityCount & 0xFF
    sub_authorities = [value & 0xFFFFFFFF for value in (nSubAuthority0, nSubAuthority1, nSubAuthority2,
                                                         nSubAuthority3, nSubAuthority4, nSubAuthority5,
                                                         nSubAuthority6, nSubAuthority7)[:count]]
    if authority is None or count > 8:
        guest.last_error = _ERROR_INVALID_PARAMETER
        return 0
    sid = struct.pack(f"<BB6s{count}I", 1, count, authority, *sub_authorities)
    address = memory_api.allocate_heap_bytes(guest, len(sid))
    if not address or not guest.initialize_memory(address, sid):
        return 0
    return 1 if guest.write_pointer(pSid, address) else 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, _sid_text), (TYPE_POINTER, _sid_text)))
def EqualSid(guest, pSid1, pSid2):
    sid = _read_sid(guest, pSid1)
    return int(sid is not None and sid == _read_sid(guest, pSid2))


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def FreeSid(guest, pSid):
    guest.heap_blocks.pop(pSid, None)
    return 0


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, _sid_text), (TYPE_POINTER, dword_target_text)))
def CheckTokenMembership(guest, TokenHandle, SidToCheck, IsMember):
    """成员资格只看 persona 令牌里已启用的组与用户 SID，句柄不区分令牌。"""
    enabled = {_sid_bytes(text) for text, attributes in PERSONA_TOKEN_GROUPS if attributes & _SE_GROUP_ENABLED}
    member = _read_sid(guest, SidToCheck) in enabled | {_sid_bytes(PERSONA_USER_SID)}
    return 1 if guest.write_memory(IsMember, struct.pack("<I", member)) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def TlsAlloc(guest):
    index = guest.thread_local_index
    guest.thread_local_index += 1
    return index if index < _THREAD_LOCAL_SLOTS else 0xFFFFFFFF


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, decimal_text),))
def TlsFree(guest, dwTlsIndex):
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, decimal_text),))
def TlsGetValue(guest, dwTlsIndex):
    slot = _thread_local_slot(guest, dwTlsIndex)
    return 0 if not slot else (guest.read_pointer(slot) or 0)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def TlsSetValue(guest, dwTlsIndex, lpTlsValue):
    slot = _thread_local_slot(guest, dwTlsIndex)
    return 1 if slot and guest.write_pointer(slot, lpTlsValue) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
def FlsAlloc(guest, lpCallback):
    index = guest.fiber_local_index
    guest.fiber_local_index += 1
    guest.fiber_local_callbacks[index] = lpCallback
    return index


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, decimal_text),))
def FlsFree(guest, dwFlsIndex):
    if dwFlsIndex not in guest.fiber_local_callbacks:
        guest.last_error = 87
        return 0
    guest.execution_kernel.request_guest_calls(release_fiber_values(guest, (dwFlsIndex,), True))
    return 1


def release_fiber_values(guest, indices, free_indices, threads=None):
    for index in indices:
        callback = guest.fiber_local_callbacks.pop(index, 0) if free_indices else guest.fiber_local_callbacks.get(index, 0)
        for thread in guest.threads.values() if threads is None else threads:
            value = thread["fiber_local_values"].pop(index, 0)
            if callback and value:
                yield {"entry": callback, "arguments": (value,)}
    return {}


def release_process_resources(guest):
    guest.lz_streams.clear()
    for thread in guest.threads.values():
        thread["fiber_local_values"].clear()
    guest.fiber_local_callbacks.clear()
    for handlers in guest.vectored_handlers.values():
        for entry in handlers:
            guest.heap_blocks.pop(entry["token"], None)
        handlers.clear()
    for handle in [handle for handle, record in guest.handles.items() if record["kind"] == HANDLE_KIND_ETW_PROVIDER]:
        EtwUnregisterTraceGuids(guest, handle)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def RtlRestoreLastWin32Error(guest, Win32Error):
    guest.last_error = Win32Error


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8, ())
def RtlDllShutdownInProgress(guest):
    return int(guest.process_object["state"] != PROCESS_STATE_RUNNING)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_WIDE_TEXT, None),
              (TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text)))
def EtwRegisterTraceGuidsW(guest, RequestAddress, RequestContext, ControlGuid, GuidCount,
                           TraceGuidReg, MofImagePath, MofResourceName, RegistrationHandle):
    if guest.read_memory(ControlGuid, 16) is None or not guest.can_write_memory(RegistrationHandle, 8) \
            or GuidCount and not TraceGuidReg:
        return 87
    return 50


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT64, hex_text),))
def EtwUnregisterTraceGuids(guest, RegistrationHandle):
    provider = guest.find_handle(RegistrationHandle, HANDLE_KIND_ETW_PROVIDER)
    if provider is None:
        return 87
    for handle in provider["classes"]:
        guest.close_handle(handle)
    guest.close_handle(RegistrationHandle)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlRunOnceInitialize(guest, RunOnce):
    if not guest.can_write_memory(RunOnce, guest.pointer_size) or not guest.write_pointer(RunOnce, 0):
        guest.unsupported_api = "RtlRunOnceInitialize has no writable storage"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RtlRunOnceBeginInitialize(guest, RunOnce, Flags, Context):
    value = guest.read_pointer(RunOnce)
    if value is None or not guest.can_write_memory(RunOnce, guest.pointer_size):
        return 0xC0000005
    if Flags & ~1:
        guest.unsupported_api = "asynchronous run-once initialization is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0xC00000BB
    if value & 3 == 2:
        return 0 if not Context or guest.can_write_memory(Context, guest.pointer_size) and guest.write_pointer(Context, value & ~3) else 0xC0000005
    if Flags & 1:
        return 0xC0000001
    if value:
        guest.unsupported_api = "waiting for an in-progress run-once initialization is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0xC00000BB
    guest.write_pointer(RunOnce, 1)
    return 0x103


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RtlRunOnceComplete(guest, RunOnce, Flags, Context):
    if Flags & ~4 or Context & 3 or Flags & 4 and Context:
        return 0xC000000D
    if guest.read_pointer(RunOnce) != 1:
        return 0xC0000001
    if not guest.can_write_memory(RunOnce, guest.pointer_size):
        return 0xC0000005
    return 0 if guest.write_pointer(RunOnce, 0 if Flags & 4 else Context | 2) else 0xC0000005


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def InitializeSRWLock(guest, SRWLock):
    if not guest.can_write_memory(SRWLock, guest.pointer_size) or not guest.write_pointer(SRWLock, 0):
        guest.unsupported_api = "SRW lock storage is not writable"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlInitializeSRWLock(guest, SRWLock):
    InitializeSRWLock(guest, SRWLock)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def AcquireSRWLockExclusive(guest, SRWLock):
    if guest.read_pointer(SRWLock) != 0 or not guest.can_write_memory(SRWLock, guest.pointer_size) or not guest.write_pointer(SRWLock, 1):
        guest.unsupported_api = "blocking or invalid exclusive SRW acquisition is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlAcquireSRWLockExclusive(guest, SRWLock):
    AcquireSRWLockExclusive(guest, SRWLock)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def ReleaseSRWLockExclusive(guest, SRWLock):
    if guest.read_pointer(SRWLock) != 1 or not guest.can_write_memory(SRWLock, guest.pointer_size) or not guest.write_pointer(SRWLock, 0):
        guest.unsupported_api = "release of an unowned or invalid SRW lock"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlReleaseSRWLockExclusive(guest, SRWLock):
    ReleaseSRWLockExclusive(guest, SRWLock)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, decimal_text),))
def FlsGetValue(guest, dwFlsIndex):
    if dwFlsIndex not in guest.fiber_local_callbacks:
        guest.last_error = 87
        return 0
    guest.last_error = 0
    return guest.fiber_local_values.get(dwFlsIndex, 0)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def FlsSetValue(guest, dwFlsIndex, lpFlsData):
    if dwFlsIndex not in guest.fiber_local_callbacks:
        guest.last_error = 87
        return 0
    guest.fiber_local_values[dwFlsIndex] = lpFlsData
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def InitializeCriticalSection(guest, lpCriticalSection):
    content = bytearray(40 if guest.pointer_size == 8 else 24)
    struct.pack_into("<i", content, guest.pointer_size, -1)
    guest.write_memory(lpCriticalSection, bytes(content))
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def InitializeCriticalSectionAndSpinCount(guest, lpCriticalSection, dwSpinCount):
    InitializeCriticalSection(guest, lpCriticalSection)
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def EnterCriticalSection(guest, lpCriticalSection):
    acquired = acquire_critical_section(guest, lpCriticalSection, guest.current_thread_id)
    if acquired is False:
        guest.execution_kernel.thread_scheduler.request_critical_section(lpCriticalSection)
    return None


def acquire_critical_section(guest, address, thread_id):
    raw = guest.read_memory(address, 40 if guest.pointer_size == 8 else 24)
    if raw is None:
        guest.unsupported_api = "critical section storage is unavailable"
        guest.record_coverage_gap(guest.unsupported_api)
        return None
    lock_count, recursion = struct.unpack_from("<iI", raw, guest.pointer_size)
    owner = int.from_bytes(raw[guest.pointer_size + 8:guest.pointer_size * 2 + 8], "little")
    if not owner and not recursion and lock_count == -1 or owner == thread_id and recursion:
        guest.write_memory(address + guest.pointer_size, struct.pack("<iI", recursion, recursion + 1))
        guest.write_pointer(address + guest.pointer_size + 8, thread_id)
        return True
    if owner and recursion:
        return False
    guest.unsupported_api = "critical section is not initialized or has inconsistent ownership"
    guest.record_coverage_gap(guest.unsupported_api)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def LeaveCriticalSection(guest, lpCriticalSection):
    raw = guest.read_memory(lpCriticalSection + guest.pointer_size, 8 + guest.pointer_size)
    if raw is None:
        guest.unsupported_api = "critical section release storage is unavailable"
    else:
        _, recursion = struct.unpack_from("<iI", raw)
        owner = int.from_bytes(raw[8:], "little")
        if recursion and owner == guest.current_thread_id:
            guest.write_memory(lpCriticalSection + guest.pointer_size, struct.pack("<iI", recursion - 2, recursion - 1))
            if recursion == 1:
                guest.write_pointer(lpCriticalSection + guest.pointer_size + 8, 0)
            return None
        guest.unsupported_api = "critical section release does not belong to the current guest thread"
    guest.record_coverage_gap(guest.unsupported_api)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def DeleteCriticalSection(guest, lpCriticalSection):
    raw = guest.read_memory(lpCriticalSection + guest.pointer_size + 4, 4)
    if raw is None or int.from_bytes(raw, "little"):
        guest.unsupported_api = "deleting an inaccessible or owned critical section is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return None
    debug = guest.read_pointer(lpCriticalSection)
    block = guest.heap_blocks.get(debug)
    if block is not None and block.get("critical_section") == lpCriticalSection:
        memory_api.RtlFreeHeap(guest, block["heap"], 0, debug)
    guest.write_memory(lpCriticalSection, bytes(40 if guest.pointer_size == 8 else 24))
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def TryEnterCriticalSection(guest, lpCriticalSection):
    return int(acquire_critical_section(guest, lpCriticalSection, guest.current_thread_id) is True)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlEnterCriticalSection(guest, CriticalSection):
    EnterCriticalSection(guest, CriticalSection)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlLeaveCriticalSection(guest, CriticalSection):
    LeaveCriticalSection(guest, CriticalSection)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlDeleteCriticalSection(guest, CriticalSection):
    DeleteCriticalSection(guest, CriticalSection)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8, ((TYPE_POINTER, hex_text),))
def RtlTryEnterCriticalSection(guest, CriticalSection):
    return TryEnterCriticalSection(guest, CriticalSection)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def CreateThread(guest, lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter, dwCreationFlags,
                 lpThreadId):
    if dwCreationFlags & ~4 or dwStackSize > guest.layout["stack_size"]:
        guest.unsupported_api = "CreateThread flags or a stack larger than the guest stack extent are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if lpThreadId and not guest.can_write_memory(lpThreadId, 4):
        guest.last_error = 998
        return 0
    attributes = file_api.read_security_attributes(guest, lpThreadAttributes)
    if not attributes["status"]:
        return 0
    thread_id = guest.next_thread_id
    guest.next_thread_id += 1
    thread = {"kind": HANDLE_KIND_THREAD, "id": thread_id, "entry": lpStartAddress,
              "affinity": guest.thread_affinity_mask, "hidden": False, "state": THREAD_STATE_QUEUED, "exit_code": 0x103,
              "fiber_local_values": {}, "locale": PERSONA_LANGUAGE_ID,
              "parameter": lpParameter, "suspend_count": int(bool(dwCreationFlags & 4))}
    guest.threads[thread_id] = thread
    if not guest.execution_kernel.thread_scheduler.prepare(thread):
        del guest.threads[thread_id]
        return 0
    if lpThreadId:
        guest.write_memory(lpThreadId, struct.pack("<I", thread_id))
    return guest.create_object_handle(thread, 0x1FFFFF, attributes["inherit"])


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_INTPTR, hex_text),))
def ResumeThread(guest, hThread):
    resolved = guest.resolve_object_handle(hThread, HANDLE_KIND_THREAD, 2)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0xFFFFFFFF
    thread = resolved["object"]
    if thread["state"] == THREAD_STATE_TERMINATED:
        guest.last_error = 6
        return 0xFFFFFFFF
    previous = thread.get("suspend_count", 0)
    thread["suspend_count"] = max(previous - 1, 0)
    return previous


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_INTPTR, hex_text),))
def SuspendThread(guest, hThread):
    resolved = guest.resolve_object_handle(hThread, HANDLE_KIND_THREAD, 2)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0xFFFFFFFF
    thread = resolved["object"]
    previous = thread.get("suspend_count", 0)
    if thread["state"] == THREAD_STATE_TERMINATED or previous == 127:
        guest.last_error = 6 if thread["state"] == THREAD_STATE_TERMINATED else 87
        return 0xFFFFFFFF
    thread["suspend_count"] = previous + 1
    if thread["id"] == guest.current_thread_id:
        guest.execution_kernel.thread_scheduler.yield_requested = True
    return previous


def _thread_context(guest, handle, address, write):
    resolved = guest.resolve_object_handle(handle, HANDLE_KIND_THREAD, 0x10 if write else 8)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    thread = resolved["object"]
    if thread["state"] == THREAD_STATE_TERMINATED:
        guest.last_error = 6
        return 0
    if thread["id"] == guest.current_thread_id or not thread.get("suspend_count", 0):
        guest.unsupported_api = "valid thread CONTEXT requires a suspended non-current guest thread"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    size, offset, architecture, mask = (0x4D0, 0x30, 0x100000, 0x1F) if guest.pointer_size == 8 else (0x2CC, 0, 0x10000, 0x3F)
    raw = guest.read_memory(address, size)
    if address & (15 if guest.pointer_size == 8 else 3) or raw is None \
            or not write and not guest.can_write_memory(address, size):
        guest.last_error = 998
        return 0
    flags = int.from_bytes(raw[offset:offset + 4], "little")
    if flags & architecture != architecture:
        guest.last_error = 87
        return 0
    if flags & ~(architecture | mask):
        guest.unsupported_api = "extended thread CONTEXT flags beyond x87/SSE are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    return int(guest.execution_kernel.thread_scheduler.access_context(thread, address, flags, write))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def GetThreadContext(guest, hThread, lpContext):
    return _thread_context(guest, hThread, lpContext, False)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def SetThreadContext(guest, hThread, lpContext):
    return _thread_context(guest, hThread, lpContext, True)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ())
def SwitchToThread(guest):
    scheduler = guest.execution_kernel.thread_scheduler
    ready = not scheduler.loader_locked() and any(
        thread["id"] != guest.current_thread_id and thread["state"] != THREAD_STATE_TERMINATED
        and not thread.get("suspend_count", 0) and "wait" not in thread for thread in guest.threads.values())
    scheduler.yield_requested = ready
    return int(ready)


def _shell_execute_info_text(text_formatter):
    """SHELLEXECUTEINFO 只展开决定行为的四个字符串字段：cbSize / fMask 之后是 hwnd，再是 lpVerb、lpFile、lpParameters、lpDirectory。"""
    def format_value(guest, value):
        fields = []
        for index, name in enumerate(("lpVerb", "lpFile", "lpParameters", "lpDirectory")):
            pointer = guest.read_pointer(value + 8 + guest.pointer_size * (index + 1)) if value else None
            fields.append(f"{name}={UNREADABLE_VALUE if pointer is None else text_formatter(guest, pointer)}")
        return f"{hex_text(guest, value)}->{' '.join(fields)}"
    return format_value


@declare_api("shell32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, _shell_execute_info_text(ansi_text)),))
def ShellExecuteExA(guest, pExecInfo):
    # 外部行为只记参数：报成功让「直到启动成功」的重试循环走完，不建进程也不回填 hProcess。
    return 1


@declare_api("shell32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, _shell_execute_info_text(wide_text)),))
def ShellExecuteExW(guest, pExecInfo):
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def ExitProcess(guest, uExitCode):
    guest.execution_kernel.request_process_exit(uExitCode)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def ExitThread(guest, dwExitCode):
    guest.threads[guest.current_thread_id]["exit_requested_code"] = dwExitCode & 0xFFFFFFFF
    return None


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def RtlExitUserThread(guest, ExitStatus):
    return ExitThread(guest, ExitStatus)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text)))
def TerminateProcess(guest, hProcess, uExitCode):
    status = _terminate_process(guest, hProcess, uExitCode)
    if status:
        guest.last_error = 5 if status == 0xC0000022 else 6
        return 0
    return 1


def _terminate_process(guest, handle, status):
    resolved = guest.resolve_object_handle(handle, HANDLE_KIND_PROCESS, 1)
    if resolved["status"]:
        return resolved["status"]
    guest.execution_kernel.request_process_exit(status, True)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def RtlExitUserProcess(guest, ExitStatus):
    ExitProcess(guest, ExitStatus)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text)))
def NtTerminateProcess(guest, ProcessHandle, ExitStatus):
    if ProcessHandle == 0:
        guest.execution_kernel.thread_scheduler.terminate_other_threads(ExitStatus)
        return 0
    return _terminate_process(guest, ProcessHandle, ExitStatus)


def _write_fixed_text(guest, text, lpBuffer, lpSize, character_width):
    capacity = guest.read_memory(lpSize, 4) if lpSize else None
    if capacity is not None and int.from_bytes(capacity, "little") <= len(text):
        guest.write_memory(lpSize, struct.pack("<I", len(text) + 1))
        return 0
    if lpSize:
        guest.write_memory(lpSize, struct.pack("<I", len(text)))
    return 1 if guest.write_text(lpBuffer, text, character_width) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def GetComputerNameA(guest, lpBuffer, nSize):
    return _write_fixed_text(guest, PERSONA_COMPUTER_NAME, lpBuffer, nSize, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def GetComputerNameW(guest, lpBuffer, nSize):
    return _write_fixed_text(guest, PERSONA_COMPUTER_NAME, lpBuffer, nSize, 2)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def GetUserNameA(guest, lpBuffer, pcbBuffer):
    return _write_fixed_text(guest, PERSONA_USER_NAME, lpBuffer, pcbBuffer, 1)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def GetUserNameW(guest, lpBuffer, pcbBuffer):
    return _write_fixed_text(guest, PERSONA_USER_NAME, lpBuffer, pcbBuffer, 2)


def _environment_value(guest, name, lpBuffer, nSize, character_width):
    if name is None:
        return 0
    value = ENVIRONMENT_VALUES.get(name.upper())
    if value is None:
        guest.last_error = 203
        return 0
    if nSize <= len(value):
        return len(value) + 1
    return len(value) if guest.write_text(lpBuffer, value, character_width) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetEnvironmentVariableA(guest, lpName, lpBuffer, nSize):
    return _environment_value(guest, guest.read_text(lpName, 1, 256), lpBuffer, nSize, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def GetEnvironmentVariableW(guest, lpName, lpBuffer, nSize):
    return _environment_value(guest, guest.read_text(lpName, 2, 256), lpBuffer, nSize, 2)


# ── 真实样本驱动的增补：下面每一项都在 data/history 样本里以 signature_fallback 实际命中，
#    且其空结果会让 CRT 启动段走不下去（EncodePointer 返回 0 之后 CRT 解不回自己的指针）──

@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def EncodePointer(guest, Ptr):
    """没有设置进程 cookie 时它就是恒等映射；回退给的 0 会让 CRT 立刻解出空指针。"""
    return Ptr


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def DecodePointer(guest, Ptr):
    return Ptr


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def RtlEncodePointer(guest, Ptr):
    return EncodePointer(guest, Ptr)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def RtlDecodePointer(guest, Ptr):
    return DecodePointer(guest, Ptr)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text), (TYPE_UINT32, hex_text)))
def InitializeCriticalSectionEx(guest, lpCriticalSection, dwSpinCount, Flags):
    InitializeCriticalSection(guest, lpCriticalSection)
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, decimal_text),))
def IsProcessorFeaturePresent(guest, ProcessorFeature):
    if not 0 <= ProcessorFeature < 64:
        return 0
    data = guest.read_memory(guest.layout["shared_user_data"] + 0x274 + ProcessorFeature, 1)
    return int(data is not None and data != b"\0")


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8, ((TYPE_UINT32, decimal_text),))
def NtWow64IsProcessorFeaturePresent(guest, ProcessorFeature):
    return IsProcessorFeaturePresent(guest, ProcessorFeature)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetACP(guest):
    return PERSONA_CODE_PAGE


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetOEMCP(guest):
    return PERSONA_OEM_CODE_PAGE


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, hex_text),))
def SetThreadLocale(guest, Locale):
    if Locale in (0x400, 0x800):
        Locale = PERSONA_LANGUAGE_ID
    if Locale != PERSONA_LANGUAGE_ID:
        guest.last_error = 87
        return 0
    guest.threads[guest.current_thread_id]["locale"] = Locale
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetThreadLocale(guest):
    return guest.threads[guest.current_thread_id]["locale"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetUserDefaultLCID(guest):
    return PERSONA_LANGUAGE_ID


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetSystemDefaultLCID(guest):
    return PERSONA_LANGUAGE_ID


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def GetProcessDEPPolicy(guest, hProcess, lpFlags, lpPermanent):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 0x400)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if guest.pointer_size == 8:
        guest.last_error = 50
        return 0
    if not guest.can_write_memory(lpFlags, 4) or not guest.can_write_memory(lpPermanent, 4):
        guest.last_error = 998
        return 0
    guest.write_memory(lpFlags, struct.pack("<I", int(not guest.dep_disabled)))
    guest.write_memory(lpPermanent, struct.pack("<I", int(guest.process_object.get("dep_permanent", False))))
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, hex_text),))
def SetProcessDEPPolicy(guest, dwFlags):
    if dwFlags & ~3:
        guest.last_error = 87
        return 0
    if guest.pointer_size == 8 or guest.process_object.get("dep_permanent", False):
        guest.last_error = 5
        return 0
    if dwFlags & 2:
        guest.unsupported_api = "DEP ATL thunk emulation policy is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    guest.set_dep_disabled(not bool(dwFlags & 1))
    guest.process_object["dep_permanent"] = bool(dwFlags & 1)
    return 1


def _write_startup_information(guest, output):
    from emulate.windows.console_api import GetStdHandle

    size = 0x44 if guest.pointer_size == 4 else 0x68
    if not guest.can_write_memory(output, size):
        guest.unsupported_api = "GetStartupInfo output is not writable"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    content = bytearray(size)
    struct.pack_into("<I", content, 0, size)
    struct.pack_into("<I", content, 0x2C if guest.pointer_size == 4 else 0x3C, 0x100)
    start = 0x38 if guest.pointer_size == 4 else 0x50
    for i, identifier in enumerate((0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)):
        offset = start + i * guest.pointer_size
        content[offset:offset + guest.pointer_size] = GetStdHandle(guest, identifier).to_bytes(guest.pointer_size, "little")
    guest.write_memory(output, bytes(content))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetStartupInfoA(guest, lpStartupInfo):
    _write_startup_information(guest, lpStartupInfo)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetStartupInfoW(guest, lpStartupInfo):
    _write_startup_information(guest, lpStartupInfo)
    return None


def _environment_block_address(guest, character_width):
    """环境块每种宽度只建一份：CRT 启动段拿到 NULL 就解不下去，这里给出与 persona 一致的双 NUL 结尾块。"""
    cached = guest.environment_blocks.get(character_width)
    if cached is not None:
        return cached
    text = "".join(f"{name}={value}\0" for name, value in ENVIRONMENT_VALUES.items()) + "\0"
    encoded = text.encode("utf-16-le" if character_width == 2 else "latin-1", "replace")
    address = memory_api.allocate_heap_bytes(guest, len(encoded))
    if not address or not guest.initialize_memory(address, encoded):
        return 0
    guest.environment_blocks[character_width] = address
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ())
def GetEnvironmentStrings(guest):
    return _environment_block_address(guest, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ())
def GetEnvironmentStringsA(guest):
    return _environment_block_address(guest, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ())
def GetEnvironmentStringsW(guest):
    return _environment_block_address(guest, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def FreeEnvironmentStringsA(guest, penv):
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def FreeEnvironmentStringsW(guest, penv):
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text)))
def GetCPInfo(guest, CodePage, lpCPInfo):
    from emulate.windows.string_api import IsValidCodePage

    if CodePage in (0, 1, 3):
        CodePage = PERSONA_OEM_CODE_PAGE if CodePage == 1 else PERSONA_CODE_PAGE
    if not IsValidCodePage(guest, CodePage):
        guest.last_error = 87
        return 0
    if not guest.can_write_memory(lpCPInfo, 20):
        guest.last_error = 998
        return 0
    content = struct.pack("<I", 4 if CodePage == 65001 else 1) + b"?\x00" + bytes(14)
    return 1 if guest.write_memory(lpCPInfo, content) else 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlInitializeCriticalSection(guest, CriticalSection):
    if not guest.can_write_memory(CriticalSection, 40 if guest.pointer_size == 8 else 24):
        return 0xC0000005
    InitializeCriticalSection(guest, CriticalSection)
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def CreateToolhelp32Snapshot(guest, dwFlags, th32ProcessID):
    if dwFlags & ~0x8000001F or not dwFlags & 0x1F:
        guest.last_error = 87
        return -1
    if dwFlags & 1:
        guest.unsupported_api = "Toolhelp heap enumeration is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return -1
    if dwFlags & 0x18 and th32ProcessID not in (0, PERSONA_PROCESS_ID):
        guest.last_error = 87
        return -1
    snapshot = {"kind": "toolhelp_snapshot", "cursors": {}}
    if dwFlags & 2:
        snapshot["processes"] = [{"id": PERSONA_PROCESS_ID, "name": ntpath.basename(guest.filesystem["module_path"]),
                                  "threads": sum(t["state"] != THREAD_STATE_TERMINATED for t in guest.threads.values())}]
    if dwFlags & 4:
        snapshot["threads"] = [{"id": t["id"], "priority": 8} for t in guest.threads.values()
                               if t["state"] != THREAD_STATE_TERMINATED]
    if dwFlags & 0x18:
        entries = []
        for module in guest.modules.values():
            if module["load_state"] != MODULE_LOAD_STATE_READY:
                continue
            path = guest.module_installer.module_file_path(module)
            entries.append({"base": module["base"], "size": module["size"], "name": ntpath.basename(path), "path": path})
        snapshot["modules"] = entries
    return guest.create_handle(snapshot)


def _snapshot_entry(guest, handle, output, collection, first, size):
    snapshot = guest.find_handle(handle, "toolhelp_snapshot")
    if snapshot is None:
        guest.last_error = 6
        return {"status": False}
    if collection not in snapshot:
        guest.last_error = 18
        return {"status": False}
    raw = guest.read_memory(output, 4)
    if raw is None:
        guest.last_error = 998
        return {"status": False}
    if int.from_bytes(raw, "little") < size:
        guest.last_error = 24
        return {"status": False}
    if not guest.can_write_memory(output, size):
        guest.last_error = 998
        return {"status": False}
    index = 0 if first else snapshot["cursors"].get(collection, 0)
    if index >= len(snapshot[collection]):
        guest.last_error = 18
        return {"status": False}
    return {"status": True, "snapshot": snapshot, "index": index, "entry": snapshot[collection][index]}


def _read_thread_snapshot(guest, handle, output, first):
    entry = _snapshot_entry(guest, handle, output, "threads", first, 28)
    if not entry["status"]:
        return 0
    thread = entry["entry"]
    guest.write_memory(output, struct.pack("<4I2iI", 28, 0, thread["id"], PERSONA_PROCESS_ID, thread["priority"], 0, 0))
    entry["snapshot"]["cursors"]["threads"] = entry["index"] + 1
    return 1


def _read_module_snapshot(guest, handle, output, first, width):
    names_offset = 32 if guest.pointer_size == 4 else 48
    size = (names_offset + 516 * width + guest.pointer_size - 1) & -guest.pointer_size
    entry = _snapshot_entry(guest, handle, output, "modules", first, size)
    if not entry["status"]:
        return 0
    module = entry["entry"]
    base, span = module["base"], module["size"]
    raw = bytearray(size)
    struct.pack_into("<5I", raw, 0, size, 1, PERSONA_PROCESS_ID, 0xFFFF, 0xFFFF)
    if guest.pointer_size == 4:
        struct.pack_into("<III", raw, 20, base, span, base)
    else:
        struct.pack_into("<QI4xQ", raw, 24, base, span, base)
    encoding = "utf-16-le" if width == 2 else "cp1252"
    for offset, text, count in ((names_offset, module["name"], 256), (names_offset + 256 * width, module["path"], 260)):
        content = text.encode(encoding, "replace")[:(count - 1) * width]
        raw[offset:offset + len(content)] = content
    guest.write_memory(output, bytes(raw))
    entry["snapshot"]["cursors"]["modules"] = entry["index"] + 1
    return 1


def _read_process_snapshot(guest, handle, output, first, width):
    names_offset = 36 if guest.pointer_size == 4 else 44
    size = (names_offset + 260 * width + guest.pointer_size - 1) & -guest.pointer_size
    result = _snapshot_entry(guest, handle, output, "processes", first, size)
    if not result["status"]:
        return 0
    process = result["entry"]
    raw = bytearray(size)
    struct.pack_into("<III", raw, 0, size, 0, process["id"])
    offset = 16 if guest.pointer_size == 4 else 24
    struct.pack_into("<IIIiI", raw, offset, 0, process["threads"], 0, 8, 0)
    content = process["name"].encode("utf-16-le" if width == 2 else "cp1252", "replace")[:259 * width]
    raw[names_offset:names_offset + len(content)] = content
    guest.write_memory(output, bytes(raw))
    result["snapshot"]["cursors"]["processes"] = result["index"] + 1
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Process32First(guest, hSnapshot, lppe):
    return _read_process_snapshot(guest, hSnapshot, lppe, True, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Process32Next(guest, hSnapshot, lppe):
    return _read_process_snapshot(guest, hSnapshot, lppe, False, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Process32FirstW(guest, hSnapshot, lppe):
    return _read_process_snapshot(guest, hSnapshot, lppe, True, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Process32NextW(guest, hSnapshot, lppe):
    return _read_process_snapshot(guest, hSnapshot, lppe, False, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Module32First(guest, hSnapshot, lpme):
    return _read_module_snapshot(guest, hSnapshot, lpme, True, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Module32Next(guest, hSnapshot, lpme):
    return _read_module_snapshot(guest, hSnapshot, lpme, False, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Module32FirstW(guest, hSnapshot, lpme):
    return _read_module_snapshot(guest, hSnapshot, lpme, True, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Module32NextW(guest, hSnapshot, lpme):
    return _read_module_snapshot(guest, hSnapshot, lpme, False, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Thread32First(guest, hSnapshot, lpte):
    return _read_thread_snapshot(guest, hSnapshot, lpte, True)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def Thread32Next(guest, hSnapshot, lpte):
    return _read_thread_snapshot(guest, hSnapshot, lpte, False)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_UINT32, hex_text), (TYPE_INT32, hex_text), (TYPE_UINT32, hex_text)))
def OpenThread(guest, dwDesiredAccess, bInheritHandle, dwThreadId):
    thread = guest.threads.get(dwThreadId)
    if thread is None:
        guest.last_error = 87
        return 0
    access = map_object_access(HANDLE_KIND_THREAD, dwDesiredAccess)
    if access & ~0x1FFFFF:
        guest.last_error = 5
        return 0
    if access & 0x40:
        access |= 0x800
    return guest.create_object_handle(thread, access, bInheritHandle)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_INTPTR, hex_text),))
def GetThreadId(guest, Thread):
    resolved = guest.resolve_object_handle(Thread, HANDLE_KIND_THREAD, 0x800)
    if resolved["status"]:
        # THREAD_QUERY_INFORMATION also grants the limited query.
        resolved = guest.resolve_object_handle(Thread, HANDLE_KIND_THREAD, 0x40)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    return resolved["object"]["id"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def GetExitCodeThread(guest, hThread, lpExitCode):
    resolved = guest.resolve_object_handle(hThread, HANDLE_KIND_THREAD, 0x800)
    if resolved["status"]:
        resolved = guest.resolve_object_handle(hThread, HANDLE_KIND_THREAD, 0x40)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if not guest.can_write_memory(lpExitCode, 4):
        guest.last_error = 998
        return 0
    thread = resolved["object"]
    code = thread["exit_code"] if thread["state"] == THREAD_STATE_TERMINATED else 0x103
    return int(guest.write_memory(lpExitCode, struct.pack("<I", code)))


def create_event_object(guest, name, manual_reset, initial_state, access, inherit):
    access = map_object_access(HANDLE_KIND_EVENT, access)
    if access & ~0x1F0003:
        return {"status": 0xC0000022}
    obj = guest.named_objects.get(name) if name else None
    if obj is not None and obj["kind"] != HANDLE_KIND_EVENT:
        return {"status": 0xC0000024}
    existed = obj is not None
    if obj is None:
        obj = {"kind": HANDLE_KIND_EVENT, "manual_reset": bool(manual_reset), "signaled": bool(initial_state)}
        if name:
            obj["name"] = name
            guest.named_objects[name] = obj
    return {"status": 0, "existed": existed, "handle": guest.create_object_handle(obj, access, inherit)}


def _create_event(guest, attributes_address, manual_reset, initial_state, name_address, width):
    attributes = file_api.read_security_attributes(guest, attributes_address)
    if not attributes["status"]:
        return 0
    name = guest.read_text(name_address, width, 260) if name_address else ""
    if name is None or len(name) >= 260:
        guest.last_error = 87
        return 0
    if name.startswith("Local\\"):
        name = name[6:]
    if "\\" in name and not name.startswith("Global\\"):
        guest.last_error = 123
        return 0
    result = create_event_object(guest, name, manual_reset, initial_state, 0x1F0003, attributes["inherit"])
    if result["status"]:
        guest.last_error = 5 if result["status"] == 0xC0000022 else 6
        return 0
    guest.last_error = 183 if result["existed"] else 0
    return result["handle"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_INT32, hex_text), (TYPE_ANSI_TEXT, ansi_text)))
def CreateEventA(guest, lpEventAttributes, bManualReset, bInitialState, lpName):
    return _create_event(guest, lpEventAttributes, bManualReset, bInitialState, lpName, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_INT32, hex_text), (TYPE_WIDE_TEXT, wide_text)))
def CreateEventW(guest, lpEventAttributes, bManualReset, bInitialState, lpName):
    return _create_event(guest, lpEventAttributes, bManualReset, bInitialState, lpName, 2)


def set_event_state(guest, handle, signaled):
    resolved = guest.resolve_object_handle(handle, HANDLE_KIND_EVENT, 2)
    if resolved["status"]:
        return {"status": resolved["status"]}
    previous = resolved["object"]["signaled"]
    resolved["object"]["signaled"] = signaled
    return {"status": 0, "previous": previous}


def _set_event_state(guest, handle, signaled):
    result = set_event_state(guest, handle, signaled)
    if result["status"]:
        guest.last_error = 5 if result["status"] == 0xC0000022 else 6
        return 0
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def SetEvent(guest, hEvent):
    return _set_event_state(guest, hEvent, True)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def ResetEvent(guest, hEvent):
    return _set_event_state(guest, hEvent, False)


@declare_api("user32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INT32, decimal_text),))
def GetKeyboardType(guest, nTypeFlag):
    if nTypeFlag not in (0, 1, 2):
        guest.last_error = 87
        return 0
    return PERSONA_KEYBOARD[("type", "subtype", "function_keys")[nTypeFlag]]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetUserDefaultUILanguage(guest):
    return PERSONA_LANGUAGE_ID


def duplicate_object_handle(guest, source_process, source, target_process, desired, attributes, options, output_valid):
    origin = guest.resolve_object_handle(source_process, HANDLE_KIND_PROCESS, 0x40)
    target = guest.resolve_object_handle(target_process, HANDLE_KIND_PROCESS, 0x40)
    record = guest.handles.get(source)
    mask = (1 << (8 * guest.pointer_size)) - 1
    if source & mask in (mask, mask - 1):
        kind = HANDLE_KIND_PROCESS if source & mask == mask else HANDLE_KIND_THREAD
        resolved = guest.resolve_object_handle(source, kind)
        record = {"kind": kind, "object": resolved["object"], "access": 0x1FFFFF}
    try:
        if origin["status"] or target["status"]:
            return {"status": origin["status"] or target["status"]}
        if record is None:
            return {"status": 0xC0000008}
        if "object" not in record:
            guest.record_coverage_gap(f"duplicating {record['kind']} handles is not modelled")
            return {"status": 0xC00000BB}
        if options & ~3 or attributes & ~3:
            return {"status": 0xC000000D}
        if not output_valid:
            return {"status": 0xC0000005}
        access = record["access"] if options & 2 else map_object_access(record["kind"], desired)
        if access & ~record["access"]:
            return {"status": 0xC0000022}
        handle = guest.create_object_handle(record["object"], access, bool(attributes & 2))
        guest.handles[handle]["protect_from_close"] = bool(attributes & 1)
        return {"status": 0, "handle": handle}
    finally:
        if options & 1:
            guest.close_handle(source)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_INT32, hex_text), (TYPE_UINT32, hex_text)))
def DuplicateHandle(guest, hSourceProcessHandle, hSourceHandle, hTargetProcessHandle, lpTargetHandle,
                    dwDesiredAccess, bInheritHandle, dwOptions):
    result = duplicate_object_handle(guest, hSourceProcessHandle, hSourceHandle, hTargetProcessHandle,
                                     dwDesiredAccess, 2 if bInheritHandle else 0, dwOptions,
                                     guest.can_write_memory(lpTargetHandle, guest.pointer_size))
    if result["status"]:
        guest.last_error = {0xC0000008: 6, 0xC0000022: 5, 0xC000000D: 87, 0xC0000005: 998, 0xC00000BB: 50}[result["status"]]
        return 0
    guest.write_pointer(lpTargetHandle, result["handle"])
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def NtDuplicateObject(guest, SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandle,
                       DesiredAccess, HandleAttributes, Options):
    result = duplicate_object_handle(guest, SourceProcessHandle, SourceHandle, TargetProcessHandle,
                                     DesiredAccess, HandleAttributes, Options,
                                     guest.can_write_memory(TargetHandle, guest.pointer_size))
    if not result["status"]:
        guest.write_pointer(TargetHandle, result["handle"])
    return result["status"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def GetHandleInformation(guest, hObject, lpdwFlags):
    record = guest.handles.get(hObject)
    if record is None:
        guest.last_error = 6
        return 0
    if not guest.can_write_memory(lpdwFlags, 4):
        guest.last_error = 998
        return 0
    flags = int(record.get("inherit", False)) | (int(record.get("protect_from_close", False)) << 1)
    return int(guest.write_memory(lpdwFlags, struct.pack("<I", flags)))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def SetHandleInformation(guest, hObject, dwMask, dwFlags):
    record = guest.handles.get(hObject)
    if record is None:
        guest.last_error = 6
        return 0
    if dwMask & ~3:
        guest.last_error = 87
        return 0
    if dwMask & 1:
        record["inherit"] = bool(dwFlags & 1)
    if dwMask & 2:
        record["protect_from_close"] = bool(dwFlags & 2)
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_INT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def CreateProcessA(guest, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                   bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation):
    guest.unsupported_api = "creating another guest process is not modelled; guest-written executables remain available"
    guest.record_coverage_gap(guest.unsupported_api)
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_INT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_WIDE_TEXT, None),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def CreateProcessW(guest, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                   bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation):
    return CreateProcessA(guest, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                          bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation)


def install_process_parameters(guest, address):
    """Publish standard files and environment through the same ProcessParameters.

    No input body is invented. Output is ordinary guest file I/O and is retained
    by collect_written_files, including when subsequent business execution stops.
    """
    guest.initialize_memory(address, struct.pack("<III", 0x100, 0x100, 1))
    # This guest has file-backed standard streams and no console server.
    # DETACHED_PROCESS is a public process-creation input, not a DLL patch.
    guest.write_pointer(address + 0x10, (1 << (guest.pointer_size * 8)) - 1)
    handles = {0xFFFFFFF6: 0}
    for identifier, name in ((0xFFFFFFF5, "stdout"), (0xFFFFFFF4, "stderr")):
        handle = file_api._open_file(guest, "standard stream", f"C:\\__emulate__\\{name}.bin", 0x40000000, 2)
        if handle == -1:
            raise RuntimeError("could not create the guest standard output file")
        handles[identifier] = handle
    offset = 0x18 if guest.pointer_size == 4 else 0x20
    for index, identifier in enumerate((0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)):
        guest.initialize_memory(address + offset + index * guest.pointer_size,
                                handles[identifier].to_bytes(guest.pointer_size, "little"))
    environment = _environment_block_address(guest, 2)
    if not environment:
        raise RuntimeError("could not create the guest process environment")
    guest.initialize_memory(address + (0x48 if guest.pointer_size == 4 else 0x80),
                            environment.to_bytes(guest.pointer_size, "little"))
