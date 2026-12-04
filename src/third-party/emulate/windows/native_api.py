"""Additional public NT contracts backed by the existing resource owners."""

import ntpath
import struct

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_BOOL8,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT32,
    TYPE_UINT64,
    TYPE_UINTPTR,
    TYPE_VOID,
    TYPE_WIDE_TEXT,
    declare_api,
    hex_text,
)
from emulate.guest import HANDLE_KIND_DEVICE
from emulate.windows import device_api, file_api, memory_api, process_api

_INVALID_HANDLE = 0xC0000008
_ACCESS_VIOLATION = 0xC0000005
_INVALID_PARAMETER = 0xC000000D
_NOT_SUPPORTED = 0xC00000BB


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtRaiseHardError(guest, ErrorStatus, NumberOfParameters, UnicodeStringParameterMask,
                      Parameters, ValidResponseOptions, Response):
    guest.record_coverage_gap(f"hard-error UI is unavailable (guest error status {ErrorStatus:#x}); no response was fabricated")
    return _NOT_SUPPORTED


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtTraceEvent(guest, TraceHandle, Flags, FieldSize, Fields):
    guest.record_coverage_gap("kernel trace submission is not supported")
    return _NOT_SUPPORTED


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtManageHotPatch(guest, HotPatchInformationClass, HotPatchInformation, HotPatchInformationLength, ReturnLength):
    guest.record_coverage_gap("kernel hot-patch policy is not supported")
    return _NOT_SUPPORTED


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtAccessCheck(guest, SecurityDescriptor, ClientToken, DesiredAccess, GenericMapping,
                  PrivilegeSet, PrivilegeSetLength, GrantedAccess, AccessStatus):
    guest.record_coverage_gap("NT access evaluation is unavailable; no granted rights or access result was synthesized")
    return _NOT_SUPPORTED


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def LdrResolveDelayLoadedAPI(guest, ParentModuleBase, DelayloadDescriptor, FailureDllHook,
                             FailureSystemHook, ThunkAddress, Flags):
    result = guest.module_installer.resolve_delay_import(ParentModuleBase, DelayloadDescriptor, ThunkAddress, Flags)
    if "address" in result:
        return result["address"]
    guest.unsupported_api = result["error"]
    if FailureDllHook or FailureSystemHook:
        guest.unsupported_api += "; delay-load failure callbacks are not modelled"
    guest.record_coverage_gap(guest.unsupported_api)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def EtwEventRegister(guest, ProviderId, EnableCallback, CallbackContext, RegHandle):
    if guest.read_memory(ProviderId, 16) is None or not guest.can_write_memory(RegHandle, 8):
        return 87
    # Optional telemetry has no provider object or callbacks on failure.
    return 50


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT64, hex_text),))
def EtwEventUnregister(guest, RegHandle):
    return 87


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlGetSearchPath(guest, Path):
    if not guest.can_write_memory(Path, guest.pointer_size):
        return _ACCESS_VIOLATION
    directories = (ntpath.dirname(guest.filesystem["module_path"]), guest.filesystem["cwd"],
                   process_api.ENVIRONMENT_VALUES.get("PATH", ""))
    text = ";".join(directory for directory in directories if directory).encode("utf-16-le") + b"\0\0"
    address = memory_api.allocate_heap_bytes(guest, len(text))
    if not address:
        return 0xC0000017
    guest.write_memory(address, text)
    guest.write_pointer(Path, address)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlReleasePath(guest, Path):
    if Path:
        memory_api.HeapFree(guest, guest.heap_base, 0, Path)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8, ((TYPE_POINTER, hex_text),))
def RtlTryAcquireSRWLockExclusive(guest, SRWLock):
    value = guest.read_pointer(SRWLock)
    return int(value == 0 and guest.can_write_memory(SRWLock, guest.pointer_size) and guest.write_pointer(SRWLock, 1))


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8, ((TYPE_POINTER, hex_text),))
def RtlTryAcquireSRWLockShared(guest, SRWLock):
    value = guest.read_pointer(SRWLock)
    if value is None or value and (value & 15 != 1 or value < 16) \
            or value > (1 << (8 * guest.pointer_size)) - 17 or not guest.can_write_memory(SRWLock, guest.pointer_size):
        return 0
    return int(guest.write_pointer(SRWLock, (value + 16) | 1))


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlAcquireSRWLockShared(guest, SRWLock):
    if not RtlTryAcquireSRWLockShared(guest, SRWLock):
        guest.unsupported_api = "blocking or invalid shared SRW acquisition is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlReleaseSRWLockShared(guest, SRWLock):
    value = guest.read_pointer(SRWLock)
    if value is None or value & 15 != 1 or value < 16 or not guest.can_write_memory(SRWLock, guest.pointer_size):
        guest.unsupported_api = "invalid shared SRW release is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    guest.write_pointer(SRWLock, 0 if value == 17 else value - 16)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtQueryInformationToken(guest, TokenHandle, TokenInformationClass, TokenInformation,
                            TokenInformationLength, ReturnLength):
    mask = (1 << (8 * guest.pointer_size)) - 1
    if TokenHandle == mask - 4:  # NtCurrentThreadToken, no impersonation token
        return 0xC000007C
    if TokenHandle not in (mask - 3, mask - 5):  # process/effective token
        return _INVALID_HANDLE
    content = process_api._token_information(guest, TokenInformationClass, TokenInformation)
    if content is None:
        guest.record_coverage_gap(f"native token information class {TokenInformationClass} is not modelled")
        return _NOT_SUPPORTED
    if not guest.can_write_memory(ReturnLength, 4):
        return _ACCESS_VIOLATION
    guest.write_memory(ReturnLength, struct.pack("<I", len(content)))
    if TokenInformationLength < len(content):
        return 0xC0000023
    if not guest.can_write_memory(TokenInformation, len(content)):
        return _ACCESS_VIOLATION
    guest.write_memory(TokenInformation, content)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def RtlInitializeCriticalSectionEx(guest, CriticalSection, SpinCount, Flags):
    if Flags & ~0x1F000000 or Flags & 0x18000000 and Flags & 0x01000000:
        return _INVALID_PARAMETER
    debug = 0
    if Flags & 0x18000000:
        if not guest.can_write_memory(CriticalSection, 40 if guest.pointer_size == 8 else 24):
            return _ACCESS_VIOLATION
        debug = memory_api.allocate_heap_bytes(guest, 48 if guest.pointer_size == 8 else 32)
        if not debug:
            return 0xC0000017
        # RTL_RESOURCE uses a genuine RTL_CRITICAL_SECTION_DEBUG, including Type
        # and the back-pointer. The public CS service owns this allocation.
        guest.heap_blocks[debug]["critical_section"] = CriticalSection
        content = bytearray(48 if guest.pointer_size == 8 else 32)
        struct.pack_into("<H", content, 0, int(bool(Flags & 0x08000000)))
        content[guest.pointer_size:2 * guest.pointer_size] = CriticalSection.to_bytes(guest.pointer_size, "little")
        links = debug + 2 * guest.pointer_size
        for offset in (2 * guest.pointer_size, 3 * guest.pointer_size):
            content[offset:offset + guest.pointer_size] = links.to_bytes(guest.pointer_size, "little")
        guest.initialize_memory(debug, bytes(content))
    status = process_api.RtlInitializeCriticalSection(guest, CriticalSection)
    if not status:
        guest.write_pointer(CriticalSection, debug)
        guest.write_pointer(CriticalSection + (32 if guest.pointer_size == 8 else 20), (SpinCount & 0xFFFFFF) | Flags)
    return status


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def RtlInitializeCriticalSectionAndSpinCount(guest, CriticalSection, SpinCount):
    return RtlInitializeCriticalSectionEx(guest, CriticalSection, SpinCount, 0)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def RtlSetHeapInformation(guest, HeapHandle, HeapInformationClass, HeapInformation, HeapInformationLength):
    # HeapEnableTerminationOnCorruption permits NULL for process-wide policy.
    if HeapHandle and HeapHandle not in guest.heaps:
        return _INVALID_HANDLE
    # No input structure is consumed for an unsupported information class.
    return _NOT_SUPPORTED


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlDosPathNameToRelativeNtPathName_U_WithStatus(guest, DosFileName, NtFileName, FilePart, RelativeName):
    size = 32 if guest.pointer_size == 8 else 16
    if RelativeName and not guest.can_write_memory(RelativeName, size):
        return _ACCESS_VIOLATION
    # Always resolve against the existing guest cwd. No directory-reference
    # object is acquired; an empty RTL_RELATIVE_NAME_U selects the absolute path.
    status = file_api._dos_path_to_nt(guest, DosFileName, NtFileName, FilePart, 0)
    if not status and RelativeName:
        guest.write_memory(RelativeName, bytes(size))
    return status


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlReleaseRelativeName(guest, RelativeName):
    size = 32 if guest.pointer_size == 8 else 16
    raw = guest.read_memory(RelativeName, size)
    if raw is None or any(raw):
        guest.unsupported_api = "releasing an unowned native relative-directory reference is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
















@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def NtDeviceIoControlFile(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                          IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength):
    if FileHandle not in guest.handles:
        return _INVALID_HANDLE
    if guest.find_handle(FileHandle, HANDLE_KIND_DEVICE) is not None:
        return device_api.control_device(guest, FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                                         IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
    # Unknown controls are rejected before dispatch. No completion, body or
    # IO_STATUS_BLOCK is fabricated, including for installed guest devices.
    return 0xC0000010  # STATUS_INVALID_DEVICE_REQUEST
