"""Public NT semaphore/wait adapters over guest handles and the existing scheduler."""

import struct

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_BOOL8,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT32,
    declare_api,
    dword_target_text,
    hex_text,
    pointer_target_text,
)
from emulate.guest import HANDLE_KIND_SEMAPHORE, map_object_access
from emulate.windows import file_api, process_api, time_api

_ACCESS_VIOLATION = 0xC0000005
_INVALID_PARAMETER = 0xC000000D
_NOT_SUPPORTED = 0xC00000BB
_SEMAPHORE_LIMIT_EXCEEDED = 0xC0000047


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_BOOL8, hex_text)))
def NtCreateEvent(guest, EventHandle, DesiredAccess, ObjectAttributes, EventType, InitialState):
    if not guest.can_write_memory(EventHandle, guest.pointer_size):
        return _ACCESS_VIOLATION
    if EventType not in (0, 1):
        return _INVALID_PARAMETER
    inherit = False
    if ObjectAttributes:
        attributes = file_api.read_object_attributes(guest, ObjectAttributes)
        if attributes["status"]:
            return attributes["status"]
        if attributes.get("path") or attributes["root"] or attributes["security_descriptor"] \
                or attributes["security_qos"] or attributes["attributes"] & ~0x42:
            return _NOT_SUPPORTED
        inherit = bool(attributes["attributes"] & 2)
    result = process_api.create_event_object(guest, "", EventType == 0, InitialState, DesiredAccess, inherit)
    if result["status"]:
        return result["status"]
    guest.write_pointer(EventHandle, result["handle"])
    return 0


def _nt_event_state(guest, handle, previous, signaled):
    if previous and not guest.can_write_memory(previous, 4):
        return _ACCESS_VIOLATION
    result = process_api.set_event_state(guest, handle, signaled)
    if result["status"]:
        return result["status"]
    if previous:
        guest.write_memory(previous, struct.pack("<I", result["previous"]))
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, dword_target_text)))
def NtSetEvent(guest, EventHandle, PreviousState):
    return _nt_event_state(guest, EventHandle, PreviousState, True)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, dword_target_text)))
def NtResetEvent(guest, EventHandle, PreviousState):
    return _nt_event_state(guest, EventHandle, PreviousState, False)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_INT32, hex_text), (TYPE_INT32, hex_text)))
def NtCreateSemaphore(guest, SemaphoreHandle, DesiredAccess, ObjectAttributes, InitialCount, MaximumCount):
    if not guest.can_write_memory(SemaphoreHandle, guest.pointer_size):
        return _ACCESS_VIOLATION
    if not 0 < MaximumCount <= 0x7FFFFFFF or not 0 <= InitialCount <= MaximumCount:
        return _INVALID_PARAMETER
    inherit = False
    if ObjectAttributes:
        attributes = file_api.read_object_attributes(guest, ObjectAttributes)
        if attributes["status"]:
            return attributes["status"]
        if attributes.get("path") or attributes["root"] or attributes["security_descriptor"] \
                or attributes["security_qos"] or attributes["attributes"] & ~0x42:
            guest.record_coverage_gap("named semaphore namespace, custom security and object flags are not modelled")
            return _NOT_SUPPORTED
        inherit = bool(attributes["attributes"] & 2)
    access = map_object_access(HANDLE_KIND_SEMAPHORE, DesiredAccess)
    if access & ~0x1F0003:
        return 0xC0000022
    obj = {"kind": HANDLE_KIND_SEMAPHORE, "count": InitialCount, "maximum": MaximumCount}
    handle = guest.create_object_handle(obj, access, inherit)
    guest.write_pointer(SemaphoreHandle, handle)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_POINTER, dword_target_text)))
def NtReleaseSemaphore(guest, SemaphoreHandle, ReleaseCount, PreviousCount):
    resolved = guest.resolve_object_handle(SemaphoreHandle, HANDLE_KIND_SEMAPHORE, 2)
    if resolved["status"]:
        return resolved["status"]
    if not 0 < ReleaseCount <= 0x7FFFFFFF:
        return _INVALID_PARAMETER
    if PreviousCount and not guest.can_write_memory(PreviousCount, 4):
        return _ACCESS_VIOLATION
    obj = resolved["object"]
    previous = obj["count"]
    if ReleaseCount > obj["maximum"] - previous:
        return _SEMAPHORE_LIMIT_EXCEEDED
    if PreviousCount:
        guest.write_memory(PreviousCount, struct.pack("<i", previous))
    obj["count"] += ReleaseCount
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, dword_target_text)))
def NtQuerySemaphore(guest, SemaphoreHandle, SemaphoreInformationClass, SemaphoreInformation,
                     SemaphoreInformationLength, ReturnLength):
    resolved = guest.resolve_object_handle(SemaphoreHandle, HANDLE_KIND_SEMAPHORE, 1)
    if resolved["status"]:
        return resolved["status"]
    if SemaphoreInformationClass != 0:
        return 0xC0000003
    if ReturnLength and not guest.can_write_memory(ReturnLength, 4):
        return _ACCESS_VIOLATION
    if SemaphoreInformationLength < 8:
        if ReturnLength:
            guest.write_memory(ReturnLength, struct.pack("<I", 8))
        return 0xC0000004
    if not guest.can_write_memory(SemaphoreInformation, 8):
        return _ACCESS_VIOLATION
    obj = resolved["object"]
    guest.write_memory(SemaphoreInformation, struct.pack("<ii", obj["count"], obj["maximum"]))
    if ReturnLength:
        guest.write_memory(ReturnLength, struct.pack("<I", 8))
    return 0


def _nt_wait(guest, handles, wait_all, alertable, timeout):
    duration = None
    if timeout:
        raw = guest.read_memory(timeout, 8)
        if raw is None:
            return _ACCESS_VIOLATION
        value = int.from_bytes(raw, "little", signed=True)
        duration = -value if value < 0 else max(0, value - guest.system_file_time())
    return time_api.wait_for_objects(guest, handles, wait_all, alertable, duration)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_BOOL8, hex_text), (TYPE_POINTER, hex_text)))
def NtWaitForSingleObject(guest, Handle, Alertable, Timeout):
    return _nt_wait(guest, [Handle], False, bool(Alertable), Timeout)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_BOOL8, hex_text), (TYPE_POINTER, hex_text)))
def NtWaitForMultipleObjects(guest, Count, Handles, WaitType, Alertable, Timeout):
    if not 0 < Count <= 64 or WaitType not in (0, 1):
        return _INVALID_PARAMETER
    raw = guest.read_memory(Handles, Count * guest.pointer_size)
    if raw is None:
        return _ACCESS_VIOLATION
    handles = [int.from_bytes(raw[i:i + guest.pointer_size], "little") for i in range(0, len(raw), guest.pointer_size)]
    return _nt_wait(guest, handles, WaitType == 0, bool(Alertable), Timeout)
