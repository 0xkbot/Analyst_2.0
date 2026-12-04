import datetime
import struct

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_INT32,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT8,
    TYPE_UINT32,
    TYPE_UINT64,
    TYPE_VOID,
    decimal_text,
    declare_api,
    hex_text,
)
from emulate.guest import (
    HANDLE_KIND_EVENT,
    HANDLE_KIND_PROCESS,
    HANDLE_KIND_SEMAPHORE,
    HANDLE_KIND_THREAD,
    PERFORMANCE_FREQUENCY,
    PROCESS_STATE_TERMINATED,
    THREAD_STATE_TERMINATED,
)

_STATUS_SUCCESS = 0x00000000
_FILE_TIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.UTC)
# guest 侧的无限等待不占墙钟：按一个有界的确定性时长推进时钟，让等待方继续往下走。
_INFINITE_WAIT_MILLISECONDS = 1000


def _advance(guest, milliseconds):
    guest.advance_clock_milliseconds(milliseconds if milliseconds != 0xFFFFFFFF else _INFINITE_WAIT_MILLISECONDS)


def _write_system_time(guest, address):
    moment = _FILE_TIME_EPOCH + datetime.timedelta(microseconds=guest.system_file_time() // 10)
    return guest.write_memory(address, struct.pack("<8H", moment.year, moment.month, moment.isoweekday() % 7,
                                                   moment.day, moment.hour, moment.minute, moment.second,
                                                   moment.microsecond // 1000))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetTickCount(guest):
    return guest.tick_count_milliseconds() & 0xFFFFFFFF


@declare_api("winmm", CONVENTION_STDCALL, TYPE_UINT32, ())
def timeGetTime(guest):
    return GetTickCount(guest)


@declare_api("winmm", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def timeGetSystemTime(guest, pmmt, cbmmt):
    if cbmmt < 12 or not guest.can_write_memory(pmmt, 12):
        return 11  # MMSYSERR_INVALPARAM
    guest.write_memory(pmmt, struct.pack("<II4x", 1, timeGetTime(guest)))
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT64, ())
def GetTickCount64(guest):
    return guest.tick_count_milliseconds()


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetSystemTimeAsFileTime(guest, lpSystemTimeAsFileTime):
    guest.write_memory(lpSystemTimeAsFileTime, struct.pack("<Q", guest.system_file_time()))
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetSystemTimePreciseAsFileTime(guest, lpSystemTimeAsFileTime):
    return GetSystemTimeAsFileTime(guest, lpSystemTimeAsFileTime)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetSystemTime(guest, lpSystemTime):
    _write_system_time(guest, lpSystemTime)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def GetLocalTime(guest, lpSystemTime):
    _write_system_time(guest, lpSystemTime)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def SystemTimeToFileTime(guest, lpSystemTime, lpFileTime):
    """纯换算，不读 guest 时钟：SYSTEMTIME 来自样本，wDayOfWeek 按真机忽略，字段越界回 FALSE。"""
    raw = guest.read_memory(lpSystemTime, 16)
    if raw is None:
        return 0
    year, month, _, day, hour, minute, second, milliseconds = struct.unpack("<8H", raw)
    try:
        moment = datetime.datetime(year, month, day, hour, minute, second, milliseconds * 1000, tzinfo=datetime.UTC)
    except Exception:
        # 字段值完全由样本给出；越界组合由 datetime 拒绝，按真机回 FALSE。
        return 0
    if moment < _FILE_TIME_EPOCH:
        return 0
    file_time = (moment - _FILE_TIME_EPOCH) // datetime.timedelta(microseconds=1) * 10
    return 1 if guest.write_memory(lpFileTime, struct.pack("<Q", file_time)) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def QueryPerformanceCounter(guest, lpPerformanceCount):
    return 1 if guest.write_memory(lpPerformanceCount, struct.pack("<q", guest.performance_counter())) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def QueryPerformanceFrequency(guest, lpFrequency):
    return 1 if guest.write_memory(lpFrequency, struct.pack("<q", PERFORMANCE_FREQUENCY)) else 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlQueryPerformanceCounter(guest, PerformanceCounter):
    if not guest.can_write_memory(PerformanceCounter, 8):
        return 0
    return int(guest.write_memory(PerformanceCounter, struct.pack("<q", guest.performance_counter())))


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def RtlQueryPerformanceFrequency(guest, PerformanceFrequency):
    if not guest.can_write_memory(PerformanceFrequency, 8):
        return 0
    return int(guest.write_memory(PerformanceFrequency, struct.pack("<q", PERFORMANCE_FREQUENCY)))


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtQueryPerformanceCounter(guest, PerformanceCounter, PerformanceFrequency):
    if not guest.can_write_memory(PerformanceCounter, 8) or PerformanceFrequency and not guest.can_write_memory(PerformanceFrequency, 8):
        return 0xC0000005
    guest.write_memory(PerformanceCounter, struct.pack("<q", guest.performance_counter()))
    if PerformanceFrequency:
        guest.write_memory(PerformanceFrequency, struct.pack("<q", PERFORMANCE_FREQUENCY))
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_UINT32, decimal_text),))
def Sleep(guest, dwMilliseconds):
    if len(guest.threads) > 1:
        guest.execution_kernel.thread_scheduler.request_wait([], False, dwMilliseconds, None)
    else:
        _advance(guest, dwMilliseconds)
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_UINT32, decimal_text), (TYPE_INT32, hex_text)))
def SleepEx(guest, dwMilliseconds, bAlertable):
    if bAlertable:
        guest.unsupported_api = "alertable sleep requires APC delivery, which is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if len(guest.threads) > 1:
        guest.execution_kernel.thread_scheduler.request_wait([], False, dwMilliseconds, 0)
    else:
        _advance(guest, dwMilliseconds)
    return 0


def _delay_execution(guest, Alertable, DelayInterval):
    """100ns interval and Win32 waits consume the same thread scheduler and guest clock."""
    if Alertable:
        guest.unsupported_api = "alertable delay requires APC delivery, which is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0xC00000BB
    raw = guest.read_memory(DelayInterval, 8) if DelayInterval else None
    if raw is None:
        return 0xC0000005
    interval = struct.unpack("<q", raw)[0]
    milliseconds = abs(interval) // 10000 if interval < 0 else \
        max(interval - guest.system_file_time(), 0) // 10000
    if len(guest.threads) > 1:
        guest.execution_kernel.thread_scheduler.request_wait([], False, milliseconds, _STATUS_SUCCESS)
    else:
        guest.advance_clock_milliseconds(milliseconds)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT8, hex_text), (TYPE_POINTER, hex_text)))
def NtDelayExecution(guest, Alertable, DelayInterval):
    return _delay_execution(guest, Alertable, DelayInterval)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT8, hex_text), (TYPE_POINTER, hex_text)))
def ZwDelayExecution(guest, Alertable, DelayInterval):
    return _delay_execution(guest, Alertable, DelayInterval)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def NtQuerySystemTime(guest, SystemTime):
    guest.write_memory(SystemTime, struct.pack("<Q", guest.system_file_time()))
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def ZwQuerySystemTime(guest, SystemTime):
    return NtQuerySystemTime(guest, SystemTime)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, decimal_text)))
def WaitForSingleObject(guest, hHandle, dwMilliseconds):
    return _wait_for_objects(guest, [hHandle], False, dwMilliseconds, False)


def _wait_for_objects(guest, handles, wait_all, milliseconds, alertable):
    result = wait_for_objects(guest, handles, wait_all, alertable,
                              None if milliseconds == 0xFFFFFFFF else milliseconds * 10000)
    if result is not None and result & 0x80000000:
        guest.last_error = {0xC0000008: 6, 0xC0000022: 5, 0xC000000D: 87, 0xC00000BB: 50}.get(result, 87)
        return 0xFFFFFFFF
    return result


def wait_for_objects(guest, handles, wait_all, alertable, timeout_100ns):
    """One resolve/poll/schedule operation; callers marshal Win32 or NT results."""
    if not handles or len(handles) > 64 or len(set(handles)) != len(handles):
        return 0xC000000D
    objects = []
    for handle in handles:
        record = guest.handles.get(handle)
        mask = (1 << (guest.pointer_size * 8)) - 1
        kind = HANDLE_KIND_THREAD if handle & mask == mask - 1 else HANDLE_KIND_PROCESS if handle & mask == mask else record["kind"] if record else ""
        if kind not in (HANDLE_KIND_EVENT, HANDLE_KIND_THREAD, HANDLE_KIND_PROCESS, HANDLE_KIND_SEMAPHORE):
            return 0xC0000008
        resolved = guest.resolve_object_handle(handle, kind, 0x100000)
        if resolved["status"]:
            return resolved["status"]
        objects.append(resolved["object"])
    if len({id(obj) for obj in objects}) != len(objects):
        guest.record_coverage_gap("waiting on multiple aliases of one object is not modelled")
        return 0xC000000D
    ready = poll_wait_objects(objects, wait_all)
    if ready is not None:
        return ready
    if alertable:
        guest.record_coverage_gap("alertable object wait requires APC delivery, which is not modelled")
        return 0xC00000BB
    if timeout_100ns == 0:
        return 258
    guest.execution_kernel.thread_scheduler.request_wait(objects, wait_all, timeout_100ns=timeout_100ns)
    return None


def poll_wait_objects(objects, wait_all):
    signaled = [obj["signaled"] if obj["kind"] == HANDLE_KIND_EVENT else
                obj["count"] > 0 if obj["kind"] == HANDLE_KIND_SEMAPHORE else
                obj["state"] == THREAD_STATE_TERMINATED if obj["kind"] == HANDLE_KIND_THREAD else
                obj["state"] == PROCESS_STATE_TERMINATED for obj in objects]
    if objects and (all(signaled) if wait_all else any(signaled)):
        index = 0 if wait_all else signaled.index(True)
        for obj in objects if wait_all else [objects[index]]:
            if obj["kind"] == HANDLE_KIND_EVENT and not obj["manual_reset"]:
                obj["signaled"] = False
            elif obj["kind"] == HANDLE_KIND_SEMAPHORE:
                obj["count"] -= 1
        return index
    return None


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, decimal_text), (TYPE_INT32, hex_text)))
def WaitForSingleObjectEx(guest, hHandle, dwMilliseconds, bAlertable):
    return _wait_for_objects(guest, [hHandle], False, dwMilliseconds, bool(bAlertable))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_UINT32, decimal_text)))
def WaitForMultipleObjects(guest, nCount, lpHandles, bWaitAll, dwMilliseconds):
    raw = guest.read_memory(lpHandles, nCount * guest.pointer_size) if 0 < nCount <= 64 else None
    if raw is None:
        guest.last_error = 87
        return 0xFFFFFFFF
    handles = [int.from_bytes(raw[i:i + guest.pointer_size], "little") for i in range(0, len(raw), guest.pointer_size)]
    return _wait_for_objects(guest, handles, bool(bWaitAll), dwMilliseconds, False)
