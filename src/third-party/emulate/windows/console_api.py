import struct

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_INT32,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT32,
    declare_api,
    dword_target_text,
    hex_text,
)
from emulate.guest import HANDLE_KIND_CONSOLE
from emulate.windows.string_api import IsValidCodePage

_STANDARD_DEVICES = {0xFFFFFFF6: "STD_INPUT_HANDLE", 0xFFFFFFF5: "STD_OUTPUT_HANDLE",
                     0xFFFFFFF4: "STD_ERROR_HANDLE"}


def _console_object(guest, handle, access):
    resolved = guest.resolve_object_handle(handle, HANDLE_KIND_CONSOLE, access)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return None
    return resolved["object"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text),))
def GetStdHandle(guest, nStdHandle):
    slot = _standard_handle_slot(guest, nStdHandle)
    value = None if slot is None else guest.read_pointer(slot)
    if value is None:
        guest.last_error = 87
        return -1
    return value


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def SetStdHandle(guest, nStdHandle, hHandle):
    slot = _standard_handle_slot(guest, nStdHandle)
    if slot is None:
        guest.last_error = 87
        return 0
    if not guest.can_write_memory(slot, guest.pointer_size) or not guest.write_pointer(slot, hHandle):
        guest.last_error = 998
        return 0
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, dword_target_text)))
def GetConsoleMode(guest, hConsoleHandle, lpMode):
    obj = _console_object(guest, hConsoleHandle, 1)
    if obj is None:
        return 0
    if not guest.can_write_memory(lpMode, 4):
        guest.last_error = 998
        return 0
    return int(guest.write_memory(lpMode, struct.pack("<I", obj["mode"])))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text)))
def SetConsoleMode(guest, hConsoleHandle, dwMode):
    obj = _console_object(guest, hConsoleHandle, 1)
    if obj is None:
        return 0
    if dwMode & ~(0x3FF if obj["input"] else 0x1F):
        guest.last_error = 87
        return 0
    if dwMode & (0x200 if obj["input"] else 0x1C):
        guest.unsupported_api = "virtual terminal console processing is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    obj["mode"] = dwMode
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetConsoleCP(guest):
    return guest.console["input_code_page"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ())
def GetConsoleOutputCP(guest):
    return guest.console["output_code_page"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, hex_text),))
def SetConsoleCP(guest, wCodePageID):
    if not IsValidCodePage(guest, wCodePageID):
        guest.last_error = 87
        return 0
    guest.console["input_code_page"] = wCodePageID
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, hex_text),))
def SetConsoleOutputCP(guest, wCodePageID):
    if not IsValidCodePage(guest, wCodePageID):
        guest.last_error = 87
        return 0
    guest.console["output_code_page"] = wCodePageID
    return 1


def write_console_bytes(guest, handle, address, count, count_pointer, width):
    """Synchronous console writes share validation and produce one API output observation."""
    obj = _console_object(guest, handle, 2)
    if obj is None:
        return 0
    if obj["input"]:
        guest.last_error = 6
        return 0
    if count_pointer and not guest.can_write_memory(count_pointer, 4):
        guest.last_error = 998
        return 0
    if count_pointer:
        guest.write_memory(count_pointer, bytes(4))
    content = guest.read_memory(address, count * width) if count else b""
    if content is None:
        guest.last_error = 998
        return 0
    if count_pointer:
        guest.write_memory(count_pointer, struct.pack("<I", count))
    guest.api_output = content.decode("utf-16-le" if width == 2 else "latin-1", "replace")
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, dword_target_text), (TYPE_POINTER, hex_text)))
def WriteConsoleA(guest, hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved):
    if lpReserved:
        guest.last_error = 87
        return 0
    return write_console_bytes(guest, hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, dword_target_text), (TYPE_POINTER, hex_text)))
def WriteConsoleW(guest, hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved):
    if lpReserved:
        guest.last_error = 87
        return 0
    return write_console_bytes(guest, hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, 2)


def _standard_handle_slot(guest, identifier):
    identifiers = (0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4)
    if identifier not in identifiers:
        return None
    parameters = guest.read_pointer(guest.process_environment_block + (0x10 if guest.pointer_size == 4 else 0x20))
    if not parameters:
        return None
    return parameters + (0x18 if guest.pointer_size == 4 else 0x20) + identifiers.index(identifier) * guest.pointer_size
