import ntpath

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_INT32,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT32,
    TYPE_UINTPTR,
    TYPE_WIDE_TEXT,
    declare_api,
    hex_text,
    pointer_target_text,
)
from emulate.guest import MODULE_LOAD_STATE_READY, normalize_module_name
from emulate.windows import file_api, memory_api


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_POINTER, hex_text)))
def RtlQueryInformationActivationContext(guest, Flags, ActivationContext, SubInstanceIndex,
                                        ActivationContextInformationClass, Buffer, BufferSize, WrittenOrRequired):
    guest.record_coverage_gap("activation-context environment is unavailable; no context information was fabricated")
    return 0xC00000BB

_STATUS_SUCCESS = 0x00000000
_STATUS_DLL_NOT_FOUND = 0xC0000135
_STATUS_PROCEDURE_NOT_FOUND = 0xC000007A
_MAX_NAME_CHARACTERS = 512
_ORDINAL_LIMIT = 0x10000


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def LdrDisableThreadCalloutsForDll(guest, DllHandle):
    module = guest.find_module_by_handle(DllHandle)
    return guest.module_installer.disable_thread_callouts(module)


def _resolve_module(guest, name):
    """persona 的 DLL 集合里没有的模块按真机「找不到」返回失败，并记一条缺口。"""
    if name is None:
        return None
    installer = guest.module_installer
    module = installer.install_module(name, installer.calling_module_name())
    if module is None:
        guest.record_coverage_gap(f"module {ntpath.basename(name)} could not be loaded in the persona")
    return module


def _module_handle(guest, name):
    if name is None:
        return guest.main_module_base
    resolved = guest.module_installer.resolve_module_name(name, guest.module_installer.calling_module_name())
    module = guest.find_module(resolved) if resolved is not None else None
    return 0 if module is None or module["load_state"] != MODULE_LOAD_STATE_READY else module["base"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_ANSI_TEXT, None),))
def GetModuleHandleA(guest, lpModuleName):
    return _module_handle(guest, guest.read_text(lpModuleName, 1, _MAX_NAME_CHARACTERS))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_WIDE_TEXT, None),))
def GetModuleHandleW(guest, lpModuleName):
    return _module_handle(guest, guest.read_text(lpModuleName, 2, _MAX_NAME_CHARACTERS))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, pointer_target_text)))
def GetModuleHandleExW(guest, dwFlags, lpModuleName, phModule):
    if not guest.can_write_memory(phModule, guest.pointer_size):
        guest.record_coverage_gap("GetModuleHandleExW module output is not writable")
        guest.last_error = 998
        return 0
    if dwFlags & ~7:
        guest.last_error = 87
        return 0
    if dwFlags & 4:
        module = next((module for module in guest.modules.values()
                       if module["load_state"] == MODULE_LOAD_STATE_READY
                       and module["base"] <= lpModuleName < module["base"] + module["size"]), None)
        handle = 0 if module is None else module["base"]
    else:
        name = guest.read_text(lpModuleName, 2, _MAX_NAME_CHARACTERS)
        if lpModuleName and name is None:
            guest.last_error = 87
            return 0
        handle = _module_handle(guest, name)
    if not handle:
        guest.last_error = 126
        guest.write_pointer(phModule, 0)
        return 0
    # 模块本来就在进程内驻留到 guest 结束；PIN 和 UNCHANGED_REFCOUNT 不产生新的生命周期。
    return int(guest.write_pointer(phModule, handle))


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_ANSI_TEXT, None),))
def LoadLibraryA(guest, lpLibFileName):
    module = _resolve_module(guest, guest.read_text(lpLibFileName, 1, _MAX_NAME_CHARACTERS))
    return 0 if module is None else module["base"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ((TYPE_WIDE_TEXT, None),))
def LoadLibraryW(guest, lpLibFileName):
    module = _resolve_module(guest, guest.read_text(lpLibFileName, 2, _MAX_NAME_CHARACTERS))
    return 0 if module is None else module["base"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_ANSI_TEXT, None), (TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text)))
def LoadLibraryExA(guest, lpLibFileName, hFile, dwFlags):
    if not hFile and dwFlags == 2:
        return _load_data_file(guest, guest.read_text(lpLibFileName, 1, _MAX_NAME_CHARACTERS))
    if hFile or dwFlags & ~0x1800:
        guest.unsupported_api = "LoadLibraryEx data mappings and nonstandard load flags are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    return LoadLibraryA(guest, lpLibFileName)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_WIDE_TEXT, None), (TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text)))
def LoadLibraryExW(guest, lpLibFileName, hFile, dwFlags):
    if not hFile and dwFlags == 2:
        return _load_data_file(guest, guest.read_text(lpLibFileName, 2, _MAX_NAME_CHARACTERS))
    if hFile or dwFlags & ~0x1800:
        guest.unsupported_api = "LoadLibraryEx data mappings and nonstandard load flags are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    return LoadLibraryW(guest, lpLibFileName)


def _load_data_file(guest, name):
    if name is None:
        guest.last_error = 87
        return 0
    normalized = file_api.normalize_guest_path(name, guest.filesystem["cwd"])
    deployed = guest.module_installer.library["provenance"]["dlls"][guest.architecture]
    if normalized not in guest.filesystem["entries"] and ntpath.basename(normalized) not in guest.filesystem["names"] \
            and normalize_module_name(ntpath.basename(name)) not in deployed:
        guest.last_error = 2
        return 0
    guest.unsupported_api = "loading an available DLL as a data-file resource module is not modelled"
    guest.record_coverage_gap(guest.unsupported_api)
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def FreeLibrary(guest, hLibModule):
    # Modules remain resident until the existing detach lifecycle. Failure does
    # not decrement ownership or replay initialization/teardown.
    guest.last_error = 126 if guest.find_module_by_handle(hLibModule) is None else 50
    return 0


def _procedure_address(guest, module, name_pointer):
    name = name_pointer if name_pointer < _ORDINAL_LIMIT else guest.read_text(name_pointer, 1, _MAX_NAME_CHARACTERS)
    return 0 if name is None else guest.module_installer.resolve_export(module, name)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_INTPTR, hex_text), (TYPE_ANSI_TEXT, None)))
def GetProcAddress(guest, hModule, lpProcName):
    return _procedure_address(guest, guest.find_module_by_handle(hModule), lpProcName)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlPcToFileHeader(guest, PcValue, BaseOfImage):
    module = next((module for module in guest.modules.values()
                   if module["base"] <= PcValue < module["base"] + module["size"]), None)
    base = 0 if module is None else module["base"]
    return base if guest.can_write_memory(BaseOfImage, guest.pointer_size) and guest.write_pointer(BaseOfImage, base) else 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def RtlImageNtHeader(guest, Base):
    header = guest.read_memory(Base, 64)
    if header is None or header[:2] != b"MZ":
        return 0
    address = Base + int.from_bytes(header[60:64], "little")
    return address if guest.read_memory(address, 4) == b"PE\0\0" else 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text)))
def LdrGetProcedureAddress(guest, DllHandle, ProcedureName, ProcedureNumber, ProcedureAddress):
    """ProcedureName 是 PANSI_STRING；它缺席时才按 ProcedureNumber 解析序号。"""
    module = guest.find_module_by_handle(DllHandle)
    if module is None:
        return _STATUS_DLL_NOT_FOUND
    if ProcedureName:
        name = _read_counted_string(guest, ProcedureName, 1)
        address = 0 if name is None else guest.module_installer.resolve_export(module, name)
    else:
        address = guest.module_installer.resolve_export(module, ProcedureNumber)
    if not address:
        return _STATUS_PROCEDURE_NOT_FOUND
    guest.write_pointer(ProcedureAddress, address)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def LdrLoadDll(guest, DllPath, DllCharacteristics, DllName, DllHandle):
    if not guest.can_write_memory(DllHandle, guest.pointer_size):
        return 0xC0000005
    if DllCharacteristics:
        guest.unsupported_api = "LdrLoadDll nondefault characteristics are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0xC00000BB
    name = _read_counted_string(guest, DllName, 2)
    module = _resolve_module(guest, name)
    if module is None:
        return _STATUS_DLL_NOT_FOUND
    guest.write_pointer(DllHandle, module["base"])
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text)))
def LdrGetDllHandle(guest, DllPath, DllCharacteristics, DllName, DllHandle):
    name = _read_counted_string(guest, DllName, 2)
    resolved = guest.module_installer.resolve_module_name(name, guest.module_installer.calling_module_name()) if name else None
    module = guest.find_module(resolved) if resolved is not None else None
    if module is None or module["load_state"] != MODULE_LOAD_STATE_READY:
        return _STATUS_DLL_NOT_FOUND
    guest.write_pointer(DllHandle, module["base"])
    return _STATUS_SUCCESS


def _read_counted_string(guest, address, character_width):
    """ANSI_STRING / UNICODE_STRING 同形：Length 与 MaximumLength 各两字节，Buffer 按指针宽度对齐在后。"""
    header = guest.read_memory(address, 4)
    if header is None:
        return None
    length = int.from_bytes(header[0:2], "little")
    buffer = guest.read_pointer(address + guest.pointer_size)
    if buffer is None:
        return None
    raw = guest.read_memory(buffer, length)
    if raw is None:
        return None
    return raw.decode("utf-16-le" if character_width == 2 else "latin-1", "replace")


def _module_file_name(guest, hModule, lpFilename, nSize, character_width):
    module = guest.find_module_by_handle(hModule or guest.main_module_base)
    if module is None or module["load_state"] != MODULE_LOAD_STATE_READY:
        guest.last_error = 126
        return 0
    if not nSize:
        guest.last_error = 122
        return 0
    text = guest.module_installer.module_file_path(module)
    encoded = text.encode("utf-16-le" if character_width == 2 else "latin-1", "replace")
    length = len(encoded) // character_width
    content = encoded[:(nSize - 1) * character_width] + bytes(character_width)
    if not guest.can_write_memory(lpFilename, len(content)):
        guest.last_error = 998
        return 0
    guest.write_memory(lpFilename, content)
    if nSize <= length:
        guest.last_error = 122
        return nSize
    return length


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def GetModuleFileNameA(guest, hModule, lpFilename, nSize):
    return _module_file_name(guest, hModule, lpFilename, nSize, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def GetModuleFileNameW(guest, hModule, lpFilename, nSize):
    return _module_file_name(guest, hModule, lpFilename, nSize, 2)

def command_line_address(guest, character_width):
    """命令行缓冲每种宽度只建一份，重复调用返回同一地址。"""
    cached = guest.command_line_buffers.get(character_width)
    if cached is not None:
        return cached
    text = f'"{guest.filesystem["module_path"]}"'
    address = memory_api.allocate_heap_bytes(guest, (len(text) + 1) * character_width)
    if not address or not guest.write_text(address, text, character_width):
        return 0
    guest.command_line_buffers[character_width] = address
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ())
def GetCommandLineA(guest):
    return command_line_address(guest, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ())
def GetCommandLineW(guest):
    return command_line_address(guest, 2)
