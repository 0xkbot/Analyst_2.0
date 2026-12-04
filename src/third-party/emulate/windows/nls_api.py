"""Public NLS input services. Tables are supplied bytes; computation stays native."""

import struct

from emulate.configuration import registry_value
from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_BOOL8,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT32,
    declare_api,
    hex_text,
)
from emulate.windows import memory_api

_ACCESS_VIOLATION = 0xC0000005
_NOT_FOUND = 0xC0000034
_NOT_SUPPORTED = 0xC00000BB


def map_table(guest, name):
    data = guest.environment["files"].get(name)
    if data is None:
        guest.record_coverage_gap("NLS input is unavailable: " + name)
        return {"status": _NOT_FOUND}
    existing = guest.nls_views.get(name)
    if existing is not None and any(region is existing["region"] for region in guest.regions):
        return {"status": 0, "base": existing["region"]["base"], "size": existing["size"]}
    result = memory_api._create_section(guest, None, len(data), 2, 0x08000000)
    if result["status"]:
        return result
    section = result["section"]
    section["initial_content"] = data
    mapped = memory_api._map_section_view(guest, section, 0, 0, 0, 2)
    if mapped["status"]:
        return mapped
    view = {"base": mapped["region"]["base"], "size": len(data)}
    guest.nls_views[name] = {"region": mapped["region"], "size": len(data)}
    return {"status": 0, **view}


def _locale(guest, user):
    path = ("\\registry\\user\\control panel\\international" if user else
            "\\registry\\machine\\system\\currentcontrolset\\control\\nls\\language")
    value = registry_value(guest, path, "Locale" if user else "Default")
    if value is None or value["type"] != 1:
        return None
    try:
        return int(value["data"].decode("utf-16-le").rstrip("\0"), 16)
    except (ValueError, UnicodeDecodeError):
        return None


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_BOOL8, hex_text), (TYPE_POINTER, hex_text)))
def NtQueryDefaultLocale(guest, UserProfile, DefaultLocaleId):
    if not guest.can_write_memory(DefaultLocaleId, 4):
        return _ACCESS_VIOLATION
    locale = _locale(guest, UserProfile)
    if locale is None:
        return _NOT_FOUND
    guest.write_memory(DefaultLocaleId, struct.pack("<I", locale))
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtGetNlsSectionPtr(guest, SectionType, SectionData, ContextData, SectionPointer, SectionSize):
    if not guest.can_write_memory(SectionPointer, guest.pointer_size) or not guest.can_write_memory(SectionSize, 4):
        return _ACCESS_VIOLATION
    if ContextData or SectionType not in (11, 14):
        return _NOT_SUPPORTED
    name = "c_" + str(SectionData) + ".nls" if SectionType == 11 else "l_intl.nls"
    result = map_table(guest, name)
    if result["status"]:
        return result["status"]
    guest.write_pointer(SectionPointer, result["base"])
    guest.write_memory(SectionSize, struct.pack("<I", result["size"]))
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtInitializeNlsFiles(guest, BaseAddress, DefaultLocaleId, DefaultCasingTableSize):
    if not guest.can_write_memory(BaseAddress, guest.pointer_size) or not guest.can_write_memory(DefaultLocaleId, 4) \
            or DefaultCasingTableSize and not guest.can_write_memory(DefaultCasingTableSize, 8):
        return _ACCESS_VIOLATION
    locale = _locale(guest, False)
    if locale is None:
        return _NOT_FOUND
    # Validate all required assets before allocating or publishing any result.
    if any(name not in guest.environment["files"] for name in ("locale.nls", "l_intl.nls")):
        return _NOT_FOUND
    result = map_table(guest, "locale.nls")
    if result["status"]:
        return result["status"]
    guest.write_pointer(BaseAddress, result["base"])
    guest.write_memory(DefaultLocaleId, struct.pack("<I", locale))
    if DefaultCasingTableSize:
        guest.write_memory(DefaultCasingTableSize, struct.pack("<Q", len(guest.environment["files"]["l_intl.nls"])))
    return 0


def install_nls_inputs(guest):
    if guest.environment["metadata"] is None:
        return
    nls = guest.environment["metadata"]["nls"]
    # These are PEB environment input fields, not DLL private globals.
    start = guest.process_environment_block + (0x58 if guest.pointer_size == 4 else 0xA0)
    for index, name in enumerate((f"c_{nls['ansi']}.nls", f"c_{nls['oem']}.nls", "l_intl.nls")):
        result = map_table(guest, name)
        if result["status"]:
            raise ValueError("required NLS input could not be mapped: " + name)
        guest.write_pointer(start + index * guest.pointer_size, result["base"])
    guest.record_diagnostic("assembled verified NLS environment inputs; native NTDLL bootstrap is separately observed")
