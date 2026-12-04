import errno
import mmap
import os
import struct

import pefile

from emulate.dispatch import (
    CONVENTION_CDECL,
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_INT32,
    TYPE_INTPTR,
    TYPE_POINTER,
    TYPE_UINT8,
    TYPE_UINT32,
    TYPE_UINTPTR,
    TYPE_VOID,
    TYPE_WIDE_TEXT,
    declare_api,
    dword_target_text,
    export_name,
    flags_text,
    hex_text,
    pointer_target_text,
)
from emulate.guest import (
    HANDLE_KIND_MAPPING,
    HANDLE_KIND_PROCESS,
    PAGE_NOACCESS,
    PAGE_SIZE,
    REGION_KIND_HEAP,
    REGION_KIND_IMAGE,
    REGION_KIND_MAPPING,
    REGION_KIND_MODULE,
    REGION_KIND_VIRTUAL_ALLOC,
    letters_protection,
    map_object_access,
    protection_letters,
)
from emulate.protocol import EMULATION_ARCHITECTURE_X64, EMULATION_ARCHITECTURE_X86
from emulate.windows import file_api

MEM_COMMIT = 0x00001000
MEM_RESERVE = 0x00002000
MEM_DECOMMIT = 0x00004000
MEM_RELEASE = 0x00008000
MEM_FREE = 0x00010000
MEM_PRIVATE = 0x00020000
MEM_MAPPED = 0x00040000
MEM_IMAGE = 0x01000000
_REGION_KIND_MEMORY_TYPES = {REGION_KIND_IMAGE: MEM_IMAGE, REGION_KIND_MODULE: MEM_IMAGE,
                             REGION_KIND_MAPPING: MEM_MAPPED}
# 用户态地址空间上限（x86 默认 2 GB，x64 128 TB）；空闲范围报到这里为止，越过它的查询按真机返回 0。
_USER_SPACE_LIMITS = {EMULATION_ARCHITECTURE_X86: 0x80000000, EMULATION_ARCHITECTURE_X64: 0x800000000000}
_ALLOCATION_TYPE_SYMBOLS = {MEM_COMMIT: "MEM_COMMIT", MEM_RESERVE: "MEM_RESERVE", MEM_DECOMMIT: "MEM_DECOMMIT",
                            MEM_RELEASE: "MEM_RELEASE"}
_PAGE_PROTECTION_SYMBOLS = {0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
                            0x08: "PAGE_WRITECOPY", 0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ",
                            0x40: "PAGE_EXECUTE_READWRITE", 0x80: "PAGE_EXECUTE_WRITECOPY"}
_FILE_MAP_SYMBOLS = {0x01: "FILE_MAP_COPY", 0x02: "FILE_MAP_WRITE", 0x04: "FILE_MAP_READ",
                     0x20: "FILE_MAP_EXECUTE"}
_FILE_MAP_EXECUTE = 0x20
_FILE_MAP_WRITE = 0x02
_FILE_MAP_COPY = 0x01
_FILE_MAP_ALL_ACCESS = 0xF001F

_STATUS_SUCCESS = 0x00000000
_STATUS_NO_MEMORY = 0xC0000017
_STATUS_INVALID_PARAMETER = 0xC000000D
_STATUS_ACCESS_VIOLATION = 0xC0000005
_STATUS_INVALID_HANDLE = 0xC0000008
_STATUS_NOT_SUPPORTED = 0xC00000BB
_STATUS_BUFFER_TOO_SMALL = 0xC0000023
_STATUS_ACCESS_DENIED = 0xC0000022
_SEC_IMAGE = 0x01000000
_SEC_IMAGE_NO_EXECUTE = 0x11000000
_SEC_COMMIT = 0x08000000
_SECTION_WIN32_ERRORS = {0xC0000005: 998, 0xC0000008: 6, 0xC000000D: 87, 0xC0000017: 8,
                         0xC0000022: 5,
                         0xC0000018: 487, 0xC0000019: 487, 0xC0000045: 87, 0xC000004E: 5,
                         0xC000007B: 193, 0xC00000BB: 50}

_ALLOCATION_TYPE = (TYPE_UINT32, flags_text(_ALLOCATION_TYPE_SYMBOLS))
_PAGE_PROTECTION = (TYPE_UINT32, flags_text(_PAGE_PROTECTION_SYMBOLS))
_HEAP_MINIMUM_BYTES = 0x10
_HEAP_ALIGNMENT = 0x10


def _reserve(guest, requested_base, size, protection, region_kind):
    """指定地址落在已保留区域内就是提交其中的页（先 MEM_RESERVE 整段、再按需 MEM_COMMIT 是常见写法）：
    按本次保护改写这一段的权限，返回页对齐的起址；其余情况新建分配。"""
    letters = protection_letters(protection)
    if requested_base and guest.find_region(requested_base) is not None:
        if guest.set_permissions(requested_base, max(size, 1), letters) is None:
            return 0
        return requested_base & ~(PAGE_SIZE - 1)
    region = guest.allocate_region(requested_base, max(size, 1), letters, region_kind, "x" in letters)
    return 0 if region is None else (requested_base or region["base"])


def allocate_heap_bytes(guest, size, heap=None):
    """堆块是 arena 里的 bump 子分配，按实际返回指针与申请长度登记成一个逻辑分配，不以整个 arena 替代；
    arena 耗尽就再映射一段。释放只记账不解除映射，保证收尾还能读回已释放块里的阶段字节。"""
    heap = guest.heap_base if heap is None else heap
    if heap not in guest.heaps or size > guest.layout["allocation_limit"] - guest.layout["allocation_base"]:
        return 0
    maximum = guest.heaps[heap]["maximum"]
    if maximum and sum(block["size"] for block in guest.heap_blocks.values() if block["heap"] == heap) + size > maximum:
        return 0
    state = guest.heaps[heap]
    if "backing_region" in state:
        region = state["backing_region"]
        address = (state["cursor"] + _HEAP_ALIGNMENT - 1) & ~(_HEAP_ALIGNMENT - 1)
        if not any(item is region for item in guest.regions) or address + max(size, _HEAP_MINIMUM_BYTES) > state["end"]:
            return 0
        state["cursor"] = address + max(size, _HEAP_MINIMUM_BYTES)
        guest.heap_blocks[address] = {"size": size, "heap": heap}
        guest.register_allocation(region, address, size, REGION_KIND_HEAP)
        return address
    needed = max(size, _HEAP_MINIMUM_BYTES)
    address = (guest.heap_cursor + _HEAP_ALIGNMENT - 1) & ~(_HEAP_ALIGNMENT - 1)
    arena = guest.find_region(address)
    if arena is None or address + needed > arena["base"] + arena["size"]:
        arena = guest.allocate_region(0, max(needed, guest.layout["heap_size"]), "rw", REGION_KIND_HEAP, False)
        if arena is None:
            return 0
        address = arena["base"]
    guest.heap_cursor = address + needed
    guest.heap_blocks[address] = {"size": size, "heap": heap}
    guest.register_allocation(arena, address, size, REGION_KIND_HEAP)
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), _ALLOCATION_TYPE, _PAGE_PROTECTION))
def VirtualAlloc(guest, lpAddress, dwSize, flAllocationType, flProtect):
    return _reserve(guest, lpAddress, dwSize, flProtect, REGION_KIND_VIRTUAL_ALLOC)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), _ALLOCATION_TYPE,
              _PAGE_PROTECTION))
def VirtualAllocEx(guest, hProcess, lpAddress, dwSize, flAllocationType, flProtect):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    return _reserve(guest, lpAddress, dwSize, flProtect, REGION_KIND_VIRTUAL_ALLOC)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), _ALLOCATION_TYPE))
def VirtualFree(guest, lpAddress, dwSize, dwFreeType):
    result = release_virtual_memory(guest, lpAddress, dwSize, dwFreeType)
    if result["status"]:
        guest.last_error = {0xC000000D: 87, 0xC00000BB: 50}.get(result["status"], 487)
        return 0
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), _PAGE_PROTECTION, (TYPE_POINTER, dword_target_text)))
def VirtualProtect(guest, lpAddress, dwSize, flNewProtect, lpflOldProtect):
    if not guest.can_write_memory(lpflOldProtect, 4):
        guest.last_error = 998
        return 0
    result = _protect_memory(guest, lpAddress, dwSize, flNewProtect)
    if result["status"]:
        guest.last_error = 87 if dwSize == 0 or flNewProtect not in _PAGE_PROTECTION_SYMBOLS else 487
        return 0
    guest.write_memory(lpflOldProtect, struct.pack("<I", result["previous"]))
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), _PAGE_PROTECTION,
              (TYPE_POINTER, dword_target_text)))
def VirtualProtectEx(guest, hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    return VirtualProtect(guest, lpAddress, dwSize, flNewProtect, lpflOldProtect)


def _query_region(guest, address):
    """回答 MEMORY_BASIC_INFORMATION 的业务字段：从查询页起、到属性一致的连续范围末尾。
    已映射地址按所在逻辑区域内同权限的相邻 span 合并；空闲地址一直报到下一个已映射区域或用户态上限，
    扫描循环按 BaseAddress + RegionSize 前进，所以每次至少前进一页，不会停在原地。"""
    page = address & ~(PAGE_SIZE - 1)
    region = guest.find_region(address)
    if region is None:
        following = [item["base"] for item in guest.regions if item["base"] > page]
        end = min(following, default=_USER_SPACE_LIMITS[guest.architecture])
        return {"base": page, "allocation_base": 0, "allocation_protect": 0, "size": end - page,
                "state": MEM_FREE, "protect": PAGE_NOACCESS, "type": 0}
    letters = guest.permissions_at(address)
    end = page
    for span in region["spans"]:
        if span["base"] + span["size"] <= page:
            continue
        if span["base"] > end or span["letters"] != letters:
            break
        end = span["base"] + span["size"]
    return {"base": page, "allocation_base": region["base"],
            "allocation_protect": letters_protection(guest.permissions_at(region["base"])), "size": end - page,
            "state": MEM_COMMIT, "protect": letters_protection(letters),
            "type": MEM_IMAGE if region.get("image") else _REGION_KIND_MEMORY_TYPES.get(region["region_kind"], MEM_PRIVATE)}


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINTPTR,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def VirtualQuery(guest, lpAddress, lpBuffer, dwLength):
    if lpAddress >= _USER_SPACE_LIMITS[guest.architecture]:
        return 0
    region = _query_region(guest, lpAddress)
    if guest.pointer_size == 4:
        information = struct.pack("<IIIIIII", region["base"], region["allocation_base"],
                                  region["allocation_protect"], region["size"], region["state"], region["protect"],
                                  region["type"])
    else:
        information = struct.pack("<QQIIQIII4x", region["base"], region["allocation_base"],
                                  region["allocation_protect"], 0, region["size"], region["state"],
                                  region["protect"], region["type"])
    if dwLength < len(information) or not guest.can_write_memory(lpBuffer, len(information)):
        return 0
    guest.write_memory(lpBuffer, information)
    return len(information)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_UINT32, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_UINTPTR, hex_text)))
def HeapCreate(guest, flOptions, dwInitialSize, dwMaximumSize):
    if flOptions & ~1:
        guest.unsupported_api = "HeapCreate options other than HEAP_NO_SERIALIZE are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if dwMaximumSize and dwInitialSize > dwMaximumSize:
        guest.last_error = 8
        return 0
    address = allocate_heap_bytes(guest, _HEAP_MINIMUM_BYTES)
    if address:
        guest.heaps[address] = {"maximum": dwMaximumSize}
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR, ())
def GetProcessHeap(guest):
    return guest.heap_base


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT8, ((TYPE_POINTER, hex_text),))
def RtlLockHeap(guest, HeapHandle):
    heap = guest.heaps.get(HeapHandle)
    if heap is None:
        return 0
    if heap.get("lock_depth", 0) and heap["lock_owner"] != guest.current_thread_id:
        guest.record_coverage_gap("blocking heap lock contention is not modelled")
        return 0
    heap["lock_owner"] = guest.current_thread_id
    heap["lock_depth"] = heap.get("lock_depth", 0) + 1
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT8, ((TYPE_POINTER, hex_text),))
def RtlUnlockHeap(guest, HeapHandle):
    heap = guest.heaps.get(HeapHandle)
    if heap is None or not heap.get("lock_depth", 0) or heap["lock_owner"] != guest.current_thread_id:
        return 0
    heap["lock_depth"] -= 1
    if not heap["lock_depth"]:
        heap.pop("lock_owner")
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text),))
def HeapDestroy(guest, hHeap):
    if hHeap == guest.heap_base or hHeap not in guest.heaps:
        guest.last_error = 6
        return 0
    for address in [address for address, block in guest.heap_blocks.items() if block["heap"] == hHeap]:
        del guest.heap_blocks[address]
    del guest.heaps[hHeap]
    guest.heap_blocks.pop(hHeap, None)
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text),
              (TYPE_UINTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlCreateHeap(guest, Flags, HeapBase, ReserveSize, CommitSize, Lock, Parameters):
    # HEAP_CLASS accounting flags do not select another allocator.
    Flags &= ~0xF000
    if HeapBase and not Lock:
        region = guest.find_region(HeapBase)
        if region is None or HeapBase != region["base"] or HeapBase in guest.heaps or not guest.can_write_memory(HeapBase, region["size"]):
            return 0
        reserve = ReserveSize or region["size"]
        if reserve > region["size"] or CommitSize > reserve or Flags & ~3:
            return 0
        if Parameters:
            length = 96 if guest.pointer_size == 8 else 48
            raw = guest.read_memory(Parameters, length)
            if raw is None or int.from_bytes(raw[:4], "little") != length:
                return 0
            fields = [int.from_bytes(raw[i:i + guest.pointer_size], "little")
                      for i in range(guest.pointer_size, length, guest.pointer_size)]
            # Support initial commit/reserve and a growth callback. The entire
            # supplied view is already committed; no callback is needed until
            # growth, which this bounded heap rejects without partial effects.
            if any(fields[i] for i in range(len(fields)) if i not in (6, 7, 8)) or fields[6] > reserve or fields[7] > reserve:
                return 0
        guest.heaps[HeapBase] = {"maximum": reserve - _HEAP_MINIMUM_BYTES,
                                 "backing_region": region, "cursor": HeapBase + _HEAP_MINIMUM_BYTES,
                                 "end": HeapBase + reserve}
        return HeapBase
    if HeapBase or Lock or Parameters:
        guest.unsupported_api = "RtlCreateHeap custom backing, lock and parameters are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    return HeapCreate(guest, Flags & ~2, CommitSize, ReserveSize if not Flags & 2 else 0)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def RtlDestroyHeap(guest, HeapHandle):
    return 0 if HeapDestroy(guest, HeapHandle) else HeapHandle


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def HeapSetInformation(guest, HeapHandle, HeapInformationClass, HeapInformation, HeapInformationLength):
    if HeapHandle != guest.heap_base:
        guest.last_error = 6
        return 0
    if HeapInformationClass != 0:
        guest.record_coverage_gap(f"HeapSetInformation class {HeapInformationClass} is not modelled")
        guest.last_error = 50
        return 0
    value = guest.read_memory(HeapInformation, 4) if HeapInformationLength == 4 else None
    if value is None:
        guest.last_error = 87 if HeapInformationLength != 4 else 998
        return 0
    if int.from_bytes(value, "little") != 2:
        guest.last_error = 87
        return 0
    # LFH is an allocation policy hint. The deterministic arena already fulfills the same allocation contract.
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINTPTR, hex_text)))
def HeapAlloc(guest, hHeap, dwFlags, dwBytes):
    # Heap tags are accounting metadata (HEAP_TAG_SHIFT=18), not allocation
    # modes. User flags/value belong to the same allocation record.
    if dwFlags & ~(0x9 | (0xFFF << 18) | 0xF00):
        guest.record_coverage_gap("HeapAlloc exception and extra allocation flags are not modelled; allocation failed")
        return 0
    address = allocate_heap_bytes(guest, dwBytes, hHeap)
    if address:
        guest.heap_blocks[address].update(tag=(dwFlags >> 18) & 0xFFF, user_flags=dwFlags & 0xE00,
                                          user_value_enabled=bool(dwFlags & 0x100), user_value=0)
    if address and dwFlags & 0x08:
        guest.initialize_memory(address, bytes(dwBytes))
    return address


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINTPTR, hex_text)))
def RtlAllocateHeap(guest, HeapHandle, Flags, Size):
    return HeapAlloc(guest, HeapHandle, Flags, Size)


def _heap_user_block(guest, heap, flags, address):
    block = guest.heap_blocks.get(address)
    if flags & ~1 or heap not in guest.heaps or block is None or block["heap"] != heap:
        return None
    return block


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT8,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlSetUserValueHeap(guest, HeapHandle, Flags, BaseAddress, UserValue):
    block = _heap_user_block(guest, HeapHandle, Flags, BaseAddress)
    if block is None or not block.get("user_value_enabled"):
        return 0
    block["user_value"] = UserValue
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT8,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlGetUserInfoHeap(guest, HeapHandle, Flags, BaseAddress, UserValue, UserFlags):
    block = _heap_user_block(guest, HeapHandle, Flags, BaseAddress)
    if block is None or UserValue and not guest.can_write_memory(UserValue, guest.pointer_size) \
            or UserFlags and not guest.can_write_memory(UserFlags, 4):
        return 0
    if UserValue:
        guest.write_pointer(UserValue, block.get("user_value", 0))
    if UserFlags:
        guest.write_memory(UserFlags, struct.pack("<I", block.get("user_flags", 0)))
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT8,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def RtlSetUserFlagsHeap(guest, HeapHandle, Flags, BaseAddress, UserFlagsReset, UserFlagsSet):
    block = _heap_user_block(guest, HeapHandle, Flags, BaseAddress)
    if block is None or (UserFlagsReset | UserFlagsSet) & ~0xE00:
        return 0
    block["user_flags"] = (block.get("user_flags", 0) & ~UserFlagsReset) | UserFlagsSet
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def HeapReAlloc(guest, hHeap, dwFlags, lpMem, dwBytes):
    block = guest.heap_blocks.get(lpMem)
    if hHeap not in guest.heaps or block is None or block["heap"] != hHeap:
        guest.last_error = 87
        return 0
    if dwFlags & ~(0x19 | (0xFFF << 18) | 0xF00):
        guest.record_coverage_gap("HeapReAlloc exception and extra flags are not modelled; allocation failed")
        return 0
    previous = block["size"]
    if dwFlags & 0x10:
        if dwBytes > previous:
            return 0
        block["size"] = dwBytes
        return lpMem
    address = allocate_heap_bytes(guest, dwBytes, hHeap)
    if address:
        guest.heap_blocks[address].update({key: block[key] for key in
                                          ("tag", "user_flags", "user_value_enabled", "user_value") if key in block})
        content = guest.read_memory(lpMem, min(previous, dwBytes))
        if content is not None:
            guest.write_memory(address, content)
        if dwFlags & 8 and dwBytes > previous:
            guest.initialize_memory(address + previous, bytes(dwBytes - previous))
        del guest.heap_blocks[lpMem]
    return address


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def RtlReAllocateHeap(guest, HeapHandle, Flags, BaseAddress, Size):
    return HeapReAlloc(guest, HeapHandle, Flags, BaseAddress, Size)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def HeapFree(guest, hHeap, dwFlags, lpMem):
    if hHeap not in guest.heaps:
        guest.last_error = 6
        return 0
    if not lpMem:
        return 1
    block = guest.heap_blocks.get(lpMem)
    if block is None or block["heap"] != hHeap:
        guest.last_error = 87
        return 0
    guest.heap_blocks.pop(lpMem, None)
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT8,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RtlFreeHeap(guest, HeapHandle, Flags, BaseAddress):
    return HeapFree(guest, HeapHandle, Flags, BaseAddress)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def HeapSize(guest, hHeap, dwFlags, lpMem):
    block = guest.heap_blocks.get(lpMem)
    if hHeap not in guest.heaps or block is None or block["heap"] != hHeap:
        return (1 << (guest.pointer_size * 8)) - 1
    return block["size"]


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RtlSizeHeap(guest, HeapHandle, Flags, BaseAddress):
    return HeapSize(guest, HeapHandle, Flags, BaseAddress)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_UINT32, hex_text), (TYPE_UINTPTR, hex_text)))
def LocalAlloc(guest, uFlags, uBytes):
    if uFlags & ~0x40:
        guest.last_error = 50
        return 0
    address = HeapAlloc(guest, guest.heap_base, 8 if uFlags & 0x40 else 0, uBytes)
    if not address:
        guest.last_error = 8
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def LocalFree(guest, hMem):
    if not hMem or HeapFree(guest, guest.heap_base, 0, hMem):
        return 0
    return hMem


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_UINTPTR, hex_text)))
def GlobalAlloc(guest, uFlags, dwBytes):
    address = allocate_heap_bytes(guest, dwBytes)
    if address and uFlags & 0x40:
        guest.initialize_memory(address, bytes(dwBytes))
    return address


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def GlobalFree(guest, hMem):
    guest.heap_blocks.pop(hMem, None)
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def GlobalLock(guest, hMem):
    return hMem


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def GlobalUnlock(guest, hMem):
    return 1


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def RtlMoveMemory(guest, Destination, Source, Length):
    content = guest.read_memory(Source, Length)
    if content is not None:
        guest.write_memory(Destination, content)
    return None


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def RtlCopyMemory(guest, Destination, Source, Length):
    return RtlMoveMemory(guest, Destination, Source, Length)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def RtlZeroMemory(guest, Destination, Length):
    guest.write_memory(Destination, bytes(Length))
    return None


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_UINT8, hex_text)))
def RtlFillMemory(guest, Destination, Length, Fill):
    guest.write_memory(Destination, bytes([Fill & 0xFF]) * Length)
    return None


# kernel32 的 RtlFillMemory（两种架构）与 x64 的 RtlMoveMemory 是自带实现而非转发，各挂一份声明。
@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
@export_name("RtlMoveMemory")
def kernel32_RtlMoveMemory(guest, Destination, Source, Length):
    return RtlMoveMemory(guest, Destination, Source, Length)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_UINT8, hex_text)))
@export_name("RtlFillMemory")
def kernel32_RtlFillMemory(guest, Destination, Length, Fill):
    return RtlFillMemory(guest, Destination, Length, Fill)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlInitializeSListHead(guest, ListHead):
    if not guest.write_memory(ListHead, bytes(2 * guest.pointer_size)):
        guest.record_coverage_gap(f"RtlInitializeSListHead target {hex(ListHead)} is not mapped")
    return None


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def RtlInterlockedFlushSList(guest, ListHead):
    content = guest.read_memory(ListHead, 2 * guest.pointer_size)
    if content is None or any(content) or not guest.can_write_memory(ListHead, len(content)):
        guest.unsupported_api = "flushing a nonempty or inaccessible SLIST is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def memcpy(guest, destination, source, count):
    RtlMoveMemory(guest, destination, source, count)
    return destination


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def memmove(guest, destination, source, count):
    RtlMoveMemory(guest, destination, source, count)
    return destination


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_UINTPTR, hex_text)))
def memset(guest, destination, value, count):
    guest.write_memory(destination, bytes([value & 0xFF]) * count)
    return destination


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_UINTPTR, hex_text),))
def malloc(guest, size):
    return allocate_heap_bytes(guest, size)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def free(guest, block):
    guest.heap_blocks.pop(block, None)
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_UINTPTR, hex_text), (TYPE_UINTPTR, hex_text)))
def _aligned_malloc(guest, size, alignment):
    """原始块指针存在对齐地址前一个指针槽里，_aligned_free 据此释放原始块。"""
    raw = allocate_heap_bytes(guest, size + alignment + guest.pointer_size)
    if not raw:
        return 0
    aligned = (raw + guest.pointer_size + alignment - 1) & ~(alignment - 1)
    guest.write_pointer(aligned - guest.pointer_size, raw)
    return aligned


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def _aligned_free(guest, memblock):
    if memblock:
        free(guest, guest.read_pointer(memblock - guest.pointer_size))
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_UINTPTR, hex_text),))
@export_name("??2@YAPAXI@Z")
def operator_new(guest, size):
    """VC6 的 operator new(size_t) 就是 malloc，失败返回 NULL 而不抛异常。"""
    return allocate_heap_bytes(guest, size)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
@export_name("??3@YAXPAX@Z")
def operator_delete(guest, block):
    return free(guest, block)


def _allocate_virtual_memory(guest, ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect,
                             requirements=None):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        return _nt_failure(guest, resolved["status"], "NtAllocateVirtualMemory only models the current process")
    top_down = bool(AllocationType & 0x100000)
    AllocationType &= ~0x100000
    if ZeroBits or AllocationType not in (MEM_COMMIT, MEM_RESERVE, MEM_COMMIT | MEM_RESERVE):
        return _nt_failure(guest, _STATUS_NOT_SUPPORTED, "NtAllocateVirtualMemory allocation constraints are not modelled")
    requested = guest.read_pointer(BaseAddress)
    size = guest.read_pointer(RegionSize)
    if requested is None or size is None or not guest.can_write_memory(BaseAddress, guest.pointer_size) \
            or not guest.can_write_memory(RegionSize, guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    if size == 0 or Protect not in _PAGE_PROTECTION_SYMBOLS:
        return _STATUS_INVALID_PARAMETER
    low = requested & ~(PAGE_SIZE - 1)
    size = ((requested + size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)) - low
    if requested + size > _USER_SPACE_LIMITS[guest.architecture]:
        return _STATUS_INVALID_PARAMETER
    if requested and requirements and any(requirements):
        return _STATUS_INVALID_PARAMETER
    if AllocationType & MEM_RESERVE and requested and guest.find_overlap(low, size):
        return 0xC0000018
    if not requested and (requirements is not None or top_down):
        minimum, maximum, alignment = requirements or (0, 0, 0)
        low = guest._find_free_address(size, alignment or 0x10000, top_down, minimum,
                                       maximum + 1 if maximum else None)
        if low is None:
            return _STATUS_NO_MEMORY
    address = _reserve(guest, low, size, Protect, REGION_KIND_VIRTUAL_ALLOC)
    if not address:
        return _STATUS_NO_MEMORY
    guest.write_pointer(BaseAddress, address)
    guest.write_pointer(RegionSize, size)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, pointer_target_text),
              (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def NtAllocateVirtualMemoryEx(guest, ProcessHandle, BaseAddress, RegionSize, AllocationType, PageProtection,
                              ExtendedParameters, ExtendedParameterCount):
    requirements = None
    if ExtendedParameterCount:
        if ExtendedParameterCount > 16:
            return _STATUS_INVALID_PARAMETER
        data = guest.read_memory(ExtendedParameters, ExtendedParameterCount * 16)
        if data is None:
            return _STATUS_ACCESS_VIOLATION
        for offset in range(0, len(data), 16):
            parameter_type, pointer = struct.unpack_from("<QQ", data, offset)
            if parameter_type != 1:
                guest.record_coverage_gap("extended virtual-memory parameter type is not supported")
                return _STATUS_NOT_SUPPORTED
            if requirements is not None:
                return _STATUS_INVALID_PARAMETER
            raw = guest.read_memory(pointer, guest.pointer_size * 3)
            if raw is None:
                return _STATUS_ACCESS_VIOLATION
            requirements = tuple(int.from_bytes(raw[i:i + guest.pointer_size], "little")
                                 for i in range(0, len(raw), guest.pointer_size))
            guest.record_diagnostic({"virtual_memory_address_requirements": requirements})
            minimum, maximum, alignment = requirements
            if minimum % 0x10000 or maximum and (maximum + 1) % 0x10000 \
                    or maximum >= _USER_SPACE_LIMITS[guest.architecture] \
                    or maximum and minimum > maximum \
                    or alignment and (alignment < 0x10000 or alignment & (alignment - 1)):
                return _STATUS_INVALID_PARAMETER
    return _allocate_virtual_memory(guest, ProcessHandle, BaseAddress, 0, RegionSize, AllocationType, PageProtection,
                                     requirements)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_UINTPTR, hex_text),
              (TYPE_POINTER, pointer_target_text), _ALLOCATION_TYPE, _PAGE_PROTECTION))
def NtAllocateVirtualMemory(guest, ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect):
    return _allocate_virtual_memory(guest, ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_UINTPTR, hex_text),
              (TYPE_POINTER, pointer_target_text), _ALLOCATION_TYPE, _PAGE_PROTECTION))
def ZwAllocateVirtualMemory(guest, ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect):
    return _allocate_virtual_memory(guest, ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect)


def _protect_memory(guest, address, size, protection):
    if size == 0 or protection not in _PAGE_PROTECTION_SYMBOLS:
        return {"status": _STATUS_INVALID_PARAMETER}
    low = address & ~(PAGE_SIZE - 1)
    size = ((address + size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)) - low
    previous = guest.permissions_at(address)
    if guest.set_permissions(low, size, protection_letters(protection)) is None:
        return {"status": _STATUS_INVALID_PARAMETER}
    return {"status": 0, "address": low, "size": size, "previous": letters_protection(previous)}


def _protect_virtual_memory(guest, ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        return _nt_failure(guest, resolved["status"], "NtProtectVirtualMemory only models the current process")
    address = guest.read_pointer(BaseAddress)
    size = guest.read_pointer(RegionSize)
    if address is None or size is None or not guest.can_write_memory(BaseAddress, guest.pointer_size) \
            or not guest.can_write_memory(RegionSize, guest.pointer_size) or not guest.can_write_memory(OldProtect, 4):
        return _nt_failure(guest, _STATUS_ACCESS_VIOLATION, "NtProtectVirtualMemory inout buffers are not writable")
    result = _protect_memory(guest, address, size, NewProtect)
    if result["status"]:
        return result["status"]
    guest.write_memory(OldProtect, struct.pack("<I", result["previous"]))
    guest.write_pointer(BaseAddress, result["address"])
    guest.write_pointer(RegionSize, result["size"])
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, pointer_target_text),
              _PAGE_PROTECTION, (TYPE_POINTER, dword_target_text)))
def NtProtectVirtualMemory(guest, ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect):
    return _protect_virtual_memory(guest, ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, pointer_target_text),
              _PAGE_PROTECTION, (TYPE_POINTER, dword_target_text)))
def ZwProtectVirtualMemory(guest, ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect):
    return _protect_virtual_memory(guest, ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect)


def release_virtual_memory(guest, address, size, free_type):
    if free_type not in (MEM_DECOMMIT, MEM_RELEASE):
        return {"status": _STATUS_INVALID_PARAMETER}
    region = guest.find_region(address)
    if region is None or region["region_kind"] != REGION_KIND_VIRTUAL_ALLOC:
        return {"status": _STATUS_INVALID_PARAMETER}
    if free_type == MEM_DECOMMIT:
        guest.record_coverage_gap("virtual memory decommit is not modelled")
        return {"status": _STATUS_NOT_SUPPORTED}
    if size or address != region["base"]:
        return {"status": _STATUS_INVALID_PARAMETER}
    if any(item["written"] or item["captured"] for item in guest.allocations if item["region"] is region):
        guest.record_coverage_gap("releasing written/executed virtual memory before final snapshot collection is not modelled")
        return {"status": _STATUS_NOT_SUPPORTED}
    released = region["size"]
    guest.unmap_region(region)
    return {"status": 0, "size": released}


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, pointer_target_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text)))
def NtFreeVirtualMemory(guest, ProcessHandle, BaseAddress, RegionSize, FreeType):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        return resolved["status"]
    address, size = guest.read_pointer(BaseAddress), guest.read_pointer(RegionSize)
    if address is None or size is None or not guest.can_write_memory(BaseAddress, guest.pointer_size) \
            or not guest.can_write_memory(RegionSize, guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    # Prevent output slots from disappearing with the released allocation.
    region = guest.find_region(address)
    if region is None:
        return _STATUS_INVALID_PARAMETER
    for pointer in (BaseAddress, RegionSize):
        if pointer < address + region["size"] and address < pointer + guest.pointer_size:
            return _STATUS_ACCESS_VIOLATION
    result = release_virtual_memory(guest, address, size, FreeType)
    if result["status"]:
        return result["status"]
    guest.write_pointer(BaseAddress, address)
    guest.write_pointer(RegionSize, result["size"])
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, pointer_target_text),
              _ALLOCATION_TYPE))
def ZwFreeVirtualMemory(guest, ProcessHandle, BaseAddress, RegionSize, FreeType):
    return NtFreeVirtualMemory(guest, ProcessHandle, BaseAddress, RegionSize, FreeType)


def _nt_failure(guest, status, detail):
    guest.record_coverage_gap(detail)
    return status


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_POINTER, pointer_target_text)))
def NtQueryVirtualMemory(guest, ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation,
                         MemoryInformationLength, ReturnLength):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 1024)
    if resolved["status"]:
        return _nt_failure(guest, resolved["status"], "NtQueryVirtualMemory only queries the current process")
    if ReturnLength and not guest.can_write_memory(ReturnLength, guest.pointer_size):
        return _nt_failure(guest, _STATUS_ACCESS_VIOLATION, "NtQueryVirtualMemory ReturnLength is not writable")
    if MemoryInformationClass == 0:
        length = 48 if guest.pointer_size == 8 else 28
        if ReturnLength and not guest.write_pointer(ReturnLength, length):
            return _STATUS_ACCESS_VIOLATION
        if MemoryInformationLength < length:
            return _STATUS_BUFFER_TOO_SMALL
        if not guest.can_write_memory(MemoryInformation, length):
            return _nt_failure(guest, _STATUS_ACCESS_VIOLATION, "NtQueryVirtualMemory output is not writable")
        return 0 if VirtualQuery(guest, BaseAddress, MemoryInformation, MemoryInformationLength) else _STATUS_ACCESS_VIOLATION
    if MemoryInformationClass != 2:
        return _nt_failure(guest, _STATUS_NOT_SUPPORTED,
                           f"NtQueryVirtualMemory information class {MemoryInformationClass} is not modelled")
    region = guest.find_region(BaseAddress)
    if region is None or "file_path" not in region:
        return _nt_failure(guest, _STATUS_INVALID_PARAMETER,
                           f"NtQueryVirtualMemory has no mapped filename for {hex(BaseAddress)}")
    path = region["file_path"]
    if path[:3].upper() == "C:\\":
        path = "\\Device\\HarddiskVolume1\\" + path[3:]
    encoded = path.encode("utf-16-le")
    header_size = 2 * guest.pointer_size
    length = header_size + len(encoded) + 2
    if ReturnLength and not guest.write_pointer(ReturnLength, length):
        return _STATUS_ACCESS_VIOLATION
    if MemoryInformationLength < length:
        return _STATUS_BUFFER_TOO_SMALL
    if not guest.can_write_memory(MemoryInformation, length):
        return _nt_failure(guest, _STATUS_ACCESS_VIOLATION, "NtQueryVirtualMemory filename output is not writable")
    descriptor = struct.pack("<HH", len(encoded), len(encoded) + 2) + bytes(header_size - 4 - guest.pointer_size)
    descriptor += (MemoryInformation + header_size).to_bytes(guest.pointer_size, "little")
    if not guest.write_memory(MemoryInformation, descriptor + encoded + b"\0\0"):
        return _nt_failure(guest, _STATUS_ACCESS_VIOLATION, "NtQueryVirtualMemory filename output is not mapped")
    return _STATUS_SUCCESS


def _create_section(guest, file, size, protection, attributes):
    if attributes not in (0, _SEC_COMMIT, _SEC_IMAGE, _SEC_IMAGE_NO_EXECUTE):
        guest.record_coverage_gap(f"Section allocation attributes {hex(attributes)} are not modelled")
        return {"status": _STATUS_NOT_SUPPORTED}
    if protection not in _PAGE_PROTECTION_SYMBOLS or protection == PAGE_NOACCESS:
        return {"status": 0xC0000045}
    if size < 0:
        return {"status": _STATUS_INVALID_PARAMETER}
    if attributes & _SEC_IMAGE:
        if file is None:
            return {"status": _STATUS_INVALID_HANDLE}
        try:
            image = pefile.PE(data=file["content"], fast_load=True) if "content" in file else pefile.PE(
                file["host_path"], fast_load=True)
        except pefile.PEFormatError:
            guest.record_coverage_gap("Section SEC_IMAGE source is not a valid PE")
            return {"status": 0xC000007B}
        try:
            machine = 0x8664 if guest.pointer_size == 8 else 0x14C
            magic = 0x20B if guest.pointer_size == 8 else 0x10B
            if image.FILE_HEADER.Machine != machine or image.OPTIONAL_HEADER.Magic != magic:
                guest.record_coverage_gap("Section SEC_IMAGE architecture differs from the guest")
                return {"status": 0xC000007B}
            size = image.OPTIONAL_HEADER.SizeOfImage
        finally:
            image.close()
        if attributes == _SEC_IMAGE_NO_EXECUTE and protection != 2:
            return {"status": _STATUS_INVALID_PARAMETER}
    elif file is not None:
        if not file["access"] & file_api.FILE_READ_DATA or protection in (4, 0x40) and not file["access"] & file_api.FILE_WRITE_DATA:
            return {"status": _STATUS_ACCESS_DENIED}
        file_size = os.path.getsize(file["host_path"])
        if size > file_size:
            guest.record_coverage_gap("Section file extension is not modelled")
            return {"status": _STATUS_NOT_SUPPORTED}
        size = size or file_size
    if size == 0:
        return {"status": _STATUS_INVALID_PARAMETER}
    section = {"kind": HANDLE_KIND_MAPPING, "size": size, "protection": protection, "attributes": attributes}
    if file is not None:
        section["file_record"] = file
    return {"status": _STATUS_SUCCESS, "section": section}


def _open_named_section(guest, path, access, case_insensitive):
    section = guest.named_objects.get(path)
    if section is None and case_insensitive:
        section = next((obj for name, obj in guest.named_objects.items()
                        if name.casefold() == path.casefold()), None)
    if section is None:
        return None
    if section["kind"] != HANDLE_KIND_MAPPING:
        return {"status": 0xC0000024}
    access = map_object_access(HANDLE_KIND_MAPPING, access)
    if access & ~section.get("allowed_access", 0xF001F):
        return {"status": _STATUS_ACCESS_DENIED}
    return {"status": 0, "handle": guest.create_object_handle(section, access)}


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, lambda guest, value: file_api.object_attributes_text(guest, value))))
def NtOpenSection(guest, SectionHandle, DesiredAccess, ObjectAttributes):
    if not guest.can_write_memory(SectionHandle, guest.pointer_size):
        return _nt_failure(guest, _STATUS_ACCESS_VIOLATION, "NtOpenSection output handle is not writable")
    object_name = file_api.read_object_attributes(guest, ObjectAttributes)
    if object_name["status"]:
        return _nt_failure(guest, object_name["status"], "NtOpenSection OBJECT_ATTRIBUTES or counted name is invalid")
    if object_name["attributes"] & ~0x40:
        return _nt_failure(guest, _STATUS_NOT_SUPPORTED, "NtOpenSection object attributes are not modelled")
    if "path" not in object_name:
        return _nt_failure(guest, 0xC0000033, "NtOpenSection requires an object name")
    path = object_name["path"]
    if object_name["root"]:
        if object_name["root"] not in guest.handles:
            return _nt_failure(guest, _STATUS_INVALID_HANDLE, "NtOpenSection RootDirectory is not a valid handle")
        return _nt_failure(guest, _STATUS_NOT_SUPPORTED, "NtOpenSection directory object handles are not modelled")
    if not path.startswith("\\"):
        return _nt_failure(guest, 0xC000003B, "NtOpenSection relative name requires a directory object")
    named = _open_named_section(guest, path, DesiredAccess, bool(object_name["attributes"] & 0x40))
    if named is not None:
        if not named["status"]:
            guest.write_pointer(SectionHandle, named["handle"])
        return named["status"]
    # Fixed KnownDlls objects expose query/read/execute, never section extension or security writes.
    if DesiredAccess & ~0x0D:
        return _nt_failure(guest, _STATUS_ACCESS_DENIED, "NtOpenSection requested access is outside KnownDlls policy")
    source = guest.module_installer.read_known_dll(path, bool(object_name["attributes"] & 0x40))
    if source["status"]:
        return source["status"]
    result = _create_section(guest, source["file_record"], 0, 0x20, _SEC_IMAGE)
    if result["status"]:
        return result["status"]
    handle = guest.create_object_handle(result["section"], DesiredAccess)
    guest.write_pointer(SectionHandle, handle)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text),
              (TYPE_POINTER, lambda guest, value: file_api.object_attributes_text(guest, value))))
def ZwOpenSection(guest, SectionHandle, DesiredAccess, ObjectAttributes):
    return NtOpenSection(guest, SectionHandle, DesiredAccess, ObjectAttributes)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), _PAGE_PROTECTION, (TYPE_UINT32, hex_text), (TYPE_INTPTR, hex_text)))
def NtCreateSection(guest, SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize,
                    SectionPageProtection, AllocationAttributes, FileHandle):
    if not guest.can_write_memory(SectionHandle, guest.pointer_size):
        return _STATUS_ACCESS_VIOLATION
    access = map_object_access(HANDLE_KIND_MAPPING, DesiredAccess)
    if access & ~0xF001F:
        return _STATUS_ACCESS_DENIED
    inherit = False
    if ObjectAttributes:
        attributes = file_api.read_object_attributes(guest, ObjectAttributes)
        if attributes["status"]:
            return attributes["status"]
        if "path" in attributes or attributes["root"] or attributes["attributes"] & ~0x42 \
                or attributes["security_descriptor"] or attributes["security_qos"]:
            return _nt_failure(guest, _STATUS_NOT_SUPPORTED,
                               "Section creation only models anonymous objects with default security")
        inherit = bool(attributes["attributes"] & 2)
    maximum = guest.read_memory(MaximumSize, 8) if MaximumSize else bytes(8)
    if maximum is None:
        return _STATUS_ACCESS_VIOLATION
    file = guest.find_handle(FileHandle, file_api.HANDLE_KIND_FILE) if FileHandle else None
    if FileHandle and file is None:
        return _STATUS_INVALID_HANDLE
    result = _create_section(guest, file, int.from_bytes(maximum, "little", signed=True),
                             SectionPageProtection, AllocationAttributes)
    if result["status"]:
        return result["status"]
    handle = guest.create_object_handle(result["section"], access, inherit)
    guest.write_pointer(SectionHandle, handle)
    return _STATUS_SUCCESS


def _map_section_view(guest, section, base, size, offset, protection):
    if offset < 0 or offset % 0x10000 or base % 0x10000:
        return {"status": _STATUS_INVALID_PARAMETER}
    file = section["file_record"] if "file_record" in section else None
    if section["attributes"] & _SEC_IMAGE:
        if offset or size and size < section["size"]:
            guest.record_coverage_gap("partial Section image views are not modelled")
            return {"status": _STATUS_NOT_SUPPORTED}
        no_execute = section["attributes"] == _SEC_IMAGE_NO_EXECUTE
        if no_execute and protection != 2:
            return {"status": _STATUS_INVALID_PARAMETER}
        if base and guest.find_overlap(base, section["size"]):
            return {"status": 0xC0000018}
        image = pefile.PE(data=file["content"]) if "content" in file else pefile.PE(file["host_path"])
        try:
            region = guest.module_installer.map_section_image(image, base, not no_execute)
        finally:
            image.close()
        if region:
            region["image"] = True
    else:
        required = "rx" if protection == 0x80 else "r" if protection == 0x08 else protection_letters(protection)
        if protection not in _PAGE_PROTECTION_SYMBOLS or protection == PAGE_NOACCESS or any(
                letter not in protection_letters(section["protection"]) for letter in required):
            return {"status": 0xC000004E}
        if protection in (0x08, 0x80):
            guest.record_coverage_gap("copy-on-write Section views are not modelled")
            return {"status": _STATUS_NOT_SUPPORTED}
        size = size or section["size"] - offset
        if size <= 0 or offset + size > section["size"]:
            return {"status": _STATUS_INVALID_PARAMETER}
        if base and guest.find_overlap(base, size):
            return {"status": 0xC0000018}
        if "backing" not in section:
            try:
                if file is None:
                    section["backing"] = mmap.mmap(-1, (section["size"] + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
                    if "initial_content" in section:
                        section["backing"][:len(section["initial_content"])] = section["initial_content"]
                else:
                    with open(file["host_path"], "r+b") as stream:
                        section["backing"] = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE)
            except (MemoryError, OverflowError):
                return {"status": _STATUS_NO_MEMORY}
            except OSError as error:
                if error.errno == errno.ENOMEM:
                    return {"status": _STATUS_NO_MEMORY}
                raise
        region = guest.map_shared_view(section, base, size, offset, protection_letters(protection))
    if not region:
        return {"status": _STATUS_NO_MEMORY}
    if file is not None:
        region["file_path"] = file["guest_path"]
        if "content" in file or any(item.get("system_image") and "file_path" in item
               and file_api.normalize_guest_path(item["file_path"], guest.filesystem["cwd"]) == file["normalized"]
               for item in guest.regions):
            region["system_image"] = True
    return {"status": _STATUS_SUCCESS, "region": region}


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text),
              (TYPE_UINTPTR, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), _PAGE_PROTECTION))
def NtMapViewOfSection(guest, SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset,
                       ViewSize, InheritDisposition, AllocationType, PageProtection):
    section_handle = guest.resolve_object_handle(SectionHandle, HANDLE_KIND_MAPPING)
    if section_handle["status"]:
        return section_handle["status"]
    section = section_handle["object"]
    required = 4 if section["attributes"] & _SEC_IMAGE else (
        (2 if PageProtection in (4, 0x40) else 4 if PageProtection in (2, 8, 0x20, 0x80) else 0)
        | (8 if PageProtection in (0x10, 0x20, 0x40, 0x80) else 0))
    authorized = guest.resolve_object_handle(SectionHandle, HANDLE_KIND_MAPPING, required)
    if authorized["status"]:
        return authorized["status"]
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        return _nt_failure(guest, resolved["status"], "NtMapViewOfSection process handle is invalid or lacks access")
    base, size = guest.read_pointer(BaseAddress), guest.read_pointer(ViewSize)
    offset_bytes = guest.read_memory(SectionOffset, 8) if SectionOffset else bytes(8)
    if base is None or size is None or offset_bytes is None or not guest.can_write_memory(BaseAddress, guest.pointer_size) \
            or not guest.can_write_memory(ViewSize, guest.pointer_size) or SectionOffset and not guest.can_write_memory(SectionOffset, 8):
        return _STATUS_ACCESS_VIOLATION
    offset = int.from_bytes(offset_bytes, "little", signed=True)
    if ZeroBits or AllocationType & ~0x500000 or InheritDisposition not in (1, 2):
        return _nt_failure(guest, _STATUS_NOT_SUPPORTED, "NtMapViewOfSection allocation constraints are not modelled")
    if AllocationType & 0x100000 and not base:
        base = guest._find_free_address(size or section["size"] - offset, 0x10000, top_down=True)
        if base is None:
            return _STATUS_NO_MEMORY
    result = _map_section_view(guest, section, base, size, offset, PageProtection)
    if result["status"]:
        return result["status"]
    result["region"]["no_change"] = bool(AllocationType & 0x400000)
    guest.write_pointer(BaseAddress, result["region"]["base"])
    guest.write_pointer(ViewSize, result["region"]["size"])
    if SectionOffset:
        guest.write_memory(SectionOffset, offset.to_bytes(8, "little"))
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_INTPTR, hex_text), (TYPE_POINTER, pointer_target_text),
              (TYPE_UINTPTR, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), _PAGE_PROTECTION))
def ZwMapViewOfSection(guest, SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset,
                       ViewSize, InheritDisposition, AllocationType, PageProtection):
    return NtMapViewOfSection(guest, SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset,
                              ViewSize, InheritDisposition, AllocationType, PageProtection)


def _unmap_section_view(guest, address):
    region = guest.find_region(address)
    if region is None or region["region_kind"] != REGION_KIND_MAPPING:
        return 0xC0000019
    allocations = [item for item in guest.allocations if item["region"] is region]
    if any(item["written"] or item["captured"] for item in allocations):
        return _nt_failure(guest, _STATUS_NOT_SUPPORTED,
                           "unmapping a written/executed Section view before final snapshot collection is not modelled")
    guest.unmap_region(region)
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def NtUnmapViewOfSection(guest, ProcessHandle, BaseAddress):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        return resolved["status"]
    return _unmap_section_view(guest, BaseAddress)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text)))
def ZwUnmapViewOfSection(guest, ProcessHandle, BaseAddress):
    resolved = guest.resolve_object_handle(ProcessHandle, HANDLE_KIND_PROCESS, 8)
    if resolved["status"]:
        return resolved["status"]
    return _unmap_section_view(guest, BaseAddress)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), _PAGE_PROTECTION, (TYPE_UINT32, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_ANSI_TEXT, None)))
def CreateFileMappingA(guest, hFile, lpFileMappingAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow,
                       lpName):
    return _create_file_mapping(guest, hFile, lpFileMappingAttributes, flProtect, dwMaximumSizeHigh,
                                dwMaximumSizeLow, lpName)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INTPTR,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), _PAGE_PROTECTION, (TYPE_UINT32, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_WIDE_TEXT, None)))
def CreateFileMappingW(guest, hFile, lpFileMappingAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow,
                       lpName):
    return _create_file_mapping(guest, hFile, lpFileMappingAttributes, flProtect, dwMaximumSizeHigh,
                                dwMaximumSizeLow, lpName)


def _create_file_mapping(guest, hFile, attributes_address, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName):
    attributes = file_api.read_security_attributes(guest, attributes_address)
    if not attributes["status"]:
        return 0
    if not hFile:
        guest.last_error = 6
        return 0
    if lpName:
        guest.record_coverage_gap("named Section objects are not modelled")
        guest.last_error = 50
        return 0
    file = None if hFile == (1 << (guest.pointer_size * 8)) - 1 else guest.find_handle(hFile, file_api.HANDLE_KIND_FILE)
    if file is None and hFile != (1 << (guest.pointer_size * 8)) - 1:
        guest.last_error = 6
        return 0
    result = _create_section(guest, file,
                             (dwMaximumSizeHigh << 32) | dwMaximumSizeLow, flProtect & 0xFF,
                             flProtect & ~0xFF or _SEC_COMMIT)
    if result["status"]:
        guest.last_error = _SECTION_WIN32_ERRORS[result["status"]]
        return 0
    return guest.create_object_handle(result["section"], 0xF001F, attributes["inherit"])


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_INTPTR, hex_text), (TYPE_UINT32, flags_text(_FILE_MAP_SYMBOLS)), (TYPE_UINT32, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_UINTPTR, hex_text)))
def MapViewOfFile(guest, hFileMappingObject, dwDesiredAccess, dwFileOffsetHigh, dwFileOffsetLow,
                  dwNumberOfBytesToMap):
    resolved = guest.resolve_object_handle(hFileMappingObject, HANDLE_KIND_MAPPING)
    if resolved["status"]:
        guest.last_error = 6
        return 0
    section = resolved["object"]
    if dwDesiredAccess & ~_FILE_MAP_EXECUTE == _FILE_MAP_ALL_ACCESS:
        dwDesiredAccess = _FILE_MAP_WRITE | (dwDesiredAccess & _FILE_MAP_EXECUTE)
    if dwDesiredAccess & ~0x27 or not dwDesiredAccess & 7:
        guest.last_error = 87
        return 0
    required = (2 if dwDesiredAccess & _FILE_MAP_WRITE else 4) | (8 if dwDesiredAccess & _FILE_MAP_EXECUTE else 0)
    authorized = guest.resolve_object_handle(hFileMappingObject, HANDLE_KIND_MAPPING, required)
    if authorized["status"]:
        guest.last_error = 5
        return 0
    protection = 4 if dwDesiredAccess & _FILE_MAP_WRITE else 8 if dwDesiredAccess & _FILE_MAP_COPY else 2
    if dwDesiredAccess & _FILE_MAP_EXECUTE:
        protection = {2: 0x20, 4: 0x40, 8: 0x80}[protection]
    result = _map_section_view(guest, section, 0, dwNumberOfBytesToMap,
                               (dwFileOffsetHigh << 32) | dwFileOffsetLow, protection)
    if result["status"]:
        guest.last_error = _SECTION_WIN32_ERRORS[result["status"]]
        return 0
    return result["region"]["base"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def UnmapViewOfFile(guest, lpBaseAddress):
    region = guest.find_region(lpBaseAddress)
    if region is None or region["base"] != lpBaseAddress:
        guest.last_error = 487
        return 0
    status = _unmap_section_view(guest, lpBaseAddress)
    if status:
        guest.last_error = _SECTION_WIN32_ERRORS[status]
        return 0
    return 1


# ── 真实样本驱动的增补：下面每一项都在 data/history 样本的 api_calls 或未解析导入里实际命中过 ──

def _interlocked_update(guest, address, compute):
    """Interlocked 族有真实的 guest 内存副作用，不能按空结果回退：读旧值、算新值、写回。
    返回 {previous, updated}；地址读不到时返回 None，由各 handler 自己决定报什么。"""
    raw = guest.read_memory(address, 4)
    if raw is None:
        return None
    previous = int.from_bytes(raw, "little", signed=True)
    updated = compute(previous)
    guest.write_memory(address, (updated & 0xFFFFFFFF).to_bytes(4, "little"))
    return {"previous": previous, "updated": updated}


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def InterlockedIncrement(guest, Addend):
    change = _interlocked_update(guest, Addend, lambda previous: previous + 1)
    return 0 if change is None else change["updated"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def InterlockedDecrement(guest, Addend):
    change = _interlocked_update(guest, Addend, lambda previous: previous - 1)
    return 0 if change is None else change["updated"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text)))
def InterlockedExchange(guest, Target, Value):
    change = _interlocked_update(guest, Target, lambda previous: Value)
    return 0 if change is None else change["previous"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text)))
def InterlockedExchangeAdd(guest, Addend, Value):
    change = _interlocked_update(guest, Addend, lambda previous: previous + Value)
    return 0 if change is None else change["previous"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_INT32, hex_text)))
def InterlockedCompareExchange(guest, Destination, Exchange, Comparand):
    change = _interlocked_update(guest, Destination,
                                lambda previous: Exchange if previous == Comparand else previous)
    return 0 if change is None else change["previous"]


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def realloc(guest, block, size):
    if not block:
        return allocate_heap_bytes(guest, size)
    if not size:
        HeapFree(guest, guest.heap_base, 0, block)
        return 0
    return HeapReAlloc(guest, guest.heap_base, 0, block, size)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_UINTPTR, hex_text), (TYPE_UINTPTR, hex_text)))
def calloc(guest, count, size):
    address = allocate_heap_bytes(guest, count * size)
    if address:
        guest.initialize_memory(address, bytes(count * size))
    return address


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def memcmp(guest, left, right, count):
    first = guest.read_memory(left, count)
    second = guest.read_memory(right, count)
    if first is None or second is None:
        return 0
    return 0 if first == second else (1 if first > second else -1)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def _memicmp(guest, buf1, buf2, count):
    """C 区域设置下只折叠 A-Z。"""
    first = guest.read_memory(buf1, count)
    second = guest.read_memory(buf2, count)
    if first is None or second is None:
        return 0
    first, second = first.lower(), second.lower()
    return 0 if first == second else (1 if first > second else -1)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_INT32, hex_text), (TYPE_UINTPTR, hex_text)))
def memchr(guest, block, value, count):
    content = guest.read_memory(block, count)
    if content is None:
        return 0
    found = content.find(bytes([value & 0xFF]))
    return 0 if found < 0 else block + found


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINTPTR, hex_text), (TYPE_POINTER, pointer_target_text)))
def WriteProcessMemory(guest, hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 0x28)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if lpNumberOfBytesWritten and not guest.can_write_memory(lpNumberOfBytesWritten, guest.pointer_size):
        guest.last_error = 998
        return 0
    if nSize > 16 * 1024 * 1024:
        guest.record_coverage_gap("WriteProcessMemory exceeds the 16 MiB bounded copy")
        guest.last_error = 50
        return 0
    content = guest.read_memory(lpBuffer, nSize)
    if content is None or not guest.can_write_memory(lpBaseAddress, nSize):
        guest.last_error = 299
        return 0
    guest.write_memory(lpBaseAddress, content)
    if lpNumberOfBytesWritten:
        guest.write_pointer(lpNumberOfBytesWritten, nSize)
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INTPTR, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text)))
def FlushInstructionCache(guest, hProcess, lpBaseAddress, dwSize):
    resolved = guest.resolve_object_handle(hProcess, HANDLE_KIND_PROCESS, 0x400)
    if resolved["status"]:
        guest.last_error = 5 if resolved["status"] == 0xC0000022 else 6
        return 0
    if not lpBaseAddress:
        guest.uc.ctl_flush_tb()
    elif lpBaseAddress + dwSize > 1 << (8 * guest.pointer_size):
        guest.last_error = 87
        return 0
    elif dwSize:
        end = lpBaseAddress + dwSize
        if end == 1 << (8 * guest.pointer_size):
            guest.uc.ctl_flush_tb()
        else:
            guest.uc.ctl_remove_cache(lpBaseAddress, end)
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINTPTR, ((TYPE_POINTER, hex_text),))
def LocalSize(guest, hMem):
    size = HeapSize(guest, guest.heap_base, 0, hMem)
    if size == (1 << (guest.pointer_size * 8)) - 1:
        guest.last_error = 6
        return 0
    return size


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, hex_text), (TYPE_UINT32, hex_text)))
def LocalReAlloc(guest, hMem, uBytes, uFlags):
    if uFlags & ~0x40:
        guest.last_error = 50
        return 0
    address = HeapReAlloc(guest, guest.heap_base, 8 if uFlags & 0x40 else 0, hMem, uBytes)
    if not address:
        guest.last_error = 8
    return address
