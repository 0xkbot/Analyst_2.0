"""在给定视图下判定导入表状态，并按观测到的 API 指针槽给磁盘布局 PE 建导入表。"""

import string
import struct

import pefile

from .pe import (
    IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT,
    IMAGE_DIRECTORY_ENTRY_IAT,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_SCN_MEM_READ,
    MAX_IMAGE_BYTES,
    ImageView,
    align_up,
)

IMPORT_STATE_INTACT_NAMED = "intact_named"
IMPORT_STATE_RESOLVED_IAT = "resolved_iat"
IMPORT_STATE_PARTIAL = "partial"
IMPORT_STATE_ABSENT = "absent"
IMPORT_STATE_INVALID = "invalid"

_MAX_IMPORT_DESCRIPTORS = 512
_MAX_IMPORTS = 4096
_MODULE_CHARACTERS = frozenset(string.ascii_letters + string.digits + "._-@")
_MODULE_SUFFIXES = (".dll", ".exe", ".ocx", ".sys", ".drv")


def _is_plausible_module_name(value: str) -> bool:
    return value.lower().endswith(_MODULE_SUFFIXES) and all(character in _MODULE_CHARACTERS for character in value)


def classify_imports(view: ImageView) -> str:  # IMPORT_STATE_* 之一
    headers = view.headers
    directory = headers.get_directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
    if directory.rva == 0 or directory.size == 0:
        return IMPORT_STATE_ABSENT

    # 越界、未终止、名字不可读或超出上限都让结构不完整：不再算 intact_named / resolved_iat，只按是否读到 DLL 名区分 partial / invalid
    structurally_valid = True
    descriptor_terminated = False
    dll_count = 0
    function_count = 0
    symbol_count = 0
    resolved_pointer_count = 0
    pointer_size = headers.pointer_size
    pointer_layout = "<Q" if pointer_size == 8 else "<I"
    ordinal_mask = 1 << (pointer_size * 8 - 1)
    ordinal_reserved_mask = (ordinal_mask - 1) & ~0xFFFF

    for descriptor_index in range(min(_MAX_IMPORT_DESCRIPTORS, max(1, directory.size // 20))):
        raw_descriptor = view.read_rva(directory.rva + descriptor_index * 20, 20)
        if raw_descriptor is None:
            structurally_valid = False
            break
        original_first_thunk, timestamp, forwarder_chain, name_rva, first_thunk = struct.unpack("<IIIII", raw_descriptor)
        if not any((original_first_thunk, timestamp, forwarder_chain, name_rva, first_thunk)):
            descriptor_terminated = True
            break
        dll_name = view.read_ascii(name_rva, 260)
        if dll_name is None or not _is_plausible_module_name(dll_name):
            structurally_valid = False
            continue
        dll_count += 1
        thunk_rva = original_first_thunk or first_thunk
        if thunk_rva == 0:
            structurally_valid = False
            continue
        thunk_terminated = False
        for thunk_index in range(_MAX_IMPORTS - function_count):
            raw_thunk = view.read_rva(thunk_rva + thunk_index * pointer_size, pointer_size)
            if raw_thunk is None:
                break
            (value,) = struct.unpack(pointer_layout, raw_thunk)
            if value == 0:
                thunk_terminated = True
                break
            function_count += 1
            if value & ordinal_mask and value & ordinal_reserved_mask == 0:
                symbol_count += 1
            elif value < headers.size_of_image:
                if view.read_rva(value, 3) is not None and view.read_ascii(value + 2, 512) is not None:
                    symbol_count += 1
                else:
                    structurally_valid = False
            else:
                resolved_pointer_count += 1
        if not thunk_terminated:
            structurally_valid = False
        if function_count >= _MAX_IMPORTS:
            structurally_valid = False
            break

    structurally_valid = structurally_valid and descriptor_terminated
    if structurally_valid and dll_count and function_count and symbol_count == function_count:
        return IMPORT_STATE_INTACT_NAMED
    if structurally_valid and dll_count and resolved_pointer_count and symbol_count == 0:
        return IMPORT_STATE_RESOLVED_IAT
    if dll_count:
        return IMPORT_STATE_PARTIAL
    return IMPORT_STATE_INVALID


def append_import_table(rebuilt: bytes, api_pointers: list[dict]) -> dict:  # Result：data / import_slot_count | detail
    """按调用方观测到的 API 指针槽给磁盘布局 PE 建导入表：同模块相邻槽位成一个 descriptor，FirstThunk 指回原槽位，
    样本里的 call [slot] 不用改写；ILT、名字与 descriptor 追加在同时位于映像末尾与文件末尾的那一节之后。"""
    image = pefile.PE(data=rebuilt, fast_load=True)
    pointer_size = 8 if image.OPTIONAL_HEADER.Magic == 0x20B else 4
    if len(image.OPTIONAL_HEADER.DATA_DIRECTORY) <= IMAGE_DIRECTORY_ENTRY_IAT:
        return {"status": False, "detail": "数据目录少于 13 项，无处登记导入表"}
    last = max(image.sections, key=lambda section: section.VirtualAddress)
    if last.PointerToRawData + last.SizeOfRawData != len(rebuilt):
        return {"status": False, "detail": f"映像末节 {last.Name.rstrip(b'\0').decode('latin1')!r} 不在文件末尾，无处追加导入表"}
    groups = []
    for pointer in sorted(api_pointers, key=lambda item: item["rva"]):
        module_file = pointer["module_file"].lower()
        if groups and groups[-1]["module_file"] == module_file and pointer["rva"] == groups[-1]["last_rva"] + pointer_size:
            groups[-1]["exports"].append(pointer["export"])
            groups[-1]["last_rva"] = pointer["rva"]
        else:
            groups.append({"module_file": module_file, "first_rva": pointer["rva"], "last_rva": pointer["rva"],
                           "exports": [pointer["export"]]})

    table_rva = align_up(last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData), 16)
    descriptors_size = 20 * (len(groups) + 1)
    blob = bytearray(descriptors_size)
    descriptors = []
    thunk_values = []
    ordinal_flag = 1 << (pointer_size * 8 - 1)
    for group in groups:
        module_name_rva = table_rva + len(blob)
        blob += group["module_file"].encode("latin1") + b"\0"
        entries = []
        for export in group["exports"]:
            if export.startswith("#"):
                entries.append(ordinal_flag | int(export[1:]))
                continue
            blob += b"\0" * (len(blob) % 2)
            entries.append(table_rva + len(blob))
            blob += b"\0\0" + export.encode("latin1") + b"\0"
        blob += b"\0" * (-len(blob) % pointer_size)
        lookup_rva = table_rva + len(blob)
        blob += b"".join(entry.to_bytes(pointer_size, "little") for entry in entries) + bytes(pointer_size)
        descriptors.append(struct.pack("<IIIII", lookup_rva, 0, 0, module_name_rva, group["first_rva"]))
        thunk_values.append({"rva": group["first_rva"], "entries": entries})
    blob[:descriptors_size] = b"".join(descriptors) + bytes(20)

    virtual_size = table_rva - last.VirtualAddress + len(blob)
    raw_size = align_up(virtual_size, image.OPTIONAL_HEADER.FileAlignment)
    if last.PointerToRawData + raw_size > MAX_IMAGE_BYTES \
            or align_up(last.VirtualAddress + virtual_size, image.OPTIONAL_HEADER.SectionAlignment) > MAX_IMAGE_BYTES:
        return {"status": False, "detail": "重建导入表后的文件或映像超过输出上限"}
    output = bytearray(rebuilt[:last.PointerToRawData + raw_size].ljust(last.PointerToRawData + raw_size, b"\0"))
    table_offset = last.PointerToRawData + table_rva - last.VirtualAddress
    output[table_offset:table_offset + len(blob)] = blob
    image = pefile.PE(data=bytes(output), fast_load=True)
    # 槽位改回磁盘上的名字 / 序号 thunk，加载器与 IDA 都按 ILT 重新解析。
    for thunk in thunk_values:
        image.set_bytes_at_rva(thunk["rva"], b"".join(entry.to_bytes(pointer_size, "little") for entry in thunk["entries"]))
    last = max(image.sections, key=lambda section: section.VirtualAddress)
    last.Misc_VirtualSize = virtual_size
    last.SizeOfRawData = raw_size
    last.Characteristics |= IMAGE_SCN_MEM_READ
    image.OPTIONAL_HEADER.SizeOfImage = align_up(last.VirtualAddress + virtual_size, image.OPTIONAL_HEADER.SectionAlignment)
    directories = image.OPTIONAL_HEADER.DATA_DIRECTORY
    directories[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = table_rva
    directories[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = descriptors_size
    # 旧的 IAT 与绑定导入描述的是加载器写过的那张表，留着会和新表互相矛盾。
    for index in (IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT, IMAGE_DIRECTORY_ENTRY_IAT):
        directories[index].VirtualAddress = 0
        directories[index].Size = 0
    return {"status": True, "data": image.write(), "import_slot_count": len(api_pointers)}
