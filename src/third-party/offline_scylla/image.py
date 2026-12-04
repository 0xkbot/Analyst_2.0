"""双视图评分判定布局，并把内存映像确定性还原为磁盘布局 PE。"""

import struct

import pefile

from .imports import (
    IMPORT_STATE_ABSENT,
    IMPORT_STATE_INTACT_NAMED,
    IMPORT_STATE_INVALID,
    IMPORT_STATE_PARTIAL,
    IMPORT_STATE_RESOLVED_IAT,
    append_import_table,
    classify_imports,
)
from .pe import (
    IMAGE_DIRECTORY_ENTRY_BASERELOC,
    IMAGE_DIRECTORY_ENTRY_DEBUG,
    IMAGE_DIRECTORY_ENTRY_EXCEPTION,
    IMAGE_DIRECTORY_ENTRY_EXPORT,
    IMAGE_DIRECTORY_ENTRY_IAT,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
    IMAGE_DIRECTORY_ENTRY_RESOURCE,
    IMAGE_DIRECTORY_ENTRY_SECURITY,
    IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_SCN_MEM_EXECUTE,
    MAX_IMAGE_BYTES,
    ImageView,
    PEHeaders,
    PEStructureError,
    align_up,
    parse_headers,
)

MEMORY_LAYOUT_RAW = "raw"
MEMORY_LAYOUT_VIRTUAL = "virtual"
MEMORY_LAYOUT_AMBIGUOUS = "ambiguous"

_RELOCATION_ABSOLUTE = 0
_RELOCATION_HIGHLOW = 3
_RELOCATION_DIR64 = 10
_MAX_RELOCATION_ENTRIES = 4_000_000
# Windows 以 64KB 分配粒度选择映像基址，候选加载基址只在这些对齐点上。
_ALLOCATION_GRANULARITY = 0x10000

# 只检查能否映射到字节的目录；导出、资源与重定位另按结构判定（_STRUCTURE_CHECKS）。
_SCORED_DIRECTORIES = (
    IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_DIRECTORY_ENTRY_EXCEPTION,
    IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
    IMAGE_DIRECTORY_ENTRY_IAT,
)
_STRUCTURE_SCORE = 3
_MAX_RESOURCE_ROOT_ENTRIES = 4096
_MAX_EXPORT_FUNCTIONS = 65536
_DEBUG_DIRECTORY_ENTRY_SIZE = 28
_IMPORT_STATE_SCORES = {
    IMPORT_STATE_INTACT_NAMED: 10,
    IMPORT_STATE_RESOLVED_IAT: 5,
    IMPORT_STATE_PARTIAL: 1,
    IMPORT_STATE_ABSENT: 0,
    IMPORT_STATE_INVALID: -8,
}
# 两视图评分差小于它就不选边：选错方向的重建会把一份本来可读的 PE 改坏
_LAYOUT_SCORE_MARGIN = 4


def _is_valid_export_directory(view: ImageView) -> bool:
    directory = view.headers.get_directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
    raw = view.read_rva(directory.rva, 40)
    if raw is None:
        return False
    name_rva, _, function_count, name_count, _, names_rva = struct.unpack_from("<IIIIII", raw, 12)
    if view.read_ascii(name_rva, 260) is None or name_count > function_count or function_count > _MAX_EXPORT_FUNCTIONS:
        return False
    if name_count == 0:
        return True
    first_name = view.read_rva(names_rva, 4)
    return first_name is not None and view.read_ascii(struct.unpack("<I", first_name)[0], 512) is not None


def _is_valid_resource_directory(view: ImageView) -> bool:
    directory = view.headers.get_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
    raw = view.read_rva(directory.rva, 16)
    if raw is None:
        return False
    named_count, id_count = struct.unpack_from("<HH", raw, 12)
    if not 0 < named_count + id_count <= _MAX_RESOURCE_ROOT_ENTRIES:
        return False
    entries = view.read_rva(directory.rva + 16, 8 * (named_count + id_count))
    # 根目录的每一项都指向类型子目录：最高位置位，偏移落在资源目录之内。
    return entries is not None and all(
        offset & 0x80000000 and offset & 0x7FFFFFFF < directory.size for _, offset in struct.iter_unpack("<II", entries))


def _is_valid_relocation_directory(view: ImageView) -> bool:
    return bool(_list_relocation_targets(view, view.headers))


# 加载器不改写这三种目录本身，内存映像里它们仍完好；错位的视图读到的是别处字节，结构对不上。
_STRUCTURE_CHECKS = {
    IMAGE_DIRECTORY_ENTRY_EXPORT: _is_valid_export_directory,
    IMAGE_DIRECTORY_ENTRY_RESOURCE: _is_valid_resource_directory,
    IMAGE_DIRECTORY_ENTRY_BASERELOC: _is_valid_relocation_directory,
}


def _score_view(view: ImageView, import_state: str) -> int:
    headers = view.headers
    score = _IMPORT_STATE_SCORES[import_state]
    if headers.entrypoint_rva:
        if view.find_offset(headers.entrypoint_rva, 1) is None:
            score -= 4
        else:
            score += 2
            entry_section = headers.find_section(headers.entrypoint_rva)
            if entry_section is not None and entry_section.characteristics & IMAGE_SCN_MEM_EXECUTE:
                score += 1
    for index in _SCORED_DIRECTORIES:
        directory = headers.get_directory(index)
        if directory.rva == 0 or directory.size == 0:
            continue
        score += 1 if view.find_offset(directory.rva, 1) is not None else -2
    for index, is_valid in _STRUCTURE_CHECKS.items():
        directory = headers.get_directory(index)
        if directory.rva == 0 or directory.size == 0:
            continue
        score += _STRUCTURE_SCORE if is_valid(view) else -_STRUCTURE_SCORE
    if view.mapped:
        if len(view.data) == headers.size_of_image:
            score += 4
        elif headers.size_of_image <= len(view.data) <= headers.size_of_image + 0x1000:
            score += 2
    else:
        raw_end = max(
            (section.raw_offset + section.raw_size for section in headers.sections if section.raw_size),
            default=headers.size_of_headers,
        )
        score += 2 if raw_end <= len(view.data) else -5
        if len(view.data) < headers.size_of_image:
            score += 2
    return score


def inspect_image(data: bytes) -> dict:  # Inspection
    try:
        headers = parse_headers(data)
    except PEStructureError as error:
        return {"status": False, "detail": str(error)}
    # 每节都有磁盘数据且 PointerToRawData == VirtualAddress 时两种视图读到同一份字节，它本身就是可用的磁盘布局。
    # 磁盘区为空的节（如 UPX0）不算重合：内存里展开在那里的内容要靠还原取得。
    if all(section.raw_size and section.raw_offset == section.virtual_address for section in headers.sections):
        return {"status": True, "layout": MEMORY_LAYOUT_RAW}
    raw_view = ImageView(data=data, headers=headers, mapped=False)
    virtual_view = ImageView(data=data, headers=headers, mapped=True)
    raw_state = classify_imports(raw_view)
    virtual_state = classify_imports(virtual_view)
    if raw_state == IMPORT_STATE_INTACT_NAMED and virtual_state != IMPORT_STATE_INTACT_NAMED:
        return {"status": True, "layout": MEMORY_LAYOUT_RAW}
    if virtual_state == IMPORT_STATE_INTACT_NAMED and raw_state != IMPORT_STATE_INTACT_NAMED:
        return {"status": True, "layout": MEMORY_LAYOUT_VIRTUAL}
    delta = _score_view(virtual_view, virtual_state) - _score_view(raw_view, raw_state)
    if delta >= _LAYOUT_SCORE_MARGIN:
        return {"status": True, "layout": MEMORY_LAYOUT_VIRTUAL}
    if delta <= -_LAYOUT_SCORE_MARGIN:
        return {"status": True, "layout": MEMORY_LAYOUT_RAW}
    return {"status": True, "layout": MEMORY_LAYOUT_AMBIGUOUS}


def _plan_disk_layout(data: bytes, headers: PEHeaders) -> dict:  # Result：placements | detail
    """每节的磁盘区覆盖它在内存里的实际范围 max(SizeOfRawData, VirtualSize)：壳把代码解压进磁盘上很小或为空的节，
    只取原 SizeOfRawData 会丢掉解出来的字节。磁盘区按 FileAlignment 紧凑排列，输出上限独立于 SizeOfImage。"""
    alignment = headers.file_alignment
    if alignment == 0 or alignment & (alignment - 1):
        return {"status": False, "detail": f"FileAlignment 0x{alignment:x} 不是 2 的幂"}
    placements = []
    cursor = align_up(headers.size_of_headers, alignment)
    for section in sorted(headers.sections, key=lambda item: item.virtual_address):
        span = max(section.raw_size, section.virtual_size)
        if span == 0:
            continue
        if section.virtual_address + span > min(len(data), headers.size_of_image):
            return {"status": False, "detail": f"节 {section.name!r} 的 VirtualAddress 0x{section.virtual_address:x} 超出映像"}
        raw_offset = cursor
        raw_size = align_up(span, alignment)
        placements.append({"section": section, "raw_offset": raw_offset, "raw_size": raw_size})
        cursor = raw_offset + raw_size
    if cursor > MAX_IMAGE_BYTES:
        return {"status": False, "detail": f"还原后的磁盘布局 0x{cursor:x} 字节超过输出上限"}
    return {"status": True, "placements": placements}


def _list_relocation_targets(view: ImageView, headers: PEHeaders) -> list[tuple[int, int]]:
    """重定位目录里每个 HIGHLOW / DIR64 目标的 (映像内偏移, 宽度)；目录不成形时视为没有可用重定位。"""
    directory = headers.get_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC)
    if directory.rva == 0 or directory.size < 8:
        return []
    targets = []
    seen_offsets = set()
    cursor = 0
    while cursor + 8 <= directory.size:
        raw_header = view.read_rva(directory.rva + cursor, 8)
        if raw_header is None:
            return []
        page_rva, block_size = struct.unpack("<II", raw_header)
        if page_rva == 0 and block_size == 0:
            break
        if block_size < 8 or block_size % 2 or cursor + block_size > directory.size:
            return []
        entry_count = (block_size - 8) // 2
        if len(targets) + entry_count > _MAX_RELOCATION_ENTRIES:
            return []
        raw_entries = view.read_rva(directory.rva + cursor + 8, entry_count * 2)
        if raw_entries is None:
            return []
        for (entry,) in struct.iter_unpack("<H", raw_entries):
            relocation_type = entry >> 12
            if relocation_type == _RELOCATION_ABSOLUTE:
                continue
            if relocation_type not in (_RELOCATION_HIGHLOW, _RELOCATION_DIR64):
                return []
            width = 4 if relocation_type == _RELOCATION_HIGHLOW else 8
            target_rva = page_rva + (entry & 0x0FFF)
            target_offset = view.find_offset(target_rva, width)
            if target_offset is None or target_offset in seen_offsets:
                return []
            seen_offsets.add(target_offset)
            targets.append((target_offset, width))
        cursor += block_size
    return targets


def _reverse_relocations(data: bytes, headers: PEHeaders, targets: list[tuple[int, int]]) -> bytes:
    """按重定位目标推断实际加载基址并把指针还原到首选 ImageBase。

    加载器加过同一个 delta 的指针都仍指向映像内部，因此实际基址只能落在
    (max(指针) - SizeOfImage, min(指针)] 之间的 64KB 对齐点上；ImageBase 本身满足时映像没有被重定位。
    指针只覆盖映像一部分时候选不止一个，没有更多确定性约束可选，指针按原样保留。
    """
    if not targets:
        return data
    values = [int.from_bytes(data[offset:offset + width], "little") for offset, width in targets]
    lowest = min(values)
    highest = max(values)
    if headers.image_base <= lowest and highest < headers.image_base + headers.size_of_image:
        return data
    first = (highest - headers.size_of_image) // _ALLOCATION_GRANULARITY * _ALLOCATION_GRANULARITY + _ALLOCATION_GRANULARITY
    candidates = [base for base in range(first, lowest + 1, _ALLOCATION_GRANULARITY) if base + headers.size_of_image > highest]
    if len(candidates) != 1:
        return data
    delta = candidates[0] - headers.image_base
    output = bytearray(data)
    for (offset, width), value in zip(targets, values, strict=True):
        output[offset:offset + width] = ((value - delta) & ((1 << (width * 8)) - 1)).to_bytes(width, "little")
    return bytes(output)


def _unmap_virtual_image(data: bytes, headers: PEHeaders, placements: list[dict]) -> bytes:
    output = bytearray(max([headers.size_of_headers] + [item["raw_offset"] + item["raw_size"] for item in placements]))
    header_size = min(headers.size_of_headers, len(data))
    output[:header_size] = data[:header_size]
    for item in placements:
        section = item["section"]
        # 只搬该节自己的内存范围；FileAlignment 补出的尾部留零，不取紧随其后的下一节字节。
        copied = data[section.virtual_address : section.virtual_address + max(section.raw_size, section.virtual_size)]
        output[item["raw_offset"] : item["raw_offset"] + len(copied)] = copied
        struct.pack_into("<II", output, section.header_offset + 16, item["raw_size"], item["raw_offset"])

    def find_output_offset(rva: int) -> int | None:
        if rva < headers.size_of_headers:
            return rva
        for item in placements:
            delta = rva - item["section"].virtual_address
            if 0 <= delta < item["raw_size"]:
                return item["raw_offset"] + delta
        return None

    # 节已搬家，原校验和与 Authenticode 签名都不再成立；清零以免下游把失效签名当成可校验
    if headers.checksum_offset + 4 <= len(output):
        struct.pack_into("<I", output, headers.checksum_offset, 0)
    security = headers.get_directory(IMAGE_DIRECTORY_ENTRY_SECURITY)
    if security.field_offset and security.field_offset + 8 <= len(output):
        struct.pack_into("<II", output, security.field_offset, 0, 0)
    # COFF 符号表不映射进内存，内存映像里已经没有它；留着旧文件偏移，PE 解析会把节字节当符号读。
    struct.pack_into("<II", output, headers.symbol_table_offset, 0, 0)
    # 调试目录项的 PointerToRawData 是文件偏移：按 AddressOfRawData 换到新位置，数据没有映射进内存的项置零。
    debug = headers.get_directory(IMAGE_DIRECTORY_ENTRY_DEBUG)
    debug_offset = find_output_offset(debug.rva) if debug.rva else None
    if debug_offset is not None:
        for entry_offset in range(debug_offset, min(debug_offset + debug.size, len(output)) - _DEBUG_DIRECTORY_ENTRY_SIZE + 1,
                                  _DEBUG_DIRECTORY_ENTRY_SIZE):
            (data_rva,) = struct.unpack_from("<I", output, entry_offset + 20)
            data_offset = find_output_offset(data_rva) if data_rva else None
            struct.pack_into("<I", output, entry_offset + 24, 0 if data_offset is None else data_offset)
    return bytes(output)


def rebuild_image(data: bytes, api_pointers: list[dict]) -> dict:  # Rebuild
    """把调用方已用 inspect_image 判为 virtual 的内存映像还原为磁盘布局 PE；本函数不再判定布局。"""
    try:
        headers = parse_headers(data)
        disk_layout = _plan_disk_layout(data, headers)
        if not disk_layout["status"]:
            return disk_layout
        virtual_view = ImageView(data=data, headers=headers, mapped=True)
        source_state = classify_imports(virtual_view)
        targets = _list_relocation_targets(virtual_view, headers)
        rebuilt = _unmap_virtual_image(_reverse_relocations(data, headers, targets), headers, disk_layout["placements"])
        output_state = classify_imports(ImageView(data=rebuilt, headers=parse_headers(rebuilt), mapped=False))
        if source_state == IMPORT_STATE_INTACT_NAMED and output_state != IMPORT_STATE_INTACT_NAMED:
            return {"status": False, "detail": f"还原使完整导入表退化为 {output_state}"}
    except PEStructureError as error:
        return {"status": False, "detail": str(error)}
    result = {"status": True}
    # 导入名只来自调用方的观测；原表仍完整时不替换。
    if api_pointers and source_state != IMPORT_STATE_INTACT_NAMED:
        try:
            imports = append_import_table(rebuilt, api_pointers)
        except Exception as error:
            imports = {"status": False, "detail": f"导入表写入失败：{type(error).__name__}: {error}"}
        if imports["status"]:
            rebuilt = imports["data"]
            result["import_slot_count"] = imports["import_slot_count"]
        else:
            result["import_detail"] = imports["detail"]
    try:
        pefile.PE(data=rebuilt).close()
    except Exception as error:
        return {"status": False, "detail": f"还原结果无法被 pefile 解析：{type(error).__name__}: {error}"}
    return {**result, "data": rebuilt}
