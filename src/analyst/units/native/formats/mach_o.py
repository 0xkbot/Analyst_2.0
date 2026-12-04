# 函数 worker 入口：Mach-O 基础解析（mach_o.md「MachOInfos」）与原生字符串采集。
import struct
from pathlib import Path

from analyst.core.classify.contract import MACH_O_FAT_LAYOUTS, MACH_O_THIN_LAYOUTS
from analyst.units.native.formats.language.collect import UNIX_LANGUAGES, collect_languages, subtract_ranges
from analyst.units.native.formats.language.symbols import FILE_SYMBOL_KIND_FUNCTION, ImageView
from analyst.units.native.formats.raw_strings import collect_strings
from analyst.units.native.formats.result import build_parse_result, measure_entropy

MACH_O_ENTRY_POINT_SOURCE_MAIN = "LC_MAIN"
MACH_O_ENTRY_POINT_SOURCE_THREAD = "LC_UNIXTHREAD"
MACH_O_ENTRY_POINT_SOURCE_INITIALIZER = "initializer"
_MACH_O_IMPORT_SOURCE_SYMBOL_TABLE = "symbol_table"
_MACH_O_IMPORT_SOURCE_BINDING = "binding"
_MACH_O_EXPORT_SOURCE_SYMBOL_TABLE = "symbol_table"
_MACH_O_EXPORT_SOURCE_EXPORT_TRIE = "export_trie"
MACH_O_EXPORT_KIND_LOCAL = "local"
MACH_O_EXPORT_KIND_REEXPORT = "reexport"

_MAXIMUM_FAT_ARCHES = 64
_LIBRARY_COMMANDS = frozenset({0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023})
_ZEROFILL_TYPES = frozenset({0x1, 0xC, 0x12})
_INSTRUCTION_ATTRIBUTES = 0x80000000 | 0x400
_VM_PROT_EXECUTE = 0x4
# (cputype, flavor) → (寄存器宽度, PC 在线程状态中的寄存器序号)
_THREAD_PC = {(0x01000007, 4): (8, 16), (7, 1): (4, 10), (0x0100000C, 6): (8, 32), (12, 1): (4, 15)}
_MAXIMUM_TRIE_DEPTH = 128


def parse_mach_o_infos(content_path: str) -> dict[str, object]:
    """MachOInfos，不扫描字符串：加壳对象使用。"""
    return _parse_mach_o(content_path, False)


def parse_mach_o_infos_with_strings(content_path: str) -> dict[str, object]:
    """MachOInfos 与原生字符串：普通 Mach-O 使用。"""
    return _parse_mach_o(content_path, True)


def _parse_mach_o(content_path: str, collect_text: bool) -> dict[str, object]:
    data = Path(content_path).read_bytes()
    details: list[str] = []
    if data[:4] in MACH_O_THIN_LAYOUTS:
        slice_ranges, tail_start = [(0, len(data))], len(data)
    elif len(data) < 8 or data[:4] not in MACH_O_FAT_LAYOUTS:
        slice_ranges, tail_start = [], len(data)
    else:
        layout = MACH_O_FAT_LAYOUTS[data[:4]]
        arch_count = struct.unpack_from(layout["byte_order"] + "I", data, 4)[0]
        arch_entry_size = layout["arch_entry_size"]
        range_format = layout["byte_order"] + ("QQ" if layout["offset_size"] == 8 else "II")
        slice_ranges = []
        if arch_count > _MAXIMUM_FAT_ARCHES or 8 + arch_count * arch_entry_size > len(data):
            details.append(f"fat 目录声明 {arch_count} 个架构，超出可信上限或文件范围")
        else:
            for arch_index in range(arch_count):
                arch_position = 8 + arch_index * arch_entry_size
                arch_offset, arch_size = struct.unpack_from(range_format, data, arch_position + 8)
                if arch_offset + arch_size > len(data) or arch_size == 0:
                    details.append(f"fat 目录第 {arch_index} 项范围 [{arch_offset}, {arch_offset + arch_size}) 不在文件内，未交付")
                    continue
                slice_ranges.append((arch_offset, arch_size))
        tail_start = max((offset + size for offset, size in slice_ranges), default=len(data))
    slices = []
    # 各切片按自己的字节序扫描；切片互不重叠，尾部不属于任何切片、没有字节序。
    string_scans: list[dict] = []
    for index, (file_offset, size) in enumerate(slice_ranges):
        parsed_slice = _parse_slice(data, file_offset, size, f"第 {index} 个 slice")
        details.extend(parsed_slice["details"])
        slices.append(parsed_slice["slice"])
        string_scans.append({"ranges": parsed_slice["string_ranges"], "wide_encodings": parsed_slice["wide_encodings"]})
    if not slices:
        return build_parse_result({}, None, details or ["输入不是可识别的 Mach-O thin 或 fat 结构"])
    if tail_start < len(data):
        string_scans.append({"ranges": [(tail_start, len(data))], "wide_encodings": ()})
    strings = (sorted((candidate for scan in string_scans
                       for candidate in collect_strings(data, scan["ranges"], True, scan["wide_encodings"])),
                      key=lambda item: item["coordinate"])
               if collect_text else None)
    return build_parse_result({"slices": slices}, strings, details)


def _read_c_string(data: bytes, position: int, end: int) -> str | None:
    terminator = data.find(b"\x00", position, end)
    return None if position >= end or terminator < 0 else data[position:terminator].decode("latin-1")


def _read_leb(data: bytes, position: int, end: int, signed: bool) -> dict:
    """bool Result：True → {value, position: 编码之后的位置}；编码在 end 前未结束为 False。"""
    value = shift = 0
    while position < end and shift < 70:
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if signed and byte & 0x40:
                value -= 1 << shift
            return {"status": True, "value": value, "position": position}
    return {"status": False}


def _parse_slice(data: bytes, slice_offset: int, slice_size: int,
                 label: str) -> dict:
    """{slice: MachOSlice, string_ranges: 本切片的字符串扫描范围, wide_encodings, details}"""
    details: list[str] = []
    record = {"file_offset": slice_offset, "size": slice_size}
    slice_end = slice_offset + slice_size
    layout = MACH_O_THIN_LAYOUTS.get(data[slice_offset:slice_offset + 4]) if slice_size >= 4 else None
    if layout is None or slice_size < (32 if layout["pointer_size"] == 8 else 28):
        details.append(f"{label}的 Mach-O 头未取得")
        return {"slice": record, "string_ranges": [], "wide_encodings": (), "details": details}
    order, pointer_size = layout["byte_order"], layout["pointer_size"]
    header_size = 32 if pointer_size == 8 else 28
    cpu_type, cpu_subtype, file_type, command_count, commands_size, flags = struct.unpack_from(
        order + "iiIIII", data, slice_offset + 4)
    record.update({"cpu_type": cpu_type, "cpu_subtype": cpu_subtype, "file_type": file_type})
    commands = []
    position = slice_offset + header_size
    commands_end = min(position + commands_size, slice_end)
    for _ in range(command_count):
        if position + 8 > commands_end:
            details.append(f"{label}的装载命令表在第 {len(commands)} 条处截断")
            break
        command, command_size = struct.unpack_from(order + "II", data, position)
        if command_size < 8 or position + command_size > commands_end:
            details.append(f"{label}的第 {len(commands)} 条装载命令长度 {command_size} 越界，其后命令未读取")
            break
        commands.append({"kind": command & 0xFFFFFFFF, "position": position, "size": command_size})
        position += command_size
    segments, sections, section_states, segment_states = [], [], [], []
    for command in commands:
        if command["kind"] not in (0x1, 0x19):
            continue
        position, command_size = command["position"], command["size"]
        is_64 = command["kind"] == 0x19
        layout, section_layout, section_size = ((order + "16sQQQQiiII", order + "16s16sQQIIIIIIII", 80) if is_64
                                                else (order + "16sIIIIiiII", order + "16s16sIIIIIIIII", 68))
        if command_size < struct.calcsize(layout) + 8:
            details.append(f"{label}的段命令长度不足，未交付该段")
            continue
        name, address, memory_size, file_offset, file_size, _, protection, section_count, _ = struct.unpack_from(
            layout, data, position + 8)
        segment = {"name": name.rstrip(b"\x00").decode("latin-1"), "virtual_address": address,
                   "memory_size": memory_size, "file_offset": slice_offset + file_offset, "file_size": file_size,
                   "initial_protection": protection}
        if file_offset + file_size <= slice_size:
            segment["entropy"] = measure_entropy(data, slice_offset + file_offset, file_size)
        else:
            details.append(f"{label}的段 {segment['name']} 文件范围超出 slice，未计算熵")
        segment_index = len(segments)
        segments.append(segment)
        segment_states.append({"executable": bool(protection & _VM_PROT_EXECUTE), "file_offset": file_offset})
        section_start = position + 8 + struct.calcsize(layout)
        if section_start + section_count * section_size > position + command_size:
            details.append(f"{label}的段 {segment['name']} 节表越出命令范围，未交付其节")
            continue
        for index in range(section_count):
            fields = struct.unpack_from(section_layout, data, section_start + index * section_size)
            section_name, segment_name, section_address, size, offset, flags_value = (
                fields[0], fields[1], fields[2], fields[3], fields[4], fields[8])
            section = {"name": section_name.rstrip(b"\x00").decode("latin-1"),
                       "segment_name": segment_name.rstrip(b"\x00").decode("latin-1"),
                       "virtual_address": section_address, "size": size, "flags": flags_value}
            has_bytes = flags_value & 0xFF not in _ZEROFILL_TYPES
            if has_bytes:
                section["file_offset"] = slice_offset + offset
            sections.append(section)
            section_states.append({"has_bytes": has_bytes, "offset": offset, "segment_index": segment_index,
                                   "executable": bool(flags_value & _INSTRUCTION_ATTRIBUTES)})
    record["segments"] = segments
    record["sections"] = sections
    text_segment = next((segment for segment in segments if segment["name"] == "__TEXT"), None)
    commands_by_kind = {command["kind"]: command for command in commands}
    entry_points, entry_addresses = [], []
    for command in commands:
        position, command_size = command["position"], command["size"]
        if command["kind"] == 0x80000028 and command_size >= 24:
            entry_offset = struct.unpack_from(order + "Q", data, position + 8)[0]
            entry_points.append({"source": MACH_O_ENTRY_POINT_SOURCE_MAIN, "file_offset": slice_offset + entry_offset})
            if text_segment is not None:
                entry_addresses.append(text_segment["virtual_address"] + entry_offset
                                       - (text_segment["file_offset"] - slice_offset))
        elif command["kind"] == 0x5:
            cursor, thread_end, thread_pc_found = position + 8, position + command_size, False
            while cursor + 8 <= thread_end and not thread_pc_found:
                flavor, state_count = struct.unpack_from(order + "II", data, cursor)
                register = _THREAD_PC.get((cpu_type, flavor))
                if register is not None and (register[1] + 1) * register[0] <= state_count * 4 <= thread_end - cursor - 8:
                    pc = int.from_bytes(data[cursor + 8 + register[1] * register[0]:
                                             cursor + 8 + (register[1] + 1) * register[0]],
                                        "little" if order == "<" else "big")
                    entry_points.append({"source": MACH_O_ENTRY_POINT_SOURCE_THREAD, "virtual_address": pc})
                    entry_addresses.append(pc)
                    thread_pc_found = True
                cursor += 8 + state_count * 4
            if not thread_pc_found:
                details.append(f"{label}的 LC_UNIXTHREAD 线程状态不是已支持的架构布局，未交付该入口")
    for section, state in zip(sections, section_states, strict=False):
        section_type = section["flags"] & 0xFF
        if section_type not in (0x9, 0x16) or not state["has_bytes"]:
            continue
        if state["offset"] + section["size"] > slice_size:
            details.append(f"{label}的初始化器节 {section['name']} 超出 slice，未交付其入口")
            continue
        start = section["file_offset"]
        if section_type == 0x16:
            if text_segment is None:
                details.append(f"{label}缺少 __TEXT 段，初始化器偏移节 {section['name']} 无法换算地址")
                continue
            addresses = [text_segment["virtual_address"] + value for (value,) in
                         struct.iter_unpack(order + "I", data[start:start + section["size"] // 4 * 4])]
        else:
            addresses = _decode_initializer_pointers(data, order, pointer_size, slice_offset, slice_size, text_segment,
                                                     commands_by_kind, section, state["segment_index"])
            if addresses is None:
                details.append(f"{label}的初始化器节 {section['name']} 使用未支持的链式修复指针格式，未交付其入口")
                continue
        entry_points.extend({"source": MACH_O_ENTRY_POINT_SOURCE_INITIALIZER, "virtual_address": address,
                             "segment_name": section["segment_name"], "section_name": section["name"]}
                            for address in addresses if address)
    record["entry_points"] = entry_points
    libraries = []
    library_ordinal = 0
    for command in commands:
        if command["kind"] not in _LIBRARY_COMMANDS:
            continue
        position, command_size = command["position"], command["size"]
        library_ordinal += 1
        name_offset = struct.unpack_from(order + "I", data, position + 8)[0] if command_size >= 12 else 0
        library_name = _read_c_string(data, position + name_offset, position + command_size) if name_offset >= 12 else None
        if library_name is None:
            details.append(f"{label}的第 {library_ordinal} 个依赖库名称未完整取得，未交付")
            continue
        libraries.append({"ordinal": library_ordinal, "name": library_name, "command": command["kind"],
                          "command_file_offset": position, "name_file_offset": position + name_offset})
    record["libraries"] = libraries
    imports, exports, symbols = [], [], []
    # 任一来源未读完时，一条都没取得不能说明没有导入或导出，键缺席；已取得的部分保留。
    imports_incomplete = exports_incomplete = False
    if 0x2 in commands_by_kind:
        symtab_position, symtab_command_size = commands_by_kind[0x2]["position"], commands_by_kind[0x2]["size"]
        if symtab_command_size < 24:
            details.append(f"{label}的 LC_SYMTAB 命令长度不足，符号表未读取")
            imports_incomplete = exports_incomplete = True
        else:
            symbol_offset, symbol_count, string_offset, string_size = struct.unpack_from(
                order + "IIII", data, symtab_position + 8)
            entry_size = 16 if pointer_size == 8 else 12
            table_start, strings_start = slice_offset + symbol_offset, slice_offset + string_offset
            if symbol_offset + symbol_count * entry_size > slice_size or string_offset + string_size > slice_size:
                details.append(f"{label}的符号表或字符串表越出 slice，符号表未读取")
                imports_incomplete = exports_incomplete = True
            else:
                symbol_layout = order + ("IBBHQ" if entry_size == 16 else "IBBHI")
                missing_names = 0
                for symbol_index in range(symbol_count):
                    entry_position = table_start + symbol_index * entry_size
                    string_index, symbol_type, section_number, description, value = struct.unpack_from(
                        symbol_layout, data, entry_position)
                    if symbol_type & 0xE0 or string_index == 0:
                        continue
                    symbol_name = _read_c_string(data, strings_start + string_index, strings_start + string_size)
                    if symbol_name is None or symbol_name == "":
                        missing_names += symbol_name is None
                        continue
                    symbol_kind = symbol_type & 0x0E
                    if symbol_kind == 0 and symbol_type & 0x01 and value == 0:
                        item = {"name": symbol_name, "source": _MACH_O_IMPORT_SOURCE_SYMBOL_TABLE,
                                "symbol_index": symbol_index, "table_file_offset": table_start}
                        if flags & 0x80:
                            # nlist 的 0xFE / 0xFF 是 DYNAMIC_LOOKUP / EXECUTABLE，换成与绑定和 chained fixups 相同的有符号特殊值。
                            ordinal = description >> 8 & 0xFF
                            item["library_ordinal"] = ordinal - 0x100 if ordinal >= 0xFE else ordinal
                        imports.append(item)
                    if symbol_kind != 0x0E:
                        continue
                    if symbol_type & 0x01 and not symbol_type & 0x10:
                        export = {"kind": MACH_O_EXPORT_KIND_LOCAL, "name": symbol_name,
                                  "source": _MACH_O_EXPORT_SOURCE_SYMBOL_TABLE,
                                  "declaration_file_offset": entry_position, "value": value}
                        if file_type != 1:
                            export["virtual_address"] = value
                        exports.append(export)
                    if not 1 <= section_number <= len(sections):
                        continue
                    section, state = sections[section_number - 1], section_states[section_number - 1]
                    if state["has_bytes"] and section["virtual_address"] <= value < section["virtual_address"] + section["size"]:
                        symbol = {"name": symbol_name, "file_offset": section["file_offset"] + value - section["virtual_address"],
                                  "declaration_file_offset": entry_position}
                        if section["flags"] & _INSTRUCTION_ATTRIBUTES:
                            symbol["kind"] = FILE_SYMBOL_KIND_FUNCTION
                        symbols.append(symbol)
                if missing_names:
                    details.append(f"{label}有 {missing_names} 个符号名称越出字符串表或缺少终止符，未交付")
                    imports_incomplete = exports_incomplete = True
    bindings: dict[tuple, dict] = {}
    info_command = commands_by_kind.get(0x22) or commands_by_kind.get(0x80000022)
    if info_command is not None and info_command["size"] >= 48:
        fields = struct.unpack_from(order + "10I", data, info_command["position"] + 8)
        for stream_index, (stream_offset, stream_size) in enumerate(((fields[2], fields[3]), (fields[4], fields[5]),
                                                                     (fields[6], fields[7]))):
            if stream_offset + stream_size > slice_size:
                details.append(f"{label}的绑定操作码流越出 slice，未读取")
                imports_incomplete = True
                continue
            stream_scan = _read_bind_stream(
                data, slice_offset + stream_offset, slice_offset + stream_offset + stream_size, stream_index)
            for item in stream_scan["bindings"]:
                bindings.setdefault((item["name"], item["binding_file_offset"]), item)
            if "failed_offset" in stream_scan:
                details.append(f"{label}的绑定操作码流在偏移 {stream_scan['failed_offset']} 处无法解析，其后绑定未读取")
                imports_incomplete = True
    if 0x80000034 in commands_by_kind:
        located = _locate_chained_fixups(data, order, slice_offset, slice_size, commands_by_kind[0x80000034])
        if not located["status"]:
            details.append(f"{label}的链式修复头越界，导入表未读取")
            imports_incomplete = True
        else:
            fixups_start, fixups_end = located["start"], located["end"]
            _, _, imports_offset, symbols_offset, imports_count, imports_format, symbols_format = struct.unpack_from(
                order + "7I", data, fixups_start)
            import_entry_size = {1: 4, 2: 8, 3: 16}.get(imports_format)
            if (import_entry_size is None or symbols_format != 0
                    or fixups_start + imports_offset + imports_count * import_entry_size > fixups_end):
                details.append(f"{label}的链式修复导入表格式未支持或越界，未读取")
                imports_incomplete = True
            else:
                missing_imports = 0
                for import_index in range(imports_count):
                    entry_position = fixups_start + imports_offset + import_index * import_entry_size
                    if imports_format == 3:
                        raw = struct.unpack_from(order + "Q", data, entry_position)[0]
                        import_ordinal, name_offset = raw & 0xFFFF, raw >> 32
                        import_ordinal = import_ordinal - 0x10000 if import_ordinal & 0x8000 else import_ordinal
                    else:
                        raw = struct.unpack_from(order + "I", data, entry_position)[0]
                        import_ordinal, name_offset = raw & 0xFF, raw >> 9
                        import_ordinal = import_ordinal - 0x100 if import_ordinal & 0x80 else import_ordinal
                    import_name = _read_c_string(data, fixups_start + symbols_offset + name_offset, fixups_end)
                    if import_name is None:
                        missing_imports += 1
                        continue
                    bindings.setdefault((import_name, entry_position), {
                        "name": import_name, "source": _MACH_O_IMPORT_SOURCE_BINDING,
                        "binding_file_offset": entry_position, "library_ordinal": import_ordinal})
                if missing_imports:
                    details.append(f"{label}的链式修复导入表有 {missing_imports} 个名称未取得，未交付")
                    imports_incomplete = True
    imports.extend(bindings.values())
    trie_command = commands_by_kind.get(0x80000033)
    trie_range = None
    if trie_command is not None and trie_command["size"] >= 16:
        trie_range = struct.unpack_from(order + "II", data, trie_command["position"] + 8)
    elif info_command is not None and info_command["size"] >= 48:
        trie_range = struct.unpack_from(order + "II", data, info_command["position"] + 8 + 32)
    if trie_range is not None:
        trie_offset, trie_size = trie_range
        if trie_offset + trie_size > slice_size:
            details.append(f"{label}的导出 trie 越出 slice，未读取")
            exports_incomplete = True
        else:
            trie_start, trie_end = slice_offset + trie_offset, slice_offset + trie_offset + trie_size
            base = text_segment["virtual_address"] if text_segment is not None else None
            visited, pending, broken = set(), [(0, b"", 0)] if trie_size else [], False
            while pending:
                node_offset, prefix, depth = pending.pop()
                if node_offset in visited or depth > _MAXIMUM_TRIE_DEPTH or trie_start + node_offset >= trie_end:
                    broken = True
                    continue
                visited.add(node_offset)
                terminal = _read_leb(data, trie_start + node_offset, trie_end, False)
                if not terminal["status"] or terminal["position"] + terminal["value"] >= trie_end:
                    broken = True
                    continue
                terminal_size, position = terminal["value"], terminal["position"]
                if terminal_size:
                    export = _read_export_terminal(data, position, position + terminal_size, prefix, base, file_type, segments)
                    if export is None:
                        broken = True
                    else:
                        exports.append(export)
                cursor = position + terminal_size + 1
                children = []
                for _ in range(data[position + terminal_size]):
                    edge_end = data.find(b"\x00", cursor, trie_end)
                    child = _read_leb(data, edge_end + 1, trie_end, False) if edge_end >= 0 else {"status": False}
                    if not child["status"]:
                        broken = True
                        break
                    children.append((child["value"], prefix + data[cursor:edge_end], depth + 1))
                    cursor = child["position"]
                pending.extend(reversed(children))
            if broken:
                details.append(f"{label}的导出 trie 存在越界或循环节点，部分导出未读取")
                exports_incomplete = True
    if imports or not imports_incomplete:
        record["imports"] = imports
    if exports or not exports_incomplete:
        record["exports"] = exports
    image_segments = [{"name": segment["name"], "virtual_address": segment["virtual_address"],
                       "virtual_size": segment["memory_size"], "file_offset": segment["file_offset"],
                       "file_size": segment["file_size"], "executable": state["executable"]}
                      for segment, state in zip(segments, segment_states, strict=False)]
    language_scan = collect_languages(
        ImageView(data, image_segments, pointer_size, "little" if order == "<" else "big", symbols, entry_addresses, []),
        UNIX_LANGUAGES)
    record["language"] = language_scan["language"]
    details.extend(f"{label}：{detail}" for detail in language_scan["details"])
    ranges = []
    for section, state in zip(sections, section_states, strict=False):
        if state["has_bytes"] and section["size"]:
            start = section["file_offset"]
            if state["offset"] + section["size"] > slice_size:
                details.append(f"{label}的节 {section['name']} 超出 slice，只扫描其范围内字节")
            ranges.append((start, min(start + section["size"], slice_end)))
    structure_end = max([header_size + commands_size] + [segment["file_offset"] - slice_offset + segment["file_size"]
                                                         for segment in segments])
    if structure_end < slice_size:
        ranges.append((slice_offset + structure_end, slice_end))
    return {"slice": record,
            "string_ranges": subtract_ranges([(start, end) for start, end in ranges if start < end], language_scan["excluded_ranges"]),
            "wide_encodings": ("utf-16le" if order == "<" else "utf-16be",), "details": details}


def _map_address(segments: list[dict], address: int) -> bool:
    return any(segment["virtual_address"] <= address < segment["virtual_address"] + segment["memory_size"]
               for segment in segments)


def _decode_initializer_pointers(data: bytes, order: str, pointer_size: int, slice_offset: int, slice_size: int,
                                 text_segment: dict | None, commands_by_kind: dict, section: dict,
                                 segment_index: int) -> list[int] | None:
    """None：链式修复指针格式未支持。"""
    start = section["file_offset"]
    values = [value for (value,) in struct.iter_unpack(
        order + ("Q" if pointer_size == 8 else "I"), data[start:start + section["size"] // pointer_size * pointer_size])]
    if 0x80000034 not in commands_by_kind:
        return values
    pointer_format = None
    located = _locate_chained_fixups(data, order, slice_offset, slice_size, commands_by_kind[0x80000034])
    if located["status"]:
        fixups_start, fixups_end = located["start"], located["end"]
        starts = fixups_start + struct.unpack_from(order + "I", data, fixups_start + 4)[0]
        if starts + 4 <= fixups_end:
            segment_count = struct.unpack_from(order + "I", data, starts)[0]
            if segment_index < segment_count and starts + 4 + 4 * (segment_index + 1) <= fixups_end:
                segment_info = struct.unpack_from(order + "I", data, starts + 4 + 4 * segment_index)[0]
                if segment_info and starts + segment_info + 8 <= fixups_end:
                    pointer_format = struct.unpack_from(order + "H", data, starts + segment_info + 6)[0]
    if pointer_format not in (2, 6) or (pointer_format == 6 and text_segment is None):
        return None
    base = text_segment["virtual_address"] if pointer_format == 6 else 0
    # 链式重定位：bit63 为绑定（不是本地地址），低 36 位为目标，bit36-43 为高 8 位。
    return [((value >> 36 & 0xFF) << 56) | (base + (value & 0xFFFFFFFFF)) for value in values
            if value and not value >> 63]


def _locate_chained_fixups(data: bytes, order: str, slice_offset: int, slice_size: int,
                           command: dict) -> dict:
    """bool Result：True → {start, end}，LC_DYLD_CHAINED_FIXUPS 数据区的整文件 [start, end)；头不完整为 False。"""
    if command["size"] < 16:
        return {"status": False}
    data_offset, data_size = struct.unpack_from(order + "II", data, command["position"] + 8)
    start = slice_offset + data_offset
    end = min(start + data_size, slice_offset + slice_size)
    return {"status": True, "start": start, "end": end} if start + 28 <= end else {"status": False}


def list_library_name_ranges(libraries: list[dict]) -> list[tuple[int, int]]:
    """依赖库装载命令里的库名（名称加 NUL）的文件范围：它们是装载命令结构，不是字符串来源。
    导入符号名在 __LINKEDIT 的符号字符串表与绑定流里，原始扫描与 IDA 字符串表都不覆盖那里。"""
    return [(library["name_file_offset"], library["name_file_offset"] + len(library["name"]) + 1)
            for library in libraries]


def _read_bind_stream(data: bytes, position: int, end: int, stream_index: int) -> dict:
    """stream_index：0 普通绑定、1 弱绑定（无库序号）、2 惰性绑定（DONE 只分隔条目）。
    返回 {bindings: 按出现顺序的绑定项, failed_offset: 无法解析处的操作码偏移，正常结束时缺席}。"""
    items: list[dict] = []
    ordinal, name, declaration = None, None, None
    while position < end:
        opcode_position = position
        opcode, immediate = data[position] & 0xF0, data[position] & 0x0F
        position += 1
        decoded = {"status": True}
        if opcode == 0x00:
            if stream_index != 2:
                return {"bindings": items}
        elif opcode == 0x10:
            ordinal = immediate
        elif opcode == 0x30:
            ordinal = immediate - 16 if immediate else 0
        elif opcode == 0x40:
            name = _read_c_string(data, position, end)
            if name is None:
                break
            declaration = opcode_position
            position += len(name) + 1
        elif opcode in (0x20, 0x70, 0x80, 0xA0, 0x60):
            decoded = _read_leb(data, position, end, opcode == 0x60)
            if decoded["status"] and opcode == 0x20:
                ordinal = decoded["value"]
        elif opcode == 0xC0:
            decoded = _read_leb(data, position, end, False)
            if decoded["status"]:
                decoded = _read_leb(data, decoded["position"], end, False)
        elif opcode == 0xD0 and immediate == 0:
            decoded = _read_leb(data, position, end, False)
        elif opcode not in (0x50, 0x90, 0xB0, 0xD0):
            break
        if not decoded["status"]:
            break
        if "position" in decoded:
            position = decoded["position"]
        if opcode in (0x90, 0xA0, 0xB0, 0xC0) and name is not None:
            item = {"name": name, "source": _MACH_O_IMPORT_SOURCE_BINDING, "binding_file_offset": declaration}
            if stream_index != 1 and ordinal is not None:
                item["library_ordinal"] = ordinal
            items.append(item)
    else:
        return {"bindings": items}
    return {"bindings": items, "failed_offset": opcode_position}


def _read_export_terminal(data: bytes, position: int, end: int, prefix: bytes, base: int | None,
                          file_type: int, segments: list[dict]) -> dict | None:
    flags = _read_leb(data, position, end, False)
    if not flags["status"]:
        return None
    name = prefix.decode("latin-1")
    if flags["value"] & 0x8:
        ordinal = _read_leb(data, flags["position"], end, False)
        target_name = _read_c_string(data, ordinal["position"], end) if ordinal["status"] else None
        if target_name is None:
            return None
        return {"kind": MACH_O_EXPORT_KIND_REEXPORT, "name": name, "source": _MACH_O_EXPORT_SOURCE_EXPORT_TRIE,
                "declaration_file_offset": position, "library_ordinal": ordinal["value"], "target_name": target_name}
    value = _read_leb(data, flags["position"], end, False)
    if not value["status"]:
        return None
    export = {"kind": MACH_O_EXPORT_KIND_LOCAL, "name": name, "source": _MACH_O_EXPORT_SOURCE_EXPORT_TRIE,
              "declaration_file_offset": position, "value": value["value"]}
    if base is not None and flags["value"] & 0x3 == 0 and file_type != 1:
        export["virtual_address"] = base + value["value"]
    if flags["value"] & 0x10:
        resolver = _read_leb(data, value["position"], end, False)
        if resolver["status"] and base is not None and _map_address(segments, base + resolver["value"]):
            export["resolver_virtual_address"] = base + resolver["value"]
    return export
