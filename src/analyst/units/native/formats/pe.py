# 函数 worker 入口：PE 基础解析（pe.md「PEInfos」）。pefile 只用于头与节表；目录按原始结构自读，
# 避免 pefile 的导入/导出条数上限静默截断和 "*invalid*" 替换名。MinGW / Clang-GNU 映像的 DWARF 只取编译单元顶层。
import io
import struct
from pathlib import Path

import pefile
from elftools.dwarf.dwarfinfo import DebugSectionDescriptor, DwarfConfig, DWARFInfo

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.units.native.formats.language.collect import PE_LANGUAGES, collect_languages, subtract_ranges
from analyst.units.native.formats.language.symbols import (
    FILE_SYMBOL_KIND_FUNCTION,
    FILE_SYMBOL_KIND_VARIABLE,
    ImageView,
    list_compile_units,
)
from analyst.units.native.formats.raw_strings import collect_strings
from analyst.units.native.formats.result import build_parse_result, measure_entropy

PE_IMPORT_SYMBOL_KIND_NAME = "name"
PE_IMPORT_SYMBOL_KIND_ORDINAL = "ordinal"
_PE_EXPORT_KIND_LOCAL = "local"
_PE_EXPORT_KIND_FORWARDER = "forwarder"

_SECTION_EXECUTABLE = 0x20000000 | 0x20  # IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE
_DIRECTORY_EXPORT, _DIRECTORY_IMPORT, _DIRECTORY_RESOURCE, _DIRECTORY_SECURITY = 0, 1, 2, 4
_DIRECTORY_TLS, _DIRECTORY_DELAY_IMPORT = 9, 13
_HEAD_BYTES = 64
_COFF_SYMBOL_SIZE = 18
_COFF_STORAGE_EXTERNAL = 2
_COFF_STORAGE_STATIC = 3
_COFF_DTYPE_FUNCTION = 2


def parse_pe_infos(content_path: str) -> dict[str, object]:
    """PEInfos，不扫描字符串：.NET、安装器、SFX 与加壳对象共用。"""
    return _parse_pe(content_path, False)


def parse_pe_infos_with_strings(content_path: str) -> dict[str, object]:
    """PEInfos 与原生字符串：普通 PE 使用。"""
    return _parse_pe(content_path, True)


class _PeImage:
    """一次解析的映像读面：RVA 按装载器调整后的节映射到文件，越出节文件字节即不可读。"""

    def __init__(self, pe: pefile.PE, data: bytes) -> None:
        self.pe = pe
        self.data = data
        self.pointer_size = 8 if pe.OPTIONAL_HEADER.Magic == 0x20b else 4
        self.image_base = pe.OPTIONAL_HEADER.ImageBase

    def map_rva(self, rva: int) -> dict:
        """bool Result：True → {file_offset, end: 该映射区文件字节末端}；映像范围外的 RVA（含 VA 减基址后为负）不可读。"""
        if not 0 <= rva < self.pe.OPTIONAL_HEADER.SizeOfImage:
            return {"status": False}
        headers = min(self.pe.OPTIONAL_HEADER.SizeOfHeaders, len(self.data))
        if rva < headers:
            return {"status": True, "file_offset": rva, "end": headers}
        section = self.pe.get_section_by_rva(rva)
        if section is None:
            return {"status": False}
        start = section.get_PointerToRawData_adj()
        end = min(start + section.SizeOfRawData, len(self.data))
        offset = start + rva - section.get_VirtualAddress_adj()
        return {"status": True, "file_offset": offset, "end": end} if offset < end else {"status": False}

    def read(self, rva: int, size: int) -> bytes | None:
        mapped = self.map_rva(rva)
        if not mapped["status"] or mapped["file_offset"] + size > mapped["end"]:
            return None
        return self.data[mapped["file_offset"]:mapped["file_offset"] + size]

    def read_integer(self, rva: int, size: int) -> int | None:
        raw = self.read(rva, size)
        return None if raw is None else int.from_bytes(raw, "little")

    def read_c_string(self, rva: int) -> str | None:
        mapped = self.map_rva(rva)
        end = self.data.find(b"\x00", mapped["file_offset"], mapped["end"]) if mapped["status"] else -1
        return None if end < 0 else self.data[mapped["file_offset"]:end].decode("latin-1")

    def find_directory(self, index: int) -> dict | None:
        """{rva, size}；目录项缺席或地址为 0 时为 None。"""
        directories = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if index >= len(directories) or not directories[index].VirtualAddress:
            return None
        return {"rva": directories[index].VirtualAddress, "size": directories[index].Size}


def _parse_pe(content_path: str, collect_text: bool) -> dict[str, object]:
    data = Path(content_path).read_bytes()
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as error:
        # pefile 对畸形头抛出的异常种类不定，都是该库的已知失败面。
        return {"status": TOOL_STATUS_FAILED, "detail": f"PE 头无法解析：{type(error).__name__}: {error}"}
    image = _PeImage(pe, data)
    details: list[str] = []
    if len(pe.sections) < pe.FILE_HEADER.NumberOfSections:
        details.append(f"节表声明 {pe.FILE_HEADER.NumberOfSections} 项，只取得 {len(pe.sections)} 项")
    # 导出目录给出 PEExport 列表，具名本地导出另作语言采集的符号；目录头不可读时 exports 为 None，键缺席。
    exports: list[dict] | None = []
    export_symbols = []
    export_directory = image.find_directory(_DIRECTORY_EXPORT)
    if export_directory is not None:
        export_header = image.read(export_directory["rva"], 40)
        if export_header is None:
            exports = None
            details.append("导出目录不可读，导出未交付")
        else:
            ordinal_base, function_count, name_count, functions_rva, names_rva, ordinals_rva = struct.unpack_from(
                "<16x6I", export_header)
            names_by_index: dict[int, list[str]] = {}
            unreadable_names = 0
            for name_index in range(name_count):
                name_rva = image.read_integer(names_rva + 4 * name_index, 4)
                function_index = image.read_integer(ordinals_rva + 2 * name_index, 2)
                if name_rva is None or function_index is None:
                    details.append(f"导出名称表或序号表在第 {name_index} 项后不可读，其余 {name_count - name_index} 个名称未交付")
                    break
                export_name = image.read_c_string(name_rva)
                if export_name is None:
                    unreadable_names += 1
                    continue
                names_by_index.setdefault(function_index, []).append(export_name)
            if unreadable_names:
                details.append(f"导出名称表有 {unreadable_names} 个名称不可读，未交付")
            for slot_index in range(function_count):
                slot = functions_rva + 4 * slot_index
                rva = image.read_integer(slot, 4)
                if rva is None:
                    details.append(f"导出地址表在第 {slot_index} 项后不可读，其余 {function_count - slot_index} 项未交付")
                    break
                if rva == 0:
                    continue
                export_record = {"ordinal": ordinal_base + slot_index, "names": names_by_index.get(slot_index, []),
                                 "table_entry_file_offset": image.map_rva(slot)["file_offset"]}
                if export_directory["rva"] <= rva < export_directory["rva"] + export_directory["size"]:
                    target = image.read_c_string(rva)
                    if target is None:
                        details.append(f"序号 {ordinal_base + slot_index} 的转发目标不可读，未交付")
                        continue
                    exports.append({"kind": _PE_EXPORT_KIND_FORWARDER, **export_record, "forward_target": target})
                    continue
                exports.append({"kind": _PE_EXPORT_KIND_LOCAL, **export_record, "relative_virtual_address": rva})
                mapped = image.map_rva(rva)
                if mapped["status"]:
                    export_symbols += [{"name": name, "file_offset": mapped["file_offset"]} for name in export_record["names"]]
    sections = []
    for section in pe.sections:
        record = {"name": _read_section_name(image, section),
                  "relative_virtual_address": section.VirtualAddress, "virtual_size": section.Misc_VirtualSize,
                  "file_offset": section.PointerToRawData, "file_size": section.SizeOfRawData,
                  "characteristics": section.Characteristics}
        entropy = measure_entropy(data, section.PointerToRawData, section.SizeOfRawData)
        if entropy is None:
            details.append(f"节 {record['name']} 的声明文件范围越出输入，未计算熵")
        else:
            record["entropy"] = entropy
        sections.append(record)
    entry_scan = _read_entry_points(image)
    details.extend(entry_scan["details"])
    import_scan = _read_imports(image, _DIRECTORY_IMPORT)
    details.extend(import_scan["details"])
    delay_import_scan = _read_imports(image, _DIRECTORY_DELAY_IMPORT)
    details.extend(delay_import_scan["details"])
    resource_scan = _read_resources(image)
    details.extend(resource_scan["details"])
    infos = {"base_address": image.image_base, "sections": sections, "entry_points": entry_scan["entry_points"],
             "imports": import_scan["imports"] + delay_import_scan["imports"],
             **({"exports": exports} if exports is not None else {}),
             **({"resources": resource_scan["resources"]} if "resources" in resource_scan else {})}
    overlay = None
    if len(pe.sections) >= pe.FILE_HEADER.NumberOfSections:
        image_end = max([pe.OPTIONAL_HEADER.SizeOfHeaders] + [
            section.PointerToRawData + section.SizeOfRawData for section in pe.sections if section.SizeOfRawData])
        tails = [(image_end, len(data))]
        certificate = pe.OPTIONAL_HEADER.DATA_DIRECTORY[_DIRECTORY_SECURITY] if len(
            pe.OPTIONAL_HEADER.DATA_DIRECTORY) > _DIRECTORY_SECURITY else None
        if certificate is not None and certificate.VirtualAddress and certificate.Size:
            # 证书表目录项的 VirtualAddress 是文件偏移；表按 8 字节对齐。
            start, end = certificate.VirtualAddress, certificate.VirtualAddress + -(-certificate.Size // 8) * 8
            tails = [piece for low, high in tails for piece in ((low, min(high, start)), (max(low, end), high))]
        overlay = [{"file_offset": low, "size": high - low} for low, high in tails if high > low]
        infos["overlay"] = overlay
    segments = [{"name": section.Name.rstrip(b"\x00").decode("latin-1"),
                 "virtual_address": image.image_base + section.get_VirtualAddress_adj(),
                 "virtual_size": section.Misc_VirtualSize,
                 "file_offset": section.get_PointerToRawData_adj(),
                 "file_size": min(section.SizeOfRawData, section.Misc_VirtualSize or section.SizeOfRawData),
                 "executable": bool(section.Characteristics & _SECTION_EXECUTABLE)} for section in pe.sections]
    # COFF 符号表（MinGW 等未剥离映像）中类型直接给出的函数与外部数据对象。
    coff_symbols = []
    symbol_table, symbol_count = pe.FILE_HEADER.PointerToSymbolTable, pe.FILE_HEADER.NumberOfSymbols
    if symbol_table and symbol_count:
        coff_strings = symbol_table + symbol_count * _COFF_SYMBOL_SIZE
        if coff_strings > len(data):
            details.append("COFF 符号表越出输入，未用于语言符号")
        else:
            symbol_index = 0
            while symbol_index < symbol_count:
                position = symbol_table + symbol_index * _COFF_SYMBOL_SIZE
                short_name, value, section_number, symbol_type, storage, auxiliary = struct.unpack_from(
                    "<8sIhHBB", data, position)
                symbol_index += 1 + auxiliary
                if section_number < 1 or section_number > len(pe.sections):
                    continue
                section = pe.sections[section_number - 1]
                executable = bool(section.Characteristics & _SECTION_EXECUTABLE)
                if storage in (_COFF_STORAGE_EXTERNAL, _COFF_STORAGE_STATIC) and symbol_type >> 4 == _COFF_DTYPE_FUNCTION:
                    kind = FILE_SYMBOL_KIND_FUNCTION if executable else None
                else:
                    kind = FILE_SYMBOL_KIND_VARIABLE if storage == _COFF_STORAGE_EXTERNAL and not executable else None
                if kind is None or value >= section.SizeOfRawData:
                    continue
                if short_name[:4] == b"\x00\x00\x00\x00":
                    name_start = coff_strings + int.from_bytes(short_name[4:], "little")
                    name_end = data.find(b"\x00", name_start)
                    symbol_name = None if name_end < 0 else data[name_start:name_end].decode("latin-1")
                else:
                    symbol_name = short_name.rstrip(b"\x00").decode("latin-1")
                if symbol_name:
                    coff_symbols.append({"name": symbol_name, "kind": kind, "declaration_file_offset": position,
                                         "file_offset": section.get_PointerToRawData_adj() + value})
    # `.debug_*` 节（`/N` 长名经字符串表解析）交 pyelftools 读编译单元；没有 .debug_info 时没有可读的调试信息。
    compile_units = []
    debug_sections = {}
    for section in pe.sections:
        section_name = _read_section_name(image, section)
        if section_name.startswith(".debug_") and section.SizeOfRawData:
            start = section.PointerToRawData
            body = data[start:start + min(section.SizeOfRawData, section.Misc_VirtualSize or section.SizeOfRawData)]
            debug_sections[section_name] = DebugSectionDescriptor(io.BytesIO(body), section_name, start, len(body), 0)
    if ".debug_info" in debug_sections:
        try:
            # 只读编译单元顶层属性，不描述寄存器，machine_arch 不参与。
            dwarf = DWARFInfo(
                config=DwarfConfig(little_endian=True, machine_arch="", default_address_size=image.pointer_size),
                debug_info_sec=debug_sections[".debug_info"], debug_aranges_sec=debug_sections.get(".debug_aranges"),
                debug_abbrev_sec=debug_sections.get(".debug_abbrev"), debug_frame_sec=debug_sections.get(".debug_frame"),
                eh_frame_sec=None,
                debug_str_sec=debug_sections.get(".debug_str"), debug_loc_sec=debug_sections.get(".debug_loc"),
                debug_ranges_sec=debug_sections.get(".debug_ranges"), debug_line_sec=debug_sections.get(".debug_line"),
                debug_pubtypes_sec=debug_sections.get(".debug_pubtypes"),
                debug_pubnames_sec=debug_sections.get(".debug_pubnames"),
                debug_addr_sec=debug_sections.get(".debug_addr"),
                debug_str_offsets_sec=debug_sections.get(".debug_str_offsets"),
                debug_line_str_sec=debug_sections.get(".debug_line_str"),
                debug_loclists_sec=debug_sections.get(".debug_loclists"),
                debug_rnglists_sec=debug_sections.get(".debug_rnglists"), debug_sup_sec=debug_sections.get(".debug_sup"),
                gnu_debugaltlink_sec=None, debug_types_sec=debug_sections.get(".debug_types"))
        except Exception as error:
            # pyelftools 对畸形调试节抛出的异常种类不定，都是该库的已知失败面。
            details.append(f"DWARF 编译单元未完整读取：{type(error).__name__}: {error}")
        else:
            compile_unit_scan = list_compile_units(dwarf)
            compile_units = compile_unit_scan["compile_units"]
            details.extend(compile_unit_scan["details"])
    entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    language_scan = collect_languages(
        ImageView(data, segments, image.pointer_size, "little", coff_symbols + export_symbols,
                  [image.image_base + entry] if entry else [], compile_units), PE_LANGUAGES)
    infos["language"] = language_scan["language"]
    details.extend(language_scan["details"])
    strings = None
    if collect_text:
        # 有文件字节的节（含代码节）与尾部；资源节、DWARF 调试节、COFF 符号表与字符串表是符号与调试信息，不是字符串来源。
        resource = image.find_directory(_DIRECTORY_RESOURCE)
        ranges = []
        for section in pe.sections:
            section_name = _read_section_name(image, section)
            if not section.SizeOfRawData or section_name.startswith(".debug_"):
                continue
            if resource is not None and section.contains_rva(resource["rva"]):
                continue
            end = section.PointerToRawData + section.SizeOfRawData
            if end > len(data):
                details.append(f"节 {section_name} 正文越出输入，字符串只扫描已有部分")
            ranges.append((section.PointerToRawData, min(end, len(data))))
        if overlay is None:
            details.append("映像末端无法确认，尾部字符串未扫描")
        ranges += [(item["file_offset"], item["file_offset"] + item["size"]) for item in overlay or []]
        coff_string_table = _read_coff_string_table(image)
        if coff_string_table is not None:
            ranges = subtract_ranges(ranges, [(pe.FILE_HEADER.PointerToSymbolTable, coff_string_table["end"])])
        strings = collect_strings(data, subtract_ranges(ranges, language_scan["excluded_ranges"] + list_import_name_ranges(infos["imports"])),
                                  True, ("utf-16le",))
    return build_parse_result(infos, strings, details)


def _read_pointer_array(image: _PeImage, rva: int, label: str) -> dict:
    """{pointers, details}：读以 0 结尾的指针数组；映射区内没有终止项时保留已读部分并说明。"""
    values = []
    while True:
        value = image.read_integer(rva + len(values) * image.pointer_size, image.pointer_size)
        if value is None:
            return {"pointers": values, "details": [f"{label}未在可读范围内终止，只交付已读取的 {len(values)} 项"]}
        if value == 0:
            return {"pointers": values, "details": []}
        values.append(value)


def _read_entry_points(image: _PeImage) -> dict:
    """{entry_points, details}"""
    entry_points, details = [], []
    if image.pe.OPTIONAL_HEADER.AddressOfEntryPoint:
        entry_points.append({"source": "AddressOfEntryPoint",
                             "relative_virtual_address": image.pe.OPTIONAL_HEADER.AddressOfEntryPoint})
    tls = image.find_directory(_DIRECTORY_TLS)
    if tls is None:
        return {"entry_points": entry_points, "details": details}
    callbacks = image.read_integer(tls["rva"] + 3 * image.pointer_size, image.pointer_size)
    if callbacks is None:
        details.append("TLS 目录不可读，TLS 回调未交付")
    elif callbacks:
        callback_array = _read_pointer_array(image, callbacks - image.image_base, "TLS 回调数组")
        details.extend(callback_array["details"])
        entry_points += [{"source": "TLS.AddressOfCallbacks", "virtual_address": address}
                         for address in callback_array["pointers"]]
    return {"entry_points": entry_points, "details": details}


def _read_imports(image: _PeImage, directory_index: int) -> dict:
    """{imports, details}"""
    details: list[str] = []
    directory = image.find_directory(directory_index)
    if directory is None:
        return {"imports": [], "details": details}
    delayed = directory_index == _DIRECTORY_DELAY_IMPORT
    source = "DelayImportDirectory" if delayed else "ImportDirectory"
    descriptor_size = 32 if delayed else 20
    imports = []
    # 描述符数组只在目录声明的 Size 内，不越过它找终止项。
    for index in range(directory["size"] // descriptor_size):
        rva = directory["rva"] + index * descriptor_size
        raw = image.read(rva, descriptor_size)
        if raw is None:
            details.append(f"{source} 第 {index} 个描述符不可读，其后描述符未交付")
            break
        if raw == bytes(descriptor_size):
            break
        if delayed:
            attributes, name_rva, _, _, table_rva = struct.unpack_from("<5I", raw)
            # 旧版延迟导入（Attributes 第 0 位为 0）记录的是 VA。
            rebase = 0 if attributes & 1 else image.image_base
            name_rva, table_rva = name_rva - rebase, (table_rva - rebase if table_rva else 0)
        else:
            original_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<5I", raw)
            table_rva = original_thunk or first_thunk
        module = image.read_c_string(name_rva)
        if module is None:
            details.append(f"{source} 第 {index} 个描述符的模块名不可读，未交付")
            continue
        record = {"module": module, "source": source, "descriptor_file_offset": image.map_rva(rva)["file_offset"],
                  "module_name_file_offset": image.map_rva(name_rva)["file_offset"]}
        if table_rva:
            symbol_scan = _read_import_symbols(image, table_rva, module)
            record["symbols"] = symbol_scan["symbols"]
            details.extend(symbol_scan["details"])
        else:
            details.append(f"{module} 的导入名称表缺席，符号未交付")
        imports.append(record)
    else:
        details.append(f"{source} 在声明的 {directory['size']} 字节内没有终止描述符，只交付其中的描述符")
    return {"imports": imports, "details": details}


def list_import_name_ranges(imports: list[dict]) -> list[tuple[int, int]]:
    """导入模块名与 Hint/Name 项（2 字节 hint、名称与 NUL）的文件范围：它们是导入表结构，不是字符串来源。"""
    ranges = [(descriptor["module_name_file_offset"], descriptor["module_name_file_offset"] + len(descriptor["module"]) + 1)
              for descriptor in imports]
    ranges += [(symbol["hint_name_file_offset"], symbol["hint_name_file_offset"] + 2 + len(symbol["name"]) + 1)
               for descriptor in imports for symbol in descriptor.get("symbols", ())
               if symbol["kind"] == PE_IMPORT_SYMBOL_KIND_NAME]
    return ranges


def _read_import_symbols(image: _PeImage, table_rva: int, module: str) -> dict:
    """{symbols, details}"""
    ordinal_flag = 1 << (image.pointer_size * 8 - 1)
    symbols, unreadable = [], 0
    lookup_array = _read_pointer_array(image, table_rva, f"{module} 的导入查找表")
    details = lookup_array["details"]
    for index, value in enumerate(lookup_array["pointers"]):
        thunk_file_offset = image.map_rva(table_rva + index * image.pointer_size)["file_offset"]
        if value & ordinal_flag:
            symbols.append({"kind": PE_IMPORT_SYMBOL_KIND_ORDINAL, "thunk_file_offset": thunk_file_offset,
                            "ordinal": value & 0xffff})
            continue
        hint = image.read_integer(value & 0x7fffffff, 2)
        name = None if hint is None else image.read_c_string((value & 0x7fffffff) + 2)
        if name is None:
            unreadable += 1
            continue
        symbols.append({"kind": PE_IMPORT_SYMBOL_KIND_NAME, "thunk_file_offset": thunk_file_offset,
                        "name": name, "hint": hint, "hint_name_file_offset": image.map_rva(value & 0x7fffffff)["file_offset"]})
    if unreadable:
        details.append(f"{module} 有 {unreadable} 个导入名不可读，未交付")
    return {"symbols": symbols, "details": details}


def _read_resource_entries(image: _PeImage, root: int, directory_rva: int) -> dict:
    """一层资源目录 → {entries: [{identity: type/name/language 身份, is_directory, target_rva}], details}；目录头不可读时
    entries 缺席，命名项不可严格解码时跳过。"""
    details: list[str] = []
    header = image.read(directory_rva, 16)
    if header is None:
        return {"details": details}
    named, numbered = struct.unpack_from("<12x2H", header)
    entries = []
    for index in range(named + numbered):
        raw = image.read(directory_rva + 16 + 8 * index, 8)
        if raw is None:
            details.append("资源目录项越出可读范围，其后资源未交付")
            break
        name, target = struct.unpack("<2I", raw)
        identity: str | int = name & 0xffff
        if name & 0x80000000:
            length = image.read_integer(root + (name & 0x7fffffff), 2)
            text = None if length is None else image.read(root + (name & 0x7fffffff) + 2, 2 * length)
            try:
                identity = None if text is None else text.decode("utf-16-le")
            except UnicodeDecodeError:
                identity = None
            if identity is None:
                details.append("资源命名项不能按 UTF-16LE 严格解码，该资源未交付")
                continue
        entries.append({"identity": identity, "is_directory": bool(target & 0x80000000),
                        "target_rva": root + (target & 0x7fffffff)})
    return {"entries": entries, "details": details}


def _read_resources(image: _PeImage) -> dict:
    """{resources, details}；资源根目录不可读时 resources 缺席。"""
    resources: list[dict] = []
    details: list[str] = []
    directory = image.find_directory(_DIRECTORY_RESOURCE)
    if directory is None:
        return {"resources": resources, "details": details}
    root = directory["rva"]
    type_level = _read_resource_entries(image, root, root)
    details.extend(type_level["details"])
    if "entries" not in type_level:
        details.append("资源根目录不可读，资源未交付")
        return {"details": details}
    for type_entry in type_level["entries"]:
        resource_type = type_entry["identity"]
        if not type_entry["is_directory"]:
            details.append(f"资源类型 {resource_type} 的目录项不指向名称目录，该类型资源未交付")
            continue
        name_level = _read_resource_entries(image, root, type_entry["target_rva"])
        details.extend(name_level["details"])
        if "entries" not in name_level:
            details.append(f"资源类型 {resource_type} 的名称目录不可读，该类型资源未交付")
            continue
        for name_entry in name_level["entries"]:
            resource_name = name_entry["identity"]
            if not name_entry["is_directory"]:
                details.append(f"资源 {resource_type}/{resource_name} 的目录项不指向语言目录，该资源未交付")
                continue
            language_level = _read_resource_entries(image, root, name_entry["target_rva"])
            details.extend(language_level["details"])
            if "entries" not in language_level:
                details.append(f"资源 {resource_type}/{resource_name} 的语言目录不可读，该资源未交付")
                continue
            for language_entry in language_level["entries"]:
                entry = None if language_entry["is_directory"] else image.read(language_entry["target_rva"], 16)
                if entry is None:
                    details.append("资源叶子不是可读的数据项，该资源未交付")
                    continue
                body_rva, size = struct.unpack_from("<2I", entry)
                built = _build_resource(image, resource_type, resource_name, language_entry["identity"], body_rva, size)
                details.extend(built["details"])
                resources.append(built["resource"])
    return {"resources": resources, "details": details}


def _build_resource(image: _PeImage, resource_type: str | int, name: str | int, language: str | int,
                    body_rva: int, size: int) -> dict:
    """{resource, details}"""
    record = {"type": resource_type, "name": name, "language": language, "size": size}
    if size == 0:
        record["head_hex"] = ""
        return {"resource": record, "details": []}
    mapped = image.map_rva(body_rva)
    if not mapped["status"]:
        return {"resource": record, "details": [f"资源 {resource_type}/{name}/{language} 的正文位置未映射到文件"]}
    record["file_offset"] = mapped["file_offset"]
    head = image.data[mapped["file_offset"]:mapped["file_offset"] + min(size, _HEAD_BYTES)]
    if len(head) == min(size, _HEAD_BYTES):
        record["head_hex"] = head.hex()
        return {"resource": record, "details": []}
    return {"resource": record, "details": [f"资源 {resource_type}/{name}/{language} 的正文越出输入，未取得头部预览"]}


def _read_coff_string_table(image: _PeImage) -> dict | None:
    """COFF 字符串表 {start, end}，没有符号表或表头越出输入时为 None；表头四字节是含自身的总长。"""
    table, count = image.pe.FILE_HEADER.PointerToSymbolTable, image.pe.FILE_HEADER.NumberOfSymbols
    start = table + count * _COFF_SYMBOL_SIZE
    if not table or start + 4 > len(image.data):
        return None
    return {"start": start, "end": min(start + int.from_bytes(image.data[start:start + 4], "little"), len(image.data))}


def _read_section_name(image: _PeImage, section) -> str:
    """节名；/N 形式的长名从 COFF 字符串表读取。"""
    raw = section.Name.rstrip(b"\x00")
    strings = _read_coff_string_table(image)
    if raw.startswith(b"/") and raw[1:].isdigit() and strings is not None:
        start = strings["start"] + int(raw[1:])
        end = image.data.find(b"\x00", start, strings["end"])
        if end > start:
            return image.data[start:end].decode("latin-1")
    return raw.decode("latin-1")
