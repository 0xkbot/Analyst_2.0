# 函数 worker 入口：ELF 基础解析（elf.md「ELFInfos」）。头与表按原始结构自读，保留原始整数；DWARF 只取编译单元顶层。
import io
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.units.native.formats.language.collect import UNIX_LANGUAGES, collect_languages, subtract_ranges
from analyst.units.native.formats.language.symbols import (
    FILE_SYMBOL_KIND_FUNCTION,
    FILE_SYMBOL_KIND_VARIABLE,
    ImageView,
    list_compile_units,
)
from analyst.units.native.formats.raw_strings import collect_strings
from analyst.units.native.formats.result import build_parse_result, measure_entropy

_ET_REL, _ET_EXEC, _ET_DYN = 1, 2, 3
_EM_ARM = 40
_SHT_SYMTAB, _SHT_NOBITS, _SHT_DYNSYM = 2, 8, 11
_SHF_EXECINSTR = 0x4
_PT_LOAD, _PT_DYNAMIC = 1, 2
_PF_X = 1
_STT_OBJECT, _STT_FUNC, _STT_GNU_IFUNC = 1, 2, 10
_STB_GLOBAL, _STB_WEAK, _STB_GNU_UNIQUE = 1, 2, 10
_SHN_LORESERVE = 0xff00
_DT_NEEDED, _DT_STRTAB, _DT_SYMTAB, _DT_STRSZ, _DT_INIT = 1, 5, 6, 10, 12
_DT_INIT_ARRAY, _DT_INIT_ARRAYSZ, _DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ = 25, 27, 32, 33

ELF_ENTRY_POINT_SOURCE_E_ENTRY = "e_entry"
ELF_ENTRY_POINT_SOURCE_DT_INIT = "DT_INIT"
ELF_ENTRY_POINT_SOURCE_DT_PREINIT_ARRAY = "DT_PREINIT_ARRAY"
ELF_ENTRY_POINT_SOURCE_DT_INIT_ARRAY = "DT_INIT_ARRAY"
# 32 / 64 位各表的字段顺序不同，按字段名取值。
_LAYOUTS = {
    1: {"header": ("HHIIIIIHHHHHH", "type machine version entry phoff shoff flags ehsize phentsize phnum shentsize shnum shstrndx"),
        "section": ("IIIIIIIIII", "name type flags addr offset size link info addralign entsize"),
        "segment": ("IIIIIIII", "type offset vaddr paddr filesz memsz flags align"),
        "symbol": ("IIIBBH", "name value size info other shndx"), "dynamic": "iI"},
    2: {"header": ("HHIQQQIHHHHHH", "type machine version entry phoff shoff flags ehsize phentsize phnum shentsize shnum shstrndx"),
        "section": ("IIQQQQIIQQ", "name type flags addr offset size link info addralign entsize"),
        "segment": ("IIQQQQQQ", "type flags offset vaddr paddr filesz memsz align"),
        "symbol": ("IBBHQQ", "name info other shndx value size"), "dynamic": "qQ"},
}


def parse_elf_infos(content_path: str) -> dict[str, object]:
    """ELFInfos，不扫描字符串：加壳对象使用。"""
    return _parse_elf(content_path, False)


def parse_elf_infos_with_strings(content_path: str) -> dict[str, object]:
    """ELFInfos 与原生字符串：普通 ELF 使用。"""
    return _parse_elf(content_path, True)


def _parse_elf(content_path: str, collect_text: bool) -> dict[str, object]:
    data = Path(content_path).read_bytes()
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return {"status": TOOL_STATUS_FAILED, "detail": "ELF 标识头无效"}
    elf = _ElfReader(data)
    header = elf.read_record("header", 16)
    if header is None:
        return {"status": TOOL_STATUS_FAILED, "detail": "ELF 头截断"}
    section_scan = elf.read_sections(header)
    segment_scan = elf.read_table("segment", header["phoff"], header["phnum"], header["phentsize"], "程序头表")
    details = [*section_scan["details"], *segment_scan["details"]]
    sections, segments = section_scan.get("sections"), segment_scan.get("records")
    infos: dict = {"file_type": header["type"]}
    if sections is not None:
        infos["sections"] = [_build_section_record(section) for section in sections if "name_text" in section]
    if segments is not None:
        infos["segments"] = []
        for segment in segments:
            segment_build = _build_segment_record(elf, segment)
            infos["segments"].append(segment_build["segment"])
            details.extend(segment_build["details"])
    loads = [{"name": "", "virtual_address": segment["vaddr"], "virtual_size": segment["memsz"],
              "file_offset": segment["offset"], "file_size": segment["filesz"],
              "executable": bool(segment["flags"] & _PF_X)}
             for segment in segments or [] if segment["type"] == _PT_LOAD]
    language_symbol_scan = elf.read_language_symbols(header, sections or [])
    details.extend(language_symbol_scan["details"])
    compile_unit_scan = elf.read_compile_units(sections or [])
    details.extend(compile_unit_scan["details"])
    view = ImageView(data, loads, 4 * elf.word_class, elf.byte_order, language_symbol_scan["symbols"],
                     [header["entry"]] if header["entry"] else [], compile_unit_scan["compile_units"])
    dynamic_scan = elf.read_dynamic(segments or [], view)
    details.extend(dynamic_scan["details"])
    dynamic = dynamic_scan.get("dynamic")
    entry_scan = _read_entry_points(header, dynamic, view)
    infos["entry_points"] = entry_scan["entry_points"]
    details.extend(entry_scan["details"])
    # 动态段只能经程序头定位：程序头表未取得时不能确认没有动态结构，依赖与动态初始化入口缺席。
    if segments is None:
        details.append("程序头表未取得，动态段未定位：依赖库与动态初始化入口未交付")
    else:
        infos["dependencies"] = []
    if dynamic is not None:
        for entry in dynamic["entries"]:
            if entry["tag"] != _DT_NEEDED:
                continue
            name = None if "strtab_offset" not in dynamic else elf.read_c_string(
                dynamic["strtab_offset"], dynamic["strtab_size"], entry["value"])
            if name is None:
                details.append(f"DT_NEEDED 项 {entry['entry_file_offset']:#x} 的库名不可读，未交付")
                continue
            infos["dependencies"].append({"name": name, "entry_file_offset": entry["entry_file_offset"],
                                          "name_file_offset": dynamic["strtab_offset"] + entry["value"]})
    # 没有 SHT_DYNSYM 节时，只有已定位的动态段能确认没有动态符号表。
    if segments is None and not any(section["type"] == _SHT_DYNSYM for section in sections or []):
        dynamic_symbol_scan = {"details": ["节头与程序头都不能确认动态符号表，导入与导出未交付"]}
    else:
        dynamic_symbol_scan = elf.read_dynamic_symbols(sections or [], dynamic)
    details.extend(dynamic_symbol_scan["details"])
    if "symbols" in dynamic_symbol_scan:
        dynamic_symbols = dynamic_symbol_scan["symbols"]
        infos["imports"] = [{key: symbol[key] for key in ("name", "name_file_offset", "symbol_index", "table_file_offset", "type")}
                            for symbol in dynamic_symbols if symbol["shndx"] == 0]
        infos["exports"] = [_build_export(header, symbol) for symbol in dynamic_symbols
                            if symbol["shndx"] and symbol["binding"] in (_STB_GLOBAL, _STB_WEAK, _STB_GNU_UNIQUE)
                            and symbol["other"] & 3 in (0, 3)]
    language_scan = collect_languages(view, UNIX_LANGUAGES)
    infos["language"] = language_scan["language"]
    details.extend(language_scan["details"])
    import_names = list_import_name_ranges(infos.get("imports", []), infos.get("dependencies", []))
    strings = None
    if collect_text:
        string_range_scan = elf.list_string_ranges(header, sections, segments)
        details.extend(string_range_scan["details"])
        strings = collect_strings(data, subtract_ranges(string_range_scan["ranges"], language_scan["excluded_ranges"] + import_names), True,
                                  ("utf-16le" if elf.byte_order == "little" else "utf-16be",))
    return build_parse_result(infos, strings, details)


class _ElfReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.word_class = data[4]
        self.byte_order = "little" if data[5] == 1 else "big"
        self.prefix = "<" if data[5] == 1 else ">"

    def read_record(self, kind: str, offset: int) -> dict | None:
        layout, names = _LAYOUTS[self.word_class][kind]
        size = struct.calcsize(self.prefix + layout)
        if offset < 0 or offset + size > len(self.data):
            return None
        return dict(zip(names.split(), struct.unpack_from(self.prefix + layout, self.data, offset), strict=False))

    def read_table(self, kind: str, offset: int, count: int, entry_size: int, label: str) -> dict:
        """{records, details}；表越出输入时 records 缺席。"""
        if not offset or not count:
            return {"records": [], "details": []}
        records = []
        for index in range(count):
            record = self.read_record(kind, offset + index * entry_size) if entry_size else None
            if record is None:
                return {"details": [f"{label}在第 {index} 项越出输入，该表未交付"]}
            records.append({**record, "record_offset": offset + index * entry_size})
        return {"records": records, "details": []}

    def read_c_string(self, table_offset: int, table_size: int, index: int) -> str | None:
        start = table_offset + index
        end = self.data.find(b"\x00", start, min(table_offset + table_size, len(self.data)))
        return None if index >= table_size or end < 0 else self.data[start:end].decode("latin-1")

    def read_sections(self, header: dict) -> dict:
        """{sections, details}；节头表未取得时 sections 缺席。"""
        count, names_index = header["shnum"], header["shstrndx"]
        if header["shoff"] and not count:
            first = self.read_record("section", header["shoff"])
            count = 0 if first is None else first["size"]
            names_index = first["link"] if first is not None and names_index == 0xffff else names_index
        table = self.read_table("section", header["shoff"], count, header["shentsize"], "节头表")
        details = table["details"]
        if "records" not in table:
            return {"details": details}
        sections = table["records"]
        names = sections[names_index] if names_index < len(sections) else None
        for section in sections:
            name = None if names is None else self.read_c_string(names["offset"], names["size"], section["name"])
            if name is None:
                details.append(f"第 {sections.index(section)} 个节名不可读，该节未交付")
            else:
                section["name_text"] = name
        return {"sections": sections, "details": details}

    def read_dynamic(self, segments: list[dict], view: ImageView) -> dict:
        """{dynamic, details}；dynamic 为 PT_DYNAMIC → {entries: [{tag, value, entry_file_offset}], strtab_offset, strtab_size,
        tags}，无动态结构时缺席；DT_STRTAB / DT_STRSZ 不全或不能映射时 strtab_offset 与 strtab_size 缺席。"""
        segment = next((item for item in segments if item["type"] == _PT_DYNAMIC), None)
        if segment is None:
            return {"details": []}
        layout = self.prefix + _LAYOUTS[self.word_class]["dynamic"]
        size = struct.calcsize(layout)
        entries = []
        details = []
        for position in range(segment["offset"], segment["offset"] + segment["filesz"] - size + 1, size):
            if position + size > len(self.data):
                details.append("动态段越出输入，其后动态项未交付")
                break
            tag, value = struct.unpack_from(layout, self.data, position)
            if tag == 0:
                break
            entries.append({"tag": tag, "value": value, "entry_file_offset": position})
        tags = {entry["tag"]: entry["value"] for entry in entries}
        strtab = view.va_to_offset(tags[_DT_STRTAB]) if _DT_STRTAB in tags and _DT_STRSZ in tags else None
        return {"dynamic": {"entries": entries, "tags": tags,
                            **({"strtab_offset": strtab, "strtab_size": tags[_DT_STRSZ]} if strtab is not None else {})},
                "details": details}

    def read_symbols(self, section: dict, sections: list[dict]) -> dict:
        """{symbols, details}"""
        names = sections[section["link"]] if section["link"] < len(sections) else None
        entry_size = section["entsize"] or struct.calcsize(self.prefix + _LAYOUTS[self.word_class]["symbol"][0])
        table = self.read_table("symbol", section["offset"], section["size"] // entry_size, entry_size, "符号表")
        details = table["details"]
        symbols = []
        for index, record in enumerate(table["records"][1:] if "records" in table else [], start=1):
            name = None if names is None else self.read_c_string(names["offset"], names["size"], record["name"])
            if name is None:
                details.append(f"符号表第 {index} 项名称不可读，未交付")
                continue
            if name:
                symbols.append({**record, "name": name, "name_file_offset": names["offset"] + record["name"],
                                "symbol_index": index, "table_file_offset": section["offset"],
                                "type": record["info"] & 0xf, "binding": record["info"] >> 4})
        return {"symbols": symbols, "details": details}

    def read_dynamic_symbols(self, sections: list[dict], dynamic: dict | None) -> dict:
        """{symbols, details}；动态符号表无法定位规模时 symbols 缺席。"""
        table = next((section for section in sections if section["type"] == _SHT_DYNSYM), None)
        if table is not None:
            return self.read_symbols(table, sections)
        if dynamic is not None and _DT_SYMTAB in dynamic["tags"]:
            return {"details": ["动态符号表没有节头可定位规模，导入与导出未交付"]}
        return {"symbols": [], "details": []}

    def read_language_symbols(self, header: dict, sections: list[dict]) -> dict:
        """{symbols, details}：静态与动态符号表中类型直接给出、且绑定到所在节文件字节的函数与变量。"""
        found = {}
        details = []
        for table in (section for section in sections if section["type"] in (_SHT_SYMTAB, _SHT_DYNSYM)):
            symbol_scan = self.read_symbols(table, sections)
            details.extend(symbol_scan["details"])
            for symbol in symbol_scan["symbols"]:
                if symbol["type"] not in (_STT_FUNC, _STT_GNU_IFUNC, _STT_OBJECT) or not 0 < symbol["shndx"] < len(sections):
                    continue
                section = sections[symbol["shndx"]]
                function = symbol["type"] != _STT_OBJECT
                value = symbol["value"] & ~1 if function and header["machine"] == _EM_ARM else symbol["value"]
                delta = value if header["type"] == _ET_REL else value - section["addr"]
                if section["type"] == _SHT_NOBITS or not 0 <= delta < section["size"] or (
                        function and not section["flags"] & _SHF_EXECINSTR):
                    continue
                record = {"name": symbol["name"], "file_offset": section["offset"] + delta,
                          "kind": FILE_SYMBOL_KIND_FUNCTION if function else FILE_SYMBOL_KIND_VARIABLE,
                          "declaration_file_offset": symbol["record_offset"]}
                found.setdefault((record["name"], record["file_offset"]), record)
        return {"symbols": list(found.values()), "details": details}

    def read_compile_units(self, sections: list[dict]) -> dict:
        """{compile_units, details}"""
        if not any(section.get("name_text") in (".debug_info", ".zdebug_info") for section in sections):
            return {"compile_units": [], "details": []}
        try:
            dwarf = ELFFile(io.BytesIO(self.data)).get_dwarf_info()
        except Exception as error:
            # pyelftools 对畸形节头与调试节抛出的异常种类不定，都是该库的已知失败面。
            return {"compile_units": [], "details": [f"DWARF 编译单元未完整读取：{type(error).__name__}: {error}"]}
        return list_compile_units(dwarf)

    def list_string_ranges(self, header: dict, sections: list[dict] | None, segments: list[dict] | None) -> dict:
        """{ranges, details}：有文件字节的节（含代码节；无节头时用 PT_LOAD），加结构末端之后的尾部；
        .symtab / .strtab 与 DWARF 调试节是符号与调试信息，不是字符串来源。"""
        if sections:
            spans = [(item["offset"], item["size"]) for item in sections
                     if item["type"] != _SHT_NOBITS and item["size"]
                     and item.get("name_text", "") not in (".symtab", ".strtab")
                     and not item.get("name_text", "").startswith(".debug_")]
        else:
            spans = [(item["offset"], item["filesz"]) for item in segments or []
                     if item["type"] == _PT_LOAD and item["filesz"]]
        ranges = [(offset, min(offset + size, len(self.data))) for offset, size in spans if offset < len(self.data)]
        structure_end = max([header["phoff"] + header["phnum"] * header["phentsize"],
                             header["shoff"] + header["shnum"] * header["shentsize"]]
                            + [offset + size for offset, size in spans]
                            + [item["offset"] + item["filesz"] for item in segments or []])
        if sections is None or segments is None:
            return {"ranges": ranges, "details": ["节或程序头表未取得，尾部范围未扫描字符串"]}
        if structure_end < len(self.data):
            ranges.append((structure_end, len(self.data)))
        return {"ranges": ranges, "details": []}


def _build_section_record(section: dict) -> dict:
    record = {"name": section["name_text"], "type": section["type"], "virtual_address": section["addr"],
              "size": section["size"], "flags": section["flags"]}
    if section["type"] != _SHT_NOBITS:
        record["file_offset"] = section["offset"]
    return record


def _build_segment_record(elf: _ElfReader, segment: dict) -> dict:
    """{segment, details}"""
    record = {"type": segment["type"], "virtual_address": segment["vaddr"], "memory_size": segment["memsz"],
              "file_offset": segment["offset"], "file_size": segment["filesz"], "flags": segment["flags"]}
    entropy = measure_entropy(elf.data, segment["offset"], segment["filesz"])
    if entropy is None:
        return {"segment": record, "details": [f"程序头 {segment['record_offset']:#x} 声明的文件范围越出输入，未计算熵"]}
    record["entropy"] = entropy
    return {"segment": record, "details": []}


def _read_entry_points(header: dict, dynamic: dict | None, view: ImageView) -> dict:
    """{entry_points, details}"""
    entry_points = [{"source": ELF_ENTRY_POINT_SOURCE_E_ENTRY, "virtual_address": header["entry"]}] if header["entry"] else []
    details = []
    if dynamic is None:
        return {"entry_points": entry_points, "details": details}
    tags = dynamic["tags"]
    if tags.get(_DT_INIT):
        entry_points.append({"source": ELF_ENTRY_POINT_SOURCE_DT_INIT, "virtual_address": tags[_DT_INIT]})
    for source, address_tag, size_tag in ((ELF_ENTRY_POINT_SOURCE_DT_PREINIT_ARRAY, _DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ),
                                          (ELF_ENTRY_POINT_SOURCE_DT_INIT_ARRAY, _DT_INIT_ARRAY, _DT_INIT_ARRAYSZ)):
        if not tags.get(address_tag):
            continue
        raw = view.read(tags[address_tag], tags.get(size_tag, 0))
        if raw is None:
            details.append(f"{source} 未映射到文件字节，其初始化入口未交付")
            continue
        all_ones = (1 << (8 * view.pointer_size)) - 1
        for position in range(0, len(raw) - view.pointer_size + 1, view.pointer_size):
            address = int.from_bytes(raw[position:position + view.pointer_size], view.byte_order)
            if address not in (0, all_ones):
                entry_points.append({"source": source, "virtual_address": address})
    return {"entry_points": entry_points, "details": details}


def list_import_name_ranges(imports: list[dict], dependencies: list[dict]) -> list[tuple[int, int]]:
    """导入符号名与 DT_NEEDED 库名在动态字符串表里的文件范围（名称加 NUL）：它们是动态链接结构，不是字符串来源。"""
    return [(record["name_file_offset"], record["name_file_offset"] + len(record["name"]) + 1)
            for record in (*imports, *dependencies)]


def _build_export(header: dict, symbol: dict) -> dict:
    record = {key: symbol[key] for key in ("name", "symbol_index", "table_file_offset", "type")}
    record.update(value=symbol["value"], section_index=symbol["shndx"])
    if (header["type"] in (_ET_EXEC, _ET_DYN) and symbol["type"] in (_STT_FUNC, _STT_OBJECT, _STT_GNU_IFUNC)
            and symbol["shndx"] < _SHN_LORESERVE):
        record["virtual_address"] = symbol["value"]
    return record
