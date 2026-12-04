"""Wise Installation System PE installers: members and the WiseScript.bin control text, or a .WISE section package.

The overlay layout follows SabreTools.Serialization (WiseOverlayHeader): a header of stored-file sizes, then raw
deflate streams each followed by its CRC32 (or, with the PK flag, each behind a ZIP local file header). The files
the header declares come first; Install File actions address the rest relative to where they end.
"""
import ntpath
import struct
import zlib

import pefile

from .script import ByteReader, WiseParseError, literal, parse_script, render_script

_CONTROL_SCRIPT_NAME = "WiseScript.bin.txt"
_SCRIPT_NAME = "WiseScript.bin"
_OVERLAY_LOCATION = "Wise overlay"
_SECTION_NAME = b".WISE"
_FLAG_PK_ZIP = 0x100
_ENDIANNESS_VALUES = frozenset({0x0800, 0x0008})
_ZIP_LOCAL_SIGNATURE = b"PK\x03\x04"
_ZIP_METHOD_STORED = 0
_ZIP_METHOD_DEFLATED = 8
_OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_INPUT_CHUNK = 1 << 16
_OUTPUT_CHUNK = 1 << 20
# .WISE section header: "WIS" offset -> number of leading u32 size values (SabreTools WiseSectionHeader constants).
_SECTION_HEADER_VALUES = {32: 6, 33: 6, 41: 8, 77: 17, 78: 17, 82: 18}
_SECTION_THIRD_ENTRY_INDEX = 8


def extract_wise(data: bytes, limits: dict) -> dict:  # WiseExtraction
    collector = _MemberCollector(limits)
    extraction = {"members": collector.members, "observations": collector.observations}
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as error:
        collector.observe("PE", f"PE structure could not be parsed; no members were recovered: {error}")
        return extraction
    header = _find_overlay_header(data, pe)
    if header is not None:
        _extract_overlay(data, header, collector, extraction)
        return extraction
    sections = [section for section in pe.sections if section.Name.rstrip(b"\0") == _SECTION_NAME]
    if sections:
        _extract_section_package(data, sections[0], collector)
        return extraction
    collector.observe(_OVERLAY_LOCATION, "no Wise overlay header at the PE overlay or behind a PE carried in the resources, "
                      "and no .WISE section; no members were recovered")
    return extraction


class _MemberCollector:
    """Accepts complete members within the limits; every member not accepted leaves one observation."""

    def __init__(self, limits: dict) -> None:
        self.limits = limits
        self.members: list[dict] = []
        self.observations: list[str] = []
        self.names: set[str] = set()
        self.total_bytes = 0
        self.member_limit_reached = False

    def observe(self, location: str, detail: str) -> None:
        self.observations.append(f"{location}: {detail}")

    def find_room(self, name: str) -> int | None:
        """Bytes the next member may expand to; None (with an observation) once max_members is reached."""
        if len(self.members) < self.limits["max_members"]:
            return min(self.limits["max_member_bytes"], self.limits["max_total_bytes"] - self.total_bytes)
        if not self.member_limit_reached:
            self.member_limit_reached = True
            self.observe(name, f"max_members={self.limits['max_members']} reached; this and the following members were not recovered")
        return None

    def accept(self, name: str, payload: bytes) -> str:
        """Delivers the member under a name unique in this extraction (a repeated name gets ~n before its extension),
        so the control text can name exactly one member; returns that name."""
        unique_name = name
        root, extension = ntpath.splitext(name)
        number = 1
        while unique_name in self.names:
            number += 1
            unique_name = f"{root}~{number}{extension}"
        self.names.add(unique_name)
        self.members.append({"name": unique_name, "data": payload})
        self.total_bytes += len(payload)
        return unique_name


def _find_overlay_header(data: bytes, pe: pefile.PE) -> dict | None:
    """The header sits at the PE overlay, or at the overlay of a PE the resources carry (the Wise signing stub
    keeps the real installer in RT_RCDATA and runs it from a temporary copy)."""
    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset is not None and (header := _read_overlay_header(data, overlay_offset)) is not None:
        return header
    for resource_offset in _list_resource_offsets(pe):
        if data[resource_offset:resource_offset + 2] != b"MZ":
            continue
        try:
            inner = pefile.PE(data=data[resource_offset:], fast_load=True)
        except Exception:
            continue
        inner_overlay = inner.get_overlay_data_start_offset()
        if inner_overlay is not None and (header := _read_overlay_header(data, resource_offset + inner_overlay)) is not None:
            return header
    return None


def _list_resource_offsets(pe: pefile.PE) -> list[int]:
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:
        return []
    # pefile only sets the attribute when the resource directory parsed.
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return []
    offsets = []
    pending = list(pe.DIRECTORY_ENTRY_RESOURCE.entries)
    while pending:
        entry = pending.pop()
        if entry.struct.DataIsDirectory:
            pending.extend(entry.directory.entries if hasattr(entry, "directory") else [])
            continue
        try:
            offsets.append(pe.get_offset_from_rva(entry.data.struct.OffsetToData))
        except Exception:
            continue
    return sorted(offsets)


def _read_overlay_header(data: bytes, offset: int) -> dict | None:
    """{is_pk, files: [(name, deflated size, inflated size or None)], end}; None when no plausible header is there."""
    reader = ByteReader(data, offset)
    try:
        name_length = reader.read_u8()
        if name_length:
            dll_name = reader.read_bytes(name_length)
            reader.read_u32()
            if not all(0x20 < byte < 0x7F and byte not in b'\\/:*?"<>|' for byte in dll_name):
                return None
        flags = reader.read_u32()
        # Graphics data and the exit / cancel event script offsets.
        reader.read_bytes(20)
        script_inflated, script_deflated = reader.read_u32(), reader.read_u32()
        stored_sizes = [reader.read_u32() for _ in range(9)]
        final_deflated, final_inflated = reader.read_u32(), reader.read_u32()
        reader.read_u32()
        dib_deflated, dib_inflated = reader.read_u32(), reader.read_u32()
        install_script_deflated = 0
        endianness = reader.read_u16()
        if endianness not in _ENDIANNESS_VALUES:
            # Later builds add the install script size and a character set before the endianness marker.
            reader.offset -= 2
            install_script_deflated = reader.read_u32()
            reader.read_u32()
            endianness = reader.read_u16()
        reader.read_bytes(reader.read_u8())
    except WiseParseError:
        return None
    plausible = (endianness in _ENDIANNESS_VALUES
                 and dib_deflated < len(data) and dib_deflated <= dib_inflated
                 and 0 < script_deflated < len(data) and script_deflated <= script_inflated
                 and stored_sizes[0] < len(data)
                 and 0 < final_deflated < len(data) and final_deflated <= final_inflated)
    if not plausible:
        return None
    names = ("WISE0001.DLL", "CTL3D32.DLL", "FILE0004", "Ocxreg32.EXE", "PROGRESS.DLL", "FILE0007", "FILE0008", "FILE0009", "FILE000A")
    files = [("WiseColors.dib", dib_deflated, dib_inflated), (_SCRIPT_NAME, script_deflated, script_inflated),
             *((name, size, None) for name, size in zip(names, stored_sizes, strict=True)),
             ("INSTALL_SCRIPT", install_script_deflated, None), ("FILE00XX.DAT", final_deflated, final_inflated)]
    return {"is_pk": bool(flags & _FLAG_PK_ZIP), "files": [file for file in files if file[1]], "end": reader.offset}


def _extract_overlay(data: bytes, header: dict, collector: _MemberCollector, extraction: dict) -> None:
    is_pk = header["is_pk"]
    script_bound = collector.limits["max_member_bytes"]
    position = header["end"]
    entry = _read_entry(data, position, is_pk, script_bound)
    script = None
    for name, span, inflated_size in header["files"]:
        # A size slot holds a stored file only when the next stream spans exactly that many bytes; builds reuse
        # some slots for other values.
        if entry is None or entry["end"] - position != span:
            continue
        name = entry.get("zip_name") or name
        if name == _SCRIPT_NAME:
            script = _take_payload(entry, name, inflated_size, collector, script_bound)
        elif (room := collector.find_room(name)) is not None and (payload := _take_payload(entry, name, inflated_size, collector, room)) is not None:
            collector.accept(name, payload)
        position = entry["end"]
        entry = _read_entry(data, position, is_pk, script_bound)
    if script is None:
        collector.observe(_SCRIPT_NAME, f"the installation script stored after the overlay header at 0x{header['end']:x} was not recovered; "
                          "install members and the control text were not obtained")
        return
    try:
        parsed = parse_script(script)
    except WiseParseError as error:
        collector.observe(_SCRIPT_NAME, f"script header could not be parsed ({error}); install members and the control text were not obtained")
        return
    if "stop" in parsed:
        collector.observe(_SCRIPT_NAME, f"parsing stopped: {parsed['stop']}; actions after it and the members they install were not recovered")
    member_names = _extract_script_members(data, position, is_pk, parsed["actions"], collector)
    _attach_control_script(render_script(parsed, member_names), collector, extraction)


def _extract_script_members(data: bytes, base: int, is_pk: bool, actions: list[dict], collector: _MemberCollector) -> dict[int, list[str]]:
    """Install File, billboard and dialog data addressed relative to the end of the header-declared files.

    Scripts install the same stored data from several branches; it is extracted once and every action that
    addresses it names that one member."""
    member_names: dict[int, list[str]] = {}
    names_by_start: dict[int, str] = {}
    for action in actions:
        if "install" in action:
            install = action["install"]
            try:
                name = install["destination"].decode("ascii")
            except UnicodeDecodeError:
                name = f"install_file@0x{action['offset']:x}"
                collector.observe(name, f"destination {literal(install['destination'])} is not ASCII; the member is delivered under its script offset")
            targets = [(name, install)]
        else:
            targets = [(f"{action['name'].replace(' ', '')}@0x{action['offset']:x}_{index}", {**entry, "crc32": 0})
                       for index, entry in enumerate(action.get("deflate_entries", []))]
        for name, entry in targets:
            if entry["deflate_start"] in names_by_start:
                member_names.setdefault(action["offset"], []).append(names_by_start[entry["deflate_start"]])
                continue
            room = collector.find_room(name)
            if room is None:
                return member_names
            if entry["inflated_size"] > room:
                collector.observe(name, f"declared size {entry['inflated_size']} exceeds the {room} bytes still allowed by "
                                  f"max_member_bytes / max_total_bytes; not extracted")
                continue
            stored = _read_entry(data, base + entry["deflate_start"], is_pk, room)
            if stored is None:
                collector.observe(name, f"data at overlay offset 0x{base + entry['deflate_start']:x} is corrupt or truncated; not extracted")
                continue
            if not is_pk:
                # The script's checksum; the one after the stream sometimes sits a padding byte later.
                stored = {**stored, "crc32": entry["crc32"]}
            # A matching checksum settles the data; some builds declare a size the data does not have.
            payload = _take_payload(stored, name, None if stored["crc32"] else entry["inflated_size"], collector, room)
            if payload is not None:
                names_by_start[entry["deflate_start"]] = collector.accept(name, payload)
                member_names.setdefault(action["offset"], []).append(names_by_start[entry["deflate_start"]])
    return member_names


def _read_entry(data: bytes, offset: int, is_pk: bool, bound: int) -> dict | None:
    """One stored file at offset: {end, data (absent when the output exceeds bound), crc32 (when stored), zip_name}.
    None when the stream is corrupt or truncated."""
    if not is_pk:
        entry = _inflate(data, offset, bound)
        if entry is None or entry["end"] + 4 > len(data):
            return None
        return {**entry, "crc32": struct.unpack_from("<I", data, entry["end"])[0], "end": entry["end"] + 4}
    reader = ByteReader(data, offset)
    try:
        if reader.read_bytes(4) != _ZIP_LOCAL_SIGNATURE:
            return None
        reader.read_bytes(4)
        method = reader.read_u16()
        reader.read_bytes(4)
        crc32, packed_size = reader.read_u32(), reader.read_u32()
        reader.read_u32()
        name_length, extra_length = reader.read_u16(), reader.read_u16()
        zip_name = reader.read_bytes(name_length)
        reader.read_bytes(extra_length)
    except WiseParseError:
        return None
    if method == _ZIP_METHOD_DEFLATED:
        entry = _inflate(data, reader.offset, bound)
    elif method == _ZIP_METHOD_STORED and reader.offset + packed_size <= len(data):
        stored = data[reader.offset:reader.offset + packed_size]
        entry = {"end": reader.offset + packed_size, **({"data": stored} if packed_size <= bound else {})}
    else:
        return None
    if entry is None:
        return None
    try:
        return {**entry, "crc32": crc32, "zip_name": zip_name.decode("ascii")}
    except UnicodeDecodeError:
        return {**entry, "crc32": crc32}


def _inflate(data: bytes, offset: int, bound: int) -> dict | None:
    """Raw deflate stream at offset: {end, data (absent when the output exceeds bound)}; None if corrupt or truncated.
    The whole stream is consumed either way so the next stored file can be located."""
    decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
    view = memoryview(data)
    output = bytearray()
    size = 0
    position = offset
    while not decompressor.eof:
        if position >= len(data):
            return None
        pending = view[position:position + _INPUT_CHUNK]
        position += len(pending)
        while pending and not decompressor.eof:
            try:
                chunk = decompressor.decompress(pending, _OUTPUT_CHUNK)
            except Exception:
                return None
            pending = decompressor.unconsumed_tail
            size += len(chunk)
            if size <= bound:
                output += chunk
    end = position - len(decompressor.unused_data)
    return {"end": end, "data": bytes(output)} if size <= bound else {"end": end}


def _take_payload(entry: dict, name: str, declared_size: int | None, collector: _MemberCollector, room: int) -> bytes | None:
    """The complete data of a read entry, or None with an observation (over the limits, CRC or size mismatch)."""
    if "data" not in entry or len(entry["data"]) > room:
        collector.observe(name, f"expanded data exceeds the {room} bytes still allowed by max_member_bytes / max_total_bytes; not extracted")
        return None
    payload = entry["data"]
    if entry["crc32"] and zlib.crc32(payload) != entry["crc32"]:
        collector.observe(name, "CRC32 stored with the data does not match it; discarded")
        return None
    if declared_size is not None and len(payload) != declared_size:
        collector.observe(name, f"expanded to {len(payload)} bytes but {declared_size} were declared; discarded")
        return None
    return payload


def _attach_control_script(text: str, collector: _MemberCollector, extraction: dict) -> None:
    if text.count("=b'") + text.count('=b"'):
        collector.observe(_CONTROL_SCRIPT_NAME, "the script declares no code page; non-ASCII fields are kept as bytes literals")
    size = len(text.encode("utf-8"))
    room = collector.find_room(_CONTROL_SCRIPT_NAME)
    if room is None:
        return
    if size > room:
        collector.observe(_CONTROL_SCRIPT_NAME, f"control text of {size} bytes exceeds the {room} bytes still allowed by "
                          "max_member_bytes / max_total_bytes; not delivered")
        return
    collector.total_bytes += size
    extraction["control_script"] = {"name": _CONTROL_SCRIPT_NAME, "text": text, "encoding": "utf-8"}


def _extract_section_package(data: bytes, section, collector: _MemberCollector) -> None:
    """Wise for Windows Installer packages: stored entries each followed by their CRC32, the MSI last and ending the
    section (SabreTools WiseSectionHeader). Entries are anchored from the section end and checked by CRC32."""
    location = ".WISE section"
    start = section.PointerToRawData
    raw_end = min(start + section.SizeOfRawData, len(data))
    if raw_end - start < 4 * 7:
        collector.observe(location, "section is too short for its header; no members were recovered")
        return
    values = struct.unpack_from("<7I", data, start)
    value_count = next((count for offset, count in _SECTION_HEADER_VALUES.items()
                        if data[start + offset:start + offset + 3] == b"WIS"), 7)
    third = struct.unpack_from("<I", data, start + 4 * _SECTION_THIRD_ENTRY_INDEX)[0] if value_count > _SECTION_THIRD_ENTRY_INDEX else 0
    entries = [("package.msi", values[6]), ("entry_3", third), ("entry_2", values[1]), ("entry_1", values[5])]
    ends = sorted({raw_end, min(start + section.Misc_VirtualSize, raw_end)}, reverse=True)
    msi_size = entries[0][1]
    anchor = next((end for end in ends if 4 < msi_size <= end - start and _check_stored(data, end - msi_size, msi_size)
                   and data[end - msi_size:end - msi_size + 8] == _OLE_SIGNATURE), None)
    if anchor is None:
        collector.observe(location, f"no MSI entry of {msi_size} bytes with a matching CRC32 ends the section; "
                          "no members were recovered; the section header strings are not interpreted")
        return
    position = anchor
    recovered = []
    for name, size in entries:
        if not size:
            continue
        position -= size
        if position < start or not _check_stored(data, position, size):
            collector.observe(name, f"entry of {size} bytes before offset 0x{position + size:x} fails its CRC32 check; "
                              "it and the entries before it were not recovered")
            break
        recovered.append((name, data[position:position + size - 4]))
    for name, payload in reversed(recovered):
        room = collector.find_room(name)
        if room is None:
            return
        if len(payload) > room:
            collector.observe(name, f"{len(payload)} bytes exceed the {room} bytes still allowed by max_member_bytes / max_total_bytes; not extracted")
            continue
        collector.accept(name, payload)
    collector.observe(location, "header strings and the data before the entries are not interpreted; no control text is produced for this layout")


def _check_stored(data: bytes, offset: int, size: int) -> bool:
    return zlib.crc32(data[offset:offset + size - 4]) == struct.unpack_from("<I", data, offset + size - 4)[0]
