import zlib

import pefile
from installer_text import decode_installer_text, render_installer_source

from .decompress import decompress
from .decrypt import decrypt_lame, decrypt_mt
from .opcodes import deassemble_script
from .streams import AutoItParseError, ByteStream

# JB01 carriers share the first 16 bytes of the EA05/EA06 magic.
_AU3_MAGIC = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")
_EA_MAGIC = _AU3_MAGIC + b"AU3!"
_JB01_NAME_FIELD = 3
# The SCRIPT resource starts with _EA_MAGIC and the "EA06" marker; records follow.
_SCRIPT_RESOURCE_HEADER_SIZE = 0x18
_NO_COMMAND_RECORD = ">>>AUTOIT NO CMDEXECUTE<<<"
_TOKENIZED_SCRIPT = ">>>AUTOIT SCRIPT<<<"
_UNICODE_SCRIPT = ">AUTOIT UNICODE SCRIPT<"
_SCRIPT_NAMES = {
    _TOKENIZED_SCRIPT: "script.au3",
    _UNICODE_SCRIPT: "script.au3",
    ">AUTOIT SCRIPT<": "script.au3",
    ">AUTOHOTKEY SCRIPT<": "script.ahk",
    ">AHK WITH ICON<": "script-icon.ahk",
}

_MT_KEYS = {
    "decrypt": decrypt_mt,
    "unicode": False,
    "type": 0x16FA,
    "subtype": (0x29BC, 0xA25E),
    "name": (0x29AC, 0xF25E),
    "size": 0x45AA,
    "crc": 0xC3D2,
    "content": 0x22AF,
}
_VARIANT_KEYS = {
    "EA05": _MT_KEYS,
    "EA06": {
        "decrypt": decrypt_lame,
        "unicode": True,
        "type": 0x18EE,
        "subtype": (0xADBC, 0xB33F),
        "name": (0xF820, 0xF479),
        "size": 0x87BC,
        "crc": 0xA685,
        "content": 0x2477,
    },
    "JB01": _MT_KEYS,
}
_JB01_CHECKSUM_LENGTH_KEY = 0xFAC1


def extract_autoit(data: bytes, limits: dict) -> dict:  # AutoItExtraction
    """Return the first carrier that yields members; a decoy magic must not hide a later valid carrier."""
    observations = []
    carriers = _scan_carriers(data, observations)
    # Resolved only once every scanned carrier has failed to yield members.
    carriers.append(("EA06", None, "RT_RCDATA/SCRIPT"))
    tried_offsets = set()
    for variant, offset, location in carriers:
        members = []
        carrier_observations = []
        try:
            if offset is None:
                offset = _locate_script_resource(data, observations)
                if offset is None or offset in tried_offsets:
                    continue
            tried_offsets.add(offset)
            _read_carrier(data, variant, offset, limits, members, carrier_observations)
        except AutoItParseError as error:
            carrier_observations.append(f"{location}: {variant} carrier structure is damaged ({error}); records after the {len(members)} recovered members were not recovered")
        if members:
            if not any(member["is_control"] for member in members):
                carrier_observations.append(f"{location}: no AutoIt or AutoHotkey script was recovered from this carrier")
            return {"members": members, "observations": carrier_observations}
        if not carrier_observations:
            carrier_observations.append(f"{location}: carrier holds no FILE records")
        observations.extend(carrier_observations)
    if not observations:
        observations.append("input: no EA05, EA06 or JB01 AutoIt carrier found")
    return {"members": [], "observations": observations}


def _scan_carriers(data: bytes, observations: list) -> list:
    """Every magic occurrence as (variant, offset of the carrier body, location)."""
    carriers = []
    position = data.find(_AU3_MAGIC)
    while position >= 0:
        location = f"AutoIt carrier at offset {position:#x}"
        if data.startswith(_EA_MAGIC, position):
            marker_offset = position + len(_EA_MAGIC)
            marker = data[marker_offset: marker_offset + 4]
            if marker in (b"EA05", b"EA06"):
                carriers.append((marker.decode(), marker_offset + 4, location))
            else:
                observations.append(f"{location}: unsupported carrier marker {marker!r}")
        elif data[position + len(_AU3_MAGIC): position + len(_AU3_MAGIC) + 1] == bytes([_JB01_NAME_FIELD]):
            carriers.append(("JB01", position + len(_AU3_MAGIC), location))
        position = data.find(_AU3_MAGIC, position + 1)
    return carriers


def _locate_script_resource(data: bytes, observations: list) -> int | None:
    """File offset of the records inside the RT_RCDATA "SCRIPT" resource, if the input is a PE carrying one."""
    if not data.startswith(b"MZ"):
        return None
    # pefile does not enumerate what it raises on malformed headers; any failure means no usable SCRIPT resource.
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return None
        for type_entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if type_entry.id != pefile.RESOURCE_TYPE["RT_RCDATA"] or not hasattr(type_entry, "directory"):
                continue
            for entry in type_entry.directory.entries:
                if entry.name is None or entry.name.string != b"SCRIPT" or not hasattr(entry, "directory"):
                    continue
                for language_entry in entry.directory.entries:
                    return pe.get_offset_from_rva(language_entry.data.struct.OffsetToData) + _SCRIPT_RESOURCE_HEADER_SIZE
    except Exception as error:
        observations.append(f"RT_RCDATA/SCRIPT: PE resource directory is unreadable ({type(error).__name__}: {error}); "
                            "the SCRIPT resource was not checked")
        return None
    return None


def _read_field_bytes(stream: ByteStream, keys: dict, string_keys: tuple) -> bytes:
    length = stream.u32() ^ string_keys[0]
    seed = length + string_keys[1]
    return keys["decrypt"](stream.get_bytes(length * (2 if keys["unicode"] else 1)), seed)


def _refuse_size(size: int, members: list, limits: dict) -> str | None:
    """Why a member of this many expanded bytes cannot be admitted, or None."""
    if size > limits["max_member_bytes"]:
        return f"{size} expanded bytes exceed max_member_bytes {limits['max_member_bytes']}; member not recovered"
    admitted = sum(len(member["data"]) for member in members)
    if admitted + size > limits["max_total_bytes"]:
        return (
            f"{size} expanded bytes on top of {admitted} admitted exceed max_total_bytes "
            f"{limits['max_total_bytes']}; member not recovered"
        )
    return None


def _read_source_encoding(data: bytes) -> str | None:
    return next((encoding for prefix, encoding in (
        (b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))
        if data.startswith(prefix)), None)


def _read_carrier(data: bytes, variant: str, offset: int, limits: dict, members: list, observations: list) -> None:
    keys = _VARIANT_KEYS[variant]
    decrypt = keys["decrypt"]
    stream = ByteStream(data[offset:])
    if variant == "JB01":
        stream.get_bytes(1)
        length = stream.u32() ^ _JB01_CHECKSUM_LENGTH_KEY
        checksum = sum(decrypt(stream.get_bytes(length), length + keys["crc"]))
    elif variant == "EA05":
        checksum = sum(stream.get_bytes(16))
    else:
        stream.skip_bytes(16)
        checksum = 0

    # Records run until the decrypted tag stops reading "FILE"; trailing overlay bytes are not an error.
    while stream.remaining >= 4 and decrypt(stream.get_bytes(4), keys["type"]) == b"FILE":
        subtype = decode_installer_text(_read_field_bytes(stream, keys, keys["subtype"]),
                                        "utf-16-le" if keys["unicode"] else "ascii")
        # The original filename has no consumer; consuming its length needs no character decoding.
        name_length = stream.u32() ^ keys["name"][0]
        stream.skip_bytes(name_length * (2 if keys["unicode"] else 1))
        if variant != "JB01" and subtype == _NO_COMMAND_RECORD:
            stream.skip_bytes(1)
            stream.skip_bytes((stream.u32() ^ keys["size"]) + 0x18)
            continue
        compression = stream.u8()
        packed_size = stream.u32() ^ keys["size"]
        size = stream.u32() ^ keys["size"]
        if variant == "JB01":
            crc = None
        else:
            crc = stream.u32() ^ keys["crc"]
        stream.skip_bytes(16)  # creation and last-write FILETIMEs

        name = _SCRIPT_NAMES.get(subtype, subtype) if isinstance(subtype, str) else f"resource_{len(members)}"
        if isinstance(subtype, bytes):
            observations.append(f"{name}: resource subtype is undecoded {repr(subtype)}; payload retained")
        is_control = subtype in _SCRIPT_NAMES
        if len(members) >= limits["max_members"]:
            observations.append(f"{name}: max_members {limits['max_members']} reached; this and all later records not recovered")
            return
        refusal = _refuse_size(size, members, limits)
        if refusal is not None:
            stream.skip_bytes(packed_size)
            observations.append(f"{name}: {refusal}")
            continue
        packed = decrypt(stream.get_bytes(packed_size), checksum + keys["content"])
        if crc is not None and crc != zlib.adler32(packed):
            observations.append(f"{name}: compressed resource checksum mismatch; member not recovered")
            continue
        if compression == 0:
            if len(packed) != size:
                observations.append(f"{name}: uncompressed resource is {len(packed)} bytes, not the declared {size}; member not recovered")
                continue
            payload = packed
        elif compression == 1:
            payload = decompress(packed, size)
            if payload is None:
                observations.append(f"{name}: resource does not decompress to the declared {size} bytes; member not recovered")
                continue
        else:
            observations.append(f"{name}: unknown compression flag {compression}; member not recovered")
            continue

        member = {"name": name, "data": payload, "is_control": is_control}
        if is_control:
            if subtype == _TOKENIZED_SCRIPT:
                # Token strings declare UTF-16; malformed units stay in the neutral source_units view.
                payload = deassemble_script(payload).encode("utf-16-le", "surrogatepass")
                encoding = "utf-16-le"
            elif subtype == _UNICODE_SCRIPT:
                encoding = "utf-16-le"
            else:
                encoding = _read_source_encoding(payload)
            if isinstance(decode_installer_text(payload, encoding), bytes):
                observations.append(f"{name}: source not reliably decoded as {encoding or 'unknown ANSI'}; complete byte representation delivered")
            text = render_installer_source(payload, encoding)
            if subtype == _TOKENIZED_SCRIPT:
                text = "; Reconstructed from AutoIt tokens; source offsets refer to reconstructed source, not carrier bytes\n" + text
            member["data"] = text.encode("utf-8")
            refusal = _refuse_size(len(member["data"]), members, limits)
            if refusal is not None:
                observations.append(f"{name}: rendered script: {refusal}")
                continue
        members.append(member)
