"""In-memory Inno Setup extraction: installer members plus the neutral ISS / IFPS control text."""
import re

from installer_text import decode_installer_text

from ._ifps_actions import recover_function_actions
from .archive import FullEncryptionUnsupported, InnoArchive
from .ifps import TC, Operand
from .structures import InnoParseError

_ARCHIVE_LOCATION = "[Setup]"
_COMPILED_CODE_LOCATION = "[CompiledCode]"
_CONTROL_SCRIPT_NAME = "install_script.iss"
_COMPILED_CODE_HEADER = (
    "[CompiledCode]\n"
    "; Action calls disassembled from the [Code] section Pascal Script (IFPS bytecode): variables are GlobalVar/Argument/LocalVar slots, "
    "not resolved paths; @0xNN is a bytecode offset. Not source code."
)
# SetupRegistryEntry.Hive (high bit already masked off).
_HIVE_NAMES = {0: "HKCR", 1: "HKCU", 2: "HKLM", 3: "HKU", 4: "HKPD", 5: "HKCC", 6: "HKDD"}
_REGISTRY_TYPE_NAMES = {0: "none", 1: "string", 2: "expandsz", 3: "dword", 4: "binary", 5: "multisz", 6: "qword"}
# The compiler stores dword / qword ValueData as text: "$<hex>" for literals, the original expression otherwise.
# Delphi StrToInt also accepts "0x" and decimal.
_REGISTRY_INTEGER = re.compile(r"([+-]?)(?:(?:\$|0[xX])([0-9A-Fa-f]+)|([0-9]+))")
_REGISTRY_INTEGER_BITS = {"dword": 32, "qword": 64}


def extract_inno(data: bytes, limits: dict) -> dict:  # InnoExtraction
    try:
        archive = InnoArchive(data, limits["max_total_bytes"])
    except FullEncryptionUnsupported:
        return _build_archive_observation("setup headers are fully encrypted (Inno 6.5+); no member or setup script is recoverable")
    except InnoParseError as error:
        return _build_archive_observation(f"setup loader or setup metadata could not be parsed: {error}")

    observations: list[str] = []
    extraction: dict = {"members": [], "observations": observations}
    if archive.setup_info.Codec is None:
        observations.append("[Setup]: the code page of ANSI control fields is not confirmed by the structure; non-ASCII fields keep a reversible byte representation; language code pages are only a clue")
    for file in archive.files:
        if file.setup is not None and isinstance(file.setup.Destination, bytes):
            observations.append(f"{file.path}: original destination name {repr(file.setup.Destination)} could not be reliably decoded; the member is delivered under its data location")
    member_quota = limits["max_members"]
    byte_quota = limits["max_total_bytes"]
    if control_script := _build_control_script(archive, limits, observations):
        extraction["control_script"] = control_script
        member_quota -= 1
        byte_quota -= len(control_script["text"].encode("utf-8"))

    accepted = []
    omitted = []
    for file in archive.files:
        if file.dupe:
            continue
        if file.encrypted:
            observations.append(f"{file.path}: member chunk is password-encrypted; not decrypted")
        elif file.size > limits["max_member_bytes"]:
            observations.append(f"{file.path}: declared size {file.size} exceeds max_member_bytes={limits['max_member_bytes']}; not extracted")
        elif file.offset + file.size > limits["max_total_bytes"]:
            observations.append(f"{file.path}: member ends at offset {file.offset + file.size} of its solid chunk, beyond max_total_bytes={limits['max_total_bytes']}; not extracted")
        elif len(accepted) >= member_quota:
            omitted.append(file.path)
        elif file.size > byte_quota:
            observations.append(f"{file.path}: declared size {file.size} exceeds the remaining max_total_bytes budget {byte_quota}; not extracted")
        else:
            accepted.append(file)
            byte_quota -= file.size
    if omitted:
        observations.append(f"{_ARCHIVE_LOCATION}: {len(omitted)} members not extracted after max_members={limits['max_members']} was reached, starting with {omitted[0]!r}")

    # One decompression bound per chunk, covering every accepted member stored in it.
    chunk_spans: dict[tuple[int, int], int] = {}
    for file in accepted:
        key = (file.chunk_offset, file.chunk_length)
        chunk_spans[key] = max(chunk_spans.get(key, 0), file.offset + file.size)
    for file in accepted:
        try:
            payload = archive.read_file_and_check(file, chunk_spans[file.chunk_offset, file.chunk_length])
        except InnoParseError as error:
            observations.append(f"{file.path}: read, decompression or checksum failed: {error}")
            continue
        extraction["members"].append({"name": file.path, "data": bytes(payload)})
    return extraction


def _build_archive_observation(detail: str) -> dict:  # InnoExtraction
    return {"members": [], "observations": [f"{_ARCHIVE_LOCATION}: {detail}"]}


def _build_control_script(archive: InnoArchive, limits: dict, observations: list[str]) -> dict | None:
    """Joins complete units (one ISS section, or the action calls of one IFPS function) while the UTF-8 text fits
    the member byte limits; every unit left out is reported as a control observation."""
    units = _iss_section_units(archive.setup_info, observations) + _compiled_code_units(archive, limits, observations)
    if not units:
        return None
    byte_limit = min(limits["max_member_bytes"], limits["max_total_bytes"])
    text = f"; Inno analysis text (UTF-8); setup_encoding={archive.setup_info.Codec or 'unknown ANSI'}\n; Fields use Python str/bytes literals; bytes are not confirmed paths. IFPS ANSI constants have an independent unknown code page.\n"
    kept = 0
    header_written = False
    for index, (location, block) in enumerate(units):
        if location == _COMPILED_CODE_LOCATION and not header_written:
            block = f"{_COMPILED_CODE_HEADER}\n{block}"
            header_written = True
        candidate = f"{text}\n{block}" if text else block
        if len(candidate.encode("utf-8")) > byte_limit:
            observations.append(f"{location}: control script would exceed {byte_limit} bytes; {len(units) - index} of {len(units)} control units from here on are not included")
            break
        text = candidate
        kept += 1
    if not kept:
        return None
    return {"name": _CONTROL_SCRIPT_NAME, "text": text, "encoding": "utf-8"}


def _iss_section_units(setup, observations: list[str]) -> list[tuple[str, str]]:
    units = []
    for section, entries in (("[Run]", setup.RunEntries), ("[UninstallRun]", setup.UninstallRunEntries)):
        if rows := [entry for entry in entries if entry.Name]:
            lines = [section] + [
                f'Filename: {repr(entry.Name)}; Parameters: {repr(entry.Parameters)}; '
                f'WorkingDir: {repr(entry.WorkingDir)}'
                for entry in rows
            ]
            units.append((section, "\n".join(lines)))
            for index, entry in enumerate(rows):
                if any(isinstance(value, bytes) for value in (entry.Name, entry.Parameters, entry.WorkingDir)):
                    observations.append(f"{section}: entry {index} contains undecoded fields; original bytes and remaining fields retained")
    if rows := [entry for entry in setup.RegistryEntries if entry.Key]:
        lines = ["[Registry]"] + [_registry_line(entry, setup.Codec, observations) for entry in rows]
        units.append(("[Registry]", "\n".join(lines)))
    if rows := [icon for icon in setup.Icons if icon.Name]:
        lines = ["[Icons]"] + [f'Name: {repr(icon.Name)}; Filename: {repr(icon.FileName)}' for icon in rows]
        units.append(("[Icons]", "\n".join(lines)))
    return units


def _registry_line(entry, codec: str | None, observations: list[str]) -> str:
    """One ISS [Registry] line; an entry whose ValueData cannot be shown for its ValueType keeps its other fields
    and gets a control observation instead of a ValueData field."""
    type_name = _REGISTRY_TYPE_NAMES.get(entry.Type)
    # 16-bit installers store no value name.
    value_name = getattr(entry, "Name", "")
    root = _HIVE_NAMES.get(entry.Hive, f"HIVE{entry.Hive}")
    line = f'Root: {root}; Subkey: {repr(entry.Key)}'
    if type_name is not None:
        line += f"; ValueType: {type_name}"
    line += f'; ValueName: {repr(value_name)}'
    if isinstance(entry.Key, bytes) or isinstance(value_name, bytes):
        observations.append(f"[Registry]: {root} key/name not reliably decoded; complete bytes retained")
    if type_name == "none":
        return line
    entry_label = f"entry {root}\\{entry.Key} value {value_name!r}"
    if type_name is None:
        observations.append(f"[Registry]: {entry_label}: unknown ValueType {entry.Type}")
        return f'{line}; ValueDataRaw: {repr(bytes(entry.Value))}'
    text = decode_installer_text(bytes(entry.Value), codec)
    if type_name == "binary":
        # Unicode builds keep one byte per UTF-16 unit; ANSI builds keep the bytes themselves.
        if codec == "utf-16le" and (isinstance(text, bytes) or any(ord(character) > 0xFF for character in text)):
            observations.append(f"[Registry]: {entry_label}: binary ValueData holds a character above 0xFF")
            return f'{line}; ValueDataRaw: {repr(bytes(entry.Value))}'
        data = (text.encode("latin1") if codec == "utf-16le" else bytes(entry.Value)).hex(" ")
    elif isinstance(text, bytes):
        observations.append(f"[Registry]: {entry_label}: {type_name} ValueData not reliably decoded as {codec or 'unknown ANSI'}; raw bytes retained")
        return f'{line}; ValueDataRaw: {repr(text)}'
    elif type_name in _REGISTRY_INTEGER_BITS:
        bits = _REGISTRY_INTEGER_BITS[type_name]
        match = _REGISTRY_INTEGER.fullmatch(text)
        number = None
        if match:
            sign, hex_digits, decimal_digits = match.groups()
            if hex_digits:
                number = int(hex_digits, 16)
            # 21 significant digits exceed any qword, and int() rejects decimal strings beyond 4300 digits.
            elif len(significant := decimal_digits.lstrip("0")) <= 20:
                number = int(significant or "0")
            if number is not None and sign == "-":
                number = -number
        # The compiler stores a literal as $hex only when it could fold the expression; anything else ({cm:...},
        # {code:...}) is the unevaluated source text and is shown as such. Negative literals are stored as the
        # two's complement the installer writes.
        if number is None or not -(1 << (bits - 1)) <= number < (1 << bits):
            data = text
        else:
            data = str(number & ((1 << bits) - 1))
    else:
        # multisz parts may be stored NUL-separated (trailing NULs only terminate) or with the literal {break} constant.
        data = text.rstrip("\0").replace("\0", "{break}") if type_name == "multisz" else text
    return f'{line}; ValueData: {repr(data)}'


def _compiled_code_units(archive: InnoArchive, limits: dict, observations: list[str]) -> list[tuple[str, str]]:
    try:
        ifps = archive.parse_ifps()
    except InnoParseError as error:
        observations.append(f"{_COMPILED_CODE_LOCATION}: IFPS bytecode could not be parsed: {error}")
        return []
    if ifps is None:
        return []
    bodies = [function for function in ifps.functions if function.body]
    units = []
    instructions = 0
    unrecovered = []
    for index, function in enumerate(bodies):
        if index >= limits["max_ifps_functions"] or instructions + len(function.body) > limits["max_ifps_instructions"]:
            observations.append(f"{_COMPILED_CODE_LOCATION}: IFPS recovery stopped before function {function.name}: {index} of {len(bodies)} code functions ({instructions} instructions) recovered within max_ifps_functions={limits['max_ifps_functions']}, max_ifps_instructions={limits['max_ifps_instructions']}")
            break
        instructions += len(function.body)
        if any(isinstance(operand, Operand) and operand.value is not None
               and operand.value.type.code in (TC.AnsiString, TC.PChar, TC.WideString, TC.UnicodeString, TC.Char, TC.WideChar)
               and (isinstance(operand.value.value, bytes) or isinstance(operand.value.value, str)
                    and any(0xD800 <= ord(character) <= 0xDFFF for character in operand.value.value))
               for instruction in function.body for operand in instruction.operands):
            observations.append(f"{_COMPILED_CODE_LOCATION}: function {function.name!r} contains undecoded or malformed string constants; constants and call structure retained")
        try:
            actions = recover_function_actions(function)
        except InnoParseError:
            unrecovered.append(function.name)
            continue
        if actions:
            lines = [
                f"{action.statement}  ; kind={action.action_kind} flags={','.join(action.native_flags)}"
                .replace("\r", " ").replace("\n", " ")
                for action in actions
            ]
            units.append((_COMPILED_CODE_LOCATION, "\n".join(lines)))
    if unrecovered:
        observations.append(f"{_COMPILED_CODE_LOCATION}: {f"stack layout of {len(unrecovered)} IFPS functions could not be traced; their calls are not included: " + ', '.join(unrecovered)}")
    return units
