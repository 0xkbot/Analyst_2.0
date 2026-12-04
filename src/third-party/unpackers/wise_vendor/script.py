"""WiseScript.bin: the compiled Wise installation script, parsed into actions and rendered as neutral analysis text.

Layout follows REWise (wisescript.c) and SabreTools.Serialization (WiseScript reader): a fixed header, then
language-dependent string tables, then one opcode byte per action followed by its operands. Strings are
NUL-terminated ANSI without a declared code page.
"""
import struct

# Before the URL / log path / font strings: 5 unknown bytes, two offsets, 4 unknown bytes and the build datetime,
# then 16 unknown bytes, the installation password (NUL-terminated, each byte inverted) and 5 unknown bytes.
_HEADER_LEADING_BYTES = 21
_HEADER_PRE_PASSWORD_BYTES = 16
_HEADER_POST_PASSWORD_BYTES = 5
_HEADER_GAP_BYTES = 6
_HEADER_UNKNOWN_STRINGS = 7
_TEXTS_PER_LANGUAGE = 55
# Wise internal actions are Call DLL Function (0x09) with no DLL; arguments are one 0x7F-separated string per language.
_ARGUMENT_SEPARATOR = b"\x7f"
# Call DLL Function flag 0x02: start a block (if the function returns true / while loop) closed by End (0x08).
_CALL_STARTS_BLOCK = 0x02
_INTERNAL_FUNCTIONS = {
    b"f0": ("Add Directory to PATH", ("flags", "directory")),
    b"f1": ("Add to AUTOEXEC.BAT", ("flags", "file", "text", "search_text", "comment", "line_number")),
    b"f2": ("Add to CONFIG.SYS", ("flags", "file", "text", "search_text", "comment", "line_number")),
    b"f3": ("Add to SYSTEM.INI", ("device",)),
    b"f8": ("Read INI Value", ("flags", "variable", "pathname", "section", "item", "default")),
    b"f9": ("Get Registry Key Value", ("flags", "variable", "key", "default", "value_name", "root")),
    b"f10": ("Register Font", ("font_file", "font_name")),
    b"f11": ("Win32 System Directory", ("variable",)),
    b"f12": ("Check Configuration", ("flags", "message", "title")),
    b"f13": ("Search for File", ("flags", "variable", "file_name", "file_name", "message")),
    b"f15": ("Read/Write Binary File", ("flags", "pathname", "variable", "offset", "max_length")),
    b"f16": ("Set Variable", ("flags", "variable", "value")),
    b"f17": ("Get Environment Variable", ("flags", "variable", "environment", "default")),
    b"f19": ("Check if File/Dir Exists", ("flags", "pathname", "message", "title")),
    b"f20": ("Set File Attributes", ("flags", "pathname")),
    b"f21": ("Set Files/Buffers", ("minimum_files", "minimum_buffers")),
    b"f22": ("Find File in Path", ("flags", "variable", "file_name", "default", "search_directories", "description")),
    b"f23": ("Check Disk Space", ("flags", "reserve_space", "status_variable", "component_variables")),
    b"f25": ("Insert Line into Text File", ("flags", "file", "text", "search_text", "comment", "line_number")),
    b"f27": ("Parse String", ("flags", "source", "pattern_position", "variable_1", "variable_2")),
    b"f28": ("Exit Installation", ()),
    b"f29": ("Self-Register OCXs/DLLs", ("flags", "description")),
    b"f30": ("Install DirectX Components", ("flags", "root_path", "library_path")),
    b"f31": ("Wizard Block", ("flags", "direction_variable", "display_variable")),
    b"f33": ("Read/Update Text File", ("flags", "variable", "pathname", "language_strings")),
    b"f34": ("Post to HTTP Server", ("flags", "url", "post_data")),
    b"f35": ("Prompt for Filename", ("flags", "variable", "default_extension", "title", "filter")),
    b"f36": ("Start/Stop Service", ("flags", "service_name")),
    b"f38": ("Check HTTP Connection", ("url", "win32_error_text_variable", "win32_error_number_variable",
                                       "win16_error_text_variable", "win16_error_number_variable")),
}
# Edit Registry root is FlagsAndRoot & 0x1F, in the order of the Wise root list.
_REGISTRY_ROOT_MASK = 0x1F
_REGISTRY_ROOTS = {0: "HKCR", 1: "HKCU", 2: "HKLM", 3: "HKU", 4: "HKCC", 5: "HKDD"}


class WiseParseError(Exception):
    """Wise overlay or script bytes that cannot be parsed further."""


class ByteReader:
    def __init__(self, data: bytes, offset: int) -> None:
        self.data = data
        self.offset = offset

    def read_bytes(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            raise WiseParseError(f"{size} bytes at 0x{self.offset:x} run past the end (0x{len(self.data):x})")
        value = self.data[self.offset:self.offset + size]
        self.offset += size
        return value

    def read_u8(self) -> int:
        return self.read_bytes(1)[0]

    def read_u16(self) -> int:
        return struct.unpack("<H", self.read_bytes(2))[0]

    def read_u32(self) -> int:
        return struct.unpack("<I", self.read_bytes(4))[0]

    def read_string(self) -> bytes:
        end = self.data.find(b"\0", self.offset)
        if end < 0:
            raise WiseParseError(f"string at 0x{self.offset:x} has no NUL terminator")
        value = self.data[self.offset:end]
        self.offset = end + 1
        return value

    def read_strings(self, count: int) -> list[bytes]:
        return [self.read_string() for _ in range(count)]


def parse_script(script: bytes) -> dict:
    """{header, actions, stop (only when the action list ends before the script does)}.

    Each action is {offset, op, name, fields: [(key, rendered value)]}; Install File carries `install` and the
    billboard / dialog actions carry `deflate_entries` for the extractor. A parse error ends the action list and
    keeps the actions before it; a header that cannot be parsed raises WiseParseError.
    """
    reader = ByteReader(script, 0)
    header = _parse_header(reader)
    actions: list[dict] = []
    parsed = {"header": header, "actions": actions}
    new_event_skip = None
    while reader.offset < len(script):
        offset = reader.offset
        op = reader.read_u8()
        try:
            if op == 0x18:
                # New Event: some builds follow the opcode with 6 extra bytes, others with none; the first
                # occurrence decides for the whole script (REWise workaround, cause unknown).
                if new_event_skip is None:
                    new_event_skip = 6 if reader.offset < len(script) and script[reader.offset] == 0 else 0
                reader.read_bytes(new_event_skip)
                action = {"name": "New Event", "fields": []}
            elif op == 0x1B:
                # A run of 0x1B bytes is one no-op.
                while reader.offset < len(script) and script[reader.offset] == 0x1B:
                    reader.offset += 1
                action = {"name": "Include Script", "fields": []}
            elif op in _PARSERS:
                action = _PARSERS[op](reader, header["language_count"])
            else:
                parsed["stop"] = f"unknown opcode 0x{op:02x} at script offset 0x{offset:x}"
                return parsed
        except WiseParseError as error:
            parsed["stop"] = f"opcode 0x{op:02x} at script offset 0x{offset:x}: {error}"
            return parsed
        actions.append({"offset": offset, "op": op, **action})
    return parsed


def _parse_header(reader: ByteReader) -> dict:
    reader.read_bytes(_HEADER_LEADING_BYTES + _HEADER_PRE_PASSWORD_BYTES)
    password = bytes(~byte & 0xFF for byte in reader.read_string())
    reader.read_bytes(_HEADER_POST_PASSWORD_BYTES)
    url, log_path, font = reader.read_strings(3)
    reader.read_bytes(_HEADER_GAP_BYTES)
    language_count = reader.read_u8()
    if language_count == 0:
        raise WiseParseError("script header declares no language")
    reader.read_strings(_HEADER_UNKNOWN_STRINGS)
    if language_count > 1:
        # Language selection dialog texts, then a name and a code per language.
        reader.read_strings(2)
        languages = reader.read_strings(language_count * 2)
    else:
        languages = reader.read_strings(1)
    # Installer UI message texts; they carry no installation action.
    reader.read_strings(_TEXTS_PER_LANGUAGE * language_count)
    fields = [("log_path", literal(log_path)), ("url", literal(url)), ("font", literal(font))]
    if password:
        fields.append(("password", literal(password)))
    return {"fields": fields,
            "languages": [literal(language) for language in languages], "language_count": language_count}


def _parse_install_file(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u16()
    deflate_start, deflate_end = reader.read_u32(), reader.read_u32()
    reader.read_bytes(4)
    inflated_size = reader.read_u32()
    reader.read_bytes(20)
    crc32 = reader.read_u32()
    destination = reader.read_string()
    descriptions = reader.read_strings(language_count)
    source = reader.read_string()
    fields = [("destination", literal(destination)), ("size", str(inflated_size)), ("crc32", f"0x{crc32:08x}"),
              ("flags", f"0x{flags:04x}")]
    if source:
        fields.append(("source", literal(source)))
    return {"name": "Install File", "fields": fields + _language_fields("description", descriptions),
            "install": {"deflate_start": deflate_start, "deflate_end": deflate_end, "inflated_size": inflated_size,
                        "crc32": crc32, "destination": destination}}


def _parse_display_message(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u8()
    texts = reader.read_strings(language_count * 2)
    fields = [("flags", f"0x{flags:02x}")]
    for index in range(language_count):
        suffix = f"[{index}]" if language_count > 1 else ""
        fields += [(f"title{suffix}", literal(texts[index * 2])), (f"text{suffix}", literal(texts[index * 2 + 1]))]
    return {"name": "Display Message", "fields": fields}


def _parse_user_defined_step(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u8()
    return {"name": "User Defined Action Step",
            "fields": [*_language_fields("line", reader.read_strings(language_count)), ("flags", f"0x{flags:02x}")]}


def _parse_billboard(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u16()
    reader.read_bytes(4)
    entries = [_read_deflate_entry(reader) for _ in range(language_count)]
    # An optional 0x00 terminator follows.
    if reader.offset < len(reader.data) and reader.data[reader.offset] == 0:
        reader.offset += 1
    return {"name": "Display Billboard", "fields": [("flags", f"0x{flags:04x}")], "deflate_entries": entries}


def _parse_end(reader: ByteReader, language_count: int) -> dict:
    operand = reader.read_u8()
    return {"name": "End", "fields": [("operand", str(operand))] if operand else []}


def _parse_call_dll(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u8()
    dll_path, function_name, operand, return_variable = reader.read_strings(4)
    arguments = reader.read_strings(language_count)
    block = {"opens_block": True} if flags & _CALL_STARTS_BLOCK else {}
    if not dll_path and function_name in _INTERNAL_FUNCTIONS:
        name, keys = _INTERNAL_FUNCTIONS[function_name]
        fields = []
        for index, argument in enumerate(arguments):
            suffix = f"[{index}]" if len(arguments) > 1 else ""
            fields += [(f"{keys[position] if position < len(keys) else f'argument_{position}'}{suffix}", literal(part))
                       for position, part in enumerate(argument.split(_ARGUMENT_SEPARATOR))]
        return {"name": name, "fields": [*fields, ("call_flags", f"0x{flags:02x}")], **block}
    fields = [("dll", literal(dll_path)), ("function", literal(function_name))]
    if operand:
        fields.append(("operand", literal(operand)))
    if return_variable:
        fields.append(("return_variable", literal(return_variable)))
    fields += _language_fields("arguments", arguments)
    return {"name": "Call DLL Function", "fields": [*fields, ("flags", f"0x{flags:02x}")], **block}


def _parse_edit_registry(reader: ByteReader, language_count: int) -> dict:
    flags_and_root = reader.read_u8()
    data_type = reader.read_u8()
    key, value, value_name = reader.read_strings(3)
    root = flags_and_root & _REGISTRY_ROOT_MASK
    return {"name": "Edit Registry", "fields": [
        ("root", _REGISTRY_ROOTS.get(root, f"root_{root}")), ("key", literal(key)), ("value_name", literal(value_name)),
        ("value", literal(value)), ("data_type", str(data_type)), ("flags", f"0x{flags_and_root & ~_REGISTRY_ROOT_MASK & 0xFF:02x}")]}


def _parse_condition(name: str, opens_block: bool):
    def parse(reader: ByteReader, language_count: int) -> dict:
        flags = reader.read_u8()
        variable, value = reader.read_strings(2)
        action = {"name": name, "fields": [("variable", literal(variable)), ("value", literal(value)), ("flags", f"0x{flags:02x}")]}
        return {**action, "opens_block": True} if opens_block else action
    return parse


def _parse_bare(name: str):
    def parse(reader: ByteReader, language_count: int) -> dict:
        return {"name": name, "fields": []}
    return parse


def _parse_strings(name: str, keys: tuple[str, ...]):
    def parse(reader: ByteReader, language_count: int) -> dict:
        return {"name": name, "fields": [(key, literal(value)) for key, value in zip(keys, reader.read_strings(len(keys)), strict=True)]}
    return parse


def _parse_flagged_strings(name: str, keys: tuple[str, ...]):
    def parse(reader: ByteReader, language_count: int) -> dict:
        flags = reader.read_u8()
        fields = [(key, literal(value)) for key, value in zip(keys, reader.read_strings(len(keys)), strict=True)]
        return {"name": name, "fields": [*fields, ("flags", f"0x{flags:02x}")]}
    return parse


def _parse_copy_local_file(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u16()
    reader.read_bytes(40)
    destination = reader.read_string()
    descriptions = reader.read_strings(language_count + 1)
    source = reader.read_string()
    return {"name": "Copy Local File", "fields": [("destination", literal(destination)), ("source", literal(source)),
                                                  ("flags", f"0x{flags:04x}"), *_language_fields("description", descriptions)]}


def _parse_custom_dialog_set(reader: ByteReader, language_count: int) -> dict:
    entry = _read_deflate_entry(reader)
    display_variable, name = reader.read_strings(2)
    return {"name": "Custom Dialog Set", "fields": [("display_variable", literal(display_variable)), ("dialog", literal(name))],
            "deflate_entries": [entry]}


def _parse_play_multimedia(reader: ByteReader, language_count: int) -> dict:
    flags = reader.read_u8()
    reader.read_bytes(4)
    return {"name": "Play Multimedia File", "fields": [("pathname", literal(reader.read_string())), ("flags", f"0x{flags:02x}")]}


def _read_deflate_entry(reader: ByteReader) -> dict:
    return {"deflate_start": reader.read_u32(), "deflate_end": reader.read_u32(), "inflated_size": reader.read_u32()}


def _language_fields(key: str, values: list[bytes]) -> list[tuple[str, str]]:
    if len(values) == 1:
        return [(key, literal(values[0]))] if values[0] else []
    return [(f"{key}[{index}]", literal(value)) for index, value in enumerate(values) if value]


def literal(value: bytes) -> str:
    """ASCII text as a Python str literal; anything else stays a bytes literal (the code page is not declared)."""
    try:
        return repr(value.decode("ascii"))
    except UnicodeDecodeError:
        return repr(value)


_PARSERS = {
    0x00: _parse_install_file,
    0x02: _parse_bare("No Operation"),
    0x03: _parse_display_message,
    0x04: _parse_user_defined_step,
    0x05: _parse_strings("Edit INI File", ("pathname", "section", "values")),
    0x06: _parse_billboard,
    0x07: _parse_flagged_strings("Execute Program", ("pathname", "command_line", "default_directory")),
    0x08: _parse_end,
    0x09: _parse_call_dll,
    0x0A: _parse_edit_registry,
    0x0B: _parse_flagged_strings("Delete File", ("pathname",)),
    0x0C: _parse_condition("If/While", True),
    0x0D: _parse_bare("Else"),
    0x0F: _parse_bare("Start User Defined Action"),
    0x10: _parse_bare("End User Defined Action"),
    0x11: _parse_strings("Create Directory", ("pathname",)),
    0x12: _parse_copy_local_file,
    0x14: _parse_custom_dialog_set,
    0x15: _parse_flagged_strings("Get System Information", ("variable", "pathname")),
    0x16: _parse_strings("Get Temporary Filename", ("variable",)),
    0x17: _parse_play_multimedia,
    0x19: _parse_flagged_strings("Install ODBC Driver", ("operand_1", "operand_2", "operand_3")),
    0x1A: _parse_flagged_strings("Config ODBC Data Source", ("file_format", "connection_string")),
    0x1C: _parse_strings("Add Text to INSTALL.LOG", ("text",)),
    0x1D: _parse_strings("Rename File/Directory", ("old_pathname", "new_name")),
    0x1E: _parse_flagged_strings("Open/Close INSTALL.LOG", ("log_name",)),
    0x23: _parse_condition("ElseIf", False),
    0x24: _parse_bare("Unknown 0x24"),
    0x25: _parse_bare("Unknown 0x25"),
    0x30: _parse_flagged_strings("Unknown 0x30", ("operand_1", "operand_2")),
}


def render_script(parsed: dict, member_names: dict[int, list[str]]) -> str:
    """One action per line with its script offset; If/While and block-starting calls indent until End.

    member_names maps an action offset to the names its extracted data was delivered under.
    """
    header = parsed["header"]
    languages = " ".join(f"language={language}" for language in header["languages"])
    lines = [
        "; Wise installation script (WiseScript.bin) analysis text (UTF-8); source_encoding=unknown ANSI",
        "; Fields use Python str/bytes literals; bytes literals are non-ASCII fields kept undecoded. %NAME% are Wise variables, not resolved paths.",
        "; member= names the delivered installer member that an action's data was extracted to.",
        f"; header: {_join_fields(header['fields'])} {languages}",
    ]
    depth = 0
    for action in parsed["actions"]:
        if action["op"] == 0x08:
            depth = max(depth - 1, 0)
        indent = "    " * (max(depth - 1, 0) if action["op"] in (0x0D, 0x23) else depth)
        fields = action["fields"] + [("member", repr(name)) for name in member_names.get(action["offset"], [])]
        text = _join_fields(fields)
        lines.append(f"{indent}@0x{action['offset']:x} {action['name']}{' ' + text if text else ''}")
        if action.get("opens_block"):
            depth += 1
    if "stop" in parsed:
        lines.append(f"; script parsing stopped: {parsed['stop']}; the remaining actions are not shown")
    return "\n".join(lines) + "\n"


def _join_fields(fields: list[tuple[str, str]]) -> str:
    return " ".join(f"{key}={value}" for key, value in fields)
