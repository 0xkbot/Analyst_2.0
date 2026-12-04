"""MSI 关系表流解码与 File 表成员命名。

串池 `_StringPool`：u32 头的低 31 位是代码页，随后每串一条 (u16 size, u16 refcount)；size == 0 且 refcount != 0 是
≥64KiB 长串，下一条槽位给低 16 位长度，只前进一个串号。串体在 `_StringData` 顺序拼接，串号 0 是合法空串。
`_Columns` 自身是 Table(str)/Number(int2)/Name(str)/Type(int2) 四列表；数据表按列号升序列式存放，串列存串号，
整型列存 type & 0xff 字节、值加 0x8000 / 0x80000000 偏移（负值因此落在偏移之下），0 表示 NULL。

串号越界、串体不全或按代码页解不出的串不能当作空串：下游会把空的 Directory_Parent 读成“已到根”。
完整但解码失败的串保留 bytes；串号越界和串体不全才拒收整行。
"""

import struct

from installer_text import decode_installer_text, find_windows_codec

_STRING_COLUMN = 0x0800
_STRING_POOL = "_StringPool"
_STRING_DATA = "_StringData"
_COLUMNS = "_Columns"
# Windows Installer 系统文件夹属性：Directory 链到这里就以属性名作为路径根，它们的 DefaultDir 只是占位。
_SYSTEM_FOLDERS = frozenset({
    "AdminToolsFolder", "AppDataFolder", "CommonAppDataFolder", "CommonFiles64Folder", "CommonFiles6432Folder",
    "CommonFilesFolder", "DesktopFolder", "FavoritesFolder", "FontsFolder", "LocalAppDataFolder", "MyPicturesFolder",
    "NetHoodFolder", "PersonalFolder", "PrintHoodFolder", "ProgramFiles64Folder", "ProgramFiles6432Folder",
    "ProgramFilesFolder", "ProgramMenuFolder", "RecentFolder", "SendToFolder", "StartMenuFolder", "StartupFolder",
    "System16Folder", "System64Folder", "System6432Folder", "SystemFolder", "TempFolder", "TemplateFolder",
    "WindowsFolder", "WindowsVolume",
})
_ROOT_PLACEHOLDERS = frozenset({"", ".", "SourceDir", "SOURCEDIR"})


def decode_msi_tables(
    streams: dict[str, bytes], table_names: frozenset[str]
) -> tuple[dict[str, list[dict]], list[tuple[str, str]], str | None] | None:
    """Returns tables, per-table recovery observations and codec; missing schema inputs are not a database."""
    if _STRING_POOL not in streams or _STRING_DATA not in streams or _COLUMNS not in streams:
        return None
    strings, codec = _decode_string_pool(streams[_STRING_POOL], streams[_STRING_DATA])
    # 串引用宽度由实际串数派生：超过 0xffff 条才需要 3 字节串号。
    reference_size = 3 if len(strings) > 0xFFFF else 2
    observations: list[tuple[str, str]] = []
    column_rows = _decode_rows(_COLUMNS, [(1, "Table", True), (2, "Number", False), (3, "Name", True), (4, "Type", False)],
                               [reference_size, 2, reference_size, 2], streams[_COLUMNS], strings, observations)
    schema: dict[str, list[tuple[int, str, bool, int]]] = {}
    for index, row in enumerate(column_rows):
        if not isinstance(row["Table"], str) or not row["Table"] or not isinstance(row["Name"], str) or not row["Name"] or row["Number"] is None or row["Type"] is None:
            observations.append((_COLUMNS, f"row {index}: column definition is incomplete; the column is not added to the schema"))
            continue
        width = reference_size if row["Type"] & _STRING_COLUMN else (row["Type"] & 0xFF) or 2
        schema.setdefault(row["Table"], []).append((row["Number"], row["Name"], bool(row["Type"] & _STRING_COLUMN), width))
    if not schema:
        return None
    tables = {}
    for table in sorted(table_names & schema.keys()):
        columns = sorted(schema[table])
        stream = streams.get(table, b"")
        tables[table] = _decode_rows(table, [column[:3] for column in columns], [column[3] for column in columns],
                                     stream, strings, observations)
    return tables, observations, codec


def resolve_member_names(tables: dict[str, list[dict]]) -> dict[str, str]:
    """File key → 成员名：Directory 链 DefaultDir 长名（系统文件夹取属性名）拼文件长名；链断或成环时只取文件长名。"""
    component_directories = {row["Component"]: row.get("Directory_") for row in tables.get("Component", [])
                             if isinstance(row.get("Component"), str)}
    directories = {
        row.get("Directory"): (row.get("Directory_Parent"), row.get("DefaultDir"))
        for row in tables.get("Directory", []) if isinstance(row.get("Directory"), str)
    }
    names = {}
    for row in tables.get("File", []):
        key = row.get("File")
        if not isinstance(key, str) or not key or not isinstance(row.get("FileName"), str):
            continue
        file_name = _select_long_name(row.get("FileName") or "") or key
        segments = _walk_directory(component_directories.get(row.get("Component_")), directories)
        names[key] = "/".join([*segments, file_name]) if segments is not None else file_name
    return names


def _decode_string_pool(pool: bytes, data: bytes) -> tuple[list[str | bytes | None], str | None]:
    codec = find_windows_codec(struct.unpack_from("<I", pool)[0] & 0x7FFFFFFF if len(pool) >= 4 else 0)
    strings: list[str | bytes | None] = [""]
    pool_offset = 4
    data_offset = 0
    while pool_offset + 4 <= len(pool):
        size, reference_count = struct.unpack_from("<HH", pool, pool_offset)
        pool_offset += 4
        if size == 0 and reference_count != 0:
            if pool_offset + 4 > len(pool):
                break
            low, _ = struct.unpack_from("<HH", pool, pool_offset)
            pool_offset += 4
            size = (reference_count << 16) | low
        body = data[data_offset:data_offset + size]
        data_offset += size
        if len(body) < size:
            strings.append(None)
            continue
        strings.append(decode_installer_text(body, codec))
    return strings, codec


def _decode_rows(
    table: str,
    columns: list[tuple[int, str, bool]],
    widths: list[int],
    stream: bytes,
    strings: list[str | bytes | None],
    observations: list[tuple[str, str]],
) -> list[dict]:
    row_width = sum(widths)
    row_count = len(stream) // row_width
    if len(stream) % row_width:
        observations.append((table, f"{len(stream) % row_width} trailing bytes in the table stream do not form a full row (row width {row_width})"))
    column_values = []
    position = 0
    for width in widths:
        column_values.append([
            int.from_bytes(stream[position + index * width:position + (index + 1) * width], "little")
            for index in range(row_count)
        ])
        position += row_count * width
    rows = []
    for index in range(row_count):
        row: dict[str, object] = {}
        for (_, name, is_string), width, values in zip(columns, widths, column_values, strict=True):
            raw = values[index]
            if not is_string:
                row[name] = None if raw == 0 else raw - (0x8000 if width == 2 else 0x80000000)
            elif raw < len(strings) and strings[raw] is not None:
                row[name] = strings[raw]
                if isinstance(strings[raw], bytes):
                    observations.append((table, f"row {index}, column {name}: string {raw} could not be reliably decoded; its full bytes and the row's other fields are kept"))
            else:
                observations.append((table, f"row {index}, column {name}: string {raw} is out of range or its body is incomplete; the whole row is rejected"))
                break
        else:
            rows.append(row)
    return rows


def _select_long_name(raw: str) -> str:
    """`短名|长名` 取长名；DefaultDir 的 `目标:源` 取目标段。"""
    return raw.split(":", 1)[0].split("|", 1)[-1]


def _walk_directory(directory: object, directories: dict) -> list[str] | None:
    if not directory:
        return None
    segments: list[str] = []
    seen = set()
    current = directory
    while current:
        if not isinstance(current, str):
            return None
        if current in _SYSTEM_FOLDERS:
            segments.append(current)
            break
        if current in seen or current not in directories:
            return None
        seen.add(current)
        parent, default_dir = directories[current]
        if not isinstance(default_dir, str):
            return None
        name = _select_long_name(default_dir or "")
        if name not in _ROOT_PLACEHOLDERS:
            segments.append(name)
        current = parent
    return segments[::-1]
