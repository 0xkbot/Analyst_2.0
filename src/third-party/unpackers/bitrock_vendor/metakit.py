"""只读 Metakit 解析；列存储布局参照 ReadKit 1.0（Jean-Claude Wippler，2002）的 decode.tcl。"""

import struct
import zlib

_HEADER = b"JL\x1a\x00"
# 行数 ≤ 7 且列字节数 ≤ 6 时位宽查此表，不按 size*8/rows 计算；0 表示该组合不合法。
_SMALL_WIDTHS = (
    (8, 16, 1, 32, 2, 4), (4, 8, 1, 16, 2, 0), (2, 4, 8, 1, 0, 16), (2, 4, 0, 8, 1, 0),
    (1, 2, 4, 0, 8, 0), (1, 2, 4, 0, 0, 8), (1, 2, 0, 4, 0, 0),
)
_INT_CODES = {8: "b", 16: "h", 32: "i", 64: "q"}
_SUBVIEW = "V"
_VFS_FILE_COLUMNS = frozenset({"name", "size", "contents"})


class _FormatError(Exception):
    """本库唯一的私有解析异常：这段字节按声明结构解析不下去。"""


class _Reader:
    def __init__(self, data: bytes, base: int, length: int) -> None:
        self.data = data
        self.base = base
        self.length = length
        self.position = 0

    def read_bytes(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.length:
            raise _FormatError(f"column range 0x{offset:x}+{size} lies outside the Metakit data")
        return self.data[self.base + offset:self.base + offset + size]

    def read_varint(self) -> int:
        # 7 位一组、高位在前；最高位置 1 的字节结束本数。
        value = 0
        while True:
            if self.position >= self.length:
                raise _FormatError("a variable-length integer runs past the Metakit data")
            byte = self.data[self.base + self.position]
            self.position += 1
            value = value * 128 + (byte & 0x7F)
            if byte & 0x80:
                return value

    def read_pair(self, rows: int) -> tuple[int, int]:
        if rows == 0:
            return 0, 0
        size = self.read_varint()
        return size, self.read_varint() if size else 0

    def read_view(self, layout: list[tuple[str, str, list]]) -> list[dict]:
        rows = self.read_varint()
        columns = [(name, self._read_column(rows, kind, nested)) for name, kind, nested in layout]
        return [{name: values[row] for name, values in columns} for row in range(rows)]

    def _read_column(self, rows: int, kind: str, nested: list[tuple[str, str, list]]) -> list:
        if kind == "I":
            return self._read_integers(rows)
        if kind in ("S", "B"):
            return self._read_blobs(rows, kind == "S")
        if kind == _SUBVIEW:
            return self._read_subviews(rows, nested)
        raise _FormatError(f"column type {kind} is not supported")

    def _read_integers(self, rows: int) -> list[int]:
        size, offset = self.read_pair(rows)
        if size == 0:
            return [0] * rows
        width = _SMALL_WIDTHS[rows - 1][size - 1] if rows <= 7 and size <= 6 else size * 8 // rows
        if width not in (1, 2, 4, 8, 16, 32, 64):
            raise _FormatError(f"integer column of {rows} rows in {size} bytes has no valid width")
        raw = self.read_bytes(offset, (rows * width + 7) // 8)
        if width < 8:
            per_byte = 8 // width
            return [(raw[row // per_byte] >> (row % per_byte * width)) & ((1 << width) - 1) for row in range(rows)]
        return list(struct.unpack(f"<{rows}{_INT_CODES[width]}", raw))

    def _read_blobs(self, rows: int, nul_terminated: bool) -> list[bytes]:
        size, offset = self.read_pair(rows)
        sizes = self._read_integers(rows) if size else [0] * rows
        memo_size, memo_offset = self.read_pair(rows)
        offsets = []
        for item_size in sizes:
            offsets.append(offset)
            offset += item_size
        if memo_size:
            # 大项另存：memo 段逐条给出跳过的行数与该行的 (长度, 偏移)。
            saved = self.position
            self.position = memo_offset
            row = 0
            while self.position < memo_offset + memo_size:
                row += self.read_varint()
                item_size, item_offset = self.read_pair(1)
                if row >= rows:
                    raise _FormatError("a memo entry addresses a row outside its column")
                sizes[row], offsets[row] = item_size, item_offset
                row += 1
            self.position = saved
        trim = 1 if nul_terminated else 0
        return [self.read_bytes(offsets[row], max(sizes[row] - trim, 0)) for row in range(rows)]

    def _read_subviews(self, rows: int, layout: list[tuple[str, str, list]]) -> list[list[dict]]:
        size, offset = self.read_pair(rows)
        if size == 0:
            return [[] for _ in range(rows)]
        saved = self.position
        self.position = offset
        views = []
        for _ in range(rows):
            if self.read_varint() != 0:
                raise _FormatError("a subview does not start with the expected zero marker")
            views.append(self.read_view(layout))
        self.position = saved
        return views


def _parse_layout(text: str) -> list[tuple[str, str, list]]:
    """`dirs[name:S,parent:I,files[...]]` → [(名字, 类型, 子视图布局)]；无类型的列按 S，子视图类型为 V。"""
    stack: list[list] = [[]]
    token = ""
    for character in text + ",":
        if character in ",[]":
            if token:
                name, _, kind = token.partition(":")
                stack[-1].append((name, kind or "S", []))
                token = ""
            if character == "[":
                if not stack[-1]:
                    raise _FormatError(f"Metakit layout {text!r} opens a subview without a name")
                name, _, _ = stack[-1].pop()
                nested: list = []
                stack[-1].append((name, _SUBVIEW, nested))
                stack.append(nested)
            elif character == "]":
                if len(stack) == 1:
                    raise _FormatError(f"Metakit layout {text!r} has unbalanced brackets")
                stack.pop()
        elif not character.isspace():
            token += character
    if len(stack) != 1:
        raise _FormatError(f"Metakit layout {text!r} has unbalanced brackets")
    return stack[0]


def read_root_files(data: bytes, end: int) -> dict[bytes, tuple[int, bytes]]:
    """end 是 Metakit 16 字节尾部之后的文件偏移；返回 VFS 根目录 文件名 → (声明大小, 存储内容)。"""
    if end < 16 or end > len(data):
        raise _FormatError(f"Metakit tail at 0x{end:x} lies outside the file")
    _, length, _, _ = struct.unpack_from(">4I", data, end - 16)
    base = end - 16 - length
    if base < 0 or data[base:base + 4] != _HEADER:
        raise _FormatError(f"no Metakit header at 0x{max(base, 0):x} declared by the tail at 0x{end - 16:x}")
    reader = _Reader(data, base, length + 16)
    _, data_end = struct.unpack(">2I", reader.read_bytes(0, 8))
    _, toc_offset = struct.unpack(">2I", reader.read_bytes(data_end - 8, 8))
    reader.position = toc_offset
    if reader.read_varint() != 0:
        raise _FormatError("the Metakit table of contents does not start with the expected zero marker")
    layout_size = reader.read_varint()
    layout_text = reader.read_bytes(reader.position, layout_size)
    reader.position += layout_size
    try:
        layout = _parse_layout(layout_text.decode("ascii"))
    except UnicodeDecodeError as error:
        raise _FormatError("the Metakit layout is not ASCII") from error
    if not _has_vfs_columns(layout):
        raise _FormatError(f"the Metakit storage is not a VFS (layout {layout_text!r})")
    root = reader.read_view(layout)
    if len(root) != 1:
        raise _FormatError(f"the Metakit root view has {len(root)} rows instead of 1")
    directories = root[0]["dirs"]
    if not directories:
        raise _FormatError("the Metakit VFS has no root directory row")
    return {entry["name"]: (entry["size"], entry["contents"]) for entry in directories[0]["files"]}


def _has_vfs_columns(layout: list[tuple[str, str, list]]) -> bool:
    dirs = next((nested for name, kind, nested in layout if name == "dirs" and kind == _SUBVIEW), [])
    files = next((nested for name, kind, nested in dirs if name == "files" and kind == _SUBVIEW), [])
    return {name for name, _, _ in files} >= _VFS_FILE_COLUMNS


def expand_vfs_file(size: int, stored: bytes) -> bytes | None:
    """长度与声明不同的内容是 zlib 流；展开失败或长度不符返回 None。"""
    if len(stored) == size:
        return stored
    try:
        content = zlib.decompress(stored)
    except Exception:
        return None
    return content if len(content) == size else None
