"""BitRock InstallBuilder：运行时 Metakit VFS 给出 cookfs 载荷末端与 project.xml。
cookfs 页、CFS2.200 索引与大文件分片的格式知识参照 bitrock-unpacker 0.1.2（vpetrigo，MIT）。"""

import bz2
import codecs
import functools
import lzma
import re
import struct
import zlib

import pefile
from installer_text import render_installer_source

from .metakit import _FormatError, expand_vfs_file, read_root_files

# Metakit 尾部与 Authenticode 证书之间是 BitRock 尾标：16 字节压缩标签 + 32 字节串。
_TRAILER_TAG = b"bitrock-"
_TRAILER_SIZE = 48
# 证书表按 8 字节对齐，签名时在尾标后补至多 7 个 NUL。
_CERTIFICATE_ALIGNMENT = 8
_COOKFS_SUFFIX_SIZE = 16
_COOKFS_MAGIC = b"CFS0002"
_INDEX_MAGIC = b"CFS2.200"
_END_OFFSET_PATTERN = re.compile(r"(?:^|\s)-endoffset\s+(\d+)(?:\s|$)")
_XML_ENCODING_PATTERN = re.compile(rb"<\?xml[^>]*?encoding\s*=\s*[\"']([A-Za-z0-9._-]+)")
_CHUNK_PATTERN = re.compile(r"(.+)___bitrockBigFile(\d+)")
_PAGE_DECODERS = {
    1: (0, lambda: zlib.decompressobj(-15)),
    2: (4, bz2.BZ2Decompressor),  # bzip2 页在压缩流前有 4 字节原长
    255: (0, lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE)),
}
_PAGE_CACHE_SIZE = 16
_PROJECT_FILE = b"project.xml"
_COOKFS_INFO_FILE = b"cookfsinfo.txt"
_CONTROL_SCRIPT_NAME = "project.xml"


class _MemberCollector:
    def __init__(self, limits: dict) -> None:
        self.limits = limits
        self.members: list[dict] = []
        self.observations: list[str] = []
        self.count = 0
        self.total_bytes = 0

    def check_room(self, name: str, size: int) -> bool:
        """成员数已满由调用方停止遍历；这里只判单项与总量字节。"""
        if size > self.limits["max_member_bytes"]:
            self.observations.append(f"{name}: declared size {size} exceeds max_member_bytes={self.limits['max_member_bytes']}; not recovered")
            return False
        if self.total_bytes + size > self.limits["max_total_bytes"]:
            self.observations.append(
                f"{name}: declared size {size} exceeds the remaining max_total_bytes quota {self.limits['max_total_bytes'] - self.total_bytes}; not recovered")
            return False
        return True

    def count_member(self, size: int) -> None:
        self.count += 1
        self.total_bytes += size


def extract_bitrock(data: bytes, limits: dict) -> dict:  # BitRockExtraction
    collector = _MemberCollector(limits)
    extraction: dict = {"members": collector.members, "observations": collector.observations}
    try:
        vfs_files = read_root_files(data, _find_vfs_end(data))
    except _FormatError as error:
        collector.observations.append(f"runtime Metakit VFS: {error}; neither members nor project.xml were obtained")
        return extraction
    _attach_control_script(extraction, collector, vfs_files.get(_PROJECT_FILE))
    end_offset = _read_cookfs_end(collector, vfs_files.get(_COOKFS_INFO_FILE))
    if end_offset is None:
        return extraction
    try:
        page_ranges, index = _read_cookfs_layout(data, end_offset)
        entries, escaped_names = _parse_index(_expand_page(index, limits["max_total_bytes"]))
    except _FormatError as error:
        collector.observations.append(f"cookfs archive ending at 0x{end_offset:x}: {error}; no members were recovered")
        return extraction
    collector.observations.extend(f"{path}: the index name is not valid UTF-8 and is delivered with backslash escapes" for path in escaped_names)
    _collect_members(data, collector, page_ranges, entries)
    return extraction


def _find_vfs_end(data: bytes) -> int:
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as error:
        raise _FormatError(f"PE structure is corrupt: {type(error).__name__}: {error}") from error
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    security = directories[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]] if len(directories) > 4 else None
    if security is not None and 0 < security.VirtualAddress <= len(data):
        padding = data[max(security.VirtualAddress - _CERTIFICATE_ALIGNMENT + 1, 0):security.VirtualAddress]
        end = security.VirtualAddress - (len(padding) - len(padding.rstrip(b"\0")))
    else:
        end = len(data)
    trailer = end - _TRAILER_SIZE
    if trailer < 0 or data[trailer:trailer + len(_TRAILER_TAG)] != _TRAILER_TAG:
        raise _FormatError(f"no BitRock trailer in the {_TRAILER_SIZE} bytes before 0x{end:x}")
    return trailer


def _attach_control_script(extraction: dict, collector: _MemberCollector, stored: tuple[int, bytes] | None) -> None:
    if stored is None:
        collector.observations.append("project.xml is absent from the runtime VFS root; the control script was not obtained")
        return
    content = expand_vfs_file(*stored)
    if content is None:
        collector.observations.append("project.xml in the runtime VFS could not be expanded to its declared size; the control script was not obtained")
        return
    text = render_installer_source(content, _find_xml_encoding(content))
    size = len(text.encode("utf-8"))
    if not collector.check_room(_CONTROL_SCRIPT_NAME, size):
        return
    collector.count_member(size)
    extraction["control_script"] = {"name": _CONTROL_SCRIPT_NAME, "text": text, "encoding": "utf-8"}


def _find_xml_encoding(content: bytes) -> str | None:
    """XML 1.0 §4.3.3：BOM 优先，其次声明；两者都没有即 UTF-8。未知声明返回 None。"""
    if content.startswith(codecs.BOM_UTF8):
        return "utf-8"
    if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    match = _XML_ENCODING_PATTERN.match(content)
    if match is None:
        return "utf-8"
    try:
        return codecs.lookup(match.group(1).decode("ascii")).name
    except LookupError:
        return None


def _read_cookfs_end(collector: _MemberCollector, stored: tuple[int, bytes] | None) -> int | None:
    if stored is None:
        collector.observations.append("cookfsinfo.txt is absent from the runtime VFS root; the cookfs payload was not located and no members were recovered")
        return None
    content = expand_vfs_file(*stored)
    match = _END_OFFSET_PATTERN.search(content.decode("ascii", "replace")) if content is not None else None
    if match is None:
        collector.observations.append("cookfsinfo.txt in the runtime VFS declares no -endoffset; the cookfs payload was not located and no members were recovered")
        return None
    return int(match.group(1))


def _read_cookfs_layout(data: bytes, end: int) -> tuple[list[tuple[int, int]], bytes]:
    """[页][页 MD5 × n][页长 × n][索引][16 字节尾标] → 每页 (偏移, 长度) 与索引块。"""
    if end < _COOKFS_SUFFIX_SIZE or end > len(data):
        raise _FormatError("the declared end lies outside the file")
    suffix = data[end - _COOKFS_SUFFIX_SIZE:end]
    if suffix[9:] != _COOKFS_MAGIC:
        raise _FormatError(f"no {_COOKFS_MAGIC.decode()} suffix")
    index_size, page_count = struct.unpack_from(">II", suffix)
    index_offset = end - _COOKFS_SUFFIX_SIZE - index_size
    sizes_offset = index_offset - 4 * page_count
    first_page = sizes_offset - 16 * page_count
    if first_page < 0:
        raise _FormatError(f"index of {index_size} bytes and {page_count} page records do not fit before the suffix")
    page_sizes = struct.unpack_from(f">{page_count}I", data, sizes_offset)
    first_page -= sum(page_sizes)
    if first_page < 0:
        raise _FormatError(f"{page_count} pages totalling {sum(page_sizes)} bytes do not fit before the page table")
    page_ranges = []
    for size in page_sizes:
        page_ranges.append((first_page, size))
        first_page += size
    return page_ranges, data[index_offset:index_offset + index_size]


def _expand_page(raw: bytes, bound: int) -> bytes:
    if not raw:
        raise _FormatError("empty page")
    if raw[0] == 0:
        return raw[1:]
    if raw[0] not in _PAGE_DECODERS:
        raise _FormatError(f"page compression {raw[0]} is not supported")
    skip, create_decoder = _PAGE_DECODERS[raw[0]]
    decoder = create_decoder()
    try:
        output = decoder.decompress(raw[1 + skip:], bound + 1)
    except Exception as error:
        raise _FormatError(f"page compression {raw[0]} stream is corrupt: {type(error).__name__}: {error}") from error
    if len(output) > bound:
        raise _FormatError(f"page expands beyond {bound} bytes")
    if not decoder.eof:
        raise _FormatError(f"page compression {raw[0]} stream is truncated")
    return output


def _parse_index(index: bytes) -> tuple[list[tuple[str, list[tuple[int, int, int]]]], list[str]]:
    """CFS2.200：目录 = 子项数 + 子项；子项 = 名长、名、NUL、mtime、块数（-1 为子目录）、(页, 页内偏移, 长度) × 块数。"""
    if not index.startswith(_INDEX_MAGIC):
        raise _FormatError(f"the index does not start with {_INDEX_MAGIC.decode()}")
    position = len(_INDEX_MAGIC)

    def read(layout: str) -> tuple:
        nonlocal position
        size = struct.calcsize(layout)
        if position + size > len(index):
            raise _FormatError("the index is truncated")
        values = struct.unpack_from(layout, index, position)
        position += size
        return values

    entries = []
    escaped_names = []
    stack = [("", read(">I")[0])]
    while stack:
        prefix, remaining = stack[-1]
        if remaining == 0:
            stack.pop()
            continue
        stack[-1] = (prefix, remaining - 1)
        (name_length,) = read(">B")
        name, _, block_count = read(f">{name_length}sxQi")
        try:
            path = prefix + name.decode("utf-8")
        except UnicodeDecodeError:
            path = prefix + name.decode("utf-8", "backslashreplace")
            escaped_names.append(path)
        if block_count == -1:
            stack.append((path + "/", read(">I")[0]))
        elif block_count < 0:
            raise _FormatError(f"{path} declares {block_count} blocks")
        else:
            flat = read(f">{3 * block_count}I")
            entries.append((path, [flat[offset:offset + 3] for offset in range(0, len(flat), 3)]))
    return entries, escaped_names


def _collect_members(data: bytes, collector: _MemberCollector, page_ranges: list[tuple[int, int]],
                     entries: list[tuple[str, list[tuple[int, int, int]]]]) -> None:
    @functools.lru_cache(maxsize=_PAGE_CACHE_SIZE)
    def read_page(page: int) -> bytes:
        offset, size = page_ranges[page]
        return _expand_page(data[offset:offset + size], collector.limits["max_total_bytes"])

    chunks: dict[str, dict[int, list[tuple[int, int, int]]]] = {}
    files = []
    for path, blocks in entries:
        match = _CHUNK_PATTERN.fullmatch(path)
        if match is None:
            files.append((path, blocks))
        else:
            chunks.setdefault(match.group(1), {})[int(match.group(2))] = blocks
    for position, (path, blocks) in enumerate(files):
        if collector.count >= collector.limits["max_members"]:
            collector.observations.append(
                f"max_members={collector.limits['max_members']} reached; {path} and the following {len(files) - position - 1} members were not recovered")
            break
        parts = chunks.pop(path, {})
        if sorted(parts) != list(range(1, len(parts) + 1)):
            collector.observations.append(f"{path}: big-file chunks {sorted(parts)} are not numbered contiguously from 1; not recovered")
            continue
        blocks = blocks + [block for number in sorted(parts) for block in parts[number]]
        size = sum(length for _, _, length in blocks)
        if not collector.check_room(path, size):
            continue
        try:
            content = b"".join(_read_block(read_page, len(page_ranges), block) for block in blocks)
        except _FormatError as error:
            collector.observations.append(f"{path}: {error}; not recovered")
            continue
        collector.count_member(size)
        collector.members.append({"name": path, "data": content})
    base_paths = {path for path, _ in files}
    for path, parts in chunks.items():
        if path not in base_paths:
            collector.observations.append(f"{path}: {len(parts)} big-file chunks have no base file in the index; not recovered")


def _read_block(read_page, page_count: int, block: tuple[int, int, int]) -> bytes:
    page, offset, size = block
    if page >= page_count:
        raise _FormatError(f"block references page {page} of {page_count}")
    content = read_page(page)
    if offset + size > len(content):
        raise _FormatError(f"block {offset}+{size} lies outside page {page} of {len(content)} bytes")
    return content[offset:offset + size]
