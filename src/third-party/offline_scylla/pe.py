"""PE 头的有界解析，以及磁盘布局 / 内存布局两种 RVA 视图。data 可以是 bytes 或只读 mmap。"""

import struct
from dataclasses import dataclass

MAX_IMAGE_BYTES = 512 * 1024 * 1024
_MAX_SECTIONS = 96
_MAX_E_LFANEW = 16 * 1024 * 1024

IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_RESOURCE = 2
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_DIRECTORY_ENTRY_SECURITY = 4
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DIRECTORY_ENTRY_TLS = 9
IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10
IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = 11
IMAGE_DIRECTORY_ENTRY_IAT = 12

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


class PEStructureError(Exception):
    """头结构越界或取值不合法；只在包入口折成失败记录。"""


def _unpack_field(layout: str, data: bytes, offset: int, label: str) -> tuple[int, ...]:
    size = struct.calcsize(layout)
    if offset + size > len(data):
        raise PEStructureError(f"{label} 越界：offset=0x{offset:x} size=0x{size:x}")
    return struct.unpack_from(layout, data, offset)


@dataclass(frozen=True)
class DataDirectory:
    rva: int
    size: int
    field_offset: int


@dataclass(frozen=True)
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    header_offset: int

    def contains_rva(self, rva: int) -> bool:
        span = max(self.virtual_size, self.raw_size)
        return span > 0 and self.virtual_address <= rva < self.virtual_address + span


@dataclass(frozen=True)
class PEHeaders:
    pointer_size: int
    image_base: int
    entrypoint_rva: int
    size_of_image: int
    size_of_headers: int
    file_alignment: int
    checksum_offset: int
    symbol_table_offset: int   # FILE_HEADER.PointerToSymbolTable 字段本身的文件偏移
    directories: tuple[DataDirectory, ...]
    sections: tuple[Section, ...]

    def get_directory(self, index: int) -> DataDirectory:
        if index < len(self.directories):
            return self.directories[index]
        return DataDirectory(rva=0, size=0, field_offset=0)

    def find_section(self, rva: int) -> Section | None:
        for section in self.sections:
            if section.contains_rva(rva):
                return section
        return None


def parse_headers(data: bytes) -> PEHeaders:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEStructureError("缺少 DOS MZ 头")
    (pe_offset,) = _unpack_field("<I", data, 0x3C, "e_lfanew")
    if pe_offset > _MAX_E_LFANEW:
        raise PEStructureError(f"e_lfanew 超过上限：0x{pe_offset:x}")
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise PEStructureError("缺少有效 PE 签名")

    _, section_count, _, _, _, optional_size, _ = _unpack_field("<HHIIIHH", data, pe_offset + 4, "IMAGE_FILE_HEADER")
    if section_count == 0 or section_count > _MAX_SECTIONS:
        raise PEStructureError(f"节数量不合法：{section_count}")
    optional_offset = pe_offset + 24
    if optional_offset + optional_size > len(data):
        raise PEStructureError("Optional Header 越界")
    (magic,) = _unpack_field("<H", data, optional_offset, "Optional Header magic")
    if magic == 0x10B:
        pointer_size = 4
        directory_count_offset = optional_offset + 92
    elif magic == 0x20B:
        pointer_size = 8
        directory_count_offset = optional_offset + 108
    else:
        raise PEStructureError(f"不支持的 Optional Header magic：0x{magic:x}")
    directory_offset = directory_count_offset + 4
    if optional_size < directory_offset - optional_offset:
        raise PEStructureError(f"Optional Header 过短：{optional_size}")

    (entrypoint_rva,) = _unpack_field("<I", data, optional_offset + 16, "AddressOfEntryPoint")
    if pointer_size == 4:
        (image_base,) = _unpack_field("<I", data, optional_offset + 28, "ImageBase")
    else:
        (image_base,) = _unpack_field("<Q", data, optional_offset + 24, "ImageBase")
    (file_alignment,) = _unpack_field("<I", data, optional_offset + 36, "FileAlignment")
    size_of_image, size_of_headers = _unpack_field("<II", data, optional_offset + 56, "SizeOfImage/SizeOfHeaders")
    if size_of_image == 0 or size_of_headers == 0:
        raise PEStructureError("SizeOfImage/SizeOfHeaders 不能为零")
    if size_of_image > MAX_IMAGE_BYTES:
        raise PEStructureError(f"SizeOfImage 超过上限：0x{size_of_image:x}")

    (declared_directory_count,) = _unpack_field("<I", data, directory_count_offset, "NumberOfRvaAndSizes")
    available_directory_count = (optional_offset + optional_size - directory_offset) // 8
    directories = []
    for index in range(min(declared_directory_count, available_directory_count, 16)):
        field_offset = directory_offset + index * 8
        directory_rva, directory_size = _unpack_field("<II", data, field_offset, f"DataDirectory[{index}]")
        directories.append(DataDirectory(rva=directory_rva, size=directory_size, field_offset=field_offset))

    section_table = optional_offset + optional_size
    sections = []
    for index in range(section_count):
        offset = section_table + index * 40
        virtual_size, virtual_address, raw_size, raw_offset = _unpack_field(
            "<IIII", data, offset + 8, f"Section Header[{index}]"
        )
        (characteristics,) = _unpack_field("<I", data, offset + 36, f"Section Header[{index}]")
        sections.append(
            Section(
                name=data[offset : offset + 8].rstrip(b"\0").decode("latin1"),
                virtual_address=virtual_address,
                virtual_size=virtual_size,
                raw_offset=raw_offset,
                raw_size=raw_size,
                characteristics=characteristics,
                header_offset=offset,
            )
        )
    return PEHeaders(
        pointer_size=pointer_size,
        image_base=image_base,
        entrypoint_rva=entrypoint_rva,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        file_alignment=file_alignment,
        checksum_offset=optional_offset + 64,
        symbol_table_offset=pe_offset + 12,
        directories=tuple(directories),
        sections=tuple(sections),
    )


@dataclass(frozen=True)
class ImageView:
    """同一份字节按某种布局解释：mapped=True 时 RVA 即文件偏移（内存映像），否则经节表换算。"""

    data: bytes
    headers: PEHeaders
    mapped: bool

    def find_offset(self, rva: int, size: int) -> int | None:
        if self.mapped or rva < self.headers.size_of_headers:
            offset = rva
        else:
            section = self.headers.find_section(rva)
            if section is None:
                return None
            delta = rva - section.virtual_address
            if delta + size > section.raw_size:
                return None
            offset = section.raw_offset + delta
        if offset + size > len(self.data):
            return None
        return offset

    def read_rva(self, rva: int, size: int) -> bytes | None:
        offset = self.find_offset(rva, size)
        if offset is None:
            return None
        return self.data[offset : offset + size]

    def read_ascii(self, rva: int, limit: int) -> str | None:
        offset = self.find_offset(rva, 1)
        if offset is None:
            return None
        end = self.data.find(b"\0", offset, min(len(self.data), offset + limit))
        if end <= offset:
            return None
        raw = self.data[offset:end]
        if any(byte < 0x20 or byte > 0x7E for byte in raw):
            return None
        return raw.decode("ascii")
