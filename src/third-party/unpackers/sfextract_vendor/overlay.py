"""Setup Factory 7/8（含 9.x、10.x）PE overlay 与 irsetup.dat 文件表解析。

成员经调用方的 collector 接纳（解压、CRC 与限额都在那里）；本模块只按格式结构定位成员字节。
irsetup.dat 内的依赖模块表和文件表都是 CArchive 列表，按 carchive 读取。
"""

import functools
import struct
from itertools import cycle
from operator import xor

import pefile

from . import carchive

COMPRESSION_NONE = "none"
COMPRESSION_PKWARE = "pkware"
COMPRESSION_LZMA = "lzma"
COMPRESSION_LZMA2 = "lzma2"

SCRIPT_MEMBER_NAME = "irsetup.dat"

_SF7_SIGNATURE = b"\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7"
_SF8_SIGNATURE = b"\xe0\xe0\xe1\xe1\xe2\xe2\xe3\xe3\xe4\xe4\xe5\xe5\xe6\xe6\xe7\xe7"
_INSTALLER_NAME = "irsetup.exe"
_LUA_DLL_NAME = "lua5.1.dll"
_XORED_PREFIX_BYTES = 2000

# CSetupFileData 记录布局，只在几段含义未知的定长字节块与 AppUserModelID 串上不同。SF8 签名下不依赖版本号，
# 三种布局逐个解析，按成员数据是否正好止于 data_end 选出（见 _extract_table_members）。
_SF7_TABLE_LAYOUT = {"size_bytes": 4, "attribute_tail_bytes": 37, "shortcut_bytes": 10, "has_app_user_model_id": False}
_SF8_TABLE_LAYOUT = {"size_bytes": 8, "attribute_tail_bytes": 61, "shortcut_bytes": 10, "has_app_user_model_id": False}
_SF93_TABLE_LAYOUT = {"size_bytes": 8, "attribute_tail_bytes": 61, "shortcut_bytes": 11, "has_app_user_model_id": False}
_SF97_TABLE_LAYOUT = {"size_bytes": 8, "attribute_tail_bytes": 61, "shortcut_bytes": 11, "has_app_user_model_id": True}
_SF8_SIGNATURE_LAYOUTS = (_SF97_TABLE_LAYOUT, _SF93_TABLE_LAYOUT, _SF8_TABLE_LAYOUT)
# 证书表按 8 字节对齐，成员数据终点与证书表起点之间最多 7 字节填充。
_CERTIFICATE_ALIGNMENT = 8

class _Cursor:
    """越界读取不抛异常：置 overrun 并返回空字节，由调用方在使用读到的值前检查。"""

    def __init__(self, data: bytes, position: int):
        self.data = data
        self.position = position
        self.overrun = False

    def remaining(self) -> int:
        return len(self.data) - self.position

    def read(self, size: int) -> bytes:
        if size < 0 or size > self.remaining():
            self.overrun = True
            self.position = len(self.data)
            return b""
        chunk = self.data[self.position : self.position + size]
        self.position += size
        return chunk

    def unpack(self, layout: str) -> int:
        size = struct.calcsize("<" + layout)
        return struct.unpack("<" + layout, self.read(size).ljust(size, b"\x00"))[0]


def _decode_string(string: dict) -> str:
    if string["encoding"] == "utf-16le":
        return string["raw"].decode("utf-16le", "surrogatepass")
    return _decode_name(string["raw"])


def _decode_name(raw_name: bytes) -> str:
    # ANSI 代码页不随归档记录；非 UTF-8 时用可逆的 latin-1 保住原字节。
    try:
        return raw_name.decode("utf-8")
    except UnicodeDecodeError:
        return raw_name.decode("latin-1")


def parse_setup_factory(pe: pefile.PE, collector) -> None:
    try:
        overlay = pe.get_overlay() or b""
        overlay_start = pe.get_overlay_data_start_offset()
    except Exception as error:
        collector.record_observation("overlay", f"the PE section table cannot locate the overlay; no members were recovered: {type(error).__name__}: {error}")
        return
    # 成员数据止于 overlay 内的证书表起点；未签名时止于文件尾。用于在多个可解析布局中选出正好闭合的那个。
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    if security.Size and overlay_start is not None and overlay_start <= security.VirtualAddress <= overlay_start + len(overlay):
        data_end = security.VirtualAddress - overlay_start
    else:
        data_end = len(overlay)
    try:
        if overlay.startswith(_SF8_SIGNATURE):
            _parse_sf8(overlay, data_end, collector)
        elif overlay.startswith(_SF7_SIGNATURE) and len(overlay) >= 12 and struct.unpack_from("<I", overlay, 8)[0] > 100:
            # SF5/6 在签名后是很小的文件数；SF7 是异或后 irsetup.exe 的尺寸。
            _parse_sf7(overlay, data_end, collector)
        else:
            collector.record_observation("overlay", "the PE overlay is not a Setup Factory 7/8 carrier; no members were recovered")
    except carchive.IrsetupParseError as error:
        # 文件表的布局候选在 _parse_file_table 内探测收口，能到这里的只有依赖模块表；它读不下去时其后成员的跨度都未知。
        collector.record_observation(
            SCRIPT_MEMBER_NAME, f"the irsetup.dat structure could not be read: {error}; the overlay positions of the dependency files and of the file-table members cannot be determined, so none of them were recovered"
        )


def _read_special_file(cursor: _Cursor, name: str, xored: bool, size_layout: str, collector) -> bool:
    data = cursor.read(cursor.unpack(size_layout))
    if cursor.overrun:
        collector.record_observation(name, "overlay is truncated at this member; this member and all following members were not recovered")
        return False
    if xored and len(data) >= 2:
        key = bytes(map(xor, data[:2], b"MZ"))
        data = bytes(map(xor, data[:_XORED_PREFIX_BYTES], cycle(key))) + data[_XORED_PREFIX_BYTES:]
    collector.accept_member(name, data, COMPRESSION_NONE, len(data), 0)
    return True


def _parse_sf7(overlay: bytes, data_end: int, collector) -> None:
    cursor = _Cursor(overlay, len(_SF7_SIGNATURE) + 1)
    if not _read_special_file(cursor, _INSTALLER_NAME, True, "I", collector):
        return
    count = cursor.unpack("I")
    scripts = []
    for index in range(count):
        raw_name = cursor.read(260).split(b"\x00", 1)[0]
        packed_size = cursor.unpack("I")
        crc = cursor.unpack("I")
        packed = cursor.read(packed_size)
        name = _decode_name(raw_name)
        if cursor.overrun:
            collector.record_observation(
                name, f"overlay is truncated at member {index + 1}/{count}; this member, the following members and the file-table members were not recovered"
            )
            return
        data = collector.accept_member(name, packed, COMPRESSION_PKWARE, None, crc)
        if name == SCRIPT_MEMBER_NAME:
            scripts.append(data)
    for script in scripts:
        _extract_table_members(script, COMPRESSION_PKWARE, cursor, [_SF7_TABLE_LAYOUT], data_end, collector)


def _detect_compression(cursor: _Cursor) -> str | None:
    head = cursor.data[cursor.position : cursor.position + 2]
    if head == b"\x00\x06":
        return COMPRESSION_PKWARE
    if head == b"\x5d\x00":
        return COMPRESSION_LZMA
    if head[:1] == b"\x18":
        return COMPRESSION_LZMA2
    return None


def _parse_sf8(overlay: bytes, data_end: int, collector) -> None:
    cursor = _Cursor(overlay, 26)
    if not _read_special_file(cursor, _INSTALLER_NAME, True, "q", collector):
        return
    count = cursor.unpack("I")
    if count > 1000:
        # 数值过大说明这里是 lua5.1.dll 的 64 位尺寸，不是文件数。
        cursor.position -= 4
        if not _read_special_file(cursor, _LUA_DLL_NAME, False, "q", collector):
            return
        count = cursor.unpack("I")
    scripts = []
    for index in range(count):
        raw_name = cursor.read(264).split(b"\x00", 1)[0]
        packed_size = cursor.unpack("q")
        crc = cursor.unpack("I")
        cursor.read(4)
        compression = _detect_compression(cursor)
        packed = cursor.read(packed_size)
        name = _decode_name(raw_name)
        if cursor.overrun:
            collector.record_observation(
                name, f"overlay is truncated at member {index + 1}/{count}; this member, the following members and the file-table members were not recovered"
            )
            return
        if compression is None:
            collector.record_observation(name, "unknown compression signature; this member was not recovered")
            continue
        data = collector.accept_member(name, packed, compression, None, crc)
        if name == SCRIPT_MEMBER_NAME:
            scripts.append((data, compression))
    for script, compression in scripts:
        _extract_table_members(script, compression, cursor, _SF8_SIGNATURE_LAYOUTS, data_end, collector)


def _parse_file_record(data: bytes, position: int, layout: dict) -> dict:
    """CSetupFileData 对象：返回 {entry, end}，entry 为 {name, unpacked_size, packed_size, crc, compressed}。"""
    position = carchive.read_schema(data, position) + 1  # 记录首字节
    base_name = carchive.read_mfc_string(data, carchive.skip_mfc_strings(data, position, 1))  # 跳过源路径
    position = carchive.skip_mfc_strings(data, base_name["end"], 4) + 2  # 源目录、后缀、运行期目录、描述
    unpacked_size = carchive.read_integer(data, position, layout["size_bytes"], "expanded size")
    position += layout["size_bytes"] + 1 + layout["attribute_tail_bytes"]
    destination_directory = carchive.read_mfc_string(data, position)
    position = carchive.skip_mfc_strings(data, destination_directory["end"] + layout["shortcut_bytes"], 5) + 1  # 快捷方式位置、注释、描述、参数、工作目录
    position = carchive.skip_mfc_strings(data, position, 1) + 7  # 图标路径
    if layout["has_app_user_model_id"]:
        position = carchive.skip_mfc_strings(data, position, 1)  # 快捷方式 AppUserModelID
    position = carchive.skip_mfc_strings(data, position + 1, 1) + 3  # 是否注册字体、字体注册名
    compressed = carchive.read_integer(data, position, 1, "compressed flag") != 0
    position += 1 + 12  # 属性标志、强制属性、包元数据
    position += 2 + 2 * carchive.read_integer(data, position, 2, "word list count")
    position = carchive.skip_mfc_strings(data, position, 1)  # 条件
    position = carchive.skip_counted_strings(data, position, "install-type count")  # 所属安装类型
    position = carchive.skip_counted_strings(data, carchive.skip_mfc_strings(data, position, 1), "package count")  # 其后一串、所属包
    position = carchive.skip_mfc_strings(data, position, 1)  # 备注
    packed_size = carchive.read_integer(data, position, layout["size_bytes"], "stored size")
    crc = carchive.read_integer(data, position + layout["size_bytes"], 4, "CRC32")
    position += layout["size_bytes"] + 4 + 1  # 记录尾字节
    name = _decode_string(destination_directory) + "\\" + _decode_string(base_name)
    return {"entry": {"name": name, "unpacked_size": unpacked_size, "packed_size": packed_size, "crc": crc, "compressed": compressed},
            "end": position}


def _parse_file_table(script: bytes, layout: dict) -> dict:
    """返回 {status, entries}；entries 按声明顺序，按该布局读不下去时 status 为 False（布局候选的探测处）。"""
    records = carchive.iterate_declared_list(script, b"CSetupFileData", functools.partial(_parse_file_record, layout=layout))
    try:
        entries = [record["object"]["entry"] for record in records if "object" in record]
    except carchive.IrsetupParseError:
        return {"status": False}
    return {"status": True, "entries": entries}


def _read_dependency_files(script: bytes, cursor: _Cursor, collector) -> bool:
    """读过 overlay 中位于文件表成员之前的依赖模块文件并交出；返回其后文件表成员的位置是否确定。

    文件按依赖模块及其文件对象的声明顺序首尾相接；样本里两个尺寸总是相等且原样存放，
    尺寸不等时压缩形态未知，字节跨度无法确定，停在这里而不按错位的偏移读文件表成员。
    """
    records = carchive.iterate_declared_list(script, b"CSetupDependency", carchive.parse_dependency)
    files = [file for record in records if "object" in record for file in record["object"]["files"]]
    for index, file in enumerate(files):
        raw_name = carchive.read_basename(file["source"])
        name = raw_name.decode("utf-16le", "surrogatepass") if file["source"]["encoding"] == "utf-16le" else _decode_name(raw_name)
        if file["first_size"] != file["second_size"]:
            collector.record_observation(
                name, f"dependency file {index + 1}/{len(files)} declares two different sizes ({file['first_size']} / {file['second_size']}) and its stored form is unverified; this file, the following dependency files and the file-table members were not recovered"
            )
            return False
        packed = cursor.read(file["first_size"])
        if cursor.overrun:
            collector.record_observation(name, f"overlay is truncated at dependency file {index + 1}/{len(files)}; this file, the following dependency files and the file-table members were not recovered")
            return False
        collector.accept_member(name, packed, COMPRESSION_NONE, file["first_size"], 0)
    return True


def _extract_table_members(script: bytes | None, compression: str, cursor: _Cursor, layouts: list, data_end: int, collector) -> None:
    if script is None:
        collector.record_observation(SCRIPT_MEMBER_NAME, "irsetup.dat was not recovered; none of the install members declared in its file table were recovered")
        return
    if not _read_dependency_files(script, cursor, collector):
        return
    parsed = [result["entries"] for result in (_parse_file_table(script, layout) for layout in layouts) if result["status"]]
    if not parsed:
        collector.record_observation(SCRIPT_MEMBER_NAME, "the irsetup.dat file table cannot be parsed with a known layout; none of the install members in the table were recovered")
        return
    # 只有一项的文件表在错误布局下也可能解析成功；优先取成员数据正好止于 data_end 的布局，
    # 其次取成员字节落在 overlay 内的，都不满足时按首个解析继续，截断处记失败。
    data_ends = [cursor.position + sum(entry["packed_size"] for entry in candidate) for candidate in parsed]
    closing = [candidate for candidate, end in zip(parsed, data_ends) if 0 <= data_end - end < _CERTIFICATE_ALIGNMENT]
    fitting = [candidate for candidate, end in zip(parsed, data_ends) if end <= len(cursor.data)]
    entries = (closing or fitting or parsed)[0]
    for index, entry in enumerate(entries):
        packed = cursor.read(entry["packed_size"])
        if cursor.overrun:
            collector.record_observation(
                entry["name"], f"overlay is truncated at file-table member {index + 1}/{len(entries)}; this member and the following members were not recovered"
            )
            return
        collector.accept_member(entry["name"], packed, compression if entry["compressed"] else COMPRESSION_NONE, entry["unpacked_size"], entry["crc"])
