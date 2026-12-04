# 函数 worker 侧：NativeAOT ReadyToRun 目录、EmbeddedMetadata 名称与 StackTrace 方法地址映射采集。
import struct

from analyst.units.native.formats.language.symbols import (
    FILE_SYMBOL_KIND_FUNCTION,
    ImageView,
    build_identity_only,
    place_symbols,
)

_RTR_MAGIC = b"RTR\x00"
_RTR_HEADER_SIZE = 16
_RTR_ENTRY_SIZE = 24
_RTR_ENTRY_TYPE = 1
_MAX_RTR_SECTIONS = 0x50
_MAX_RTR_MAJOR_VERSION = 100
_EMBEDDED_METADATA = 313
_STACKTRACE_EMBEDDED_METADATA = 326
_STACKTRACE_METHOD_MAP = 327

_MAX_METADATA_BYTES = 64 * 1024 * 1024
_MAX_METADATA_RECORDS = 1_000_000
_MAX_METADATA_DEPTH = 256
_MAX_METADATA_STRING = 4096
_METADATA_OFFSET_MASK = 0x01FF_FFFF
_NATIVE_METADATA_SIGNATURE = 0xDEAD_DFFD

_UPDATE_OWNING_TYPE = 0x01
_UPDATE_NAME = 0x02
_UPDATE_SIGNATURE = 0x04
_UPDATE_GENERIC_SIGNATURE = 0x08
# 0x10 为 IsHidden，本采集不消费但仍是合法命令位；越出掩码即记录损坏。
_COMMAND_MASK = 0x1F


def collect_nativeaot_language(image: ImageView) -> dict | None:
    if _RTR_MAGIC not in image.data:
        return None
    # RTR 头只在非可执行数据段内按 8 字节对齐出现；多处候选取可映射区间最多、位置最前者。
    headers = []
    for segment in image.segments:
        if segment["executable"]:
            continue
        segment_end = segment["file_offset"] + segment["file_size"]
        offset = image.data.find(_RTR_MAGIC, segment["file_offset"], segment_end)
        while offset >= 0:
            address = segment["virtual_address"] + offset - segment["file_offset"]
            parsed = _parse_header(image, address) if address % 8 == 0 else None
            if parsed is not None and parsed["mapped"]:
                headers.append(parsed)
            offset = image.data.find(_RTR_MAGIC, offset + 4, segment_end)
    header = max(headers, key=lambda candidate: (candidate["mapped"], -candidate["address"]), default=None)
    if header is None:
        return None
    if image.pointer_size != 8:
        return build_identity_only("32 位 NativeAOT 元数据恢复未实现，程序集、类型与方法未取得")
    metadata = _find_section(header, _EMBEDDED_METADATA) or _find_section(header, _STACKTRACE_EMBEDDED_METADATA)
    if metadata is None:
        return build_identity_only("ReadyToRun 目录没有 EmbeddedMetadata 区间，程序集、类型与方法未取得")
    size = metadata["end"] - metadata["start"]
    blob = image.read(metadata["start"], size) if 4 <= size <= _MAX_METADATA_BYTES else None
    if blob is None:
        return build_identity_only("EmbeddedMetadata 区间越界或不在文件正文内，程序集、类型与方法未取得")
    reader = _MetadataReader(blob)
    reader.parse()
    if reader.failure is not None:
        return build_identity_only(f"EmbeddedMetadata 名称解析失败（{reader.failure}），程序集、类型与方法未取得")
    # 程序集名未取得的类型没有可挂的节点，不声明。
    placements = [{"module": ("assembly", reader.type_assemblies[offset]), "class": ("type", full_name)}
                  for offset, full_name in reader.type_names.items() if reader.type_assemblies[offset]]
    details = []
    if reader.undecodable:
        details.append(f"{reader.undecodable} 个元数据名称不是合法 UTF-8，对应程序集、类型或方法未交付")
    # StackTrace 方法映射逐条命令更新当前 owner / 方法名，rel32 得到代码入口；同一入口对应多个方法时视为折叠，不交付。
    map_failure: str | None = None
    by_address: dict[int, set[tuple]] = {}
    unmapped = 0
    map_section = _find_section(header, _STACKTRACE_METHOD_MAP)
    if map_section is None:
        map_failure = "目录中没有 StackTraceMethodRvaToTokenMapping 区间"
    else:
        map_blob = image.read(map_section["start"], map_section["end"] - map_section["start"])
        if map_blob is None or len(map_blob) < 4:
            map_failure = "映射区间不在文件正文内"
        else:
            entry_count = int.from_bytes(map_blob[:4], "little", signed=True)
            if not 0 <= entry_count <= _MAX_METADATA_RECORDS:
                map_failure = "映射条目数越界"
            else:
                position = 4
                owner = name_offset = 0
                for _ in range(entry_count):
                    if position >= len(map_blob) or map_blob[position] & ~_COMMAND_MASK:
                        map_failure = "命令截断或标志无效"
                        break
                    command = map_blob[position]
                    position += 1
                    if command & _UPDATE_OWNING_TYPE:
                        owner = int.from_bytes(map_blob[position:position + 4], "little") & _METADATA_OFFSET_MASK
                        position += 4
                    # 名称偏移在前，签名与泛型签名两个变长整数只跳过。
                    field_count = ((1 if command & _UPDATE_NAME else 0) + (1 if command & _UPDATE_SIGNATURE else 0)
                                   + (2 if command & _UPDATE_GENERIC_SIGNATURE else 0))
                    fields = []
                    for _ in range(field_count):
                        decoded = _decode_unsigned(map_blob, position)
                        if not decoded["status"]:
                            break
                        fields.append(decoded["value"])
                        position = decoded["position"]
                    if len(fields) < field_count or position + 4 > len(map_blob):
                        map_failure = "整数或 rel32 截断"
                        break
                    if command & _UPDATE_NAME:
                        name_offset = fields[0]
                    target = map_section["start"] + position + int.from_bytes(map_blob[position:position + 4], "little", signed=True)
                    position += 4
                    method_name = reader.read_string(name_offset) if name_offset else ""
                    if reader.failure is not None:
                        map_failure = reader.failure
                        break
                    file_offset = image.map_code_offset(target)
                    if owner not in reader.type_names or not method_name or file_offset is None:
                        unmapped += 1
                        continue
                    by_address.setdefault(target, set()).add((method_name, owner, file_offset))
    if map_failure is not None:
        details.append(f"StackTrace 方法地址映射未取得（{map_failure}），方法未交付")
        return {"modules": place_symbols(placements)["modules"], "unowned": None, "source_paths": None, "details": details}
    for target in sorted(by_address):
        if len(by_address[target]) != 1:
            continue
        method_name, owner, file_offset = next(iter(by_address[target]))
        placements.append({**({"module": ("assembly", reader.type_assemblies[owner]), "class": ("type", reader.type_names[owner])}
                              if reader.type_assemblies[owner] else {}),
                           "symbol": {"name": method_name, "kind": FILE_SYMBOL_KIND_FUNCTION, "file_offset": file_offset}})
    ambiguous = sum(len(methods) != 1 for methods in by_address.values())
    if ambiguous:
        details.append(f"{ambiguous} 个代码入口被多个方法折叠共享，无法确认归属，未交付")
    if unmapped:
        details.append(f"{unmapped} 个方法入口未映射到可执行正文或名称未取得，未交付")
    placed = place_symbols(placements)
    return {**placed, "source_paths": None, "details": details}


def _parse_header(image: ImageView, address: int) -> dict | None:
    raw = image.read(address, _RTR_HEADER_SIZE)
    if raw is None:
        return None
    magic, major, _minor, _flags, count, entry_size, entry_type = struct.unpack("<4sHHIHBB", raw)
    if (magic != _RTR_MAGIC or not 0 < major <= _MAX_RTR_MAJOR_VERSION or not 0 < count <= _MAX_RTR_SECTIONS
            or entry_size != _RTR_ENTRY_SIZE or entry_type != _RTR_ENTRY_TYPE):
        return None
    rows = image.read(address + _RTR_HEADER_SIZE, count * _RTR_ENTRY_SIZE)
    if rows is None:
        return None
    sections = [{"id": section_id, "start": start, "end": end}
                for section_id, _flags, start, end in struct.iter_unpack("<iiQQ", rows) if end > start]
    return {"address": address, "sections": sections,
            "mapped": sum(image.va_to_offset(section["start"]) is not None for section in sections)}


def _find_section(header: dict, section_id: int) -> dict | None:
    return next((section for section in header["sections"] if section["id"] == section_id), None)


def _decode_unsigned(data: bytes, position: int) -> dict:
    """NativeFormat 变长无符号整数 → bool Result：True → {value, position: 编码之后的位置}；截断或编码无效为 False。"""
    if not 0 <= position < len(data):
        return {"status": False}
    first = data[position]
    for width in range(4):
        if not first & (1 << width):
            if position + width + 1 > len(data):
                return {"status": False}
            value = first >> (width + 1)
            for index in range(width):
                value |= data[position + 1 + index] << (8 * index + 7 - width)
            return {"status": True, "value": value, "position": position + width + 1}
    if first & 16 or position + 5 > len(data):
        return {"status": False}
    return {"status": True, "value": int.from_bytes(data[position + 1:position + 5], "little"), "position": position + 5}


class _MetadataReader:
    """有界读取 Internal.Metadata.NativeFormat 的 scope / namespace / type / method 名称记录。

    记录以偏移互指，任何结构越界说明 blob 不再是合法 NativeFormat：记 failure 并作废整趟遍历，此后各读取
    原位返回 0，其值不再被采用。failure 为 None 表示没有失败。名称 UTF-8 解码失败只跳过该名称所属成员并计数。
    """

    def __init__(self, blob: bytes) -> None:
        self.blob = blob
        self.failure: str | None = None
        self.undecodable = 0
        self.type_names: dict[int, str] = {}
        self.type_assemblies: dict[int, str] = {}
        self._strings: dict[int, str] = {}
        self._visited: set[tuple[str, int]] = set()
        self._budget = _MAX_METADATA_RECORDS

    def parse(self) -> None:
        if len(self.blob) < 5 or int.from_bytes(self.blob[:4], "little") != _NATIVE_METADATA_SIGNATURE:
            self.failure = "NativeFormat 签名无效"
            return
        for offset in self._read_handles(4)["handles"]:
            self._read_scope(offset)

    def read_string(self, offset: int) -> str:
        if self.failure is not None or offset == 0:
            return ""
        if offset not in self._strings:
            decoded = self._read_unsigned(offset)
            size, position = decoded["value"], decoded["position"]
            if size > _MAX_METADATA_STRING or position + size > len(self.blob):
                self._fail("字符串长度无效")
                return ""
            try:
                self._strings[offset] = self.blob[position:position + size].decode("utf-8")
            except UnicodeDecodeError:
                self.undecodable += 1
                self._strings[offset] = ""
        return self._strings[offset]

    def _fail(self, message: str) -> None:
        if self.failure is None:
            self.failure = message

    def _enter(self, kind: str, offset: int, depth: int) -> bool:
        if self.failure is not None or (kind, offset) in self._visited:
            return False
        if depth > _MAX_METADATA_DEPTH or self._budget <= 0:
            self._fail("遍历超过安全上限")
            return False
        self._visited.add((kind, offset))
        self._budget -= 1
        return True

    def _read_unsigned(self, position: int) -> dict:
        """{value, position: 编码之后的位置}"""
        if self.failure is not None:
            return {"value": 0, "position": position}
        decoded = _decode_unsigned(self.blob, position)
        if not decoded["status"]:
            self._fail("变长整数截断或编码无效")
            return {"value": 0, "position": position}
        return {"value": decoded["value"], "position": decoded["position"]}

    def _read_offset(self, position: int) -> dict:
        """{value: 记录偏移, position}"""
        decoded = self._read_unsigned(position)
        if decoded["value"] >= len(self.blob):
            self._fail("记录偏移越界")
        return decoded

    def _read_handles(self, position: int) -> dict:
        """{handles: 记录偏移列表, position}"""
        decoded = self._read_unsigned(position)
        count, position = decoded["value"], decoded["position"]
        if count > _MAX_METADATA_RECORDS or position + count > len(self.blob):
            self._fail("集合长度越界")
            return {"handles": [], "position": position}
        handles = []
        for _ in range(count):
            handle = self._read_offset(position)
            handles.append(handle["value"])
            position = handle["position"]
        return {"handles": handles, "position": position}

    def _skip(self, position: int, count: int) -> int:
        for _ in range(count):
            position = self._read_unsigned(position)["position"]
        return position

    def _read_scope(self, offset: int) -> None:
        if not self._enter("scope", offset, 0):
            return
        name = self._read_offset(self._skip(offset, 1))  # flags 之后
        key = self._read_unsigned(self._skip(name["position"], 5))  # hash algorithm + 四段版本号之后
        if key["position"] + key["value"] > len(self.blob):
            self._fail("public key 截断")
            return
        root_namespace = self._read_offset(self._skip(key["position"] + key["value"], 1))  # culture 之后
        self._read_namespace(root_namespace["value"], "", self.read_string(name["value"]), 1)

    def _read_namespace(self, offset: int, parent: str, assembly: str, depth: int) -> None:
        if not self._enter("namespace", offset, depth):
            return
        name_offset = self._read_offset(self._skip(offset, 1))  # parent handle 之后
        types = self._read_handles(name_offset["position"])
        forwarders = self._read_unsigned(types["position"])
        children = self._read_handles(self._skip(forwarders["position"], forwarders["value"]))
        name = self.read_string(name_offset["value"])
        namespace = f"{parent}.{name}" if parent and name else (name or parent)
        for type_offset in types["handles"]:
            self._read_type(type_offset, namespace, "", assembly, depth + 1)
        for child_offset in children["handles"]:
            self._read_namespace(child_offset, namespace, assembly, depth + 1)

    def _read_type(self, offset: int, namespace: str, enclosing: str, assembly: str, depth: int) -> None:
        if not self._enter("type", offset, depth):
            return
        name_offset = self._read_offset(self._skip(offset, 3))  # flags、基类型与命名空间句柄之后
        nested = self._read_handles(self._skip(name_offset["position"], 3))  # size、packing、外层类型句柄之后
        self._read_handles(nested["position"])  # 方法名经 StackTrace 映射读取
        name = self.read_string(name_offset["value"])
        full_name = (f"{enclosing}+{name}" if enclosing else f"{namespace}.{name}" if namespace else name) if name else ""
        if full_name and self.failure is None:
            self.type_names[offset] = full_name
            self.type_assemblies[offset] = assembly
        for nested_offset in nested["handles"]:
            if full_name:
                self._read_type(nested_offset, namespace, full_name, assembly, depth + 1)
