"""irsetup.dat 的 MFC CArchive 读取：CString、对象 schema、类引用标签、带类声明的列表与依赖模块对象。

依赖模块对象同时被 overlay（依赖模块文件在 overlay 中的字节跨度）和 lua（检测与安装脚本）读取，结构只在这里定义。
每类对象首次出现时带类声明 ff ff 01 00 <名长> <类名>，类声明前的 u16 是它所在列表的对象数；
同类的后续对象只写 0x8000|类序号 的引用标签（序号不小于 0x7FFF 时写 0x7FFF 加 0x80000000|序号 的 u32）。
"""

import ntpath

_OBJECT_SCHEMA = b"\x01\x00\x00\x00"
_NEW_CLASS_TAG = b"\xff\xff"
_CLASS_SCHEMA = b"\x01\x00"
_CLASS_DEPENDENCY_FILE = b"CDependencyFile"


class IrsetupParseError(Exception):
    pass


def read_integer(data: bytes, position: int, size: int, field: str) -> int:
    if position + size > len(data):
        raise IrsetupParseError(f"{field} at 0x{position:x} runs past the end (0x{len(data):x})")
    return int.from_bytes(data[position : position + size], "little")


def _read_mfc_length(data: bytes, position: int) -> dict:
    length = read_integer(data, position, 1, "string length")
    if length < 0xFF:
        return {"length": length, "end": position + 1}
    length = read_integer(data, position + 1, 2, "string length")
    if length < 0xFFFF:
        return {"length": length, "end": position + 3}
    return {"length": read_integer(data, position + 3, 4, "string length"), "end": position + 7}


def read_mfc_string(data: bytes, position: int) -> dict:
    """返回 {offset, raw, encoding, end}；0xFFFE 长度标记 CStringW。"""
    length = _read_mfc_length(data, position)
    is_utf16 = length["length"] == 0xFFFE
    if is_utf16:
        length = _read_mfc_length(data, length["end"])
    byte_length = length["length"] * 2 if is_utf16 else length["length"]
    offset = length["end"]
    if offset + byte_length > len(data):
        raise IrsetupParseError(f"string at 0x{position:x} declares {byte_length} bytes past the end (0x{len(data):x})")
    raw = data[offset : offset + byte_length]
    if is_utf16:
        encoding = "utf-16le"
    else:
        encoding = "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else None
    return {"offset": offset, "raw": raw, "encoding": encoding, "end": offset + byte_length}


def skip_mfc_strings(data: bytes, position: int, count: int) -> int:
    for _ in range(count):
        position = read_mfc_string(data, position)["end"]
    return position


def skip_counted_strings(data: bytes, position: int, field: str) -> int:
    """u16 计数加该数目的串（安装类型、所属包等）；返回其后的偏移。"""
    return skip_mfc_strings(data, position + 2, read_integer(data, position, 2, field))


def read_basename(string: dict) -> bytes:
    """路径串的文件名部分，保持原编码的字节；UTF-16 按码元切分。"""
    if string["encoding"] == "utf-16le":
        return ntpath.basename(string["raw"].decode("utf-16le", "surrogatepass")).encode("utf-16le", "surrogatepass")
    return ntpath.basename(string["raw"])


def read_schema(data: bytes, position: int) -> int:
    if data[position : position + len(_OBJECT_SCHEMA)] != _OBJECT_SCHEMA:
        raise IrsetupParseError(f"object at 0x{position:x} does not start with schema 1")
    return position + len(_OBJECT_SCHEMA)


def read_reference_tag(data: bytes, position: int) -> bytes:
    value = read_integer(data, position, 2, "class reference tag")
    if value == 0x7FFF:
        if not read_integer(data, position + 2, 4, "big class reference tag") & 0x80000000:
            raise IrsetupParseError(f"big class reference tag at 0x{position:x} is malformed")
        return data[position : position + 6]
    if not value & 0x8000 or value == 0xFFFF:
        raise IrsetupParseError(f"0x{value:04x} at 0x{position:x} is not a class reference tag")
    return data[position : position + 2]


def _read_object_header(data: bytes, position: int, class_name: bytes) -> int:
    """对象前的类声明（该类首次出现）或类引用标签；返回对象数据的起点。"""
    declaration = _NEW_CLASS_TAG + _CLASS_SCHEMA + len(class_name).to_bytes(2, "little") + class_name
    if data[position : position + len(declaration)] == declaration:
        return position + len(declaration)
    return position + len(read_reference_tag(data, position))


def find_declared_list(data: bytes, class_name: bytes) -> dict:
    """定位带类声明的列表；返回 {status, declared_at, count, position}，position 是首个对象数据的起点，没有该类时 status 为 False。"""
    declaration = _NEW_CLASS_TAG + _CLASS_SCHEMA + len(class_name).to_bytes(2, "little") + class_name
    declared_at = data.find(declaration)
    if declared_at < 2:
        return {"status": False}
    return {"status": True, "declared_at": declared_at,
            "count": int.from_bytes(data[declared_at - 2 : declared_at], "little"), "position": declared_at + len(declaration)}


def iterate_declared_list(data: bytes, class_name: bytes, parse_object):
    """按序产出类声明所在列表的记录：先 {declared_at, count}，学得引用标签时产出 {reference_tag}，每读完一个对象产出 {object}。"""
    found = find_declared_list(data, class_name)
    if not found["status"]:
        return
    yield {"declared_at": found["declared_at"], "count": found["count"]}
    position = found["position"]
    reference_tag = None
    for index in range(found["count"]):
        if index:
            tag = read_reference_tag(data, position)
            if reference_tag is None:
                reference_tag = tag
                yield {"reference_tag": tag}
            elif tag != reference_tag:
                raise IrsetupParseError(f"object {index + 1} uses class reference tag {tag.hex()} instead of {reference_tag.hex()}")
            position += len(tag)
        parsed = parse_object(data, position)
        yield {"object": parsed}
        position = parsed["end"]


def parse_dependency(data: bytes, position: int) -> dict:
    """CSetupDependency 对象：返回 {name, detection, function, install, files, end}，串字段是 read_mfc_string 的结果，
    files 每项 {source, first_size, second_size}；文件对象按声明顺序对应 overlay 中依赖模块文件的顺序。"""
    name = read_mfc_string(data, read_schema(data, position))
    detection = read_mfc_string(data, skip_mfc_strings(data, name["end"], 3))  # 跳过文件夹、日期、说明
    detection_function = read_mfc_string(data, detection["end"])
    install = read_mfc_string(data, detection_function["end"])
    position = install["end"]
    file_count = read_integer(data, position, 2, "dependency file count")
    position += 2
    files = []
    for _ in range(file_count):
        source = read_mfc_string(data, read_schema(data, _read_object_header(data, position, _CLASS_DEPENDENCY_FILE)))
        first_size = read_integer(data, source["end"], 8, "dependency file size")
        second_size = read_integer(data, source["end"] + 8, 8, "dependency file size")
        position = skip_counted_strings(data, skip_mfc_strings(data, source["end"] + 16, 1), "install-type count")  # 源路径、安装类型
        files.append({"source": source, "first_size": first_size, "second_size": second_size})
    return {"name": name, "detection": detection, "function": detection_function, "install": install, "files": files, "end": position}
