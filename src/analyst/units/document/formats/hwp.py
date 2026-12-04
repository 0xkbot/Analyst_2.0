"""HWP 5.x 基础解析函数 worker 入口：CFB 公共字段经 ole.parse_compound_file，宿主声明读 FileHeader / DocInfo / BodyText。"""
import re
import struct
import zlib

from analyst.units.document.formats.ole import CompoundFile, build_collection_entry, parse_compound_file

_SIGNATURE = b"HWP Document File"
_TAG_BIN_DATA = 0x12
_TAG_CTRL_HEADER = 0x47
_TAG_SHAPE_COMPONENT_OLE = 0x54
_BIN_DATA_LINK, _BIN_DATA_EMBEDDING, _BIN_DATA_STORAGE = 0, 1, 2
_BIN_DATA_COMPRESS, _BIN_DATA_NO_COMPRESS = 1, 2
_HYPERLINK_CONTROL_ID = "%hlk"
HWP_SECTION_NAME = re.compile(r"section(\d+)")


def parse_hwp_infos(content_path: str) -> dict[str, object]:
    return parse_compound_file(content_path, _collect_hwp_infos)


def _collect_hwp_infos(compound: CompoundFile) -> dict:  # {infos, gaps, office_host}
    root_id = compound.ole_file.root.sid
    header_entry = compound.find_child(root_id, "fileheader")
    header_read = {"content": b"", "gaps": []} if header_entry is None else compound.read_stream(header_entry)
    gaps = header_read["gaps"]
    if "content" not in header_read:
        return {"infos": {}, "gaps": gaps, "office_host": False}
    header = header_read["content"]
    if len(header) < 40 or not header.startswith(_SIGNATURE):
        gaps.append("HWP FileHeader stream is missing or has no HWP signature")
        return {"infos": {}, "gaps": gaps, "office_host": False}
    version, properties = struct.unpack_from("<II", header, 32)
    compressed, encrypted, distribution = bool(properties & 0x1), bool(properties & 0x2), bool(properties & 0x4)
    host_infos = {"compressed": compressed, "encrypted": encrypted, "distribution_document": distribution}
    if version >> 24 != 5:
        gaps.append(f"HWP version {version >> 24} is not the supported 5.x layout: host records were not read")
        return {"infos": host_infos, "gaps": gaps, "office_host": False}
    if encrypted:
        gaps.append("HWP document is password encrypted: BinData declarations, embedded objects and fields were not read")
        return {"infos": host_infos, "gaps": gaps, "office_host": False}
    # DocInfo 的 BIN_DATA：属性(2，低 4 位类型、第 4–5 位压缩)；LINK 后随绝对与相对路径，EMBEDDING / STORAGE 后随 BinData ID，
    # EMBEDDING 另随扩展名。字符串均为 UINT16 长度加 WCHAR。
    doc_info_entry = compound.find_child(root_id, "docinfo")
    doc_info = {"gaps": ["HWP DocInfo stream is missing"]} if doc_info_entry is None else read_hwp_records(compound, doc_info_entry, compressed)
    gaps += doc_info["gaps"]
    bin_data_storage = compound.find_child(root_id, "bindata")
    bin_data, bin_data_complete = [], "records" in doc_info
    for index, record in enumerate(doc_info.get("records", [])):
        payload = record["payload"]
        if record["tag"] != _TAG_BIN_DATA:
            continue
        if len(payload) < 2:
            gaps.append(f"HWP BIN_DATA record {index} is truncated")
            bin_data_complete = False
            continue
        bin_properties = struct.unpack_from("<H", payload, 0)[0]
        item = {"location": {"stream_directory_id": doc_info_entry.sid, "record_index": index}, "type": bin_properties & 0xF}
        if item["type"] == _BIN_DATA_LINK:
            absolute_path = _read_wide_string(payload, 2)
            relative_path = None if absolute_path is None else _read_wide_string(
                payload, 4 + 2 * struct.unpack_from("<H", payload, 2)[0])
            if relative_path is None:
                gaps.append(f"HWP BIN_DATA link record {index} has no complete path strings")
                bin_data_complete = False
            item |= {key: value for key, value in (("link_absolute_path", absolute_path), ("link_relative_path", relative_path)) if value}
        elif item["type"] in (_BIN_DATA_EMBEDDING, _BIN_DATA_STORAGE):
            if len(payload) < 4:
                gaps.append(f"HWP BIN_DATA record {index} has no BinData ID")
                bin_data_complete = False
                continue
            compression = (bin_properties >> 4) & 0x3
            item |= {"bin_data_id": struct.unpack_from("<H", payload, 2)[0],
                     "compressed": compressed if compression not in (_BIN_DATA_COMPRESS, _BIN_DATA_NO_COMPRESS)
                     else compression == _BIN_DATA_COMPRESS}
            stem = f"bin{item['bin_data_id']:04x}"
            if item["type"] == _BIN_DATA_EMBEDDING:
                extension = _read_wide_string(payload, 4)
                if extension is None:
                    gaps.append(f"HWP BIN_DATA record {index} has no complete extension")
                    bin_data_complete = False
                    continue
                item["extension"] = extension
                matches = [] if bin_data_storage is None else [
                    kid.sid for kid in bin_data_storage.kids if kid.sid in compound.records
                    and compound.records[kid.sid]["name"].casefold() == f"{stem}.{extension}".casefold()]
            else:
                matches = [] if bin_data_storage is None else [
                    kid.sid for kid in bin_data_storage.kids if kid.sid in compound.records
                    and compound.records[kid.sid]["name"].casefold().partition(".")[0] == stem]
            if len(matches) == 1:
                item["directory_id"] = matches[0]
            else:
                gaps.append(f"HWP BinData {item['bin_data_id']} does not resolve to a unique BinData entry")
        bin_data.append(item)
    host_infos |= build_collection_entry("bin_data", bin_data, bin_data_complete)
    if distribution:
        gaps.append("HWP distribution document body is protected: embedded objects and fields were not read")
        return {"infos": host_infos, "gaps": gaps, "office_host": False}
    body_entry = compound.find_child(root_id, "bodytext")
    if body_entry is None:
        gaps.append("HWP BodyText storage is missing")
        return {"infos": host_infos, "gaps": gaps, "office_host": False}
    sections = sorted((int(match.group(1)), kid) for kid in body_entry.kids if kid.sid in compound.records
                      and (match := HWP_SECTION_NAME.fullmatch(compound.records[kid.sid]["name"].casefold())))
    objects, fields, complete = [], [], True
    for _, section_entry in sections:
        section = read_hwp_records(compound, section_entry, compressed)
        gaps += section["gaps"]
        if "records" not in section:
            complete = False
            continue
        records = section["records"]
        for index, record in enumerate(records):
            tag = record["tag"]
            payload = record["payload"]
            location = {"stream_directory_id": section_entry.sid, "record_index": index}
            if tag == _TAG_CTRL_HEADER and payload[3:4] == b"%":
                field = _read_field(payload, location)
                if field is None:
                    gaps.append(f"HWP field control at section stream {section_entry.sid} record {index} "
                                "has no complete UTF-16LE command")
                    complete = False
                else:
                    fields.append(field)
            elif tag == _TAG_SHAPE_COMPONENT_OLE:
                # SHAPE_COMPONENT_OLE：属性(4)、extent x(4)、extent y(4)、BinData ID(2)。
                if len(payload) < 14:
                    gaps.append(f"HWP OLE shape at section stream {section_entry.sid} record {index} is truncated")
                    complete = False
                    continue
                embedded = {"location": location, "bin_data_id": struct.unpack_from("<H", payload, 12)[0]}
                control_index = _find_control_header(records, index)
                if control_index is not None:
                    embedded["control_location"] = {"stream_directory_id": section_entry.sid,
                                                    "record_index": control_index}
                objects.append(embedded)
    host_infos |= build_collection_entry("embedded_objects", objects, complete)
    host_infos |= build_collection_entry("declared_fields", fields, complete)
    return {"infos": host_infos, "gaps": gaps, "office_host": False}


def _read_wide_string(payload: bytes, offset: int) -> str | None:
    """UINT16 字符数加 UTF-16LE 字符；截断或不能严格解码时 None。"""
    if offset + 2 > len(payload):
        return None
    size = 2 * struct.unpack_from("<H", payload, offset)[0]
    raw = payload[offset + 2:offset + 2 + size]
    if len(raw) < size:
        return None
    try:
        return raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None


def read_hwp_records(compound: CompoundFile, entry: object,
                  compressed: bool) -> dict:  # {records?: [{tag, level, payload}], gaps}
    """记录头：TagID 10 位、Level 10 位、Size 12 位，Size=0xFFF 时后随 4 字节长度；截断或读不出时 records 缺席。"""
    stream_read = compound.read_stream(entry)
    if "content" not in stream_read:
        return {"gaps": stream_read["gaps"]}
    data = stream_read["content"]
    if compressed:
        try:
            data = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data)
        except zlib.error:
            return {"gaps": [f"HWP stream {entry.sid} compressed data is corrupt; its records were not read"]}
    records, offset = [], 0
    while offset < len(data):
        if offset + 4 > len(data):
            break
        header = struct.unpack_from("<I", data, offset)[0]
        size, offset = header >> 20, offset + 4
        if size == 0xFFF:
            if offset + 4 > len(data):
                break
            size, offset = struct.unpack_from("<I", data, offset)[0], offset + 4
        if offset + size > len(data):
            break
        records.append({"tag": header & 0x3FF, "level": (header >> 10) & 0x3FF, "payload": data[offset:offset + size]})
        offset += size
    else:
        return {"records": records, "gaps": []}
    return {"gaps": [f"HWP stream {entry.sid} record sequence is truncated"]}


def _read_field(payload: bytes, location: dict) -> dict | None:
    """字段控件头：ctrl id 4、属性 4、기타 속성 1、command 长度 2、command WCHAR[]。"""
    if len(payload) < 11:
        return None
    length = struct.unpack_from("<H", payload, 9)[0]
    command = payload[11:11 + 2 * length]
    if len(command) < 2 * length:
        return None
    try:
        instruction = command.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    # ctrl id 按小端 UINT32 存放，原生四字符标识是其字节逆序。
    field = {"location": location, "control_id": payload[3::-1].decode("latin-1"), "instruction": instruction}
    if field["control_id"] == _HYPERLINK_CONTROL_ID:
        # 超链接 command 以 ; 分段，\ 转义下一个字符；第一段是链接目标。
        characters, index = [], 0
        while index < len(instruction) and instruction[index] != ";":
            if instruction[index] == "\\" and index + 1 < len(instruction):
                index += 1
            characters.append(instruction[index])
            index += 1
        if characters:
            field["target"] = "".join(characters)
    return field


def _find_control_header(records: list[dict], index: int) -> int | None:
    level = records[index]["level"]
    for ancestor in range(index - 1, -1, -1):
        if records[ancestor]["level"] < level:
            if records[ancestor]["tag"] == _TAG_CTRL_HEADER:
                return ancestor
            level = records[ancestor]["level"]
    return None
