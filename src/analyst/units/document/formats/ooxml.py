"""OOXML 基础解析函数 worker 入口：读 ZIP 中央目录，必要 XML 部件在内存中流式解压解析。"""
import mmap
import posixpath
import struct
import zlib
from collections.abc import Iterator
from typing import BinaryIO
from xml.etree import ElementTree

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.units.package.directory import read_zip_directory

_LOCAL_SIGNATURE = b"PK\x03\x04"
_READ_CHUNK_BYTES = 1 << 16
_CONTENT_TYPES_NAME = "[content_types].xml"
_CODE_RELATIONSHIP_TYPES = frozenset({
    "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
    "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet",
    "http://schemas.microsoft.com/office/2006/relationships/xlIntlMacrosheet",
    "http://schemas.microsoft.com/office/2006/relationships/wordVbaData",
})
_EMBEDDED_RELATIONSHIP_TYPES = frozenset({
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/oleObject",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/package",
    # ActiveX 控件声明部件（ax:ocx）：一个控件一条记录，其持久化部件经声明部件自己的关系记为 binary_member_name。
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/control",
})
_CONTROL_RELATIONSHIP_TYPES = frozenset({"http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
                                         "http://purl.oclc.org/ooxml/officeDocument/relationships/control"})
_CONTROL_BINARY_RELATIONSHIP_TYPE = "http://schemas.microsoft.com/office/2006/relationships/activeXControlBinary"
_WORD_NAMESPACES = ("http://schemas.openxmlformats.org/wordprocessingml/2006/main",
                    "http://purl.oclc.org/ooxml/wordprocessingml/main")
_SHEET_NAMESPACES = ("http://schemas.openxmlformats.org/spreadsheetml/2006/main",
                     "http://purl.oclc.org/ooxml/spreadsheetml/main")
_TEXT_FIELD_TAGS = frozenset([f"{{{namespace}}}instrText" for namespace in _WORD_NAMESPACES]
                             + [f"{{{namespace}}}f" for namespace in _SHEET_NAMESPACES])
_FIELD_SIMPLE_TAGS = {f"{{{namespace}}}fldSimple": f"{{{namespace}}}instr" for namespace in _WORD_NAMESPACES}
_FIELD_CONTENT_TYPE_MARKERS = ("wordprocessingml", "ms-word", "spreadsheetml", "ms-excel")


def parse_ooxml_infos(content_path: str) -> dict[str, object]:
    gaps = []
    with open(content_path, "rb") as file:
        with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            directory = read_zip_directory(data)
        if not directory["status"]:
            return {"status": TOOL_STATUS_FAILED, "detail": directory["detail"]}
        members, base_offset = directory["entries"], directory["archive_start"]
        gaps.extend(directory["observations"])
        infos = {"directory_entries": [member["member"] for member in members],
                 "encrypted": any(member["flags"] & 0x1 for member in members)}
        members_by_name = {}
        for member in members:
            members_by_name.setdefault(member["member"]["name"].casefold(), []).append(member)
        # content_types 是 {"defaults": 扩展名→类型, "overrides": 部件名→类型}（均 casefold 键）；未取得时为 None。
        content_types = None
        content_types_candidates = members_by_name.get(_CONTENT_TYPES_NAME, [])
        if len(content_types_candidates) != 1:
            gaps.append("[Content_Types].xml is missing or not unique")
        else:
            content_types_member = content_types_candidates[0]
            infos["content_types"] = {"member_name": content_types_member["member"]["name"]}
            content_type_read = _read_child_elements(file, base_offset, content_types_member)
            gaps += content_type_read["gaps"]
            if "children" in content_type_read:
                content_type_entries, content_types = [], {"defaults": {}, "overrides": {}}
                for element, attributes in content_type_read["children"]:
                    key = {"Default": "Extension", "Override": "PartName"}.get(element)
                    if key is None or "ContentType" not in attributes or key not in attributes:
                        gaps.append(f"content type element {element!r} lacks its required attributes")
                        continue
                    content_type_entries.append({"element": element, "content_type": attributes["ContentType"],
                                                 ("extension" if key == "Extension" else "part_name"): attributes[key]})
                    type_map = content_types["defaults" if key == "Extension" else "overrides"]
                    type_map[attributes[key].lstrip("/").casefold()] = attributes["ContentType"]
                infos["content_types"]["entries"] = content_type_entries
        relationship_files, code_parts, embedded_parts, relationship_complete = [], [], [], True
        control_binaries, control_parts = [], set()
        for rels_member in members:
            rels_name = rels_member["member"]["name"]
            rels_parent, _, rels_file_name = rels_name.rpartition("/")
            source_directory, _, rels_directory = rels_parent.rpartition("/")
            if rels_directory != "_rels" or not rels_file_name.endswith(".rels") or rels_member["member"]["kind"] != "file":
                continue
            relationship_file = {"member_name": rels_name}
            source_base = f"{source_directory}/" if source_directory else ""
            if rels_file_name != ".rels":
                relationship_file["source_member_name"] = source_base + rels_file_name[:-len(".rels")]
            relationship_files.append(relationship_file)
            relationship_read = _read_child_elements(file, base_offset, rels_member)
            gaps += relationship_read["gaps"]
            if "children" not in relationship_read:
                relationship_complete = False
                continue
            relationship_file["entries"] = []
            for element, attributes in relationship_read["children"]:
                if element != "Relationship" or not {"Id", "Type", "Target"} <= attributes.keys():
                    gaps.append(f"relationship element in {rels_name!r} lacks Id, Type or Target")
                    relationship_complete = False
                    continue
                relationship = {"id": attributes["Id"], "type": attributes["Type"], "target": attributes["Target"]}
                if "TargetMode" in attributes:
                    relationship["target_mode"] = attributes["TargetMode"]
                relationship_file["entries"].append(relationship)
                parts = (code_parts if relationship["type"] in _CODE_RELATIONSHIP_TYPES else embedded_parts
                         if relationship["type"] in _EMBEDDED_RELATIONSHIP_TYPES else control_binaries
                         if relationship["type"] == _CONTROL_BINARY_RELATIONSHIP_TYPE else None)
                if parts is None or attributes.get("TargetMode", "Internal") != "Internal":
                    continue
                target = relationship["target"]
                part_name = posixpath.normpath(target[1:] if target.startswith("/") else source_base + target)
                targets = members_by_name.get(part_name.casefold(), [])
                if len(targets) != 1:
                    gaps.append(f"relationship {relationship['id']!r} in {rels_name!r} does not target a unique part")
                    relationship_complete = False
                    continue
                if relationship["type"] in _CONTROL_RELATIONSHIP_TYPES:
                    control_parts.add(len(embedded_parts))
                parts.append({"member_name": targets[0]["member"]["name"], "relationships_member_name": rels_name,
                              "relationship_id": relationship["id"]})
        # 控件持久化部件由控件声明部件的关系文件引用；唯一对应时归入该控件记录，不另成嵌入部件。
        binaries_by_source = {}
        for binary in control_binaries:
            source = next(relationship_file.get("source_member_name") for relationship_file in relationship_files
                          if relationship_file["member_name"] == binary["relationships_member_name"])
            binaries_by_source.setdefault(source, []).append(binary["member_name"])
        for index in control_parts:
            binaries = binaries_by_source.get(embedded_parts[index]["member_name"], [])
            if len(binaries) == 1:
                embedded_parts[index]["binary_member_name"] = binaries[0]
            elif binaries:
                gaps.append(f"ActiveX control part {embedded_parts[index]['member_name']!r} references more than one binary part")
        infos.update({"relationships": relationship_files, "code_parts": code_parts, "embedded_parts": embedded_parts})
        fields_complete = content_types is not None
        declarations = []
        for member in members:
            content_type = None if content_types is None else _find_content_type(member, content_types)
            if content_type is not None and content_type.endswith("+xml") and any(
                    marker in content_type for marker in _FIELD_CONTENT_TYPE_MARKERS):
                field_scan = _scan_fields(file, base_offset, member)
                declarations += field_scan["declarations"]
                gaps += field_scan["gaps"]
                fields_complete = not field_scan["gaps"] and fields_complete
        if fields_complete or declarations:
            infos["declared_fields"] = declarations
        if content_types is None:
            gaps.append("content types were not read: declared fields were not scanned")
        if not relationship_complete:
            for key in ("code_parts", "embedded_parts"):
                if not infos[key]:
                    del infos[key]
    return {"status": TOOL_STATUS_LIMITED if gaps else TOOL_STATUS_OK, "infos": {**infos, "parse_observations": gaps}}


def _open_xml_events(file: BinaryIO, base_offset: int, member: dict) -> dict:  # {events?: Iterator[(事件, 元素)], gaps}
    """按本地头定位成员数据；加密、方法不支持或本地头缺失时 events 缺席并带缺口。
    数据截断表现为 XML 未闭合，由消费方的 ParseError 边界接住。"""
    name = member["member"]["name"]
    if member["flags"] & 0x1 or member["method"] not in (0, 8):
        return {"gaps": [f"part {name!r} is encrypted or uses unsupported compression method {member['method']}"]}
    file.seek(base_offset + member["local_offset"])
    header = file.read(30)
    if len(header) < 30 or header[:4] != _LOCAL_SIGNATURE:
        return {"gaps": [f"part {name!r} has no local file header"]}
    return {"events": _iterate_xml_events(file, base_offset + member["local_offset"] + 30
                                          + sum(struct.unpack_from("<HH", header, 26)), member), "gaps": []}


def _iterate_xml_events(file: BinaryIO, data_offset: int, member: dict) -> Iterator[tuple[str, ElementTree.Element]]:
    parser = ElementTree.XMLPullParser(events=("start", "end"))
    decompressor = zlib.decompressobj(-zlib.MAX_WBITS) if member["method"] == 8 else None
    position, end = data_offset, data_offset + member["compressed_size"]
    while position < end:
        file.seek(position)
        chunk = file.read(min(end - position, _READ_CHUNK_BYTES))
        if not chunk:
            break
        position += len(chunk)
        parser.feed(chunk if decompressor is None else decompressor.decompress(chunk))
        yield from parser.read_events()
    parser.close()
    yield from parser.read_events()


def _read_child_elements(file: BinaryIO, base_offset: int, member: dict) -> dict:  # {children?: [(局部名, 属性)], gaps}
    """根元素的直接子元素；部件不可读时 children 缺席并带缺口。"""
    opened = _open_xml_events(file, base_offset, member)
    if "events" not in opened:
        return {"gaps": opened["gaps"]}
    children, depth = [], 0
    try:
        for event, element in opened["events"]:
            depth += 1 if event == "start" else -1
            if event == "start" and depth == 2:
                children.append((element.tag.rpartition("}")[2], dict(element.attrib)))
            elif event == "end":
                element.clear()
    except Exception as error:
        return {"gaps": [f"part {member['member']['name']!r} could not be read as XML ({type(error).__name__}: {error}); not read"]}
    return {"children": children, "gaps": []}


def _find_content_type(member: dict, content_types: dict) -> str | None:
    name = member["member"]["name"].casefold()
    if name in content_types["overrides"]:
        return content_types["overrides"][name]
    return content_types["defaults"].get(posixpath.splitext(name)[1][1:])


def _scan_fields(file: BinaryIO, base_offset: int, member: dict) -> dict:  # {declarations, gaps}
    """Word instrText / fldSimple@instr 与 Spreadsheet f 原文；有缺口即未完整扫描，已读到的声明照常交付。
    element_index 为起始元素事件序号。"""
    name, index, pending, declarations = member["member"]["name"], -1, {}, []
    opened = _open_xml_events(file, base_offset, member)
    if "events" not in opened:
        return {"declarations": declarations, "gaps": opened["gaps"]}
    try:
        for event, element in opened["events"]:
            if event == "start":
                index += 1
                if element.tag in _TEXT_FIELD_TAGS:
                    pending[id(element)] = index
                elif element.tag in _FIELD_SIMPLE_TAGS and _FIELD_SIMPLE_TAGS[element.tag] in element.attrib:
                    declarations.append({"member_name": name, "element_index": index,
                                         "source": f"{element.tag}/@{_FIELD_SIMPLE_TAGS[element.tag]}",
                                         "value": element.attrib[_FIELD_SIMPLE_TAGS[element.tag]]})
                continue
            element_index = pending.pop(id(element), None)
            # 共享公式的引用单元格只有空 f 元素，没有公式原文。
            if element_index is not None and (element.text is not None or element.tag.endswith("}instrText")):
                declarations.append({"member_name": name, "element_index": element_index, "source": element.tag,
                                     "value": element.text or ""})
            element.clear()
    except Exception as error:
        return {"declarations": declarations,
                "gaps": [f"part {name!r} could not be read as XML ({type(error).__name__}: {error}); its fields were only partly read"]}
    return {"declarations": declarations, "gaps": []}
