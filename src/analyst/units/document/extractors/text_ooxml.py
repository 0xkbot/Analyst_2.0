import posixpath
import traceback
import zipfile
from collections.abc import Iterator

from lxml import etree

from analyst.units.document.extractors.text_common import read_sheet_sections, run_text_extractor

# OOXML 包的可见正文：包关系与内容类型取自基础解析发布的 relationships / content_types，主部件类型按其内容类型判定；
# 工作簿交给共用的表读取，文字处理与演示按部件关系逐部件取文字，一部件一节。Transitional 与 Strict 命名空间都接受。
_RELATIONSHIP_ID_ATTRIBUTES = ("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id",
                               "{http://purl.oclc.org/ooxml/officeDocument/relationships}id")
_WORD_NAMESPACES = ("http://schemas.openxmlformats.org/wordprocessingml/2006/main",
                    "http://purl.oclc.org/ooxml/wordprocessingml/main")
_DRAWING_NAMESPACES = ("http://schemas.openxmlformats.org/drawingml/2006/main",
                       "http://purl.oclc.org/ooxml/drawingml/main")
_PRESENTATION_NAMESPACES = ("http://schemas.openxmlformats.org/presentationml/2006/main",
                            "http://purl.oclc.org/ooxml/presentationml/main")
# 文本框等同时给出 Choice 与 Fallback 两份相同文字，只取 Choice。
_FALLBACK_TAG = "{http://schemas.openxmlformats.org/markup-compatibility/2006}Fallback"
_WORKBOOK_CONTENT_TYPE_MARKERS = ("spreadsheetml", "ms-excel")
_WORD_CONTENT_TYPE_MARKERS = ("wordprocessingml", "ms-word")
_PRESENTATION_CONTENT_TYPE_MARKERS = ("presentationml", "ms-powerpoint")
# 关系类型按末段匹配，Transitional 与 Strict 的前缀不同；顺序即主文档之后的分节顺序。
_WORD_PART_ROLES = (("/header", "header"), ("/footer", "footer"), ("/footnotes", "footnotes"),
                    ("/endnotes", "endnotes"), ("/comments", "comments"))


def _qualify(namespaces: tuple[str, ...], local_names: tuple[str, ...]) -> frozenset[str]:
    return frozenset(f"{{{namespace}}}{local_name}" for namespace in namespaces for local_name in local_names)


# 段落属性与运行属性里的 tab 是制表位定义，不是正文字符，整段跳过。
_WORD_TAGS = {"paragraph": _qualify(_WORD_NAMESPACES, ("p",)), "text": _qualify(_WORD_NAMESPACES, ("t",)),
              "tab": _qualify(_WORD_NAMESPACES, ("tab", "ptab")), "break": _qualify(_WORD_NAMESPACES, ("br", "cr")),
              "row": _qualify(_WORD_NAMESPACES, ("tr",)), "cell": _qualify(_WORD_NAMESPACES, ("tc",)),
              "skip": _qualify(_WORD_NAMESPACES, ("pPr", "rPr")) | {_FALLBACK_TAG}}
_DRAWING_TAGS = {"paragraph": _qualify(_DRAWING_NAMESPACES, ("p",)), "text": _qualify(_DRAWING_NAMESPACES, ("t",)),
                 "tab": frozenset(), "break": _qualify(_DRAWING_NAMESPACES, ("br",)),
                 "row": _qualify(_DRAWING_NAMESPACES, ("tr",)), "cell": _qualify(_DRAWING_NAMESPACES, ("tc",)),
                 "skip": _qualify(_DRAWING_NAMESPACES, ("pPr", "rPr", "endParaRPr")) | {_FALLBACK_TAG}}
_SLIDE_ID_TAGS = _qualify(_PRESENTATION_NAMESPACES, ("sldId",))
_XML_PARSER = etree.XMLParser(resolve_entities=False, no_network=True)


def _read_ooxml_sections(content_path: str, declarations: dict) -> dict:  # {sections, detail?}
    if "relationships" not in declarations or "entries" not in declarations.get("content_types", {}):
        return {"detail": "package relationships or content types were not obtained by basic parsing; document text not obtained"}
    # 关系文件按所属源部件寻址，包根关系的源部件记为 ""；部件名不区分大小写。
    relationship_files: dict[str, dict] = {}
    for relationship_file in declarations["relationships"]:
        relationship_files.setdefault(relationship_file.get("source_member_name", "").casefold(), relationship_file)
    package_relationships = _list_relationships(relationship_files, "")
    if not package_relationships["status"]:
        return {"detail": "package root relationships were not obtained by basic parsing; document text not obtained"}
    main_part = next((relationship["target"] for relationship in package_relationships["relationships"]
                      if relationship["type"].endswith("/officeDocument")), None)
    if main_part is None:
        return {"detail": "package declares no main document part; document text not obtained"}
    # Override 按部件名、Default 按扩展名，都不区分大小写；没有声明时为空串。
    entries = declarations["content_types"]["entries"]
    extension = posixpath.splitext(main_part)[1].lstrip(".").casefold()
    content_type = next((entry["content_type"] for entry in entries if "part_name" in entry
                         and entry["part_name"].lstrip("/").casefold() == main_part.casefold()), None)
    if content_type is None:
        content_type = next((entry["content_type"] for entry in entries
                             if "extension" in entry and entry["extension"].casefold() == extension), "")
    if any(marker in content_type for marker in _WORKBOOK_CONTENT_TYPE_MARKERS):
        return read_sheet_sections(content_path)
    with zipfile.ZipFile(content_path) as archive:
        package = {"archive": archive, "names": {name.casefold(): name for name in archive.namelist()}}
        if any(marker in content_type for marker in _WORD_CONTENT_TYPE_MARKERS):
            main_relationships = _list_relationships(relationship_files, main_part)
            parts = [("main document", main_part)] + [
                (role, relationship["target"]) for suffix, role in _WORD_PART_ROLES
                for relationship in main_relationships.get("relationships", []) if relationship["type"].endswith(suffix)]
            read = _read_parts(package, parts, _WORD_TAGS)
            if main_relationships["status"]:
                return read
            details = [read["detail"]] if "detail" in read else []
            details.append(f"relationships of {main_part} were not obtained by basic parsing; "
                           "text of its headers, footers, footnotes, endnotes and comments was not obtained")
            return {"sections": read["sections"], "detail": "; ".join(details)}
        if any(marker in content_type for marker in _PRESENTATION_CONTENT_TYPE_MARKERS):
            slides = _list_slide_parts(package, relationship_files, main_part)
            read = _read_parts(package, slides["parts"], _DRAWING_TAGS)
            details = ([read["detail"]] if "detail" in read else []) + slides["gaps"]
            return {"sections": read["sections"], "detail": "; ".join(details)} if details else read
    return {"detail": f"main part {main_part} has content type {content_type!r}, "
                      "which is not a text document, workbook or presentation; document text not obtained"}


def _read_parts(package: dict, parts: list[tuple[str, str]], tags: dict) -> dict:  # {sections, detail?}
    sections = []
    unread = []
    for role, part_name in parts:
        try:
            lines = _render_lines(_parse_part(package, part_name), tags)
        except Exception:
            # 单个部件缺失、ZIP 条目损坏或 XML 畸形只缺这一节，其余部件照常交付。
            traceback.print_exc()
            unread.append(part_name)
            continue
        sections.append({"title": f"{role} {part_name}", "content": "\n".join(lines)})
    if unread:
        return {"sections": sections, "detail": f"text of parts {'; '.join(unread)} could not be read"}
    return {"sections": sections}


def _list_slide_parts(package: dict, relationship_files: dict[str, dict], presentation_part: str) -> dict:
    # {parts: [(role, part_name)], gaps: [未定位范围的说明]}
    # 放映顺序由 sldIdLst 决定，部件名里的编号不代表顺序；每张幻灯片之后紧跟它的备注页。
    # 关系指不到部件的幻灯片仍占放映序号，与关系未取得的幻灯片一起记入 gaps。
    presentation_relationships = _list_relationships(relationship_files, presentation_part)
    if not presentation_relationships["status"]:
        return {"parts": [], "gaps": [f"relationships of {presentation_part} were not obtained by basic parsing; slide text was not obtained"]}
    targets = {relationship["id"]: relationship["target"] for relationship in presentation_relationships["relationships"]}
    slide_ids = [element for element in _parse_part(package, presentation_part).iter() if element.tag in _SLIDE_ID_TAGS]
    parts, unresolved, notes_unknown = [], [], []
    for number, slide_id in enumerate(slide_ids, 1):
        relationship_id = next((slide_id.get(attribute) for attribute in _RELATIONSHIP_ID_ATTRIBUTES
                                if slide_id.get(attribute) is not None), None)
        if relationship_id not in targets:
            unresolved.append(str(number))
            continue
        slide_part = targets[relationship_id]
        parts.append((f"slide {number}", slide_part))
        slide_relationships = _list_relationships(relationship_files, slide_part)
        if not slide_relationships["status"]:
            notes_unknown.append(str(number))
        parts.extend((f"notes for slide {number}", relationship["target"]) for relationship
                     in slide_relationships.get("relationships", []) if relationship["type"].endswith("/notesSlide"))
    gaps = []
    if unresolved:
        gaps.append(f"slides {', '.join(unresolved)} have no relationship to a slide part; their text was not obtained")
    if notes_unknown:
        gaps.append(f"relationships of slides {', '.join(notes_unknown)} were not obtained by basic parsing; their notes text was not obtained")
    return {"parts": parts, "gaps": gaps}


def _render_lines(element: etree._Element, tags: dict) -> list[str]:
    lines = []
    _walk(element, tags, None, lines)
    return lines


def _walk(element: etree._Element, tags: dict, fragments: list[str] | None, lines: list[str]) -> None:
    """fragments 是所在段落的文字缓冲（段落外为 None）；段落里嵌套的段落（文本框）作为后续行。"""
    for child in element:
        tag = child.tag
        # 注释与处理指令的 tag 不是字符串。
        if not isinstance(tag, str) or tag in tags["skip"]:
            continue
        if tag in tags["paragraph"]:
            own: list[str] = []
            nested: list[str] = []
            _walk(child, tags, own, nested)
            lines.append("".join(own))
            lines.extend(nested)
        elif tag in tags["row"]:
            lines.append("\t".join(" ".join(_render_lines(cell, tags)) for cell in _find_cells(child, tags)))
        elif fragments is not None and tag in tags["text"]:
            fragments.append(child.text or "")
        elif fragments is not None and tag in tags["tab"]:
            fragments.append("\t")
        elif fragments is not None and tag in tags["break"]:
            fragments.append("\n")
        else:
            _walk(child, tags, fragments, lines)


def _find_cells(element: etree._Element, tags: dict) -> Iterator[etree._Element]:
    # 单元格可能包在内容控件等容器里；不进入单元格内部，嵌套表由单元格自身渲染。
    for child in element:
        if child.tag in tags["cell"]:
            yield child
        elif isinstance(child.tag, str) and child.tag not in tags["skip"]:
            yield from _find_cells(child, tags)


def _parse_part(package: dict, part_name: str) -> etree._Element:
    return etree.fromstring(package["archive"].read(package["names"][part_name.casefold()]), _XML_PARSER)


def _list_relationships(relationship_files: dict[str, dict], source_part: str) -> dict:
    # Result：True → {relationships: [{id, type, target}]}，False → {}（关系文件存在而基础解析未取得其条目）
    # source_part 为 "" 时取包级关系；关系文件不存在即没有关系。target 解析为包内部件名，外部目标不是包内部件，略过。
    relationship_file = relationship_files.get(source_part.casefold())
    if relationship_file is None:
        return {"status": True, "relationships": []}
    if "entries" not in relationship_file:
        return {"status": False}
    directory = posixpath.dirname(source_part)
    # 以 / 开头的目标相对包根，其余相对源部件所在目录；ZIP 条目名不带前导 /。
    return {"status": True, "relationships": [
        {"id": entry["id"], "type": entry["type"], "target": posixpath.normpath(
            entry["target"].lstrip("/") if entry["target"].startswith("/") else posixpath.join(directory, entry["target"])).lstrip("/")}
        for entry in relationship_file["entries"] if entry.get("target_mode") != "External"]}


if __name__ == "__main__":
    run_text_extractor(_read_ooxml_sections, "OOXML package could not be read; document text not obtained")
