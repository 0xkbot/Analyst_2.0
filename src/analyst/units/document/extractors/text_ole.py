import re
import struct
import traceback

import olefile

from analyst.units.document.extractors.text_common import read_sheet_sections, run_text_extractor
from analyst.units.document.formats.ole import read_word_pieces

# 宿主按复合文件实际存在的文档流判定，不看扩展名。
_WORD_STREAM, _PPT_STREAM, _PPT_USER_STREAM = "WordDocument", "PowerPoint Document", "Current User"
_WORKBOOK_STREAMS = ("Workbook", "Book")
_WORD_IDENT = 0xA5EC
_WORD_NFIB_97 = 0x00C1
_WORD_FLAG_ENCRYPTED, _WORD_FLAG_TABLE_1 = 0x0100, 0x0200
# FibRgLw97 中各子文档字符数的偏移，按 CP 顺序排列；ccpMcr（偏移 24）Word 97 起不用，只占位以算出其后子文档的起点。
_WORD_STORIES = ((12, "main document"), (16, "footnotes"), (20, "headers and footers"), (24, None),
                 (28, "comments"), (32, "endnotes"), (36, "text boxes"), (40, "header text boxes"))
_WORD_FIELD_MARKS = re.compile("([\x13\x14\x15])")
# 压缩片段是 8 位字符，只有 MS-DOC 列出的 0x82–0x9F 按 cp1252 映射，其余字节即 U+00xx。
_WORD_COMPRESSED_MAP = {byte: bytes([byte]).decode("cp1252") for byte in range(0x82, 0xA0)
                        if bytes([byte]).decode("cp1252", "ignore")}
# 段落标记、换行、分页/分节成行，单元格标记成制表符，不换行连字符写成连字符，其余 C0 控制字符（对象锚点、脚注引用等）去掉。
_WORD_CONTROLS = {code: None for code in range(0x20) if chr(code) not in "\t\n"} | {
    0x0D: "\n", 0x0B: "\n", 0x0C: "\n", 0x07: "\t", 0x1E: "-"}
_PPT_CONTAINER_VERSION = 0xF
_PPT_SLIDE, _PPT_SLIDE_ATOM, _PPT_NOTES = 0x03EE, 0x03EF, 0x03F0
_PPT_SLIDE_PERSIST_ATOM, _PPT_SLIDE_LIST = 0x03F3, 0x0FF0
_PPT_TEXT_CHARS, _PPT_TEXT_BYTES = 0x0FA0, 0x0FA8
_PPT_USER_EDIT = 0x0FF5
_PPT_LIST_SLIDES, _PPT_LIST_NOTES = 0, 2
_PPT_CONTROLS = {code: None for code in range(0x20) if chr(code) not in "\t\n"} | {0x0D: "\n", 0x0B: "\n"}


def _read_ole_sections(content_path: str, declarations: dict) -> dict:  # {sections, detail?}
    with olefile.OleFileIO(content_path) as ole_file:
        if ole_file.exists(_WORD_STREAM):
            return _read_word_sections(ole_file)
        if any(ole_file.exists(name) for name in _WORKBOOK_STREAMS):
            return read_sheet_sections(content_path)
        if ole_file.exists(_PPT_STREAM):
            return _read_presentation_sections(ole_file)
    return {"detail": "compound file has no Word, workbook or PowerPoint document stream; document text not obtained"}


def _read_word_sections(ole_file: olefile.OleFileIO) -> dict:  # {sections, detail?}
    """MS-DOC：FIB 给各子文档字符数与 Clx 位置，Clx 的 PlcPcd 把 CP 区间映射到 WordDocument 流里的片段。"""
    stream = ole_file.openstream(_WORD_STREAM).read()
    ident, n_fib = struct.unpack_from("<HH", stream, 0)
    flags = struct.unpack_from("<H", stream, 10)[0]
    if ident != _WORD_IDENT:
        return {"detail": f"WordDocument FIB wIdent {ident:#x} is not Word's; document text not obtained"}
    if flags & _WORD_FLAG_ENCRYPTED:
        return {"detail": "Word document is encrypted; document text not obtained"}
    if n_fib < _WORD_NFIB_97:
        return {"detail": f"Word FIB nFib {n_fib:#x} predates the Word 97 layout; document text not obtained"}
    table = ole_file.openstream("1Table" if flags & _WORD_FLAG_TABLE_1 else "0Table").read()
    located = read_word_pieces(stream, table)
    if not located["status"]:
        return {"detail": "Word piece table unreadable; document text not obtained"}
    pieces = located["pieces"]
    # 各子文档的字符数在 FibRgLw97：它紧跟 fibRgW 之后，前有 cslw 计数。
    lw_offset = 34 + struct.unpack_from("<H", stream, 32)[0] * 2 + 2

    sections, missing, story_start = [], [], 0
    for field_offset, title in _WORD_STORIES:
        story_end = story_start + struct.unpack_from("<I", stream, lw_offset + field_offset)[0]
        if title is not None and story_end > story_start:
            story = _read_word_range(pieces, story_start, story_end)
            if story["complete"] is False:
                missing.append(title)
            content = _render_word_text(story["text"]).strip()
            if content:
                sections.append({"title": title, "content": content})
        story_start = story_end
    if missing:
        return {"sections": sections,
                "detail": f"Word piece table does not cover all of {', '.join(missing)}; the text beyond the stream or pieces was not obtained"}
    return {"sections": sections}


def _read_word_range(pieces: list[dict], start: int, end: int) -> dict:  # {text, complete}
    # 逐片段按字节切出 CP 区间再解码：UTF-16 代理对会把两个 CP 解成一个字符，先拼接整篇再按字符切会错位。
    parts, covered = [], 0
    for piece in pieces:
        low, high = max(start, piece["start"]), min(end, piece["end"])
        if low >= high:
            continue
        width = piece["width"]
        data = piece["data"][(low - piece["start"]) * width:(high - piece["start"]) * width]
        covered += len(data) // width
        if width == 1:
            parts.append("".join(_WORD_COMPRESSED_MAP.get(byte, chr(byte)) for byte in data))
        else:
            parts.append(data.decode("utf-16-le", "replace"))
    return {"text": "".join(parts), "complete": covered == end - start}


def _render_word_text(text: str) -> str:
    # 域是 \x13 指令 \x14 结果 \x15，可以嵌套：只保留各层都处在结果部分的文字；指令已作为 declared_fields 由基础解析交付。
    # 不成对的域标记出现在畸形文档里，忽略多余的那个，其余正文照常交付。
    visible, in_result = [], []
    for token in _WORD_FIELD_MARKS.split(text):
        if token == "\x13":
            in_result.append(False)
        elif token == "\x14":
            if in_result:
                in_result[-1] = True
        elif token == "\x15":
            if in_result:
                in_result.pop()
        elif all(in_result):
            visible.append(token)
    # 行尾标记紧跟最后一个单元格标记；区分空单元格与行尾要读段落属性，这里按连续两个标记近似为换行。
    return "".join(visible).replace("\x07\x07", "\n").translate(_WORD_CONTROLS)


def _read_presentation_sections(ole_file: olefile.OleFileIO) -> dict:  # {sections, detail?}
    """MS-PPT：Current User 指向最新 UserEditAtom，沿编辑链合并持久目录（新编辑优先）找到 DocumentContainer；
    其幻灯片列表按放映顺序列出各幻灯片的持久编号与占位符正文，幻灯片容器内的绘图另含文本框正文。"""
    stream = ole_file.openstream(_PPT_STREAM).read()
    user = ole_file.openstream(_PPT_USER_STREAM).read()
    edit_offset = struct.unpack_from("<I", user, 16)[0]
    document_persist_id = struct.unpack_from("<I", stream, edit_offset + 8 + 16)[0]
    # 编辑链以 offsetLastEdit = 0 结束；链指向非 UserEditAtom 时停在已合并的目录。
    persist, visited = {}, {0}
    while edit_offset not in visited and struct.unpack_from("<H", stream, edit_offset + 2)[0] == _PPT_USER_EDIT:
        visited.add(edit_offset)
        last_edit, directory_offset = struct.unpack_from("<II", stream, edit_offset + 8 + 8)
        directory_size = struct.unpack_from("<I", stream, directory_offset + 4)[0]
        position, directory_end = directory_offset + 8, directory_offset + 8 + directory_size
        while position < directory_end:
            entry = struct.unpack_from("<I", stream, position)[0]
            first_id, entry_count = entry & 0xFFFFF, entry >> 20
            for index, offset in enumerate(struct.unpack_from(f"<{entry_count}I", stream, position + 4)):
                persist.setdefault(first_id + index, offset)
            position += 4 + entry_count * 4
        edit_offset = last_edit

    document_offset = persist[document_persist_id]
    lists = {_PPT_LIST_SLIDES: [], _PPT_LIST_NOTES: []}
    document_size = struct.unpack_from("<I", stream, document_offset + 4)[0]
    for record in _iterate_records(stream, document_offset + 8, document_offset + 8 + document_size):
        if record["type"] == _PPT_SLIDE_LIST and record["instance"] in lists:
            entries = lists[record["instance"]]
            for child in _iterate_records(stream, record["start"], record["end"]):
                if child["type"] == _PPT_SLIDE_PERSIST_ATOM:
                    persist_id, slide_id = struct.unpack_from("<I8xI", stream, child["start"])
                    entries.append({"persist_id": persist_id, "slide_id": slide_id, "texts": []})
                elif child["type"] in (_PPT_TEXT_CHARS, _PPT_TEXT_BYTES) and entries:
                    entries[-1]["texts"].append(_decode_ppt_text(stream, child))
    notes_by_slide_id = {entry["slide_id"]: entry for entry in lists[_PPT_LIST_NOTES]}

    sections, unread = [], []
    for number, entry in enumerate(lists[_PPT_LIST_SLIDES], 1):
        # 幻灯片与其备注页各自判断：持久偏移或记录损坏只缺这一页的绘图正文，列表里已读的占位符正文照常交付。
        slide = _read_ppt_container(stream, persist, entry["persist_id"], _PPT_SLIDE)
        if not slide["status"]:
            unread.append(f"slide {number} ({slide['detail']})")
        slide_text = _join_ppt_text(entry["texts"] + slide.get("texts", []))
        if slide_text:
            sections.append({"title": f"slide {number}", "content": slide_text})
        # notes_id 为 0 或指向备注列表外的编号时，这张幻灯片没有可读的备注页；幻灯片记录未读时备注页无从定位。
        notes = notes_by_slide_id.get(slide["notes_id"]) if slide["status"] else None
        if notes is None:
            continue
        notes_read = _read_ppt_container(stream, persist, notes["persist_id"], _PPT_NOTES)
        if not notes_read["status"]:
            unread.append(f"slide {number} notes ({notes_read['detail']})")
        notes_text = _join_ppt_text(notes["texts"] + notes_read.get("texts", []))
        if notes_text:
            sections.append({"title": f"slide {number} notes", "content": notes_text})
    if unread:
        return {"sections": sections, "detail": (f"records of {'; '.join(unread)} could not be read; text beyond their slide list "
                                                 "placeholders was not obtained, and an unread slide's notes cannot be located")}
    return {"sections": sections}


def _read_ppt_container(stream: bytes, persist: dict[int, int], persist_id: int, record_type: int) -> dict:
    # Result：True → {texts, notes_id}，False → {detail}
    # 持久偏移指向的记录类型不符说明持久目录与流不一致，这一页不读，避免把无关记录当正文。
    try:
        offset = persist[persist_id]
        _, found_type, size = struct.unpack_from("<HHI", stream, offset)
        if found_type != record_type:
            return {"status": False, "detail": f"persist entry {persist_id} points to record type {found_type:#06x}"}
        collected = {"texts": [], "notes_id": 0}
        _collect_ppt_text(stream, offset + 8, min(offset + 8 + size, len(stream)), collected)
    except Exception:
        traceback.print_exc()
        return {"status": False, "detail": f"persist entry {persist_id} could not be read"}
    return {"status": True, **collected}


def _collect_ppt_text(stream: bytes, start: int, end: int, collected: dict) -> None:
    # collected = {texts, notes_id}：按文档顺序深度遍历，OfficeArt 绘图记录与 PPT 记录同一头格式，文本框正文在其中。
    for record in _iterate_records(stream, start, end):
        if record["version"] == _PPT_CONTAINER_VERSION:
            _collect_ppt_text(stream, record["start"], record["end"], collected)
        elif record["type"] in (_PPT_TEXT_CHARS, _PPT_TEXT_BYTES):
            collected["texts"].append(_decode_ppt_text(stream, record))
        elif record["type"] == _PPT_SLIDE_ATOM:
            collected["notes_id"] = struct.unpack_from("<I", stream, record["start"] + 16)[0]


def _iterate_records(stream: bytes, start: int, end: int):
    # 记录头：recVer/recInstance(2)、recType(2)、recLen(4)；越出父记录的长度截到父记录末尾，已有的字节照常读。
    offset = start
    while offset + 8 <= end:
        version_instance, record_type, size = struct.unpack_from("<HHI", stream, offset)
        record_end = min(offset + 8 + size, end)
        yield {"version": version_instance & 0xF, "instance": version_instance >> 4, "type": record_type,
               "start": offset + 8, "end": record_end}
        offset = record_end


def _decode_ppt_text(stream: bytes, record: dict) -> str:
    # TextBytesAtom 每字节是高字节为 0 的 UTF-16 字符，即 Latin-1。
    data = stream[record["start"]:record["end"]]
    return data.decode("latin-1") if record["type"] == _PPT_TEXT_BYTES else data.decode("utf-16-le", "replace")


def _join_ppt_text(texts: list[str]) -> str:
    return "\n".join(text.translate(_PPT_CONTROLS).strip() for text in texts if text.strip()).strip()


if __name__ == "__main__":
    run_text_extractor(_read_ole_sections, "OLE document text could not be read; document text not obtained")
