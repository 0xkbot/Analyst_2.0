# HWP 5.x 正文抽取：BodyText 各 Section 流按基础解析的压缩声明解压，逐条 PARA_TEXT 记录取段落文字。

import olefile

from analyst.units.document.extractors.text_common import run_text_extractor
from analyst.units.document.formats.hwp import HWP_SECTION_NAME, read_hwp_records
from analyst.units.document.formats.ole import CompoundFile

_TAG_PARA_TEXT = 0x43
# 基础解析 HwpInfos 发布的 FileHeader 声明，经 declarations.json 交来。
_HEADER_DECLARATIONS = frozenset({"compressed", "encrypted", "distribution_document"})
# HWP 5.0 控制字符：扩展与 inline 控件在文本中占 8 个 WCHAR（控件码、4 WCHAR 信息、控件码），其余控制字符占 1 个。
_EIGHT_UNIT_CONTROLS = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23})
# 可见的控制字符：9 tab、10 line break、13 para break、24 hyphen、30 不换行空格、31 定宽空格；其余是控件占位，丢弃。
_CONTROL_TEXT = {9: "\t", 10: "\n", 13: "\n", 24: "-", 30: "\u00a0", 31: " "}


def _read_hwp_sections(content_path: str, declarations: dict) -> dict:  # {sections, detail?}
    """FileHeader 的压缩、加密与分发声明取自基础解析（declarations），不重新解析头部。"""
    if not _HEADER_DECLARATIONS <= declarations.keys():
        return {"detail": "HWP FileHeader declarations were not obtained by basic parsing; document text not obtained"}
    if declarations["encrypted"]:
        return {"detail": "HWP document is password encrypted: body text was not decrypted"}
    with olefile.OleFileIO(content_path) as ole_file:
        compound = CompoundFile(ole_file)
        root_id = ole_file.root.sid
        gaps = []
        if declarations["distribution_document"]:
            gaps.append("HWP distribution document: the protected ViewText body was not decrypted")
        body_entry = compound.find_child(root_id, "bodytext")
        section_entries = [] if body_entry is None else sorted(
            (int(match.group(1)), kid) for kid in body_entry.kids if kid.sid in compound.records
            and (match := HWP_SECTION_NAME.fullmatch(compound.records[kid.sid]["name"].casefold())))
        if body_entry is None and not declarations["distribution_document"]:
            gaps.append("HWP BodyText storage is missing: body text not obtained")
        sections = []
        for number, entry in section_entries:
            section = read_hwp_records(compound, entry, declarations["compressed"])
            if "records" not in section:
                gaps += [f"section {number}: {gap}" for gap in section["gaps"]]
                continue
            sections.append({"title": f"section {number}", "content": "".join(
                _decode_para_text(record["payload"]) for record in section["records"] if record["tag"] == _TAG_PARA_TEXT)})
    return {"sections": sections, "detail": "; ".join(gaps)} if gaps else {"sections": sections}


def _decode_para_text(payload: bytes) -> str:
    units = memoryview(payload[:len(payload) & ~1]).cast("H")
    characters, index = [], 0
    while index < len(units):
        unit = units[index]
        if unit >= 32:
            characters.append(chr(unit))
            index += 1
            continue
        characters.append(_CONTROL_TEXT.get(unit, ""))
        index += 8 if unit in _EIGHT_UNIT_CONTROLS else 1
    # 代理对按码元收集，合并后还原；畸形代理按字符替换。
    return "".join(characters).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


if __name__ == "__main__":
    run_text_extractor(_read_hwp_sections, "HWP body text could not be read; document text not obtained")
