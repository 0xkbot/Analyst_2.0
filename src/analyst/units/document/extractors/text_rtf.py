# RTF 正文抽取：复用基础解析的组栈记号器，只把根组正文目的地的文字片段收进正文。
from analyst.units.document.extractors.text_common import run_text_extractor
from analyst.units.document.formats.rtf import RtfParser

# 不显示为正文的目的地；{\*…} 不可忽略组、fonttbl、pict、objdata 已由基础解析停止捕获，字段 fldinst 另行捕获。
_HIDDEN_DESTINATIONS = frozenset({
    "colortbl", "stylesheet", "info", "object", "listtable", "listoverridetable", "revtbl", "rsidtbl", "filetbl",
    "xmlnstbl", "themedata", "colorschememapping", "datastore", "latentstyles", "pgdsctbl", "generator",
    "template", "xe", "tc", "txe", "nonshppict", "userprops", "docvar", "mmathPr", "fchars", "lchars",
})
# 基础解析已把 \par / \line / \tab 写成换行与制表符；这里补表格分隔与印刷符号控制字。
_WORD_TEXT = {
    "cell": "\t", "nestcell": "\t", "row": "\n", "nestrow": "\n", "sect": "\n", "page": "\n",
    "emdash": "\u2014", "endash": "\u2013", "emspace": "\u2003", "enspace": "\u2002", "qmspace": "\u2005",
    "bullet": "\u2022", "lquote": "\u2018", "rquote": "\u2019", "ldblquote": "\u201c", "rdblquote": "\u201d",
}


class _BodyTextParser(RtfParser):
    """根组的捕获列表就是正文：子组在开组时继承父组的捕获列表，进入隐藏目的地的组把捕获置空。"""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.body: list[dict] = []

    def _apply_word(self, word: str, parameter: int | None) -> int:
        group = self.stack[-1]
        opens_destination = group["pending"]
        skip = super()._apply_word(word, parameter)
        if opens_destination and word == "rtf" and len(self.stack) == 1:
            group["capture"] = self.body
        elif opens_destination and word in _HIDDEN_DESTINATIONS:
            group["capture"] = None
        if word in _WORD_TEXT and group["capture"] is not None:
            group["capture"].append({"kind": "text", "text": _WORD_TEXT[word]})
        return skip


def _read_rtf_sections(content_path: str, declarations: dict) -> dict:  # {sections}
    with open(content_path, "rb") as file:
        parser = _BodyTextParser(file.read())
    parser.parse()
    return {"sections": [{"title": "body", "content": _decode_body(parser.body)}]}


def _decode_body(pieces: list[dict]) -> str:
    """相邻同码页字节合并后解码；正文按字符宽容替换，一个坏字节不丢整份正文。
    没有可确认代码页的字体（如 symbol）逐字节映射；\\u 的 UTF-16 码元合并后再还原代理对。"""
    parts, buffer, buffer_codec = [], b"", None
    for piece in [*pieces, {"kind": "text", "text": ""}]:
        if piece["kind"] == "bytes" and (not buffer or piece["codec"] == buffer_codec):
            buffer, buffer_codec = buffer + piece["data"], piece["codec"]
            continue
        if buffer:
            parts.append(buffer.decode(buffer_codec or "latin-1", "replace"))
        if piece["kind"] == "bytes":
            buffer, buffer_codec = piece["data"], piece["codec"]
        else:
            buffer, buffer_codec = b"", None
            parts.append(piece["text"])
    return "".join(parts).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


if __name__ == "__main__":
    run_text_extractor(_read_rtf_sections, "RTF body text could not be read; document text not obtained")
