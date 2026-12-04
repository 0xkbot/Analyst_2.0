"""RTF 基础解析函数 worker 入口：按组结构定位 object / field 组，字段指令与对象名按代码页和 Unicode 控制字还原。"""
import codecs
import re

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK

_TOKEN = re.compile(rb"\\([a-zA-Z]+)(-?\d+)? ?|\\'([0-9a-fA-F]{2})|\\(.)|([{}])|([^\\{}\r\n]+)|[\r\n]+|\\", re.S)
_CAPTURE_DESTINATIONS = frozenset({"fldinst", "objname", "objclass"})
_OBJECT_TYPES = frozenset({"objemb", "objlink", "objautlink", "objsub", "objpub", "objicemb", "objhtml", "objocx"})
_DOCUMENT_CODEPAGES = {"ansi": 1252, "mac": 10000, "pc": 437, "pca": 850}
# fcharset → 代码页；0 / 1 沿用文档 ansicpg，表外字符集（如 symbol）没有可确认代码页。
_CHARSET_CODEPAGES = {77: 10000, 128: 932, 129: 949, 130: 1361, 134: 936, 136: 950, 161: 1253, 162: 1254,
                      163: 1258, 177: 1255, 178: 1256, 186: 1257, 204: 1251, 222: 874, 238: 1250, 255: 437}
# 反斜杠后紧跟 CR / LF 等同 \par，与 \par 一样写成换行。
_SYMBOL_TEXT = {b"\\": "\\", b"{": "{", b"}": "}", b"~": "\u00a0", b"_": "\u2011", b"\r": "\n", b"\n": "\n"}


def parse_rtf_infos(content_path: str) -> dict[str, object]:
    with open(content_path, "rb") as file:
        data = file.read()
    if not data.startswith(b"{\\rtf"):
        return {"status": TOOL_STATUS_FAILED, "detail": "content does not start with an RTF root group"}
    parser = RtfParser(data)
    root_end = parser.parse()
    infos = {key: sorted(items, key=lambda item: item["file_offset"])
             for key, items in (("objects", parser.objects), ("fields", parser.fields)) if root_end is not None or items}
    if root_end is None:
        parser.gaps.append(f"root group is not closed: {len(parser.stack)} groups remain open at end of file")
    else:
        infos["trailing_bytes"] = [{"file_offset": root_end, "size": len(data) - root_end}] if root_end < len(data) else []
    if not infos:
        return {"status": TOOL_STATUS_FAILED, "detail": "; ".join(parser.gaps)}
    return {"status": TOOL_STATUS_LIMITED if parser.gaps else TOOL_STATUS_OK, "infos": {**infos, "parse_observations": parser.gaps}}


class RtfParser:
    """组栈保存组起点、目的地种类、字体与 \\uc 状态；捕获目的地内的文字片段记录为 {kind: "bytes", data, codec} 或 {kind: "text", text}。"""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.stack: list[dict] = []
        self.objects: list[dict] = []
        self.fields: list[dict] = []
        self.gaps: list[str] = []
        self.document_codepage = 1252
        self.default_font: int | None = None
        self.font_codepages: dict[int, int | None] = {}

    def parse(self) -> int | None:
        """返回根组结束后的偏移；根组未闭合返回 None。"""
        position, skip = 0, 0
        while position < len(self.data):
            match = _TOKEN.match(self.data, position)
            start, position = position, match.end()
            word, parameter, hex_byte, symbol, brace, text = match.groups()
            if brace == b"{":
                parent = self.stack[-1] if self.stack else {"font": None, "uc": 1, "capture": None}
                self.stack.append({"start": start, "kind": None, "pending": True, "ignorable": False,
                                   "font": parent["font"], "uc": parent["uc"], "capture": parent["capture"]})
                skip = 0
            elif brace == b"}":
                if self._close_group(start) == 0:
                    return position
                skip = 0
            elif word is not None:
                skip = self._apply_word(word.decode("ascii"), None if parameter is None else int(parameter))
                if word == b"bin" and parameter is not None and int(parameter) > 0:
                    position = start + len(match.group(0)) + int(parameter)
            elif symbol == b"*" and self.stack[-1]["pending"]:
                self.stack[-1]["ignorable"] = True
            else:
                self.stack[-1]["pending"] = False
                group = self.stack[-1]
                if hex_byte is not None:
                    piece = {"kind": "bytes", "data": bytes.fromhex(hex_byte.decode("ascii"))}
                elif symbol is not None:
                    if symbol not in _SYMBOL_TEXT:
                        skip = max(0, skip - 1)
                        continue
                    piece = {"kind": "text", "text": _SYMBOL_TEXT[symbol]}
                elif text is not None:
                    piece = {"kind": "bytes", "data": text}
                else:
                    continue
                if skip and piece["kind"] == "text":
                    # \u 的后备字符逐个计数，一个符号片段算一个字符。
                    skip -= 1
                    continue
                if skip:
                    consumed = min(skip, len(piece["data"]))
                    skip, piece["data"] = skip - consumed, piece["data"][consumed:]
                if group["capture"] is None or (piece["kind"] == "bytes" and not piece["data"]):
                    continue
                if piece["kind"] == "bytes":
                    piece["codec"] = self._current_codec()
                group["capture"].append(piece)
        return None

    def _apply_word(self, word: str, parameter: int | None) -> int:
        """应用控制字并返回其后待跳过的 \\u 后备字符数。"""
        group = self.stack[-1]
        if group["pending"]:
            group["pending"] = False
            group["kind"] = word
            if word in _CAPTURE_DESTINATIONS:
                group["capture"] = []
            elif group["ignorable"] or word in ("fonttbl", "objdata", "pict"):
                group["capture"] = None
        if word in _OBJECT_TYPES and group["kind"] == "object":
            group.setdefault("object_type", word)
        elif word in _DOCUMENT_CODEPAGES:
            self.document_codepage = _DOCUMENT_CODEPAGES[word]
        elif word == "ansicpg" and parameter is not None:
            self.document_codepage = parameter
        elif word == "deff" and parameter is not None:
            self.default_font = parameter
        elif word == "f" and parameter is not None:
            group["font"] = parameter
            if self._in_font_table():
                self.font_codepages.setdefault(parameter, self.document_codepage)
        elif word == "fcharset" and parameter is not None and self._in_font_table() and group["font"] is not None:
            self.font_codepages[group["font"]] = (self.document_codepage if parameter in (0, 1)
                                                  else _CHARSET_CODEPAGES.get(parameter))
        elif word == "cpg" and parameter is not None and self._in_font_table() and group["font"] is not None:
            self.font_codepages[group["font"]] = parameter
        elif word == "uc" and parameter is not None:
            group["uc"] = max(0, parameter)
        elif word == "u" and parameter is not None:
            if group["capture"] is not None:
                group["capture"].append({"kind": "text", "text": chr(parameter % 0x10000)})
            return group["uc"]
        elif word in ("par", "line") and group["capture"] is not None:
            group["capture"].append({"kind": "text", "text": "\n"})
        elif word == "tab" and group["capture"] is not None:
            group["capture"].append({"kind": "text", "text": "\t"})
        return 0

    def _in_font_table(self) -> bool:
        return any(group["kind"] == "fonttbl" for group in self.stack)

    def _current_codec(self) -> str | None:
        font = self.stack[-1]["font"] if self.stack[-1]["font"] is not None else self.default_font
        codepage = self.font_codepages.get(font, self.document_codepage) if font is not None else self.document_codepage
        if codepage is None:
            return None
        try:
            return codecs.lookup("mac_roman" if codepage == 10000 else f"cp{codepage}").name
        except LookupError:
            return None

    def _close_group(self, end: int) -> int:
        """弹出当前组并把对象/字段/目的地交给所属父组；返回剩余组数。"""
        group = self.stack.pop()
        parent = self.stack[-1] if self.stack else None
        span = {"file_offset": group["start"], "size": end + 1 - group["start"]}
        if group["kind"] in _CAPTURE_DESTINATIONS and parent is not None:
            parent[group["kind"]] = group["capture"]
        elif group["kind"] == "object":
            record = dict(span)
            for key, field in (("objname", "name"), ("objclass", "class_name")):
                if key in group:
                    text = _decode_pieces(group[key], True)
                    if text is None:
                        self.gaps.append(f"object group at offset {group['start']} has an undecodable {key}")
                    else:
                        record[field] = text
            if "object_type" in group:
                record["object_type"] = group["object_type"]
            self.objects.append(record)
        elif group["kind"] == "field":
            instruction = None if "fldinst" not in group else _decode_pieces(group["fldinst"], False)
            if instruction is None:
                self.gaps.append(f"field group at offset {group['start']} has no decodable fldinst instruction")
            else:
                self.fields.append({**span, "instruction": instruction})
        return len(self.stack)


def _decode_pieces(pieces: list[dict], byte_mapped_fallback: bool) -> str | None:
    """相邻同码页字节合并后严格解码；\\u 产生的 UTF-16 码元合并后严格校验。
    名称在没有可确认代码页时可逐字节映射，字段指令不可。"""
    parts, buffer, buffer_codec = [], b"", None
    for piece in [*pieces, {"kind": "text", "text": ""}]:
        if piece["kind"] == "bytes" and (not buffer or piece["codec"] == buffer_codec):
            buffer, buffer_codec = buffer + piece["data"], piece["codec"]
            continue
        if buffer:
            # RTF 正文是 7 位格式，ASCII 字节与代码页无关。
            if buffer_codec is None and not byte_mapped_fallback and not buffer.isascii():
                return None
            try:
                parts.append(buffer.decode("ascii" if buffer.isascii() else buffer_codec or "latin-1"))
            except UnicodeDecodeError:
                return None
        if piece["kind"] == "bytes":
            buffer, buffer_codec = piece["data"], piece["codec"]
        else:
            buffer, buffer_codec = b"", None
            parts.append(piece["text"])
    try:
        return "".join(parts).encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeDecodeError:
        return None
