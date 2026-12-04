# 函数 worker 入口：原始字符串启发式采集（docs/modules/L4-units/native/formats/parse.md「原始字符串记录」）。
import bisect
import re
import unicodedata
from pathlib import Path

import numpy

from analyst.core.contract import TOOL_STATUS_OK

# 换行留在候选内：多行字面量是一条以 NUL 结尾的字符串，切开后中段就失去终止符证据。
_ASCII_PATTERN = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{6,}")
_UTF8_PATTERN = re.compile(
    rb"(?:[\x09\x0a\x0d\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
    rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}){6,}")
_ASCII_LETTERS = re.compile(r"[A-Za-z]{4}")
_NON_PRINTABLE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_ENCODING_ORDER = {"ascii": 0, "utf-8": 1, "utf-16le": 2, "utf-16be": 3}
_MINIMUM_CHARACTERS = 6


def scan_strings(content_path: str) -> dict[str, object]:
    data = Path(content_path).read_bytes()
    return {"status": TOOL_STATUS_OK, "strings": collect_strings(data, [(0, len(data))], False, ())}


def collect_strings(data: bytes, ranges: list[tuple[int, int]], terminated: bool, wide_encodings: tuple[str, ...]) -> list[dict]:
    """各扫描范围独立识别，候选不跨范围；重叠范围的同一候选只交付一次。
    terminated 要求候选以 NUL 或范围末端结束：编译器交付的字面量总有终止符，机器字节的伪串几乎没有；
    只看尾部，字面量前面常是指针表或常量。无结构的二进制不知道字符串布局，不作此要求。
    wide_encodings 是格式声明的映像字节序对应的宽串编码；不知道字节序时为空。"""
    found: dict[tuple, dict] = {}
    for start, end in ranges:
        for candidate in _scan_range(data[start:end], start, terminated, wide_encodings):
            found.setdefault((candidate["coordinate"], candidate["encoding"], candidate["byte_length"]), candidate)
    return sorted(found.values(), key=lambda item: (item["coordinate"], _ENCODING_ORDER[item["encoding"]]))


def _is_printable(character: str) -> bool:
    return character in "\t\r\n" or unicodedata.category(character) not in _NON_PRINTABLE_CATEGORIES


def _is_terminated(chunk: bytes, end: int) -> bool:
    return end == len(chunk) or chunk[end] == 0


def _is_letter_beyond_latin(unit: int) -> bool:
    # 宽串候选后紧接汉字等未解码文字时，字面量在本扫描不识别的文字里继续，终止符在其后；机器码极少以此形态相接。
    return unit > 0xff and unicodedata.category(chr(unit))[0] == "L"


def _split_printable(value: str) -> list[tuple[int, str]]:
    """按不可打印字符分段，返回 (段首字符下标, 段文本)。"""
    pieces = []
    start = 0
    for index, character in enumerate(value + "\x00"):
        if index == len(value) or not _is_printable(character):
            if index > start:
                pieces.append((start, value[start:index]))
            start = index + 1
    return pieces


def _read_script_name(character: str) -> str:
    return unicodedata.name(character, "").split(" ", 1)[0]


def _has_utf8_text_feature(value: str) -> bool:
    if _ASCII_LETTERS.search(value):
        return True
    non_ascii = [character for character in value if not character.isascii()]
    return (all(unicodedata.category(character)[0] == "L" and _read_script_name(character) == "LATIN" for character in non_ascii)
            and sum(character.isascii() and character.isalpha() for character in value) >= 3)


def _build_candidate(value: str, coordinate: int, encoding: str, byte_length: int) -> dict:
    return {"value": value, "coordinate": coordinate, "encoding": encoding, "byte_length": byte_length}


def _measure_units(value: str) -> int:
    return sum(2 if ord(character) > 0xffff else 1 for character in value)


def _has_utf16_text_feature(value: str) -> bool:
    latin_run = 0
    for character in value:
        latin_run = latin_run + 1 if ord(character) <= 0xff else 0
        if latin_run >= 4:
            return True
    return False


def _split_latin(value: str) -> list[tuple[int, str]]:
    return [(match.start(), match.group()) for match in re.finditer(r"[\t\r\n\x20-\x7e\xa0-\xff]+", value)]


def _scan_utf16(chunk: bytes, base: int, encoding: str, alignment: int, terminated: bool) -> list[dict]:
    count = (len(chunk) - alignment) // 2
    if count < _MINIMUM_CHARACTERS:
        return []
    units = numpy.frombuffer(chunk, dtype="<u2" if encoding == "utf-16le" else ">u2", count=count, offset=alignment)
    units = units.astype(numpy.int32)
    latin = (units == 9) | (units == 10) | (units == 13) | ((units >= 0x20) & (units <= 0x7e)) | ((units >= 0xa0) & (units <= 0xff))
    # Latin-1 之外只放通用标点（弯引号、破折号等西文排版字符）；汉字区不识别，机器码按双字节解码大量落在该区。
    allowed = latin | ((units >= 0x2000) & (units <= 0x206f))
    edges = numpy.flatnonzero(numpy.diff(numpy.concatenate(([0], allowed.view(numpy.int8), [0]))))
    starts, ends = edges[::2], edges[1::2]
    # 向量化预筛：段内须有四个连续 Latin-1 宽字符，或以 BOM 开头；其余段不可能产出候选。
    latin_runs = numpy.pad(numpy.cumsum(latin[:-3] & latin[1:-2] & latin[2:-1] & latin[3:]), (1, 3), mode="edge")
    padded = numpy.append(units, 0)
    keep = ((ends - starts >= _MINIMUM_CHARACTERS)
            & ((latin_runs[numpy.maximum(ends - 3, starts)] > latin_runs[starts])
               | (padded[starts - 1] == 0xfeff) & (starts > 0)))
    candidates = []
    for run_start, run_end in zip(starts[keep].tolist(), ends[keep].tolist(), strict=False):
        text = chunk[alignment + 2 * run_start:alignment + 2 * run_end].decode(encoding)
        for character_index, piece in _split_printable(text):
            start_unit = run_start + _measure_units(text[:character_index])
            pieces = [(0, piece)]
            if any(ord(character) > 0xff for character in piece):
                has_bom = start_unit == run_start and run_start > 0 and units[run_start - 1] == 0xfeff
                end_unit = start_unit + _measure_units(piece)
                bounded = end_unit == count or units[end_unit] == 0
                if not has_bom and not (bounded and _has_utf16_text_feature(piece)):
                    pieces = _split_latin(piece)
            for offset, value in pieces:
                if len(value) < _MINIMUM_CHARACTERS:
                    continue
                unit = start_unit + _measure_units(piece[:offset])
                length = _measure_units(value)
                ended = unit + length == count or units[unit + length] == 0
                if terminated and not ended and not _is_letter_beyond_latin(int(units[unit + length])):
                    continue
                candidate = _build_candidate(value, base + alignment + 2 * unit, encoding, 2 * length)
                candidate["evidence"] = {
                    "bom": unit > 0 and units[unit - 1] == 0xfeff,
                    "wide": sum(ord(character) > 0xff for character in value),
                    "latin": sum(ord(character) <= 0xff for character in value),
                    "terminated": ended}
                candidates.append(candidate)
    return candidates


def _find_overlapping(starts: list[int], items: list[dict], longest: int, start: int, end: int) -> list[dict]:
    index = bisect.bisect_left(starts, start - longest)
    found = []
    while index < len(items) and items[index]["coordinate"] < end:
        if items[index]["coordinate"] + items[index]["byte_length"] > start:
            found.append(items[index])
        index += 1
    return found


def _scan_range(chunk: bytes, base: int, terminated: bool, wide_encodings: tuple[str, ...]) -> list[dict]:
    ascii_candidates = [_build_candidate(match.group().decode("ascii"), base + match.start(), "ascii", len(match.group()))
                        for match in _ASCII_PATTERN.finditer(chunk)
                        if not terminated or _is_terminated(chunk, match.end())]
    utf8_candidates = []
    for match in _UTF8_PATTERN.finditer(chunk):
        if match.group().isascii():
            continue
        text = match.group().decode("utf-8")
        for character_index, piece in _split_printable(text):
            if len(piece) < _MINIMUM_CHARACTERS or piece.isascii() or not _has_utf8_text_feature(piece):
                continue
            offset = match.start() + len(text[:character_index].encode("utf-8"))
            length = len(piece.encode("utf-8"))
            if terminated and not _is_terminated(chunk, offset + length):
                continue
            utf8_candidates.append(_build_candidate(piece, base + offset, "utf-8", length))
    # 同一范围既是 UTF-8 又含 ASCII 片段时，完整 UTF-8 候选替代其内部 ASCII 片段。
    utf8_starts = [item["coordinate"] for item in utf8_candidates]
    kept_ascii = []
    for ascii_candidate in ascii_candidates:
        utf8_index = bisect.bisect_right(utf8_starts, ascii_candidate["coordinate"]) - 1
        if utf8_index >= 0 and (ascii_candidate["coordinate"] + ascii_candidate["byte_length"]
                                <= utf8_candidates[utf8_index]["coordinate"] + utf8_candidates[utf8_index]["byte_length"]):
            continue
        kept_ascii.append(ascii_candidate)
    single = sorted(kept_ascii + utf8_candidates, key=lambda item: item["coordinate"])
    single_starts = [item["coordinate"] for item in single]
    single_longest = max((item["byte_length"] for item in single), default=0)
    wide = []
    for encoding in ("utf-16le", "utf-16be"):
        for alignment in (0, 1):
            for candidate in _scan_utf16(chunk, base, encoding, alignment, terminated):
                evidence = candidate["evidence"]
                start, end = candidate["coordinate"], candidate["coordinate"] + candidate["byte_length"]
                if evidence["wide"] and not evidence["bom"] and any(
                        (item["coordinate"] <= start and item["coordinate"] + item["byte_length"] >= end)
                        or (_ASCII_LETTERS.search(item["value"]) and item["coordinate"] + item["byte_length"] < len(chunk) + base
                            and chunk[item["coordinate"] + item["byte_length"] - base] == 0)
                        for item in _find_overlapping(single_starts, single, single_longest, start, end)):
                    continue
                wide.append(candidate)
    # 不同端序或对齐的重叠宽串按证据强弱依次认领：BOM、Latin-1 宽字符多于猜测宽字符、完整终止符、映像字节序；证据相同都保留。
    # 一条西文宽串错一个字节按另一端序读出的仍是同一正文，前三项打平，只有映像字节序能区分。
    def measure_evidence(candidate: dict) -> tuple:
        evidence = candidate["evidence"]
        return (evidence["bom"], evidence["latin"] - evidence["wide"], evidence["terminated"],
                candidate["encoding"] in wide_encodings)

    wide.sort(key=measure_evidence, reverse=True)
    accepted: list[dict] = []
    accepted_starts: list[int] = []
    longest = 0
    for candidate in wide:
        key = measure_evidence(candidate)
        start, end = candidate["coordinate"], candidate["coordinate"] + candidate["byte_length"]
        if any(other["key"] > key for other in _find_overlapping(accepted_starts, accepted, longest, start, end)):
            continue
        candidate["key"] = key
        longest = max(longest, candidate["byte_length"])
        index = bisect.bisect_right(accepted_starts, start)
        accepted_starts.insert(index, start)
        accepted.insert(index, candidate)
    wide = accepted
    wide_starts = [item["coordinate"] for item in wide]
    wide_longest = max((item["byte_length"] for item in wide), default=0)
    kept = [item for item in single if not any(
        other["coordinate"] <= item["coordinate"]
        and item["coordinate"] + item["byte_length"] <= other["coordinate"] + other["byte_length"]
        for other in _find_overlapping(wide_starts, wide, wide_longest, item["coordinate"], item["coordinate"] + item["byte_length"]))]
    for item in wide:
        del item["evidence"], item["key"]
    return kept + wide
