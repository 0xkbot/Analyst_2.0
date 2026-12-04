import re

import analyst.core.runtime.state as state
from analyst.core.classify.contract import FAMILY_INSTALLER_SCRIPT
from analyst.core.llm.prompt import (
    build_long_string_reference,
    escape_line_value,
    measure_text_line,
    render_tsv_rows,
    select_long_string_spans,
)
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information

_TEXT_KEY = "Text preview"
_RANGE_KEY = "Shown range"
# 首部 / 尾部各自的上限（字节）。
_SEGMENT_MAX_BYTES = 32 * 1024
# 全图调查分诊里的源码只作导航，首尾段收小，单独分析与预览工具仍用上面的段长。
_TRIAGE_SEGMENT_MAX_BYTES = 8 * 1024
_CLUE_KEY = "Long literal clues"
_CLUE_MAX_BYTES = 16 * 1024
_READ_TOOL_NAME = "runtime__read_bytes"
_CLUE_CONTEXT_CHARS = 60
_CLUE_COLUMNS = ["file_offset", "byte_length", "preceding_line_text"]
# 长字面量区间不跨 \r / \n，按 \n 切行即可保证区间整体落在一行内。
_LINE_PATTERN = re.compile(r"[^\n]*\n|[^\n]+")
_RECONSTRUCTION_KEY = "Reading the reconstructed text"
# 其它安装器的文件头说明已解释 b'...'/source_bytes/source_text/source_units；NSIS 部分由定制 7zz 输出，没有说明头，按正文里的 ansi"/u16" 表示补说明。
_RECONSTRUCTION_NOTE = ("This file was reconstructed by the unpacker from the installer's internal data.\n"
                        "Its representation and coordinates belong to the reconstruction.\n"
                        "The corresponding content in the installer's original bytes is usually compressed.\n"
                        "source_bytes@0x… is not a file_offset of this file.")
_NSIS_REPRESENTATION = re.compile(r'\b(?:ansi|u16)"')
_NSIS_NOTE = ("ansi\"...\" is the bytes of a reconstructed NSIS expression.\n"
              "u16\"...\" keeps each UTF-16 code unit as \\uNNNN.\n"
              "Restore the outer representation first, then interpret the variables and escapes inside.")


def _measure(text: str) -> int:
    return len(text.encode("utf-8"))


def _select_segment(lines: list[str], budget_bytes: int, from_start: bool) -> dict:  # {text, complete_lines}
    """complete_lines 是完整收入的行数；首行就放不下时在行中截取，完整行数为 0。"""
    ordered = lines if from_start else lines[::-1]
    selected, used = [], 0
    for line in ordered:
        if used + _measure(line) > budget_bytes:
            break
        selected.append(line)
        used += _measure(line)
    if not selected:
        # 按字节截取后丢弃半个字符；落在引用中间时退到引用边界，不交出残缺引用。
        encoded = ordered[0].encode("utf-8")
        if from_start:
            piece = encoded[:budget_bytes].decode("utf-8", "ignore")
            opening = piece.rfind("⟪")
            segment = piece[:opening] if opening > piece.rfind("⟫") else piece
        else:
            piece = encoded[len(encoded) - budget_bytes:].decode("utf-8", "ignore")
            closing = piece.find("⟫")
            segment = piece[closing + 1:] if closing != -1 and (piece.find("⟪") == -1 or closing < piece.find("⟪")) else piece
        return {"text": segment, "complete_lines": 0}
    return {"text": "".join(selected if from_start else selected[::-1]), "complete_lines": len(selected)}


async def preview_script_member(file_path: str) -> dict:  # {facts, diagnostics}
    return {"facts": _project_script(file_path, _SEGMENT_MAX_BYTES), "diagnostics": []}


async def preview_script_triage(file_path: str) -> dict:  # {facts, diagnostics}
    return {"facts": _project_script(file_path, _TRIAGE_SEGMENT_MAX_BYTES), "diagnostics": []}


def _project_script(file_path: str, segment_max_bytes: int) -> dict:
    stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
    facts: dict = build_file_information(stage, [])
    if stage["family"] == FAMILY_INSTALLER_SCRIPT:
        facts[_RECONSTRUCTION_KEY] = _RECONSTRUCTION_NOTE
    if "encoding" not in stage["file_view"]:
        facts[PREVIEW_DETAILS_KEY] = "No reliable text encoding confirmed; Text preview and Long literal clues are not given."
        return facts
    encoding = stage["file_view"]["encoding"]
    text = (state.g_content_dir / stage["relative_path"]).read_bytes().decode(encoding)
    if stage["family"] == FAMILY_INSTALLER_SCRIPT and _NSIS_REPRESENTATION.search(text):
        facts[_RECONSTRUCTION_KEY] += "\n" + _NSIS_NOTE
    # 逐行折叠长字面量，并记下每个长字面量的引用与线索记录。
    # 区间在 UTF-8 重编码上选取，再按字符映回原始编码的字节坐标；BOM 字节计入坐标。
    source = text.encode("utf-8")
    literals = []  # {char_start, char_end, reference, clue}
    source_cursor = char_cursor = byte_cursor = 0
    for start, end in select_long_string_spans(source):
        skipped = source[source_cursor:start].decode("utf-8")
        value = source[start:end].decode("utf-8")
        char_cursor += len(skipped)
        byte_cursor += len(skipped.encode(encoding))
        byte_length = len(value.encode(encoding))
        literals.append({"char_start": char_cursor, "char_end": char_cursor + len(value),
                         "reference": build_long_string_reference(value, "file_offset", byte_cursor, byte_length, encoding,
                                                                  _READ_TOOL_NAME, True),
                         "clue": {"file_offset": f"{byte_cursor:#x}", "byte_length": f"{byte_length:#x}"}})
        source_cursor, char_cursor, byte_cursor = end, char_cursor + len(value), byte_cursor + byte_length
    lines, references = [], []  # references：{reference, clue}
    literal_index = 0
    for line_match in _LINE_PATTERN.finditer(text, 1 if text.startswith("\ufeff") else 0):
        parts, cursor = [], line_match.start()
        while literal_index < len(literals) and literals[literal_index]["char_start"] < line_match.end():
            literal = literals[literal_index]
            char_start = literal["char_start"]
            context = text[max(line_match.start(), char_start - 2 * _CLUE_CONTEXT_CHARS):char_start].strip()[-_CLUE_CONTEXT_CHARS:]
            references.append({"reference": literal["reference"],
                               "clue": {**literal["clue"], "preceding_line_text": escape_line_value(context)}
                               if context else literal["clue"]})
            parts += [text[cursor:char_start], literal["reference"]]
            cursor = literal["char_end"]
            literal_index += 1
        lines.append("".join([*parts, text[cursor:line_match.end()]]))
    if not lines:
        facts[_TEXT_KEY] = "none"
        return facts
    # 放得下就交完整正文一个文本块；放不下交首部 / 尾部两个文本块，不用列表项包装。
    if sum(_measure(line) for line in lines) <= 2 * segment_max_bytes:
        facts[_TEXT_KEY] = "".join(lines)
        shown_texts = [facts[_TEXT_KEY]]
    else:
        head = _select_segment(lines, segment_max_bytes, True)
        tail = _select_segment(lines, segment_max_bytes, False)
        head_lines, tail_lines = head["complete_lines"], tail["complete_lines"]
        facts[_TEXT_KEY] = {"Head": head["text"], "Tail": tail["text"]}
        # 首尾之间未完整展示的原文行号与原始字节范围；在行中截取的首尾行计入该范围。
        has_bom = text.startswith("\ufeff")
        line_starts = [len("\ufeff".encode(encoding)) if has_bom else 0]
        for line_match in _LINE_PATTERN.finditer(text, 1 if has_bom else 0):
            line_starts.append(line_starts[-1] + len(line_match.group().encode(encoding)))
        first, last = head_lines, len(line_starts) - 1 - tail_lines
        cut = [*(["the last line of Head"] if head_lines == 0 else []), *(["the first line of Tail"] if tail_lines == 0 else [])]
        facts[_RANGE_KEY] = (f"Head and Tail are separate excerpts of the original text; lines {first + 1}–{last} in between are not fully shown, file_offset {line_starts[first]:#x}–"
                             f"{line_starts[last]:#x} ({line_starts[last] - line_starts[first]:#x} bytes), readable with {_READ_TOOL_NAME} view={encoding}"
                             + (f"; {' and '.join(cut)} {'are fragments' if len(cut) > 1 else 'is a fragment'} cut mid-line" if cut else ""))
        shown_texts = [head["text"], tail["text"]]
    clues = [reference["clue"] for reference in references
             if not any(reference["reference"] in shown_text for shown_text in shown_texts)]
    if clues:
        lead = (f"{len(clues)} long literals outside the Text preview are not shown; read them directly with {_READ_TOOL_NAME} view={encoding}, "
                "taking file_offset and byte_length as the range")
        # 上限按本节表格正文计：注释、表头与每条记录各占一行。首条线索总是展示，单条超上限时独占本节。
        row_sizes = [measure_text_line(row) for row in render_tsv_rows(clues, _CLUE_COLUMNS)]
        shown_count, used = 1, _measure(f"# {lead}\n" + "\t".join(_CLUE_COLUMNS)) + row_sizes[0]
        while shown_count < len(clues):
            omitted = len(clues) - shown_count - 1
            omission_bytes = measure_text_line(f"# {omitted} more not shown this time") if omitted else 0
            if used + row_sizes[shown_count] + omission_bytes > _CLUE_MAX_BYTES:
                break
            used += row_sizes[shown_count]
            shown_count += 1
        omission = [f"{len(clues) - shown_count} more not shown this time"] if shown_count < len(clues) else []
        facts[_CLUE_KEY] = {"columns": _CLUE_COLUMNS, "rows": clues[:shown_count], "notes": [lead, *omission]}
    return facts
