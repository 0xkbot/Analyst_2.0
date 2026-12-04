# 各格式正文抽取器共用的外壳、总量上限与工作表读取；本模块不是抽取子进程。
import datetime
from collections.abc import Callable
from pathlib import Path

import python_calamine

from analyst.units.document.extractors.ole import run_extractor, scan_surface

# 一份文档正文的 UTF-8 总字节上限：逐页、逐表读取的格式累计取满即停读，并说明未读的范围；外壳再把总量截到上限。
TEXT_MAX_BYTES = 8 * 1024 * 1024
# SheetVisibleEnum 不可哈希，按成员逐个比较。
_SHEET_VISIBILITY = ((python_calamine.SheetVisibleEnum.Hidden, "hidden"), (python_calamine.SheetVisibleEnum.VeryHidden, "very hidden"))


def run_text_extractor(read_sections: Callable[[str, dict], dict], observation: str) -> None:
    """read_sections(content_path, declarations) 交回 {sections?: [{title, content}], detail?}；detail 一句话说明本格式未取得的正文范围。
    只含空白的节（如 Word 脚注分隔段落）不交付。过滤后没有节而有 detail（含没有读取途径时只交 {detail}）是正文未取得：
    detail 写观察，不交 text_sections；没有节也没有 detail 才交确认没有可见正文的 []。
    读取异常只缺正文这一面，写 observation；其余按总量上限截取后交回 text_sections（及 text_detail）。"""
    def build_output(content_path: str, exchange_dir: Path, declarations: dict) -> dict:
        output: dict = {"code_units": [], "observations": []}
        scanned = scan_surface(output, observation, lambda: read_sections(content_path, declarations))
        if not scanned["status"]:
            return output
        sections = [section for section in scanned.get("sections", []) if section["content"].strip()]
        if not sections and "detail" in scanned:
            output["observations"].append(scanned["detail"])
            return output
        limited = _limit_sections(sections)
        output["text_sections"] = limited["sections"]
        details = [detail for detail in (scanned.get("detail"), limited.get("detail")) if detail is not None]
        if details:
            output["text_detail"] = "; ".join(details)
        return output

    run_extractor(build_output)


def _limit_sections(sections: list[dict]) -> dict:  # {sections, detail?}
    kept = []
    used = 0
    for index, section in enumerate(sections):
        encoded = section["content"].encode("utf-8")
        if used + len(encoded) <= TEXT_MAX_BYTES:
            kept.append(section)
            used += len(encoded)
            continue
        kept.append({"title": section["title"],
                     "content": encoded[:TEXT_MAX_BYTES - used].decode("utf-8", "ignore")})
        later = len(sections) - index - 1
        return {"sections": kept, "detail": (f"text limited to the first {TEXT_MAX_BYTES} bytes: the rest of section {section['title']!r}"
                                             + (f" and the {later} sections after it were" if later else " was") + " not obtained")}
    return {"sections": kept}


def read_sheet_sections(content_path: str) -> dict:  # {sections, detail?}
    """工作簿每张表一节，含隐藏与深度隐藏表；每个非空单元格一行 `<A1 式坐标>\t<缓存值>`（不重算公式）。
    VBA 按坐标读单元格，载荷常藏在远离可见区的稀疏单元格里：按坐标逐格交付既能对上读取点，也不被空行撑大。
    正文累计到 TEXT_MAX_BYTES 时停在当前行，其后的行与表不读，在 detail 说明。"""
    workbook = python_calamine.CalamineWorkbook.from_path(content_path)
    sections, used = [], 0
    all_metadata = workbook.sheets_metadata
    for sheet_index, metadata in enumerate(all_metadata):
        visibility = next((label for state, label in _SHEET_VISIBILITY if metadata.visible == state), None)
        title = f"sheet {metadata.name}" + (f" ({visibility})" if visibility else "")
        sheet = workbook.get_sheet_by_name(metadata.name)
        lines = []
        stopped_row = None
        # 空表没有已用区域，start 为 None；否则 skip_empty_area 交出的已用区域左上角就是 start。
        if sheet.start is not None:
            first_row, first_column = sheet.start
            rows = sheet.to_python(skip_empty_area=True)
            for row_index, row in enumerate(rows):
                for column_index, value in enumerate(row):
                    if value != "":
                        line = f"{_name_column(first_column + column_index)}{first_row + row_index + 1}\t{_render_cell(value)}"
                        lines.append(line)
                        used += len(line.encode("utf-8")) + 1
                if used >= TEXT_MAX_BYTES and (row_index + 1 < len(rows) or sheet_index + 1 < len(all_metadata)):
                    stopped_row = first_row + row_index + 1
                    break
        sections.append({"title": title, "content": "\n".join(lines)})
        if stopped_row is not None:
            later = [repr(later_metadata.name) for later_metadata in all_metadata[sheet_index + 1:]]
            return {"sections": sections, "detail": (f"text limit of {TEXT_MAX_BYTES} bytes reached in {title!r} at row {stopped_row}: "
                                                     "its later rows" + (f" and sheets {', '.join(later)}" if later else "") + " were not read")}
    return {"sections": sections}


def _name_column(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, remainder = divmod(index - 1, 26)
        name = chr(ord("A") + remainder) + name
    return name


def _render_cell(value: object) -> str:
    # 整数值的浮点单元格写成整数；日期时间按 ISO；文本里的换行与制表符写成转义，保持一格一行。
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, datetime.timedelta):
        return str(value)
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
