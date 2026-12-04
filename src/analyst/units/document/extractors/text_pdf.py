import traceback

import pypdfium2

from analyst.units.document.extractors.text_common import TEXT_MAX_BYTES, run_text_extractor


def _read_pdf_sections(content_path: str, declarations: dict) -> dict:  # {sections, detail?}
    """PDFium 按页读取文本层，一页一节，标题 `page <n>`；没有文本层的页不交节，与载入失败的页一起在 detail 说明。
    各页独立载入，一页失败只缺这一页；正文累计到 TEXT_MAX_BYTES 即停，其后的页不读，在 detail 说明。
    打不开文档（结构损坏、需要用户口令）时异常交外壳，整面写观察。"""
    document = pypdfium2.PdfDocument(content_path)
    page_count = len(document)
    sections, textless_pages, failed_pages, details, used = [], [], [], [], 0
    for index in range(page_count):
        if used >= TEXT_MAX_BYTES:
            details.append(f"text limit of {TEXT_MAX_BYTES} bytes reached: pages {index + 1}-{page_count} were not read")
            break
        try:
            content = document[index].get_textpage().get_text_range().replace("\r\n", "\n").strip()
        except Exception:
            traceback.print_exc()
            failed_pages.append(index + 1)
            continue
        if content:
            sections.append({"title": f"page {index + 1}", "content": content})
            used += len(content.encode("utf-8"))
        else:
            textless_pages.append(index + 1)
    if textless_pages:
        details.append(f"no text layer on pages {', '.join(map(str, textless_pages))} (e.g. scanned images only); their text was not obtained")
    if failed_pages:
        details.append(f"pages {', '.join(map(str, failed_pages))} failed to load; their text was not obtained")
    return {"sections": sections, "detail": "; ".join(details)} if details else {"sections": sections}


if __name__ == "__main__":
    run_text_extractor(_read_pdf_sections, "PDF could not be opened by PDFium; document text not obtained")
