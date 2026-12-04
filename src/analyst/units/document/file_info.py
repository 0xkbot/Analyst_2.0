from analyst.core.classify.identification import (
    FAMILY_HWP_DOCUMENT,
    FAMILY_OLE_DOCUMENT,
    FAMILY_OOXML_DOCUMENT,
    FAMILY_PDF,
    FAMILY_RTF,
)
from analyst.core.contract import Diagnostic, StageId
from analyst.units.file_info import parse_file_info

_FORMATS_MODULE = "analyst.units.document.formats"
# 各格式私有解析入口交付的 infos 业务键；任一已在 file_view 即本格式基础数据已取得，解析复用与预览共用这一判据。
_OLE_KEYS = frozenset({"directory", "encrypted", "vba_modules", "sheets", "presentation_storages", "embedded_storages",
                       "declared_fields"})
FORMAT_KEYS_BY_FAMILY = {
    FAMILY_OLE_DOCUMENT: _OLE_KEYS,
    FAMILY_HWP_DOCUMENT: _OLE_KEYS | {"compressed", "distribution_document", "bin_data", "embedded_objects"},
    FAMILY_OOXML_DOCUMENT: frozenset({"directory_entries", "encrypted", "content_types", "relationships", "code_parts",
                                      "embedded_parts", "declared_fields"}),
    FAMILY_PDF: frozenset({"encrypted", "code_declarations", "embedded_objects", "actions"}),
    FAMILY_RTF: frozenset({"objects", "fields", "trailing_bytes"}),
}


async def parse_ole_file_info(stage_id: StageId) -> list[Diagnostic]:
    return await parse_file_info(stage_id, f"{_FORMATS_MODULE}.ole:parse_ole_infos", FORMAT_KEYS_BY_FAMILY[FAMILY_OLE_DOCUMENT])


async def parse_ooxml_file_info(stage_id: StageId) -> list[Diagnostic]:
    return await parse_file_info(stage_id, f"{_FORMATS_MODULE}.ooxml:parse_ooxml_infos", FORMAT_KEYS_BY_FAMILY[FAMILY_OOXML_DOCUMENT])


async def parse_hwp_file_info(stage_id: StageId) -> list[Diagnostic]:
    return await parse_file_info(stage_id, f"{_FORMATS_MODULE}.hwp:parse_hwp_infos", FORMAT_KEYS_BY_FAMILY[FAMILY_HWP_DOCUMENT])


async def parse_pdf_file_info(stage_id: StageId) -> list[Diagnostic]:
    return await parse_file_info(stage_id, f"{_FORMATS_MODULE}.pdf:parse_pdf_infos", FORMAT_KEYS_BY_FAMILY[FAMILY_PDF])


async def parse_rtf_file_info(stage_id: StageId) -> list[Diagnostic]:
    return await parse_file_info(stage_id, f"{_FORMATS_MODULE}.rtf:parse_rtf_infos", FORMAT_KEYS_BY_FAMILY[FAMILY_RTF])

