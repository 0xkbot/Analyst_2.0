from pathlib import Path

import jpeglib
import numpy

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.units.media.payload import build_image_result, build_region_finding, build_trailing_bytes, inspect_bit_stream

_START_OF_IMAGE = b"\xff\xd8"
_MARKER_PREFIX = 0xFF
_STUFFED_BYTE = 0x00
_RESTART_FIRST = 0xD0
_RESTART_LAST = 0xD7
_END_OF_IMAGE = 0xD9
_START_OF_SCAN = 0xDA
_TEMPORARY = 0x01
_APPLICATION_FIRST = 0xE0
_APPLICATION_LAST = 0xEF
_COMMENT = 0xFE
_IDENTIFIER_MAX_BYTES = 80


def _skip_entropy_data(content: bytes, offset: int) -> int | None:
    """SOS 之后的熵编码数据：0xFF00 是填充、0xFFD0-D7 是重启标记，都不结束这一段。"""
    while True:
        prefix_offset = content.find(b"\xff", offset)
        if prefix_offset < 0 or prefix_offset + 1 >= len(content):
            return None
        marker = content[prefix_offset + 1]
        if marker == _MARKER_PREFIX:
            offset = prefix_offset + 1
        elif marker == _STUFFED_BYTE or _RESTART_FIRST <= marker <= _RESTART_LAST:
            offset = prefix_offset + 2
        else:
            return prefix_offset


def _inspect_segment(marker: int, segment_offset: int, payload: bytes) -> dict | None:
    candidates = [(0, payload)]
    if marker != _COMMENT:
        # APPn 正文通常以 NUL 结束的标识串开头，嵌入内容紧随其后。
        identifier_end = payload.find(b"\x00", 0, _IDENTIFIER_MAX_BYTES)
        if identifier_end > 0 and payload[:identifier_end].isascii():
            candidates.append((identifier_end + 1, payload[identifier_end + 1:]))
    name = "COM" if marker == _COMMENT else f"APP{marker - _APPLICATION_FIRST}"
    for start, candidate in candidates:
        finding = build_region_finding(candidate, f"JPEG {name} marker segment (segment offset {segment_offset}, offset within payload {start})")
        if finding is not None:
            return finding
    return None


def detect_jpeg(content_path: str) -> dict[str, object]:  # Result；同步函数 worker 入口
    content = Path(content_path).read_bytes()
    if not content.startswith(_START_OF_IMAGE):
        return {"status": TOOL_STATUS_FAILED, "detail": "file header is not a JPEG SOI marker; image structure cannot be parsed"}
    findings: list[dict] = []
    limitations: list[str] = []
    # 沿标记段走到当前图像的 EOI 取其末端；结构不成形时末端为 None。
    structure_end = None
    offset = len(_START_OF_IMAGE)
    while True:
        while offset + 1 < len(content) and content[offset] == _MARKER_PREFIX and content[offset + 1] == _MARKER_PREFIX:
            offset += 1
        if offset + 2 > len(content) or content[offset] != _MARKER_PREFIX:
            limitations.append(f"no valid marker at offset {offset}; EOI end not confirmed")
            break
        marker = content[offset + 1]
        segment_offset = offset
        offset += 2
        if marker == _END_OF_IMAGE:
            structure_end = offset
            break
        if marker == _TEMPORARY or _RESTART_FIRST <= marker <= _RESTART_LAST:
            continue
        length = int.from_bytes(content[offset:offset + 2], "big")
        if length < 2 or offset + length > len(content):
            limitations.append(f"marker segment at offset {segment_offset} has malformed length {length}; EOI end not confirmed")
            break
        if _APPLICATION_FIRST <= marker <= _APPLICATION_LAST or marker == _COMMENT:
            finding = _inspect_segment(marker, segment_offset, content[offset + 2:offset + length])
            if finding is not None:
                findings.append(finding)
        offset += length
        if marker == _START_OF_SCAN:
            offset = _skip_entropy_data(content, offset)
            if offset is None:
                limitations.append("no next marker between the entropy-coded data and end of file; EOI end not confirmed")
                break
    try:
        image = jpeglib.read_dct(content_path)
        components = [image.Y, *((image.Cb, image.Cr) if image.has_chrominance else ())]
    except Exception:
        # jpeglib 对畸形样本抛出的异常种类不定，都是该库的已知失败面。
        limitations.append("quantized DCT coefficients could not be read from the entropy-coded data; coefficient least significant bits not checked")
    else:
        coefficients = numpy.concatenate([component.reshape(-1) for component in components])
        # 值为 0 与 1 的系数不承载嵌入位（JSteg 类算法的取位规则）。
        usable = coefficients[(coefficients != 0) & (coefficients != 1)]
        findings.extend(inspect_bit_stream((usable & 1).astype(numpy.uint8),
                                           "JPEG quantized DCT coefficient least significant bits (component and block order, skipping 0 and 1)"))
    trailing_bytes = None if structure_end is None else build_trailing_bytes(structure_end, len(content))
    return build_image_result(findings, trailing_bytes, limitations)
