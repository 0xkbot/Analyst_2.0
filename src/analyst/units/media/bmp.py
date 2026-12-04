import struct
from pathlib import Path

import numpy

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.units.media.payload import build_image_result, build_region_finding, build_trailing_bytes, inspect_bit_stream

_FILE_HEADER_SIZE = 14
_CORE_HEADER_SIZE = 12
_INFO_HEADER_SIZE = 40
_V5_HEADER_SIZE = 124
_COMPRESSION_RGB = 0
_COMPRESSION_BITFIELDS = 3
_COMPRESSION_ALPHABITFIELDS = 6
_UNCOMPRESSED = frozenset({_COMPRESSION_RGB, _COMPRESSION_BITFIELDS, _COMPRESSION_ALPHABITFIELDS})
_PROFILE_EMBEDDED = 0x4D424544  # 'MBED'
# 按字节存储完整通道或索引的位深；其余位深的单个字节跨多个像素或通道。
_BYTE_ALIGNED_BIT_COUNTS = frozenset({8, 24, 32})


def detect_bmp(content_path: str) -> dict[str, object]:  # Result；同步函数 worker 入口
    content = Path(content_path).read_bytes()
    if not content.startswith(b"BM") or len(content) < _FILE_HEADER_SIZE + 4:
        return {"status": TOOL_STATUS_FAILED, "detail": "file header is not a BMP signature; image structure cannot be parsed"}
    pixel_offset = struct.unpack_from("<I", content, 10)[0]
    header_size = struct.unpack_from("<I", content, _FILE_HEADER_SIZE)[0]
    header_end = _FILE_HEADER_SIZE + header_size
    if header_size not in (_CORE_HEADER_SIZE, _INFO_HEADER_SIZE, 52, 56, 108, _V5_HEADER_SIZE) or header_end > len(content):
        return {"status": TOOL_STATUS_FAILED, "detail": f"DIB header length {header_size} is unsupported or runs past end of file; image structure cannot be parsed"}
    if header_size == _CORE_HEADER_SIZE:
        width, height, _planes, bit_count = struct.unpack_from("<HHHH", content, _FILE_HEADER_SIZE + 4)
        compression, image_size, color_count, palette_entry_size = _COMPRESSION_RGB, 0, 0, 3
    else:
        width, height, _planes, bit_count, compression, image_size = struct.unpack_from("<iiHHII", content, _FILE_HEADER_SIZE + 4)
        color_count, palette_entry_size = struct.unpack_from("<I", content, _FILE_HEADER_SIZE + 32)[0], 4
    rows = abs(height)
    # INFO 头的 BITFIELDS 掩码紧随头部；更长的头已把掩码包含在内。
    mask_size = {_COMPRESSION_BITFIELDS: 12, _COMPRESSION_ALPHABITFIELDS: 16}.get(compression, 0) \
        if header_size == _INFO_HEADER_SIZE else 0
    if bit_count <= 8:
        color_count = color_count or 1 << bit_count
    table_end = header_end + mask_size + color_count * palette_entry_size
    stride = (bit_count * width + 31) // 32 * 4
    row_bytes = (bit_count * width + 7) // 8
    if compression in _UNCOMPRESSED:
        pixel_end = pixel_offset + stride * rows
    else:
        pixel_end = pixel_offset + image_size if image_size else None
    profile_start = profile_end = None
    if header_size == _V5_HEADER_SIZE and struct.unpack_from("<I", content, _FILE_HEADER_SIZE + 56)[0] == _PROFILE_EMBEDDED:
        profile_data, profile_size = struct.unpack_from("<II", content, _FILE_HEADER_SIZE + 112)
        profile_start = _FILE_HEADER_SIZE + profile_data
        profile_end = profile_start + profile_size
    findings: list[dict] = []
    limitations: list[str] = []
    structure_end = None
    if pixel_end is None:
        limitations.append(f"compression {compression} declares no pixel data length; structure end not confirmed")
    elif max(table_end, pixel_end, profile_end or 0) > len(content) or width <= 0 or pixel_offset < table_end:
        limitations.append("the declared range of the header, palette, pixel data or color profile is malformed or runs past end of file; structure end not confirmed")
    else:
        structure_end = max(table_end, pixel_end, profile_end or 0)
        regions = [(content[table_end:pixel_offset], f"BMP structural gap between header and pixel data (offset {table_end})")]
        if profile_start is not None and profile_start > pixel_end:
            regions.append((content[pixel_end:profile_start], f"BMP structural gap between pixel data and color profile (offset {pixel_end})"))
        if compression in _UNCOMPRESSED:
            pixels = numpy.frombuffer(content, numpy.uint8, stride * rows, pixel_offset).reshape(rows, stride)
            regions.append((pixels[:, row_bytes:].tobytes(), "BMP row alignment padding (concatenated row by row)"))
            if bit_count in _BYTE_ALIGNED_BIT_COUNTS:
                findings.extend(inspect_bit_stream((pixels[:, :row_bytes].reshape(-1) & 1).astype(numpy.uint8),
                                                   "BMP pixel data least significant bits, byte by byte (channel or index) in storage order"))
            else:
                limitations.append(f"pixels of bit depth {bit_count} do not store channels as bytes; least significant bits not checked")
        else:
            limitations.append(f"pixels and row padding of compression {compression} not decoded; least significant bits and padding not checked")
        findings.extend(finding for region, source in regions if (finding := build_region_finding(region, source)))
    trailing_bytes = None if structure_end is None else build_trailing_bytes(structure_end, len(content))
    return build_image_result(findings, trailing_bytes, limitations)

