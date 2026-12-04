import zlib
from pathlib import Path

import numpy
from PIL import Image

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.units.media.payload import build_image_result, build_region_finding, build_trailing_bytes, inspect_bit_stream

_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_IMAGE_DATA_CHUNKS = frozenset({b"IHDR", b"PLTE", b"IDAT", b"IEND", b"fdAT"})
_TEXT_CHUNKS = frozenset({b"tEXt", b"zTXt", b"iTXt"})
# 位深 8 时 Pillow 交回的模式与 PNG 原生通道一一对应；P 是调色板索引本身。
_NATIVE_MODES = frozenset({"L", "LA", "RGB", "RGBA", "P"})


def _read_text_value(chunk_type: bytes, data: bytes) -> bytes:
    _keyword, _, value = data.partition(b"\x00")
    if chunk_type == b"tEXt":
        return value
    if chunk_type == b"zTXt":
        return zlib.decompress(value[1:])
    is_compressed = value[:1] == b"\x01"
    _translated_keyword, _, text = value[2:].partition(b"\x00")[2].partition(b"\x00")
    return zlib.decompress(text) if is_compressed else text


def detect_png(content_path: str) -> dict[str, object]:  # Result；同步函数 worker 入口
    content = Path(content_path).read_bytes()
    if not content.startswith(_SIGNATURE):
        return {"status": TOOL_STATUS_FAILED, "detail": "file header is not a PNG signature; image structure cannot be parsed"}
    findings: list[dict] = []
    limitations: list[str] = []
    # 块结构走到 IEND 取其末端，并留下 IHDR 正文；走不到 IEND 时末端为 None。
    structure_end = None
    header = None
    offset = len(_SIGNATURE)
    while offset + 8 <= len(content):
        length = int.from_bytes(content[offset:offset + 4], "big")
        chunk_type = content[offset + 4:offset + 8]
        data_end = offset + 8 + length
        if data_end + 4 > len(content):
            limitations.append(f"{chunk_type.decode('latin-1')} chunk at offset {offset} runs past end of file; IEND end and the chunks after it not confirmed")
            break
        data = content[offset + 8:data_end]
        if chunk_type == b"IHDR":
            header = data
        elif chunk_type == b"IEND":
            structure_end = data_end + 4
            break
        elif chunk_type not in _IMAGE_DATA_CHUNKS:
            candidates = [data]
            if chunk_type in _TEXT_CHUNKS:
                try:
                    candidates.append(_read_text_value(chunk_type, data))
                except zlib.error:
                    limitations.append(f"compressed text of {chunk_type.decode('latin-1')} at offset {offset} could not be decompressed; its content not checked")
            source = f"PNG ancillary chunk {chunk_type.decode('latin-1')} (offset {offset})"
            for candidate in candidates:
                finding = build_region_finding(candidate, source)
                if finding is not None:
                    findings.append(finding)
                    break
        offset = data_end + 4
    else:
        limitations.append("chunk walk reached end of file without IEND; trailing range not confirmed")
    if header is None or len(header) < 13:
        limitations.append("IHDR not obtained; pixel channel least significant bits not checked")
    elif (bit_depth := header[8]) != 8:
        limitations.append(f"pixel channel least significant bits of bit depth {bit_depth} not checked")
    else:
        try:
            with Image.open(content_path) as image:
                mode = image.mode
                pixels = numpy.asarray(image)
        except Exception:
            # Pillow 对畸形样本抛出的异常种类不定（含解压炸弹保护），都是该库的已知失败面。
            limitations.append("default image pixels could not be decoded (corrupt image data or over the decoder size limit); pixel channel least significant bits not checked")
        else:
            if mode not in _NATIVE_MODES:
                limitations.append(f"decoded mode {mode} does not match the native channels; pixel channel least significant bits not checked")
            else:
                findings.extend(inspect_bit_stream((pixels.reshape(-1) & 1).astype(numpy.uint8),
                                                   f"PNG default image native {mode} channel least significant bits, interleaved per pixel"))
    trailing_bytes = None if structure_end is None else build_trailing_bytes(structure_end, len(content))
    return build_image_result(findings, trailing_bytes, limitations)
