import numpy

from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK

_MAGIC_SIGNATURES = (
    (b"\x7fELF", "ELF"), (b"PK\x03\x04", "ZIP"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"),
    (b"%PDF-", "PDF"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document"), (b"\x1f\x8b\x08", "gzip"),
    (b"\xfd7zXZ\x00", "xz"), (b"MSCF\x00\x00\x00\x00", "CAB"), (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "LNK"), (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"), (b"\xce\xfa\xed\xfe", "Mach-O"), (b"{\\rtf", "RTF"),
)
_LENGTH_PREFIX_BYTES = 4
_MIN_TEXT_BYTES = 16
_PE_HEADER_POINTER_OFFSET = 0x3C
_CLUE_WINDOW_BYTES = 1024


def _recognize_content(content: bytes) -> str | None:
    """内容开头有可核验的文件结构时返回类别说明；MZ 还要求 e_lfanew 指向 PE 签名。"""
    for signature, name in _MAGIC_SIGNATURES:
        if content.startswith(signature):
            return name
    if content.startswith(b"MZ") and len(content) >= _PE_HEADER_POINTER_OFFSET + 4:
        pe_offset = int.from_bytes(content[_PE_HEADER_POINTER_OFFSET:_PE_HEADER_POINTER_OFFSET + 4], "little")
        if content[pe_offset:pe_offset + 4] == b"PE\x00\x00":
            return "PE"
    return None


def build_region_finding(region: bytes, source: str) -> dict | None:  # ImageSteganography
    """结构自身界定边界的区域（附加块、标记段、间隙、填充）开头可识别时，整段作为完整隐藏内容。"""
    kind = _recognize_content(region)
    if kind is None:
        return None
    return {"source": source, "evidence": f"region content starts with a {kind} file header; the structure boundary delimits the complete content", "content_hex": region.hex()}


def _recognize_text(content: bytes) -> str | None:
    # 只用于已由长度前缀界定的正文：整段可打印 UTF-8 才算内容依据。
    if len(content) < _MIN_TEXT_BYTES:
        return None
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return "UTF-8 text" if all(character.isprintable() or character in "\t\r\n" for character in text) else None


def inspect_bit_stream(bits: numpy.ndarray, source: str) -> list[dict]:  # list[ImageSteganography]
    """bits 是按候选顺序排列的 0/1 数组。两种位序各核验一次：四字节小端长度前缀落在容量内且正文有结构依据时交付完整内容；
    只有开头出现文件头而长度前缀不成立时交线索。"""
    findings = []
    for bit_order, order_label in (("big", "MSB first"), ("little", "LSB first")):
        stream = numpy.packbits(bits, bitorder=bit_order).tobytes()
        length = int.from_bytes(stream[:_LENGTH_PREFIX_BYTES], "little")
        body = stream[_LENGTH_PREFIX_BYTES:_LENGTH_PREFIX_BYTES + length]
        if 0 < length <= len(stream) - _LENGTH_PREFIX_BYTES and (kind := _recognize_content(body) or _recognize_text(body)):
            findings.append({"source": f"{source}, {order_label}, 4-byte little-endian length prefix",
                             "evidence": f"length prefix of {length} bytes falls within the candidate capacity; the content start is recognizable as {kind}",
                             "content_hex": body.hex()})
            continue
        for start, label in ((0, "at the start of the bit stream"), (_LENGTH_PREFIX_BYTES, "after the 4-byte length prefix")):
            kind = _recognize_content(stream[start:start + _CLUE_WINDOW_BYTES])
            if kind is not None:
                findings.append({"source": f"{source}, {order_label}",
                                 "evidence": f"a {kind} file header appears {label}, but no verifiable content boundary was obtained"})
                break
    return findings


def build_image_result(findings: list[dict], trailing_bytes: list[dict] | None, limitations: list[str]) -> dict[str, object]:
    """部分检测且没有发现时不交空 steganography，避免把未检查范围表达成确认没有。"""
    infos: dict[str, object] = {}
    if findings or not limitations:
        infos["steganography"] = findings
    if trailing_bytes is not None:
        infos["trailing_bytes"] = trailing_bytes
    if not limitations:
        return {"status": TOOL_STATUS_OK, "infos": infos}
    return {"status": TOOL_STATUS_LIMITED, "detail": "; ".join(limitations), **({"infos": infos} if infos else {})}


def build_trailing_bytes(structure_end: int, size: int) -> list[dict]:
    return [{"file_offset": structure_end, "size": size - structure_end}] if structure_end < size else []
