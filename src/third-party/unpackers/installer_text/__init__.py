"""Lossless installer analysis text; decoding evidence belongs to each format reader."""

import codecs
import re

_UNSAFE_TEXT = re.compile("[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f\ud800-\udfff]")
_WINDOWS_CODEC_NAMES = {
    20127: "ascii", 54936: "gb18030", 65000: "utf-7", 65001: "utf-8",
    20866: "koi8-r", 21866: "koi8-u", 51932: "euc-jp", 51949: "euc-kr",
    28591: "iso8859-1", 28592: "iso8859-2", 28593: "iso8859-3", 28594: "iso8859-4",
    28595: "iso8859-5", 28596: "iso8859-6", 28597: "iso8859-7", 28598: "iso8859-8",
    28599: "iso8859-9", 28603: "iso8859-13", 28605: "iso8859-15",
}


def find_windows_codec(codepage: int) -> str | None:
    if codepage == 0:
        return "ascii"
    try:
        return codecs.lookup(_WINDOWS_CODEC_NAMES.get(codepage, f"cp{codepage}")).name
    except LookupError:
        return None


def decode_installer_text(data: bytes, encoding: str | None) -> str | bytes:
    """Unknown ANSI is readable only when entirely ASCII; failed decoding keeps the whole field."""
    try:
        return data.decode(encoding if encoding is not None else "ascii")
    except (LookupError, UnicodeDecodeError):
        return data


def render_installer_source(data: bytes, encoding: str | None) -> str:
    decoded = decode_installer_text(data, encoding)
    header = f"; Installer analysis text (UTF-8); source_encoding={encoding or 'unknown ANSI'}\n"
    if isinstance(decoded, bytes):
        if encoding in ("utf-16-le", "utf-16le", "utf-16-be", "utf-16be") and len(data) % 2 == 0:
            units = data.decode(encoding, "surrogatepass")
            return header + "; source_units is a Python string literal retaining malformed UTF-16 units\nsource_units=" + repr(units)
        header += "; source_bytes are Python bytes literals at original byte offsets, not rewritten source\n"
        lines = []
        offset = 0
        for chunk in data.splitlines(keepends=True):
            lines.append(f"source_bytes@0x{offset:x}={repr(chunk)}")
            offset += len(chunk)
        return header + "\n".join(lines)
    if _UNSAFE_TEXT.search(decoded):
        return header + "; source_text is a Python string literal\nsource_text=" + repr(decoded)
    return header + decoded.removeprefix("\ufeff")
