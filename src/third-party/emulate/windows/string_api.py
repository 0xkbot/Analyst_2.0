import struct
import unicodedata

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT32,
    TYPE_VOID,
    TYPE_WIDE_TEXT,
    ansi_text,
    decimal_text,
    declare_api,
    hex_text,
    wide_text,
)
from emulate.guest import PERSONA_CODE_PAGE, PERSONA_OEM_CODE_PAGE
from emulate.windows import memory_api

# lstr* 族没有长度参数，按 Windows 路径与字符串 API 的上限读到 NUL 为止。
_MAX_STRING_CHARACTERS = 0x8000


def allocate_unicode_string(guest, descriptor, text):
    width = guest.pointer_size
    if not guest.can_write_memory(descriptor, 2 * width):
        return {"status": 0xC0000005}
    data = text.encode("utf-16-le")
    if len(data) > 0xFFFC:
        return {"status": 0xC0000106}
    address = memory_api.allocate_heap_bytes(guest, len(data) + 2)
    if not address:
        return {"status": 0xC0000017}
    guest.write_memory(address, data + b"\0\0")
    guest.write_memory(descriptor, struct.pack("<HH", len(data), len(data) + 2) + bytes(width - 4)
                       + address.to_bytes(width, "little"))
    return {"status": 0, "buffer": address}


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlFreeUnicodeString(guest, UnicodeString):
    width = guest.pointer_size
    raw = guest.read_memory(UnicodeString, 2 * width)
    if raw is None:
        guest.unsupported_api = "RtlFreeUnicodeString descriptor is unavailable"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    buffer = int.from_bytes(raw[width:2 * width], "little")
    if not buffer:
        return
    block = guest.heap_blocks.get(buffer)
    if not guest.can_write_memory(UnicodeString, 2 * width) or block is None or block["heap"] != guest.heap_base:
        guest.unsupported_api = "RtlFreeUnicodeString descriptor or process heap buffer is not owned/writable"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    guest.heap_blocks.pop(buffer)
    guest.write_memory(UnicodeString, bytes(2 * width))


def _concatenate(guest, lpString1, lpString2, character_width):
    first = guest.read_text(lpString1, character_width, _MAX_STRING_CHARACTERS)
    second = guest.read_text(lpString2, character_width, _MAX_STRING_CHARACTERS)
    if first is None or second is None:
        return 0
    return lpString1 if guest.write_text(lpString1, first + second, character_width) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None)))
def lstrcatA(guest, lpString1, lpString2):
    return _concatenate(guest, lpString1, lpString2, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_WIDE_TEXT, None), (TYPE_WIDE_TEXT, None)))
def lstrcatW(guest, lpString1, lpString2):
    return _concatenate(guest, lpString1, lpString2, 2)


# 无后缀的 lstrcat / lstrlen 是 kernel32 真实导出的 ANSI 别名，win32metadata 不登记它们；
# 手写 handler 让它们进入自建导出表，按名解析才不会拿到 NULL。
@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None)))
def lstrcat(guest, lpString1, lpString2):
    return _concatenate(guest, lpString1, lpString2, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_ANSI_TEXT, None),))
def lstrlen(guest, lpString):
    return _length(guest, lpString, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None), (TYPE_INT32, decimal_text)))
def lstrcpynA(guest, lpString1, lpString2, iMaxLength):
    """最多复制 iMaxLength - 1 个字符再补 NUL；源串不必在这个长度内终止，所以逐字节读到 NUL 或上限。"""
    if iMaxLength <= 0:
        return lpString1
    copied = bytearray()
    while len(copied) < iMaxLength - 1:
        byte = guest.read_memory(lpString2 + len(copied), 1)
        if byte is None:
            return 0
        if byte == b"\0":
            break
        copied += byte
    return lpString1 if guest.write_memory(lpString1, bytes(copied) + b"\0") else 0


def _length(guest, lpString, character_width):
    text = guest.read_text(lpString, character_width, _MAX_STRING_CHARACTERS)
    return 0 if text is None else len(text)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_ANSI_TEXT, None),))
def lstrlenA(guest, lpString):
    return _length(guest, lpString, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_WIDE_TEXT, None),))
def lstrlenW(guest, lpString):
    return _length(guest, lpString, 2)


@declare_api("user32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None),))
def CharNextA(guest, lpsz):
    """persona 代码页 1252 是单字节代码页，下一个字符就在下一个字节；已在终止符上时停在原地。"""
    current = guest.read_memory(lpsz, 1)
    return lpsz if current is None or current == b"\0" else lpsz + 1


@declare_api("shlwapi", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None)))
def StrStrA(guest, pszFirst, pszSrch):
    """返回首次出现处在原串里的地址；没找到或任一侧读不到为 NULL。"""
    haystack = guest.read_text(pszFirst, 1, _MAX_STRING_CHARACTERS)
    needle = guest.read_text(pszSrch, 1, _MAX_STRING_CHARACTERS)
    if haystack is None or needle is None:
        return 0
    index = haystack.find(needle)
    return 0 if index < 0 else pszFirst + index


# ── 代码页转换：返回 0 表示失败，所以不能走按类型报成功的回退 ──

_CP_ACP = 0
_CP_OEMCP = 1
_CP_THREAD_ACP = 3
_CP_UTF8 = 65001
# ANSI / thread use the persona ACP; OEM conversion uses the same page returned by GetOEMCP.
_CODEC_BY_CODE_PAGE = {_CP_ACP: "cp1252", _CP_OEMCP: "cp437", _CP_THREAD_ACP: "cp1252", PERSONA_CODE_PAGE: "cp1252",
                       _CP_UTF8: "utf-8", PERSONA_OEM_CODE_PAGE: "cp437"}
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_INVALID_PARAMETER = 87


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_UINT32, hex_text),))
def IsValidCodePage(guest, CodePage):
    if CodePage in (PERSONA_CODE_PAGE, _CP_UTF8, PERSONA_OEM_CODE_PAGE):
        return 1
    if CodePage in (_CP_ACP, _CP_OEMCP, _CP_THREAD_ACP) or CodePage > 65535:
        return 0
    guest.unsupported_api = f"installed status of code page {CodePage} is not modelled"
    guest.record_coverage_gap(guest.unsupported_api)
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text)))
def GetStringTypeW(guest, dwInfoType, lpSrcStr, cchSrc, lpCharType):
    cchSrc = _signed_count(cchSrc)
    if dwInfoType != 1:
        guest.unsupported_api = f"GetStringTypeW information type {dwInfoType} is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if not lpSrcStr or not lpCharType or lpSrcStr == lpCharType:
        guest.last_error = 87
        return 0
    if cchSrc > _MAX_STRING_CHARACTERS:
        guest.unsupported_api = "GetStringTypeW input exceeds the bounded character classification range"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if cchSrc < 0:
        text = guest.read_text(lpSrcStr, 2, _MAX_STRING_CHARACTERS)
        raw = None if text is None else text.encode("utf-16-le", "surrogatepass") + b"\0\0"
    elif cchSrc > 0:
        raw = guest.read_memory(lpSrcStr, cchSrc * 2)
    else:
        guest.last_error = 87
        return 0
    if raw is None or not guest.can_write_memory(lpCharType, len(raw)):
        guest.last_error = 998
        return 0
    types = []
    for (unit,) in struct.iter_unpack("<H", raw):
        character = chr(unit)
        category = unicodedata.category(character)
        value = 0x200 if category not in ("Cn", "Cs") else 0
        if character.isupper():
            value |= 1
        if character.islower():
            value |= 2
        if character.isdigit():
            value |= 4
        if character.isspace():
            value |= 8
        if category[0] in "PS" or category == "No" and not character.isdigit():
            value |= 0x10
        if category == "Cc":
            value |= 0x20
        if category == "Zs" or character == "\t":
            value |= 0x40
        if character in "0123456789ABCDEFabcdef" or 0xFF10 <= unit <= 0xFF19 \
                or 0xFF21 <= unit <= 0xFF26 or 0xFF41 <= unit <= 0xFF46:
            value |= 0x80
        if character.isalpha() or category == "Nl":
            value |= 0x100
        types.append(value)
    guest.write_memory(lpCharType, struct.pack("<" + "H" * len(types), *types))
    return 1


def _map_string_case(guest, api_name, Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest, character_width):
    cchSrc, cchDest = _signed_count(cchSrc), _signed_count(cchDest)
    if Locale not in (0, 0x400, 0x800, 0x409, 0x7F) or dwMapFlags not in (0x100, 0x200):
        guest.unsupported_api = f"{api_name} locale {Locale:#x} flags {dwMapFlags:#x} are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if cchSrc == 0 or cchDest < 0:
        guest.last_error = 87
        return 0
    if cchSrc > _MAX_STRING_CHARACTERS:
        guest.unsupported_api = f"{api_name} input exceeds the bounded case mapping range"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    raw = _read_counted_units(guest, lpSrcStr, cchSrc, character_width)
    if raw is None:
        guest.last_error = 998
        return 0
    text = raw.decode("utf-16-le", "surrogatepass") if character_width == 2 else raw.decode("cp1252", "replace")
    mapped = []
    for character in text:
        value = character.lower() if dwMapFlags == 0x100 else character.upper()
        # The NLS simple-case mapping is one character, not Python's expanding Unicode case fold.
        mapped.append(value if len(value) == 1 else character)
    content = "".join(mapped).encode("utf-16-le", "surrogatepass") if character_width == 2 else "".join(mapped).encode("cp1252", "replace")
    required = len(content) // character_width
    if cchDest == 0:
        return required
    if cchDest < required:
        guest.last_error = 122
        return 0
    if not guest.can_write_memory(lpDestStr, len(content)):
        guest.last_error = 998
        return 0
    guest.write_memory(lpDestStr, content)
    return required


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text)))
def LCMapStringW(guest, Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest):
    return _map_string_case(guest, "LCMapStringW", Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest, 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text)))
def LCMapStringA(guest, Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest):
    return _map_string_case(guest, "LCMapStringA", Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text)))
def GetLocaleInfoA(guest, Locale, LCType, lpLCData, cchData):
    return _locale_info(guest, Locale, LCType, lpLCData, cchData, 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text)))
def GetLocaleInfoW(guest, Locale, LCType, lpLCData, cchData):
    return _locale_info(guest, Locale, LCType, lpLCData, cchData, 2)


# Fixed en-US NLS data belongs to the persona, independently of the host locale.
_LOCALE_DATA = {1: "0409", 2: "English (United States)", 3: "ENU", 4: "English",
                5: "1", 6: "United States", 7: "USA", 8: "United States", 9: "0409", 0xA: "1",
                0xB: str(PERSONA_OEM_CODE_PAGE), 0xC: ",", 0xD: "1", 0xE: ".", 0xF: ",",
                0x10: "3;0", 0x11: "2", 0x12: "1", 0x13: "0123456789", 0x14: "$", 0x15: "USD",
                0x16: ".", 0x17: ",", 0x18: "3;0", 0x19: "2", 0x1A: "2", 0x1B: "0", 0x1C: "0",
                0x1D: "/", 0x1E: ":", 0x21: "0", 0x22: "0", 0x23: "0", 0x24: "1", 0x25: "0",
                0x26: "0", 0x27: "0", 0x28: "AM", 0x29: "PM", 0x50: "", 0x51: "-",
                0x1F: "M/d/yyyy", 0x20: "dddd, MMMM d, yyyy", 0x44: "Jan", 0x45: "Feb",
                0x59: "en", 0x5A: "US", 0x5C: "en-US", 0x1001: "English", 0x1002: "United States",
                0x1003: "h:mm:ss tt", 0x1004: str(PERSONA_CODE_PAGE), 0x1005: "0", 0x1009: "1",
                0x100C: "6", 0x100D: "0", 0x1010: "1"}
for _index, _month in enumerate(("January", "February", "March", "April", "May", "June", "July", "August",
                                "September", "October", "November", "December")):
    _LOCALE_DATA[0x38 + _index] = _month
    _LOCALE_DATA[0x44 + _index] = _month[:3]
for _index, _day in enumerate(("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")):
    _LOCALE_DATA[0x2A + _index] = _day
    _LOCALE_DATA[0x31 + _index] = _day[:3]


def _locale_info(guest, locale, kind, output, count, width):
    count = _signed_count(count)
    if locale in (0, 0x400, 0x800):
        locale = 0x409
    if locale != 0x409 or count < 0 or kind & ~0xA000FFFF:
        guest.last_error = 87
        return 0
    value = _LOCALE_DATA.get(kind & 0xFFFF)
    if value is None:
        guest.unsupported_api = f"locale data type {kind:#x} is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if kind & 0x20000000:  # LOCALE_RETURN_NUMBER counts WCHARs for W, bytes for A.
        try:
            number = int(value, 16 if kind & 0xFFFF in (1, 9) else 10)
        except ValueError:
            guest.last_error = 87
            return 0
        content = struct.pack("<I", number)
    else:
        content = (value + "\0").encode("utf-16-le" if width == 2 else "cp1252")
    required = len(content) // width
    if count == 0:
        return required
    if count < required:
        guest.last_error = 122
        return 0
    if not output or not guest.can_write_memory(output, len(content)):
        guest.last_error = 87 if not output else 998
        return 0
    guest.write_memory(output, content)
    return required


def _read_counted_units(guest, address, count, unit_width):
    """count 为 -1 时读到 NUL 并把终止符算进结果，否则正好读 count 个单元（可含内嵌 NUL）。"""
    if count >= 0:
        return guest.read_memory(address, count * unit_width) if count else b""
    text = guest.read_text(address, unit_width, _MAX_STRING_CHARACTERS)
    if text is None:
        return None
    return text.encode("utf-16-le" if unit_width == 2 else "latin-1", "replace") + bytes(unit_width)


def _signed_count(value):
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >> 31 else value


def _convert_code_page(guest, api_name, code_page, source, count, unit_width):
    codec = _CODEC_BY_CODE_PAGE.get(code_page)
    if codec is None:
        guest.record_coverage_gap(f"{api_name} code page {code_page} is not modelled; the conversion failed")
        guest.last_error = _ERROR_INVALID_PARAMETER
        return None
    raw = _read_counted_units(guest, source, _signed_count(count), unit_width)
    if raw is None:
        guest.last_error = _ERROR_INVALID_PARAMETER
        return None
    return codec, raw


def _deliver_converted(guest, converted, destination, capacity, unit_width):
    """容量 0 只问所需单元数；放不下按真机失败、不写半截。"""
    units = len(converted) // unit_width
    if capacity == 0:
        return units
    if capacity < units:
        guest.last_error = _ERROR_INSUFFICIENT_BUFFER
        return 0
    return units if guest.write_memory(destination, converted) else 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, decimal_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, wide_text),
              (TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def WideCharToMultiByte(guest, CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte,
                        lpDefaultChar, lpUsedDefaultChar):
    """不可映射的字符按真机默认字符 '?' 替换；lpUsedDefaultChar 如实写回是否发生替换。"""
    source = _convert_code_page(guest, "WideCharToMultiByte", CodePage, lpWideCharStr, cchWideChar, 2)
    if source is None:
        return 0
    codec, raw = source
    text = raw.decode("utf-16-le", "replace")
    converted = text.encode(codec, "replace")
    if lpUsedDefaultChar:
        replaced = converted != text.encode(codec, "ignore")
        guest.write_memory(lpUsedDefaultChar, int(replaced).to_bytes(4, "little"))
    return _deliver_converted(guest, converted, lpMultiByteStr, _signed_count(cbMultiByte), 1)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, decimal_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, ansi_text),
              (TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text)))
def MultiByteToWideChar(guest, CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar):
    source = _convert_code_page(guest, "MultiByteToWideChar", CodePage, lpMultiByteStr, cbMultiByte, 1)
    if source is None:
        return 0
    codec, raw = source
    converted = raw.decode(codec, "replace").encode("utf-16-le")
    return _deliver_converted(guest, converted, lpWideCharStr, _signed_count(cchWideChar), 2)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, wide_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def LCMapStringEx(guest, lpLocaleName, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest,
                  lpVersionInformation, lpReserved, sortHandle):
    if lpReserved:
        guest.last_error = 87
        return 0
    name = guest.read_text(lpLocaleName, 2, 85) if lpLocaleName else "en-US"
    if lpVersionInformation or sortHandle or name is None or name.casefold() not in ("", "en-us"):
        guest.unsupported_api = "LCMapStringEx locale/version/sort handle is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    return _map_string_case(guest, "LCMapStringEx", 0x7F if not name else 0x409, dwMapFlags,
                            lpSrcStr, cchSrc, lpDestStr, cchDest, 2)
