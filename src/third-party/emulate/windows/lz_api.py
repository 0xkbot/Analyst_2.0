import os
import struct

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT16,
    TYPE_VOID,
    TYPE_WIDE_TEXT,
    declare_api,
    hex_text,
)
from emulate.windows import file_api

_MAGIC = b"SZDD\x88\xf0\x27\x33"
_LZ_HANDLE_BASE = 0x400
_LZ_HANDLE_COUNT = 16


def _signed(value):
    return (value & 0x7FFFFFFF) - (value & 0x80000000)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INT32, hex_text),))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INT32, hex_text),))
def LZInit(guest, hfSource):
    source = guest.find_handle(hfSource, file_api.HANDLE_KIND_FILE)
    if source is None or not source["access"] & file_api.FILE_READ_DATA:
        return -1
    with open(source["host_path"], "rb") as handle:
        header = handle.read(14)
        if len(header) < 14 or header[:8] != _MAGIC:
            source["offset"] = 0
            return hfSource
        if header[8] != ord("A"):
            return -8
        compressed = handle.read()
    token = next((value for value in range(_LZ_HANDLE_BASE, _LZ_HANDLE_BASE + _LZ_HANDLE_COUNT)
                  if value not in guest.lz_streams), None)
    if token is None:
        return -5
    guest.lz_streams[token] = {"source": hfSource, "length": int.from_bytes(header[10:14], "little"),
                               "compressed": compressed, "input": 0, "decoded": bytearray(), "offset": 0,
                               "ring": bytearray(b" " * 4096), "ring_position": 4080,
                               "flags": 0, "flag_bits": 0, "match_position": 0, "match_remaining": 0}
    return token


def _read_bytes(guest, token, count):
    stream = guest.lz_streams.get(token)
    if stream is None:
        source = guest.find_handle(token, file_api.HANDLE_KIND_FILE)
        result = file_api._read_file_bytes(source, count)
        if result["status"] not in (0, file_api._STATUS_END_OF_FILE):
            return {"status": -1}
        return {"status": 0, "data": result["data"]}
    if guest.find_handle(stream["source"], file_api.HANDLE_KIND_FILE) is None:
        return {"status": -1}
    if stream["offset"] >= stream["length"]:
        return {"status": 0, "data": b""}
    end = min(stream["offset"] + count, stream["length"])
    decoded, compressed, ring = stream["decoded"], stream["compressed"], stream["ring"]
    while len(decoded) < end:
        if stream["match_remaining"]:
            value = ring[stream["match_position"]]
            stream["match_position"] = (stream["match_position"] + 1) & 4095
            stream["match_remaining"] -= 1
        else:
            position = stream["input"]
            if not stream["flag_bits"]:
                if position >= len(compressed):
                    return {"status": -3}
                stream["flags"] = compressed[position]
                stream["flag_bits"] = 8
                position += 1
            literal = stream["flags"] & 1
            stream["flags"] >>= 1
            stream["flag_bits"] -= 1
            needed = 1 if literal else 2
            if position + needed > len(compressed):
                return {"status": -3}
            stream["input"] = position + needed
            if not literal:
                stream["match_position"] = compressed[position] | (compressed[position + 1] & 0xF0) << 4
                stream["match_remaining"] = (compressed[position + 1] & 15) + 3
                continue
            value = compressed[position]
        decoded.append(value)
        ring[stream["ring_position"]] = value
        stream["ring_position"] = (stream["ring_position"] + 1) & 4095
    data = bytes(decoded[stream["offset"]:end])
    stream["offset"] = end
    return {"status": 0, "data": data}


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, hex_text)))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, hex_text)))
def LZRead(guest, hFile, lpBuffer, cbRead):
    count = _signed(cbRead)
    if count < 0 or not guest.can_write_memory(lpBuffer, count):
        return -7
    result = _read_bytes(guest, hFile, count)
    if result["status"]:
        return result["status"]
    guest.write_memory(lpBuffer, result["data"])
    return len(result["data"])


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INT32, hex_text), (TYPE_INT32, hex_text), (TYPE_INT32, hex_text)))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_INT32, hex_text), (TYPE_INT32, hex_text), (TYPE_INT32, hex_text)))
def LZSeek(guest, hFile, lOffset, iOrigin):
    stream = guest.lz_streams.get(hFile)
    record = stream if stream is not None else guest.find_handle(hFile, file_api.HANDLE_KIND_FILE)
    if record is None:
        return -1
    if iOrigin not in (0, 1, 2):
        return -7
    size = stream["length"] if stream is not None else os.path.getsize(record["host_path"])
    target = _signed(lOffset) + (0 if iOrigin == 0 else record["offset"] if iOrigin == 1 else size)
    if target < 0 or target > 0x7FFFFFFF:
        return -7
    record["offset"] = target
    return target


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_INT32, hex_text),))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_INT32, hex_text),))
def LZClose(guest, hFile):
    stream = guest.lz_streams.pop(hFile, None)
    if stream is not None:
        guest.handles.pop(stream["source"], None)
    elif guest.find_handle(hFile, file_api.HANDLE_KIND_FILE) is not None:
        guest.handles.pop(hFile)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INT32, hex_text), (TYPE_INT32, hex_text)))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_INT32, hex_text), (TYPE_INT32, hex_text)))
def LZCopy(guest, hfSource, hfDest):
    destination = guest.find_handle(hfDest, file_api.HANDLE_KIND_FILE)
    if destination is None or not destination["access"] & (file_api.FILE_WRITE_DATA | file_api.FILE_APPEND_DATA):
        return -2
    token = hfSource if hfSource in guest.lz_streams else LZInit(guest, hfSource)
    if token < 0:
        return token
    copied = 0
    try:
        while True:
            result = _read_bytes(guest, token, 32768)
            if result["status"]:
                return result["status"]
            data = result["data"]
            if not data:
                return copied
            written = file_api._write_file_bytes(guest, destination, data)
            if written["status"]:
                return -4
            copied += written["count"]
    finally:
        if token != hfSource:
            guest.lz_streams.pop(token, None)


def _open_lz_file(guest, filename, output, style):
    if not guest.can_write_memory(output, 136):
        return -7
    if style & 0x8000:
        filename = guest.read_text(output + 8, 1, 128)
    if filename is None or style & ~0xF773 or style & 3 == 3:
        return -7
    if style & (0x800 | 0x2000 | 0x400):
        guest.unsupported_api = "LZOpenFile interactive prompt and verification styles are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return -7
    path = file_api._full_guest_path(filename, guest.filesystem["cwd"])
    raw = bytearray(136)
    raw[0], raw[1] = 136, 1
    encoded = path.encode("cp437", "replace")[:127]
    raw[8:8 + len(encoded)] = encoded
    if style & 0x100:
        guest.write_memory(output, bytes(raw))
        return 0
    if style & 0x200:
        guest.unsupported_api = "LZOpenFile deletion style is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return -7
    access = file_api.GENERIC_READ if style & 3 == 0 else file_api.GENERIC_WRITE if style & 3 == 1 else \
        file_api.GENERIC_READ | file_api.GENERIC_WRITE
    token = file_api._open_file(guest, "LZOpenFile", path, access,
                                file_api.CREATE_ALWAYS if style & 0x1000 else file_api.OPEN_EXISTING)
    if token == file_api.INVALID_HANDLE_VALUE:
        struct.pack_into("<H", raw, 2, guest.last_error)
        guest.write_memory(output, bytes(raw))
        return -1
    guest.write_memory(output, bytes(raw))
    if style & 0x4000:
        guest.handles.pop(token)
        return 1
    if style & 3 or style & 0x1000:
        return token
    result = LZInit(guest, token)
    if result < 0:
        guest.handles.pop(token, None)
    return result


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT16, hex_text)))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT16, hex_text)))
def LZOpenFileA(guest, lpFileName, lpReOpenBuf, wStyle):
    return _open_lz_file(guest, guest.read_text(lpFileName, 1, 32768), lpReOpenBuf, wStyle)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT16, hex_text)))
@declare_api("lz32", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT16, hex_text)))
def LZOpenFileW(guest, lpFileName, lpReOpenBuf, wStyle):
    return _open_lz_file(guest, guest.read_text(lpFileName, 2, 32768), lpReOpenBuf, wStyle)
