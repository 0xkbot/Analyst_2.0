import struct

import lznt1

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT16,
    TYPE_UINT32,
    decimal_text,
    declare_api,
    enumeration_text,
    hex_text,
)

_STATUS_SUCCESS = 0x00000000
_STATUS_INVALID_PARAMETER = 0xC000000D
_STATUS_BAD_COMPRESSION_BUFFER = 0xC0000242
_COMPRESSION_FORMAT_LZNT1 = 0x0002
_COMPRESSION_FORMAT_MASK = 0x00FF
_COMPRESSION_FORMAT_SYMBOLS = {_COMPRESSION_FORMAT_LZNT1: "COMPRESSION_FORMAT_LZNT1"}
_RC4_STATE_BYTES = 256
# 两个 DWORD（Length、MaximumLength）之后才是 Buffer；x64 下 +8 恰好也是指针对齐位置，所以两种架构同为 +8。
_DESCRIPTOR_BUFFER_OFFSET = 8


def _decompress(guest, CompressionFormat, UncompressedBuffer, UncompressedBufferSize, CompressedBuffer,
                CompressedBufferSize, FinalUncompressedSize):
    if CompressionFormat & _COMPRESSION_FORMAT_MASK != _COMPRESSION_FORMAT_LZNT1:
        guest.record_coverage_gap(f"compression format {CompressionFormat & _COMPRESSION_FORMAT_MASK} "
                                  f"is not modelled")
        return _STATUS_INVALID_PARAMETER
    compressed = guest.read_memory(CompressedBuffer, CompressedBufferSize)
    if compressed is None:
        return _STATUS_INVALID_PARAMETER
    try:
        plain = lznt1.decompress(compressed)
    except Exception:
        # 压缩字节完全由样本控制，解压库对畸形输入抛什么类型不在契约里：这是不可信输入边界，一律回绝。
        return _STATUS_BAD_COMPRESSION_BUFFER
    if len(plain) > UncompressedBufferSize:
        return _STATUS_BAD_COMPRESSION_BUFFER
    if not guest.write_memory(UncompressedBuffer, plain):
        return _STATUS_INVALID_PARAMETER
    if FinalUncompressedSize:
        guest.write_memory(FinalUncompressedSize, struct.pack("<I", len(plain)))
    return _STATUS_SUCCESS


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT16, enumeration_text(_COMPRESSION_FORMAT_SYMBOLS)), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text),
              (TYPE_POINTER, hex_text)))
def RtlDecompressBuffer(guest, CompressionFormat, UncompressedBuffer, UncompressedBufferSize, CompressedBuffer,
                        CompressedBufferSize, FinalUncompressedSize):
    return _decompress(guest, CompressionFormat, UncompressedBuffer, UncompressedBufferSize, CompressedBuffer,
                       CompressedBufferSize, FinalUncompressedSize)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT16, enumeration_text(_COMPRESSION_FORMAT_SYMBOLS)), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlDecompressBufferEx(guest, CompressionFormat, UncompressedBuffer, UncompressedBufferSize, CompressedBuffer,
                          CompressedBufferSize, FinalUncompressedSize, WorkSpace):
    return _decompress(guest, CompressionFormat, UncompressedBuffer, UncompressedBufferSize, CompressedBuffer,
                       CompressedBufferSize, FinalUncompressedSize)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_UINT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlGetCompressionWorkSpaceSize(guest, CompressionFormatAndEngine, CompressBufferWorkSpaceSize,
                                   CompressFragmentWorkSpaceSize):
    guest.write_memory(CompressBufferWorkSpaceSize, struct.pack("<I", 0x1000))
    guest.write_memory(CompressFragmentWorkSpaceSize, struct.pack("<I", 0x1000))
    return _STATUS_SUCCESS


def _transform_stream(key, data):
    """SystemFunction032/033 的流变换：同一函数既加密也解密，宿主侧只做纯计算，不落任何外部副作用。"""
    state = list(range(_RC4_STATE_BYTES))
    index = 0
    for position in range(_RC4_STATE_BYTES):
        index = (index + state[position] + key[position % len(key)]) % _RC4_STATE_BYTES
        state[position], state[index] = state[index], state[position]
    first = second = 0
    output = bytearray()
    for byte in data:
        first = (first + 1) % _RC4_STATE_BYTES
        second = (second + state[first]) % _RC4_STATE_BYTES
        state[first], state[second] = state[second], state[first]
        output.append(byte ^ state[(state[first] + state[second]) % _RC4_STATE_BYTES])
    return bytes(output)


def _apply_stream_transform(guest, data_descriptor, key_descriptor):
    """两个参数都是 { Length, MaximumLength, Buffer } 的数据描述；变换就地改写数据缓冲。"""
    data_header = guest.read_memory(data_descriptor, 8 if guest.pointer_size == 4 else 16)
    key_header = guest.read_memory(key_descriptor, 8 if guest.pointer_size == 4 else 16)
    if data_header is None or key_header is None:
        return _STATUS_INVALID_PARAMETER
    data_length = int.from_bytes(data_header[0:4], "little")
    key_length = int.from_bytes(key_header[0:4], "little")
    data_buffer = guest.read_pointer(data_descriptor + _DESCRIPTOR_BUFFER_OFFSET)
    key_buffer = guest.read_pointer(key_descriptor + _DESCRIPTOR_BUFFER_OFFSET)
    data = guest.read_memory(data_buffer, data_length)
    key = guest.read_memory(key_buffer, key_length)
    if not data or not key:
        return _STATUS_INVALID_PARAMETER
    return _STATUS_SUCCESS if guest.write_memory(data_buffer, _transform_stream(key, data)) \
        else _STATUS_INVALID_PARAMETER


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def SystemFunction032(guest, data, key):
    return _apply_stream_transform(guest, data, key)


@declare_api("advapi32", CONVENTION_STDCALL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def SystemFunction033(guest, data, key):
    return _apply_stream_transform(guest, data, key)
