"""PKWARE Data Compression Library (implode) 解码，移植自 zlib contrib/blast/blast.c。"""

_MAX_BITS = 13
_LENGTH_BASE = (3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264)
_LENGTH_EXTRA = (0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8)
_END_OF_STREAM_LENGTH = 519


class _BitReader:
    def __init__(self, data: bytes, position: int):
        self.data = data
        self.position = position
        self.bit_buffer = 0
        self.bit_count = 0
        self.exhausted = False

    def read_bits(self, count: int) -> int:
        while self.bit_count < count:
            if self.position >= len(self.data):
                self.exhausted = True
                return 0
            self.bit_buffer |= self.data[self.position] << self.bit_count
            self.position += 1
            self.bit_count += 8
        value = self.bit_buffer & ((1 << count) - 1)
        self.bit_buffer >>= count
        self.bit_count -= count
        return value


def _build_huffman(compact_lengths: tuple[int, ...]) -> tuple[list[int], list[int]]:
    lengths = []
    for byte in compact_lengths:
        lengths.extend([byte & 0x0F] * ((byte >> 4) + 1))
    counts = [0] * (_MAX_BITS + 1)
    for length in lengths:
        counts[length] += 1
    offsets = [0] * (_MAX_BITS + 1)
    for length in range(1, _MAX_BITS):
        offsets[length + 1] = offsets[length] + counts[length]
    symbols = [0] * len(lengths)
    for symbol, length in enumerate(lengths):
        if length:
            symbols[offsets[length]] = symbol
            offsets[length] += 1
    return counts, symbols


# fmt: off
_LITERAL_TABLE = _build_huffman((
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8,
    9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5,
    7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12,
    8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27,
    44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45,
    44, 173,
))
# fmt: on
_LENGTH_TABLE = _build_huffman((2, 35, 36, 53, 38, 23))
_DISTANCE_TABLE = _build_huffman((2, 20, 53, 230, 247, 151, 248))


def _decode_symbol(reader: _BitReader, table: tuple[list[int], list[int]]) -> int:
    """返回 -1 表示码字超出表；PKWARE 的码字按位取反存储。"""
    counts, symbols = table
    code = first = index = 0
    for length in range(1, _MAX_BITS + 1):
        code |= reader.read_bits(1) ^ 1
        count = counts[length]
        if code < first + count:
            return symbols[index + code - first]
        index += count
        first = (first + count) << 1
        code <<= 1
    return -1


def decompress(data: bytes, max_output_bytes: int) -> bytes | None:
    """解出完整流；损坏或截断返回 None。输出超过 max_output_bytes 时立即停止并返回已超限的输出，由调用方按限额处理。"""
    if len(data) < 2 or data[0] > 1 or not 4 <= data[1] <= 6:
        return None
    literals_coded, dictionary_bits = data[0], data[1]
    reader = _BitReader(data, 2)
    output = bytearray()
    while len(output) <= max_output_bytes:
        if reader.read_bits(1):
            length_symbol = _decode_symbol(reader, _LENGTH_TABLE)
            if length_symbol < 0:
                return None
            length = _LENGTH_BASE[length_symbol] + reader.read_bits(_LENGTH_EXTRA[length_symbol])
            if reader.exhausted:
                return None
            if length == _END_OF_STREAM_LENGTH:
                return bytes(output)
            extra_bits = 2 if length == 2 else dictionary_bits
            distance_symbol = _decode_symbol(reader, _DISTANCE_TABLE)
            if distance_symbol < 0:
                return None
            distance = (distance_symbol << extra_bits) + reader.read_bits(extra_bits) + 1
            if reader.exhausted or distance > len(output):
                return None
            window = output[len(output) - distance : len(output) - distance + length]
            output += (window * (length // len(window) + 1))[:length]
        else:
            literal = _decode_symbol(reader, _LITERAL_TABLE) if literals_coded else reader.read_bits(8)
            if literal < 0 or reader.exhausted:
                return None
            output.append(literal)
    return bytes(output)
