from .huffman import JB01_HUFF_LITERAL_LENSTART, JB01_MINMATCHLEN, HuffmanBitStream
from .streams import AutoItParseError, BitStream

# (base length, bit width, "read more" marker) for the EA05/EA06 match-length ladder
_MATCH_LENGTH_STEPS = ((3, 2, 0b11), (6, 3, 0b111), (13, 5, 0b11111), (44, 8, 255), (299, 8, 255))


def decompress(data: bytes, expected_size: int) -> bytes | None:
    """None when the blob carries no AutoIt compression magic or declares a size other than the record's.

    Checking the blob's own size against the already-admitted record size keeps a forged
    header from allocating past the caller's limits.
    """
    magic = data[:4]
    if magic not in (b"EA05", b"EA06", b"JB00", b"JB01"):
        return None
    if int.from_bytes(data[4:8], "big") != expected_size:
        return None
    if magic == b"JB01":
        return _decompress_jb01(data[8:], expected_size)
    return _decompress_lz(data[8:], expected_size, 1 if magic == b"EA06" else 0, magic != b"JB00")


def _read_match_length(bits: BitStream) -> int:
    for length, width, more in _MATCH_LENGTH_STEPS:
        extra = bits.get_bits(width)
        if extra != more:
            return length + extra
    while True:
        length += more
        extra = bits.get_bits(width)
        if extra != more:
            return length + extra


def _decompress_lz(data: bytes, size: int, literal_bit: int, long_offsets: bool) -> bytes:
    bits = BitStream(data)
    output = bytearray()
    while len(output) < size:
        if bits.get_bits(1) == literal_bit:
            output.append(bits.get_bits(8))
            continue
        if long_offsets:
            offset = bits.get_bits(15)
            match_length = _read_match_length(bits)
        else:
            offset = bits.get_bits(13) + 3
            match_length = bits.get_bits(4) + 3
        if offset <= 0 or offset > len(output):
            raise AutoItParseError("match offset is outside the decoded window")
        if match_length > size - len(output):
            raise AutoItParseError("match length exceeds the declared output size")
        for _ in range(match_length):
            output.append(output[-offset])
    return bytes(output)


def _decompress_jb01(data: bytes, size: int) -> bytes:
    huffman = HuffmanBitStream(data)
    output = bytearray(size)
    position = 0
    while position < size:
        symbol = huffman.read_literal()
        if symbol < JB01_HUFF_LITERAL_LENSTART:
            output[position] = symbol
            position += 1
            continue
        match_length = huffman.read_length(symbol) + JB01_MINMATCHLEN
        offset = huffman.read_offset()
        if offset <= 0 or offset > position:
            raise AutoItParseError("JB01 match offset is outside the decoded window")
        if match_length > size - position:
            raise AutoItParseError("JB01 match length exceeds the declared output size")
        source = position - offset
        for index in range(match_length):
            output[position] = output[source + index]
            position += 1
    return bytes(output)
