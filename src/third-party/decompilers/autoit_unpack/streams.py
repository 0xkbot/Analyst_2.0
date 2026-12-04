import struct


class AutoItParseError(Exception):
    pass


class BitStream:
    def __init__(self, data: bytes) -> None:
        self._bits = "".join(format(byte, "08b") for byte in data)
        self._offset = 0

    def get_bits(self, count: int) -> int:
        if count == 0:
            return 0
        if count > len(self._bits) - self._offset:
            raise AutoItParseError(f"requested {count} bits with {len(self._bits) - self._offset} remaining")
        bits = self._bits[self._offset: self._offset + count]
        self._offset += count
        return int(bits, 2)


class ByteStream:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    @property
    def remaining(self) -> int:
        return len(self._data) - self._offset

    def get_bytes(self, count: int) -> bytes:
        if count > self.remaining:
            raise AutoItParseError(f"requested {count} bytes with {self.remaining} remaining")
        data = self._data[self._offset: self._offset + count]
        self._offset += count
        return data

    def skip_bytes(self, count: int) -> None:
        self.get_bytes(count)

    def u8(self) -> int:
        return self.get_bytes(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.get_bytes(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.get_bytes(4), "little")

    def i32(self) -> int:
        return int.from_bytes(self.get_bytes(4), "little", signed=True)

    def u64(self) -> int:
        return int.from_bytes(self.get_bytes(8), "little")

    def f64(self) -> float:
        return struct.unpack("<d", self.get_bytes(8))[0]
