import struct


def _xor(data: bytes, key: bytes) -> bytes:
    return (int.from_bytes(data, "little") ^ int.from_bytes(key, "little")).to_bytes(len(data), "little")


def _rotate_left(value: int, count: int) -> int:
    count &= 31
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


class _Lame:
    """AutoIt EA06 keystream: a lagged-Fibonacci generator read through a double mantissa."""

    def __init__(self, seed: int) -> None:
        self.state = [0] * 17
        for index in range(17):
            seed = (1 - seed * 0x53A9B4FB) & 0xFFFFFFFF
            self.state[index] = seed
        self.first = 0
        self.second = 10
        for _ in range(9):
            self.next_float()

    def next_float(self) -> float:
        rolled = (_rotate_left(self.state[self.first], 9) + _rotate_left(self.state[self.second], 13)) & 0xFFFFFFFF
        self.state[self.first] = rolled
        self.first = 16 if self.first == 0 else self.first - 1
        self.second = 16 if self.second == 0 else self.second - 1
        low = (rolled << 20) & 0xFFFFFFFF
        high = ((rolled >> 12) | 0x3FF00000) & 0xFFFFFFFF
        return struct.unpack("<d", struct.pack("<II", low, high))[0] - 1.0

    def read_bytes(self, count: int) -> bytes:
        key = bytearray(count)
        for index in range(count):
            self.next_float()
            key[index] = int(self.next_float() * 256.0)
        return bytes(key)


class _MersenneTwister:
    """AutoIt EA05/JB01 keystream: MT19937 with AutoIt's own twist and tempering."""

    def __init__(self, seed: int) -> None:
        self.state = [0] * 624
        self.state[0] = seed
        self.index = 0
        for index in range(1, 624):
            last = self.state[index - 1]
            self.state[index] = (index + 0x6C078965 * (last ^ (last >> 30))) & 0xFFFFFFFF

    def twist(self) -> None:
        state = self.state
        for i in range(227):
            value = state[i + 397] ^ ((state[i] ^ ((state[i + 1] ^ state[i]) & 0x7FFFFFFE)) >> 1)
            if state[i + 1] & 1:
                value ^= 0x9908B0DF
            state[i] = value
        for i in range(396):
            value = state[i] ^ ((state[i + 227] ^ ((state[i + 228] ^ state[i + 227]) & 0x7FFFFFFE)) >> 1)
            if state[i + 228] & 1:
                value ^= 0x9908B0DF
            state[227 + i] = value
        value = state[396] ^ ((state[623] ^ ((state[0] ^ state[623]) & 0x7FFFFFFE)) >> 1)
        if state[0] & 1:
            value ^= 0x9908B0DF
        state[623] = value

    def read_bytes(self, count: int) -> bytes:
        key = bytearray(count)
        for position in range(count):
            if self.index % 624 == 0:
                self.twist()
            value = self.state[self.index % 624]
            value = ((((value >> 11) ^ value) & 0xFF3A58AD) << 7) ^ (value >> 11) ^ value
            value = (((value & 0xFFFFDF8C) << 15) ^ value ^ ((((value & 0xFFFFDF8C) << 15) ^ value) >> 18)) >> 1
            key[position] = value & 0xFF
            self.index += 1
        return bytes(key)


def decrypt_lame(data: bytes, seed: int) -> bytes:
    return _xor(data, _Lame(seed).read_bytes(len(data)))


def decrypt_mt(data: bytes, seed: int) -> bytes:
    return _xor(data, _MersenneTwister(seed).read_bytes(len(data)))
