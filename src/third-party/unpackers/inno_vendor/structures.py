"""Little-endian byte and bit readers plus the `Struct` base used by the Inno and IFPS parsers."""
import codecs
import contextlib
import functools
import inspect
import io
import struct
from uuid import UUID


class InnoParseError(Exception):
    """The sample bytes do not form the structure being parsed; the entry points turn it into an observation."""


def _truncated(size: int, available: int) -> InnoParseError:
    return InnoParseError(F'Unexpected end of buffer; attempted to read {size} bytes, but got only {available}.')


def decode(data, encoding: str) -> str:
    try:
        return codecs.decode(data, encoding)
    except Exception as error:
        raise InnoParseError(F'Unable to decode {len(data)} bytes as {encoding}: {error}') from error


def element(sequence, index: int):
    if not -len(sequence) <= index < len(sequence):
        raise InnoParseError(F'Index {index} is outside a table of {len(sequence)} entries.')
    return sequence[index]


def enum_member(options, value: int):
    if value not in options:
        raise InnoParseError(F'Unknown {options.__name__} value {value}.')
    return options(value)


class StructReader:
    """File-like cursor over a byte buffer; slices keep the buffer's own type (memoryview stays memoryview)."""

    def __init__(self, data):
        if isinstance(data, StructReader):
            self._data = data._data
            self._output = data._output
            self._cursor = data._cursor
        else:
            self._data = data
            self._output = type(data)
            self._cursor = 0

    def __len__(self):
        return len(self._data)

    @property
    def eof(self) -> bool:
        return self._cursor >= len(self._data)

    @property
    def remaining_bytes(self) -> int:
        return len(self._data) - self._cursor

    @contextlib.contextmanager
    def detour(self, offset: int):
        cursor = self._cursor
        self.seek(offset)
        try:
            yield self
        finally:
            self.seek(cursor)

    def read(self, size: int | None = None):
        beginning = self._cursor
        if size is None or size < 0:
            end = len(self._data)
        else:
            end = min(self._cursor + size, len(self._data))
        result = self._data[beginning:end]
        if not isinstance(result, self._output):
            result = self._output(result)
        self._cursor = end
        return result

    def readif(self, value: bytes) -> bool:
        stop = self._cursor + len(value)
        if match := memoryview(self._data)[self._cursor:stop] == value:
            self._cursor = stop
        return match

    def peek(self, size: int | None = None) -> memoryview:
        view = memoryview(self._data)
        if size is None or size < 0:
            return view[self._cursor:]
        return view[self._cursor:self._cursor + size]

    def tell(self) -> int:
        return self._cursor

    def seekrel(self, offset: int) -> int:
        return self.seek(offset, io.SEEK_CUR)

    def seekset(self, offset: int) -> int:
        if offset < 0:
            return self.seek(offset, io.SEEK_END)
        return self.seek(offset, io.SEEK_SET)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            cursor = offset
        elif whence == io.SEEK_CUR:
            cursor = self._cursor + offset
        else:
            cursor = len(self._data) + offset
        self._cursor = min(max(cursor, 0), len(self._data))
        return self._cursor

    def getbuffer(self) -> memoryview:
        return memoryview(self._data)

    def read_exactly(self, size: int):
        data = self.read(size)
        if size and len(data) < size:
            raise _truncated(size, len(data))
        return data

    def read_integer(self, size: int, signed: bool = False) -> int:
        nbytes = size // 8
        data = self.read(nbytes)
        if len(data) < nbytes:
            raise _truncated(nbytes, len(data))
        return int.from_bytes(data, 'little', signed=signed)

    def byte_align(self):
        pass

    def read_bytes(self, size: int) -> bytes:
        return bytes(self.read_exactly(size))

    def u8(self) -> int:
        # Deliberately ignores any pending bits of StructReaderBits, matching the upstream parser layout.
        if self._cursor >= len(self._data):
            raise _truncated(1, 0)
        b = self._data[self._cursor]
        self._cursor += 1
        return b

    def i8(self) -> int:
        b = self.u8()
        return b - 0x100 if b & 0x80 else b

    def u16(self) -> int:
        return self.read_integer(16)

    def u32(self) -> int:
        return self.read_integer(32)

    def u64(self) -> int:
        return self.read_integer(64)

    def i16(self) -> int:
        return self.read_integer(16, signed=True)

    def i32(self) -> int:
        return self.read_integer(32, signed=True)

    def i64(self) -> int:
        return self.read_integer(64, signed=True)

    def f32(self) -> float:
        return struct.unpack('<f', self.read_bytes(4))[0]

    def f64(self) -> float:
        return struct.unpack('<d', self.read_bytes(8))[0]

    def read_terminated_array(self, terminator: bytes):
        pos = self._cursor
        end = bytes(self._data[pos:]).find(terminator)
        if end < 0:
            raise InnoParseError(F'No {terminator!r} terminator in the remaining {len(self._data) - pos} bytes.')
        result = self.read_exactly(end)
        self._cursor += len(terminator)
        return result

    def read_guid(self) -> UUID:
        return UUID(bytes_le=self.read_bytes(16))

    def read_c_string(self, encoding: str) -> str:
        return decode(self.read_terminated_array(B'\0'), encoding)

    def read_length_prefixed_ascii(self, prefix_size: int = 32) -> str:
        return self.read_length_prefixed(prefix_size, 'latin1')

    def read_length_prefixed_utf16(self, prefix_size: int = 32, bytecount: bool = False) -> str:
        return self.read_length_prefixed(prefix_size, 'utf-16le', 1 if bytecount else 2)

    def read_length_prefixed(self, prefix_size: int = 32, encoding: str | None = None, block_size: int = 1):
        data = self.read_exactly(self.read_integer(prefix_size) * block_size)
        if encoding is not None:
            data = decode(data, encoding)
        return data


class StructReaderBits(StructReader):
    """Adds an LSB-first bit buffer for the packed flag sets in Inno records."""

    def __init__(self, data):
        super().__init__(data)
        self._bbits = 0
        self._nbits = 0

    def read_bytes(self, size: int) -> bytes:
        if self._nbits:
            return self.read_integer(size * 8).to_bytes(size, 'little')
        return super().read_bytes(size)

    def byte_align(self):
        self._nbits = 0
        self._bbits = 0

    def read_exactly(self, size: int):
        if self._nbits:
            raise RuntimeError('The bit buffer is not empty.')
        return super().read_exactly(size)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._bbits = 0
        self._nbits = 0
        return super().seek(offset, whence)

    def read_integer(self, size: int, signed: bool = False) -> int:
        if size < self._nbits:
            result = self._bbits & 2 ** size - 1
            self._bbits >>= size
            self._nbits -= size
        else:
            nbits, bbits = self._nbits, self._bbits
            needed = size - nbits
            bytecount, rest = divmod(needed, 8)
            if rest:
                bytecount += 1
                rest = 8 - rest
            bb = bytes(self._data[self._cursor:self._cursor + bytecount])
            if len(bb) != bytecount:
                raise _truncated(bytecount, len(bb))
            self._cursor += bytecount
            result = int.from_bytes(bb, 'little')
            if nbits or rest:
                excess = result >> needed
                result ^= excess << needed
                result <<= nbits
                result |= bbits
                self._nbits = rest
                self._bbits = excess
        if signed and (result & (msb := 1 << (size - 1))):
            result &= msb - 1
            result -= msb
        return result

    def read_bit(self) -> int:
        return self.read_integer(1)


class StructMeta(type):
    """Gives every `Struct` a `Parse` classmethod that wraps raw buffers in the reader type its `__init__` declares,
    and records the consumed byte range in `_data`."""

    def __new__(mcls, name, bases, namespace: dict):
        if init := namespace.get('__init__'):
            interface = list(inspect.signature(init).parameters.values())[1].annotation
        else:
            interface = StructReader

        def parse(cls, reader, *args, **kwargs):
            if not isinstance(reader, interface):
                reader = interface(reader)
            return cls(reader, *args, **kwargs)

        namespace.update(Parse=classmethod(parse))
        return super().__new__(mcls, name, bases, namespace)

    def __init__(cls, name, bases, namespace):
        super().__init__(name, bases, namespace)
        original__init__ = cls.__init__

        @functools.wraps(original__init__)
        def wrapped__init__(self, reader: StructReader, *args, **kwargs):
            start = reader.tell()
            view = reader.getbuffer()
            original__init__(self, reader, *args, **kwargs)
            self._data = view[start:reader.tell()]

        cls.__init__ = wrapped__init__


class Struct(metaclass=StructMeta):
    _data: memoryview

    def __len__(self):
        return len(self._data)

    def __bytes__(self):
        return bytes(self._data)

    def __init__(self, reader: StructReader, *args, **kwargs):
        pass
