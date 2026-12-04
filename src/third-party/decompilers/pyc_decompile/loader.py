"""pyc 字节 → PycModule:版本魔数查表、头部长度分派与跨版本 marshal 解析。

不用 stdlib `marshal`(它只认运行解释器自己的版本)。marshal 协议在 3.0-3.14 间的差异:
- 引用机制两代:3.4+ 用 FLAG_REF(0x80)标记 + TYPE_REF('r') 反查 refs;3.0-3.3 用
  TYPE_INTERNED('t') 追加独立 intern 表,TYPE_STRINGREF('R') 按 int32 索引反查。
- 浮点旧 TYPE_FLOAT('f')是 repr 文本,TYPE_BINARY_FLOAT('g')是 8 字节 LE。
- code 对象字段顺序随版本变化,见 _read_code_object。

pyc 头按版本:
- 3.0-3.2:  magic(4) + timestamp(4)                          (8B)
- 3.3-3.6:  magic(4) + timestamp(4) + source_size(4)         (12B)
- 3.7+:     magic(4) + bit_field(4) + timestamp_or_hash(8)   (16B);bit_field 只允许低 2 位
"""

from dataclasses import dataclass
from struct import unpack
from typing import Any

# magic int(pyc 头 4 字节 LE)→ (major, minor)。同一 minor 有 alpha/beta/rc 多个 magic。
# 来源:CPython Lib/importlib/_bootstrap_external.py MAGIC_NUMBER 历史 + pycdc / xdis magic 表。
_MAGIC_TO_VERSION: dict[int, tuple[int, int]] = {
    # ---- Python 3.0-3.9(覆盖完整,反编译可能用到) ----
    0x0A0D0C3A: (3, 0),
    0x0A0D0C3B: (3, 0),  # 3.0b1+ / release
    0x0A0D0C4E: (3, 1),
    0x0A0D0C4F: (3, 1),  # 3.1a1+ / release
    0x0A0D0C6C: (3, 2),
    0x0A0D0C9E: (3, 3),
    0x0A0D0CEE: (3, 4),
    0x0A0D0D16: (3, 5),
    0x0A0D0D17: (3, 5),         # 3.5.3+
    0x0A0D0D33: (3, 6),
    0x0A0D0D42: (3, 7),
    0x0A0D0D55: (3, 8),
    0x0A0D0D61: (3, 9),

    # ---- 3.10 系(含 alpha 迭代) ----
    0x0A0D0D63: (3, 10),  # 3.10a1
    0x0A0D0D65: (3, 10),  # 3.10a2
    0x0A0D0D67: (3, 10),  # 3.10a6
    0x0A0D0D68: (3, 10),  # 3.10a7
    0x0A0D0D69: (3, 10),  # 3.10b1
    0x0A0D0D6A: (3, 10),  # 3.10b1+
    0x0A0D0D6B: (3, 10),  # 3.10b1c
    0x0A0D0D6F: (3, 10),  # 3.10 release

    # ---- 3.11 系 ----
    0x0A0D0D71: (3, 11),  # 3.11a1
    0x0A0D0D7C: (3, 11),  # 3.11a3
    0x0A0D0D89: (3, 11),  # 3.11a5
    0x0A0D0D8E: (3, 11),  # 3.11a7
    0x0A0D0DA7: (3, 11),  # 3.11 release

    # ---- 3.12 系 ----
    0x0A0D0DB7: (3, 12),  # 3.12a1
    0x0A0D0DC2: (3, 12),  # 3.12a5
    0x0A0D0DCB: (3, 12),  # 3.12 release

    # ---- 3.13 系 ----
    0x0A0D0DD0: (3, 13),  # 3.13a1
    0x0A0D0DE0: (3, 13),  # 3.13a5
    0x0A0D0DF3: (3, 13),  # 3.13 release
    0x0A0D0DF4: (3, 13),  # 3.13.x

    # ---- 3.14 系 ----
    0x0A0D0E00: (3, 14),  # 3.14a1
    0x0A0D0E10: (3, 14),  # 3.14a4
    0x0A0D0E20: (3, 14),  # 3.14a7
    0x0A0D0E2B: (3, 14),  # 3.14.6 (实测 astral build 20260610)
    0x0A0D0E30: (3, 14),  # 3.14b1
    0x0A0D0E40: (3, 14),  # 3.14b3
    0x0A0D0E50: (3, 14),  # 3.14rc2
    0x0A0D0E60: (3, 14),  # 3.14rc3
}


class MalformedPycError(Exception):
    """输入 pyc 在头部、marshal 流或字节码任一层由样本字节导致解析不下去。"""


# CPython Python/marshal.c::TYPE_*。常量池子项的类型标签(单字节)。FLAG_REF=0x80 提示该对象
# 同时被加入 m_refs 表(供后续 TYPE_REF 反引用)。

TYPE_NULL = ord("0")
TYPE_NONE = ord("N")
TYPE_FALSE = ord("F")
TYPE_TRUE = ord("T")
TYPE_STOPITER = ord("S")
TYPE_ELLIPSIS = ord(".")
TYPE_INT = ord("i")              # 4 字节 LE 有符号
TYPE_INT64 = ord("I")            # 8 字节 LE,3.4 弃用但反序列化保留
TYPE_FLOAT = ord("f")            # 字符串形式(repr)
TYPE_BINARY_FLOAT = ord("g")     # 8 字节 LE
TYPE_COMPLEX = ord("x")          # 两个字符串
TYPE_BINARY_COMPLEX = ord("y")   # 两个 8 字节 LE
TYPE_LONG = ord("l")             # 长整数(变长)
TYPE_STRING = ord("s")           # bytes(Py3)/str(Py2)
TYPE_INTERNED = ord("t")         # interned str;3.0-3.3 读入后追加到独立 intern 表(供 TYPE_STRINGREF)
TYPE_STRINGREF = ord("R")        # 3.0-3.3 旧引用:int32 索引反查 intern 表(3.4+ 由 FLAG_REF/TYPE_REF 取代)
TYPE_REF = ord("r")              # 引用之前的对象
TYPE_TUPLE = ord("(")
TYPE_LIST = ord("[")
TYPE_DICT = ord("{")
TYPE_CODE = ord("c")
TYPE_UNICODE = ord("u")          # utf-8 编码的 str
TYPE_SET = ord("<")
TYPE_FROZENSET = ord(">")
TYPE_ASCII = ord("a")            # 3.4+ ascii 字符串优化(4 字节长)
TYPE_ASCII_INTERNED = ord("A")
TYPE_SMALL_TUPLE = ord(")")      # 长度 < 256 的 tuple(1 字节长)
TYPE_SHORT_ASCII = ord("z")      # 长度 < 256 的 ascii(1 字节长)
TYPE_SHORT_ASCII_INTERNED = ord("Z")
TYPE_SLICE = ord(":")            # 3.14+ slice(start, stop, step) 字面量

FLAG_REF = 0x80                  # 单字节 type 的最高位置位 = 同时入 m_refs


@dataclass(frozen=True, slots=True)
class PycCode:
    """code 对象。字段名取 CPython co_* 去前缀;嵌套子 code 以 PycCode 留在 consts 里。"""
    name: str
    qualname: str                                 # 3.11+ 才有原生 qualname;旧版用 name
    arg_count: int
    posonly_arg_count: int                        # 3.8+;旧版 0
    kwonly_arg_count: int
    num_locals: int
    stack_size: int
    flags: int
    code: bytes
    consts: tuple
    names: tuple[str, ...]
    var_names: tuple[str, ...]
    free_vars: tuple[str, ...]
    cell_vars: tuple[str, ...]
    first_line: int
    line_table: bytes
    exception_table: bytes                        # 3.11+;旧版 b""
    filename: str


@dataclass(frozen=True, slots=True)
class PycModule:
    py_version: tuple[int, int]
    code: PycCode


class _Reader:
    """位置游标 + 引用表 + 版本上下文。

    refs 保存 FLAG_REF 标记的对象供 TYPE_REF 反查(3.4+);interned 保存 3.0-3.3 TYPE_INTERNED 读入的 str。
    """
    __slots__ = ("data", "pos", "version", "refs", "interned", "depth")

    def __init__(self, data: bytes, version: tuple[int, int]):
        self.data = data
        self.pos = 0
        self.version = version
        self.refs: list[Any] = []
        self.interned: list[str] = []
        self.depth = 0

    def read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise MalformedPycError(f"truncated at pos={self.pos}, need {n}, have {len(self.data) - self.pos}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def read_byte(self) -> int:
        return self.read(1)[0]

    def read_int32(self) -> int:
        return unpack("<i", self.read(4))[0]

    def read_uint32(self) -> int:
        return unpack("<I", self.read(4))[0]

    def read_int64(self) -> int:
        return unpack("<q", self.read(8))[0]

    def read_double(self) -> float:
        return unpack("<d", self.read(8))[0]

    def read_text(self, n: int, encoding: str) -> str:
        raw = self.read(n)
        try:
            # CPython marshal 以 surrogatepass 写 str,常量里的孤立代理码点必须原样读回
            return raw.decode(encoding, "surrogatepass")
        except Exception as error:
            raise MalformedPycError(f"undecodable {encoding} text before pos={self.pos}") from error

    def read_float_text(self) -> float:
        text = self.read_text(self.read_byte(), "ascii")
        try:
            return float(text)
        except Exception as error:
            raise MalformedPycError(f"invalid float text {text!r} before pos={self.pos}") from error


# 畸形 pyc 的深嵌套容器/code 会先撞上解释器 RecursionError;每层 marshal 占 _read_object→_dispatch
# 两帧,取值远低于默认 recursion limit,真实 code 嵌套远小于此。
_MAX_DEPTH = 200

# 3.7+ 头的 bit_field 只允许 hash-based(bit 0)与 check_source(bit 1)两位。
_HASH_FLAG_WORDS = frozenset(bytes((flags, 0, 0, 0)) for flags in range(4))


def load_pyc(data: bytes) -> PycModule:
    version = _MAGIC_TO_VERSION.get(int.from_bytes(data[:4], "little"))
    if version is None:
        raise MalformedPycError(f"unrecognized pyc magic: head={data[:4].hex()}")
    header_size = 8 if version < (3, 3) else 12 if version < (3, 7) else 16
    if len(data) < header_size:
        raise MalformedPycError(f"truncated pyc header: need {header_size}, have {len(data)}")
    if version >= (3, 7) and data[4:8] not in _HASH_FLAG_WORDS:
        raise MalformedPycError(f"invalid pyc flags: {data[4:8].hex()}")
    code = _read_object(_Reader(data[header_size:], version))
    if not isinstance(code, PycCode):
        raise MalformedPycError(f"top-level marshal not a code object: {type(code).__name__}")
    return PycModule(py_version=version, code=code)


def _read_object(reader: _Reader) -> Any:
    """读一个 marshal 对象。type byte 高位 0x80 = FLAG_REF(对象同时入 _refs 供 TYPE_REF 反查)。"""
    reader.depth += 1
    if reader.depth > _MAX_DEPTH:
        raise MalformedPycError(f"marshal nesting exceeds {_MAX_DEPTH} at pos={reader.pos}")
    try:
        raw = reader.read_byte()
        type_code = raw & ~FLAG_REF
        flag_ref = bool(raw & FLAG_REF)

        # 预占引用表槽位(对自引用结构如递归 code 需要;先 append placeholder,稍后覆盖)
        ref_idx = -1
        if flag_ref:
            ref_idx = len(reader.refs)
            reader.refs.append(None)

        obj = _dispatch(reader, type_code)

        if flag_ref:
            reader.refs[ref_idx] = obj
        return obj
    finally:
        reader.depth -= 1


def _dispatch(reader: _Reader, type_code: int) -> Any:
    if type_code == TYPE_NULL:
        return None                              # NULL 哨兵(常量池子项偶用)
    if type_code == TYPE_NONE:
        return None
    if type_code == TYPE_FALSE:
        return False
    if type_code == TYPE_TRUE:
        return True
    if type_code == TYPE_ELLIPSIS:
        return Ellipsis
    if type_code == TYPE_STOPITER:
        return StopIteration
    if type_code == TYPE_INT:
        return reader.read_int32()
    if type_code == TYPE_INT64:
        return reader.read_int64()
    if type_code == TYPE_FLOAT:
        return reader.read_float_text()
    if type_code == TYPE_BINARY_FLOAT:
        return reader.read_double()
    if type_code == TYPE_COMPLEX:
        return complex(reader.read_float_text(), reader.read_float_text())
    if type_code == TYPE_BINARY_COMPLEX:
        return complex(reader.read_double(), reader.read_double())
    if type_code == TYPE_LONG:
        return _read_long(reader)
    if type_code == TYPE_STRING:
        n = reader.read_uint32()
        return reader.read(n)
    if type_code == TYPE_UNICODE:
        n = reader.read_uint32()
        return reader.read_text(n, "utf-8")
    if type_code == TYPE_INTERNED:
        # 3.0-3.3 旧机制:interned str 读入后追加到 intern 表,供后续 TYPE_STRINGREF 反查。
        # 3.4+ 不再产 TYPE_INTERNED(用 SHORT_ASCII_INTERNED + FLAG_REF),此分支只影响旧 pyc。
        n = reader.read_uint32()
        s = reader.read_text(n, "utf-8")
        reader.interned.append(s)
        return s
    if type_code == TYPE_STRINGREF:
        idx = reader.read_int32()
        if idx < 0 or idx >= len(reader.interned):
            raise MalformedPycError(f"TYPE_STRINGREF idx {idx} out of range (interned={len(reader.interned)})")
        return reader.interned[idx]
    if type_code in (TYPE_ASCII, TYPE_ASCII_INTERNED):
        n = reader.read_uint32()
        return reader.read_text(n, "ascii")
    if type_code in (TYPE_SHORT_ASCII, TYPE_SHORT_ASCII_INTERNED):
        n = reader.read_byte()
        return reader.read_text(n, "ascii")
    if type_code == TYPE_REF:
        idx = reader.read_uint32()
        if idx >= len(reader.refs):
            raise MalformedPycError(f"TYPE_REF idx {idx} out of range (refs={len(reader.refs)})")
        return reader.refs[idx]
    if type_code == TYPE_TUPLE:
        n = reader.read_uint32()
        return tuple(_read_object(reader) for _ in range(n))
    if type_code == TYPE_SMALL_TUPLE:
        n = reader.read_byte()
        return tuple(_read_object(reader) for _ in range(n))
    if type_code == TYPE_LIST:
        n = reader.read_uint32()
        return [_read_object(reader) for _ in range(n)]
    if type_code == TYPE_DICT:
        # marshal dict 以 NULL 哨兵结束(逐项 read key, read value, 直到 key==NULL)
        d = {}
        while True:
            # peek 下一字节判断 NULL
            if reader.pos >= len(reader.data):
                raise MalformedPycError("truncated dict terminator")
            if reader.data[reader.pos] == TYPE_NULL:
                reader.read_byte()
                break
            k = _read_object(reader)
            v = _read_object(reader)
            d[k] = v
        return d
    if type_code in (TYPE_SET, TYPE_FROZENSET):
        n = reader.read_uint32()
        items = [_read_object(reader) for _ in range(n)]
        return frozenset(items) if type_code == TYPE_FROZENSET else set(items)
    if type_code == TYPE_CODE:
        return _read_code_object(reader)
    if type_code == TYPE_SLICE:
        # 3.14+ slice(start, stop, step) marshal:3 个 marshal 对象顺序
        start = _read_object(reader)
        stop = _read_object(reader)
        step = _read_object(reader)
        return slice(start, stop, step)
    raise MalformedPycError(f"unknown marshal type 0x{type_code:02x} at pos={reader.pos - 1}")


def _read_long(reader: _Reader) -> int:
    """marshal long:int32 长度(可负表示符号) + 长度*2 字节(每 2 字节 LE = 1 digit, 15 bits)。"""
    n = reader.read_int32()
    sign = -1 if n < 0 else 1
    n = abs(n)
    result = 0
    for i in range(n):
        digit = int.from_bytes(reader.read(2), "little")
        result |= digit << (i * 15)
    return sign * result


# CPython 3.11+ co_localspluskinds 字节标志(Include/cpython/code.h)
_CO_FAST_LOCAL = 0x20
_CO_FAST_CELL = 0x40
_CO_FAST_FREE = 0x80


def _read_code_object(reader: _Reader) -> PycCode:
    """code 对象的字段顺序按 CPython Python/marshal.c::r_object case TYPE_CODE 各版本布局。

    3.0-3.7:  argcount, kwonlyargcount, nlocals, stacksize, flags,
              code, consts, names, varnames, freevars, cellvars,
              filename, name, firstlineno, lnotab
    3.8-3.10: + posonlyargcount(在 argcount 之后,kwonlyargcount 之前)
    3.11+:    - nlocals(运行时按 varnames 长度算)
              field reshuffle:varnames/freevars/cellvars 三 tuple 合并为 localsplusnames(单 tuple)
                              + localspluskinds(bytes,每字节标记对应 local 的 kind:LOCAL/CELL/FREE)
              + qualname(在 name 之后,firstlineno 之前)
              + exceptiontable(在 linetable 之后)
              lnotab 改名 linetable(marshal 仍是 bytes,数据格式按 PEP 657 变)
    3.12 仅在数据格式上微调(name 移到 qualname 前后,差异不大);marshal 字段顺序与 3.11 一致。
    """
    v = reader.version
    argcount = reader.read_int32()
    posonly = reader.read_int32() if v >= (3, 8) else 0
    kwonly = reader.read_int32()
    if v < (3, 11):
        nlocals = reader.read_int32()
    else:
        nlocals = 0                              # 3.11+ 不存,反算
    stacksize = reader.read_int32()
    flags = reader.read_int32()
    code = _read_field(reader, "code", bytes)
    consts = _read_field(reader, "consts", tuple)
    names = _read_names_field(reader, "names")

    if v >= (3, 11):
        # 3.11+:localsplusnames(单 tuple)+ localspluskinds(bytes 标志)
        localsplusnames = _read_names_field(reader, "localsplusnames")
        localspluskinds = _read_field(reader, "localspluskinds", bytes)
        varnames, cellvars, freevars = _split_locals_plus(localsplusnames, localspluskinds)
    else:
        # 3.10 及更早:三独立 tuple
        varnames = _read_names_field(reader, "varnames")
        freevars = _read_names_field(reader, "freevars")
        cellvars = _read_names_field(reader, "cellvars")

    filename = _read_field(reader, "filename", str)
    name = _read_field(reader, "name", str)
    qualname = _read_field(reader, "qualname", str) if v >= (3, 11) else name
    firstlineno = reader.read_int32()
    linetable = _read_field(reader, "linetable", bytes)
    exceptiontable = _read_field(reader, "exceptiontable", bytes) if v >= (3, 11) else b""

    if v >= (3, 11):
        nlocals = len(varnames)

    return PycCode(
        name=name,
        qualname=qualname or name,
        arg_count=argcount,
        posonly_arg_count=posonly,
        kwonly_arg_count=kwonly,
        num_locals=nlocals,
        stack_size=stacksize,
        flags=flags,
        code=code,
        consts=consts,
        names=names,
        var_names=varnames,
        free_vars=freevars,
        cell_vars=cellvars,
        first_line=firstlineno,
        line_table=linetable,
        exception_table=exceptiontable,
        filename=filename or "<unknown>",
    )


def _read_field(reader: _Reader, field: str, kind: type) -> Any:
    value = _read_object(reader)
    if type(value) is not kind:
        raise MalformedPycError(f"code field {field} is {type(value).__name__}, not {kind.__name__}")
    return value


def _read_names_field(reader: _Reader, field: str) -> tuple[str, ...]:
    names = _read_field(reader, field, tuple)
    if any(type(name) is not str for name in names):
        raise MalformedPycError(f"code field {field} holds a non-str entry")
    return names


def _split_locals_plus(names: tuple, kinds: bytes) -> tuple[tuple, tuple, tuple]:
    """3.11+ localsplusnames + localspluskinds → (varnames, cellvars, freevars)。

    kinds 每字节对应 names 同位置元素的种类:bit 0x20=LOCAL, 0x40=CELL, 0x80=FREE。
    CPython 实现:co_varnames 返回 LOCAL+CELL(用作 args 的 cell 也算 local),co_cellvars
    返回 CELL,co_freevars 返回 FREE。简化:
      varnames = names[i] for i where kinds[i] & (LOCAL | CELL)
      cellvars = names[i] for i where kinds[i] & CELL
      freevars = names[i] for i where kinds[i] & FREE
    """
    # kinds 长度应等 names 长度;短了 fallback 全当 LOCAL
    pad = b"\x20" * max(0, len(names) - len(kinds))
    kinds = kinds + pad
    varnames, cellvars, freevars = [], [], []
    for n, k in zip(names, kinds):
        if k & (_CO_FAST_LOCAL | _CO_FAST_CELL):
            varnames.append(n)
        if k & _CO_FAST_CELL:
            cellvars.append(n)
        if k & _CO_FAST_FREE:
            freevars.append(n)
    return tuple(varnames), tuple(cellvars), tuple(freevars)
