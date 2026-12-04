"""字节码迭代器:统一 wordcode(3.6+) + pre-wordcode(3.0-3.5)字节码协议,产生 Instruction 流。

跨版本兼容由 opcodes 表(opcodes/v3{0..14}.py)驱动;PycCode 字段不变。
EXTENDED_ARG 透明展开;CACHE(3.11+)默认过滤。

两套指令布局(按 py_version 分派):
- **pre-wordcode(3.0-3.5)**:无参 opcode(< HAVE_ARGUMENT=90)占 1 字节;带参 opcode 占 3 字节
  (opcode + 2 字节 LE arg)。EXTENDED_ARG 提供高 16 位(<< 16)。
- **wordcode(3.6+)**:定长 2 字节/指令(opcode + 1 字节 arg,无参亦占位)。EXTENDED_ARG 提供高 8 位(<< 8)。

跳转目标语义随版本演进(见 _resolve_argval / _scan_jump_targets*):
- <= 3.9:跳转 arg 是**字节偏移**;3.10+ 是**指令(word)索引**(×2 还原字节)。
"""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .loader import MalformedPycError, PycCode
from .opcodes import get_table


@dataclass(frozen=True, slots=True)
class Instruction:
    """单条已解析的指令。

    `argval` 已经按 opcode 类别解析:LOAD_CONST → consts[i]、LOAD_FAST → varnames[i]、
    LOAD_NAME/STORE_GLOBAL → names[i]、跳转 → 目标 offset 整数、其余无需解析的 → arg 本身。
    `argrepr` 是友好显示串("'hi'"/"x"/"to 42")。
    """
    offset: int
    opname: str
    arg: int | None
    argval: Any
    argrepr: str
    is_jump_target: bool


def iter_instructions(code: PycCode, py_version: tuple[int, int]) -> Iterator[Instruction]:
    """跨版本指令迭代器。

    第一遍:扫一遍记录所有 jump target offset(用于 is_jump_target 标记);
    第二遍:产生 Instruction(展开 EXTENDED_ARG / 过滤 CACHE / 解 argval)。
    """
    table = get_table(py_version)
    if py_version >= (3, 6) and len(code.code) % 2:
        raise MalformedPycError(f"wordcode of {code.qualname!r} has odd length {len(code.code)}")
    if py_version < (3, 6):
        jump_targets = _scan_jump_targets_legacy(code.code, table, py_version)
        yield from _iterate_legacy(code, table, jump_targets, py_version)
        return
    jump_targets = _scan_jump_targets(code.code, table, py_version)
    yield from _iterate(code, table, jump_targets, py_version)


def _scan_jump_targets(bc: bytes, table, py_version: tuple[int, int]) -> set[int]:
    """第一遍快扫(wordcode,2 字节/条):找所有跳转目标 offset,供 is_jump_target 标记。

    跳转 arg 语义随版本:3.6-3.9 是**字节偏移**(相对 = pos+2+arg,绝对 = arg);
    3.10+ 是**指令(word)索引**(×2 还原字节)。此处不含 inline cache(3.11+ 目标算式在 _resolve_argval
    精确处理;首遍只为 `>>` 标记,近似即可)。"""
    word = py_version >= (3, 10)
    targets = set()
    pos = 0
    extended = 0
    while pos < len(bc):
        byte = bc[pos]
        opname = table.OPNAME.get(byte)
        if opname is None:
            pos += 2
            extended = 0
            continue
        arg = bc[pos + 1] | (extended << 8)
        if opname == "EXTENDED_ARG":
            extended = arg
            pos += 2
            continue
        extended = 0
        if opname in table.HAS_JREL:
            targets.add(pos + 2 + (arg * 2 if word else arg))
        elif opname in table.HAS_JABS:
            targets.add(arg * 2 if word else arg)
        pos += 2
    return targets


def _iterate(code, table, jump_targets: set[int], py_version: tuple[int, int]) -> Iterator[Instruction]:
    """第二遍:产 Instruction。展开 EXTENDED_ARG / 过滤 CACHE / 解 argval。

    解析 argval 的优先级:
      LOAD_CONST     → code.consts[arg]
      LOAD_FAST*/STORE_FAST* / DELETE_FAST → code.var_names[arg]
      LOAD_NAME/STORE_NAME/... → code.names[arg]
      LOAD_DEREF/STORE_DEREF/LOAD_CLOSURE → code.cell_vars+free_vars[arg]
      跳转(JREL/JABS) → 目标 offset(整数)
      其他 → arg 本身
    """
    bc = code.code
    pos = 0
    extended = 0
    while pos < len(bc):
        byte = bc[pos]
        opname = table.OPNAME.get(byte, f"<{byte}>")
        if opname == "CACHE":                    # 3.11+ specialized 缓存槽,跳过
            pos += 2
            continue
        # 3.10+ 一律 wordcode: 每条 instruction 2 字节(opcode + arg);无 operand 的也占 2 字节
        raw_arg = bc[pos + 1] | (extended << 8)
        if opname == "EXTENDED_ARG":
            extended = raw_arg
            pos += 2
            continue
        argval, argrepr = _resolve_argval(opname, raw_arg, pos, code, table, py_version)
        extended = 0
        yield Instruction(
            offset=pos, opname=opname, arg=raw_arg,
            argval=argval, argrepr=argrepr,
            is_jump_target=(pos in jump_targets),
        )
        pos += 2


# ============= pre-wordcode(3.0-3.5)解码 =============

def _scan_jump_targets_legacy(bc: bytes, table, py_version: tuple[int, int]) -> set[int]:
    """pre-wordcode 第一遍快扫:变长指令(无参 1 字节 / 带参 3 字节),记录所有跳转目标。
    带参 opcode(>= HAVE_ARGUMENT)读 2 字节 LE arg;EXTENDED_ARG 提供高 16 位。
    跳转目标是字节偏移:相对 = 指令末尾(pos+3) + arg;绝对 = arg。"""
    have_arg = table.HAVE_ARGUMENT
    targets: set[int] = set()
    pos = 0
    extended = 0
    while pos < len(bc):
        op = bc[pos]
        opname = table.OPNAME.get(op)
        if op < have_arg:
            pos += 1
            extended = 0
            continue
        if pos + 3 > len(bc):
            raise MalformedPycError(f"bytecode truncated inside instruction at offset {pos}")
        arg = bc[pos + 1] | (bc[pos + 2] << 8) | (extended << 16)
        next_pos = pos + 3
        if opname == "EXTENDED_ARG":
            extended = arg
            pos = next_pos
            continue
        extended = 0
        if opname in table.HAS_JREL:
            targets.add(next_pos + arg)
        elif opname in table.HAS_JABS:
            targets.add(arg)
        pos = next_pos
    return targets


def _iterate_legacy(code, table, jump_targets: set[int], py_version: tuple[int, int]) -> Iterator[Instruction]:
    """pre-wordcode 第二遍:变长解码,展开 EXTENDED_ARG,解 argval。
    无参 opcode → arg/argval 为 None;带参 opcode 走 _resolve_argval(与 wordcode 复用,内部按版本算跳转)。"""
    have_arg = table.HAVE_ARGUMENT
    bc = code.code
    pos = 0
    extended = 0
    while pos < len(bc):
        op = bc[pos]
        opname = table.OPNAME.get(op, f"<{op}>")
        if op < have_arg:
            yield Instruction(
                offset=pos, opname=opname, arg=None, argval=None, argrepr="",
                is_jump_target=(pos in jump_targets),
            )
            pos += 1
            extended = 0
            continue
        raw_arg = bc[pos + 1] | (bc[pos + 2] << 8) | (extended << 16)
        if opname == "EXTENDED_ARG":
            extended = raw_arg
            pos += 3
            continue
        argval, argrepr = _resolve_argval(opname, raw_arg, pos, code, table, py_version)
        extended = 0
        yield Instruction(
            offset=pos, opname=opname, arg=raw_arg,
            argval=argval, argrepr=argrepr,
            is_jump_target=(pos in jump_targets),
        )
        pos += 3


# 3.11+ inline cache words(2 字节/word)。源:CPython Include/internal/pycore_opcode_metadata.h _PyOpcode_Caches。
# 3.10 无 inline cache。jump target 计算 = pos + 2 + cache_bytes + arg*2(forward) 或 -arg*2(backward)。
_CACHES_311: dict[str, int] = {
    "BINARY_SUBSCR": 4, "STORE_SUBSCR": 1, "UNPACK_SEQUENCE": 1,
    "LOAD_GLOBAL": 5, "LOAD_ATTR": 4, "COMPARE_OP": 2, "LOAD_METHOD": 10,
    "BINARY_OP": 1, "PRECALL": 1, "CALL": 4,
}
_CACHES_312: dict[str, int] = {
    "BINARY_SUBSCR": 1, "STORE_SUBSCR": 1, "UNPACK_SEQUENCE": 1, "FOR_ITER": 1,
    "STORE_ATTR": 4, "LOAD_ATTR": 9, "COMPARE_OP": 1, "LOAD_GLOBAL": 4,
    "BINARY_OP": 1, "SEND": 1, "LOAD_SUPER_ATTR": 1, "CALL": 3,
    "POP_JUMP_IF_FALSE": 0, "POP_JUMP_IF_TRUE": 0, "POP_JUMP_IF_NONE": 0, "POP_JUMP_IF_NOT_NONE": 0,
    "JUMP_BACKWARD": 0,
    "TO_BOOL": 3,
}
# 3.13 新增 POP_JUMP_IF_*/JUMP_BACKWARD 各 1 cache;TO_BOOL 仍 3。
_CACHES_313: dict[str, int] = {
    **_CACHES_312,
    "POP_JUMP_IF_FALSE": 1, "POP_JUMP_IF_TRUE": 1, "POP_JUMP_IF_NONE": 1, "POP_JUMP_IF_NOT_NONE": 1,
    "JUMP_BACKWARD": 1,
}
_CACHES_314: dict[str, int] = {**_CACHES_313}                # 3.14 暂同 3.13


@dataclass(frozen=True, slots=True)
class ExceptionEntry:
    """3.11+ exception_table 项:try 体 [start, end), 异常 → 跳 target, 栈深 depth, lasti 占位。"""
    start: int
    end: int
    target: int
    depth: int
    lasti: bool


def parse_exception_table(code) -> list[ExceptionEntry]:
    """3.11+ co_exceptiontable 解析(CPython Lib/dis.py: parse_exception_table)。
    旧版返回空。每 entry 4 个 varint:start*2, length*2, target*2, dl(=depth<<1|lasti)。
    varint 编码:每 byte 低 6 bit 数据,bit 6 = continue。"""
    data = code.exception_table
    out: list[ExceptionEntry] = []
    pos = 0
    while pos < len(data):
        start, pos = _read_varint(data, pos)
        length, pos = _read_varint(data, pos)
        target, pos = _read_varint(data, pos)
        dl, pos = _read_varint(data, pos)
        out.append(ExceptionEntry(start=start * 2, end=(start + length) * 2, target=target * 2,
                                  depth=dl >> 1, lasti=bool(dl & 1)))
    return out


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    while True:
        if pos >= len(data):
            raise MalformedPycError(f"exception table truncated at byte {pos}")
        b = data[pos]
        pos += 1
        val = (val << 6) | (b & 63)
        if not b & 64:
            return val, pos


def _cache_words(opname: str, py_version: tuple[int, int]) -> int:
    """返回该 opcode 在 py_version 下的 inline cache 数(以 2字节 word 计)。无则 0。"""
    if py_version < (3, 11):
        return 0
    if py_version >= (3, 14):
        tbl = _CACHES_314
    elif py_version >= (3, 13):
        tbl = _CACHES_313
    elif py_version >= (3, 12):
        tbl = _CACHES_312
    else:
        tbl = _CACHES_311
    return tbl.get(opname, 0)


def _resolve_argval(opname: str, arg: int, pos: int, code, table, py_version: tuple[int, int]) -> tuple[Any, str]:
    """按 opname 类别解析 argval + argrepr。失败 → (arg, str(arg))(纯数字 fallback)。"""
    if opname in table.HAS_CONST:
        if arg < len(code.consts):
            val = code.consts[arg]
            return val, _repr_const(val)
    if opname in table.HAS_NAME:
        # NULL/self bit 编码的引入版本不一:
        #   LOAD_GLOBAL: 3.11+ 高位 name idx + bit 0 = NULL flag
        #   LOAD_ATTR:   3.12+ 高位 name idx + bit 0 = NULL|self flag(3.11 是直接 idx)
        #   LOAD_SUPER_ATTR: 3.12+ 才存在
        if (opname == "LOAD_GLOBAL" and py_version >= (3, 11)) \
                or (opname == "LOAD_ATTR" and py_version >= (3, 12)) \
                or opname == "LOAD_SUPER_ATTR":
            real_idx = arg >> 1
        else:
            real_idx = arg
        if real_idx < len(code.names):
            name = code.names[real_idx]
            if opname == "LOAD_GLOBAL" and py_version >= (3, 11) and (arg & 1):
                return name, f"NULL + {name}"
            if opname == "LOAD_ATTR" and py_version >= (3, 12) and (arg & 1):
                return name, f"NULL|self + {name}"
            return name, name
    # LOAD_FAST_LOAD_FAST 等 dual-index 必须先判:arg 编码两个 var idx(高 4 / 低 4 位)
    # 不能走下方 HAS_LOCAL 单 idx 分支(arg=1 时单 idx 也命中,但实义是 (高=0,低=1)=(a,b))
    if opname in ("LOAD_FAST_LOAD_FAST", "STORE_FAST_STORE_FAST", "STORE_FAST_LOAD_FAST",
                    "LOAD_FAST_BORROW_LOAD_FAST_BORROW"):
        i1 = arg >> 4
        i2 = arg & 0xF
        if i1 < len(code.var_names) and i2 < len(code.var_names):
            return (code.var_names[i1], code.var_names[i2]), f"{code.var_names[i1]}, {code.var_names[i2]}"
    if opname in table.HAS_LOCAL:
        if arg < len(code.var_names):
            name = code.var_names[arg]
            return name, name
    if opname in table.HAS_FREE:
        # 3.11+ LOAD/STORE_DEREF / LOAD_CLOSURE / MAKE_CELL 的 arg 已是 localsplus 索引
        # (var_names + cell_vars + free_vars 整体)。3.10- 是 cell_vars + free_vars 索引。
        if py_version >= (3, 11):
            localsplus = code.var_names + code.cell_vars + code.free_vars
            if arg < len(localsplus):
                name = localsplus[arg]
                return name, name
        else:
            all_free = code.cell_vars + code.free_vars
            if arg < len(all_free):
                name = all_free[arg]
                return name, name
    if opname in table.HAS_JREL:
        # 跳转 arg 语义随版本:
        #   3.0-3.5(pre-wordcode):字节偏移,指令末尾 = pos+3(带参定长 3 字节)
        #   3.6-3.9(wordcode):    字节偏移,指令末尾 = pos+2
        #   3.10+:                指令(word)索引,×2 还原;3.11+ 目标算式含 inline cache 字节
        if py_version < (3, 10):
            instr_len = 3 if py_version < (3, 6) else 2
            target = pos + instr_len + arg
        else:
            cache_bytes = 2 * _cache_words(opname, py_version)
            if "BACKWARD" in opname:
                target = pos + 2 - arg * 2
            else:
                target = pos + 2 + cache_bytes + arg * 2
        return target, f"to {target}"
    if opname in table.HAS_JABS:
        # <= 3.9 绝对跳转 arg 直接是字节偏移;3.10+ 是 word 索引(×2)
        target = arg if py_version < (3, 10) else arg * 2
        return target, f"to {target}"
    # COMPARE_OP 操作数 → 符号。版本编码不同:
    #   3.10/3.11: arg = cmp_op idx (0-5)
    #   3.12:      arg = (idx << 4) | specialization_cache
    #   3.13+:     arg = (idx << 5) | bool_flag(bit 4) | specialization_cache
    if opname == "COMPARE_OP":
        sym = _compare_op_symbol(arg, py_version)
        return sym, sym
    if opname == "BINARY_OP":
        return arg, f"NB_OP_{arg}"
    if opname == "IS_OP":
        return ("is not" if arg else "is"), ("is not" if arg else "is")
    if opname == "CONTAINS_OP":
        return ("not in" if arg else "in"), ("not in" if arg else "in")
    if opname == "FORMAT_VALUE":
        return arg, _format_value_repr(arg)
    if opname == "MAKE_FUNCTION":
        return arg, _make_function_repr(arg)
    if opname == "CONVERT_VALUE":
        m = {1: "str", 2: "repr", 3: "ascii"}
        return m.get(arg, arg), m.get(arg, str(arg))
    return arg, str(arg)


def _compare_op_symbol(arg: int, py_version: tuple[int, int]) -> str:
    """COMPARE_OP arg → 符号串。版本感知:
      <= 3.8:    arg 是 12 元 cmp_op 全表索引(含 in/not in/is/is not/exception match;
                 3.9 起这些拆成 CONTAINS_OP/IS_OP/JUMP_IF_NOT_EXC_MATCH,COMPARE_OP 只剩 6 个关系符)
      3.9-3.11:  arg 直接是 cmp_op 索引(0=<,1=<=,2===,3=!=,4=>,5=>=)
      3.12:      idx = arg >> 4(低 4 位是 specialization 缓存)
      3.13+:     idx = arg >> 5(bit 4 = bool 强转,bits 0-3 = specialization)
    """
    if py_version < (3, 9):
        full = ["<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD"]
        return full[arg] if 0 <= arg < len(full) else f"<cmp {arg}>"
    symbols = ["<", "<=", "==", "!=", ">", ">="]
    if py_version >= (3, 13):
        idx = arg >> 5
    elif py_version >= (3, 12):
        idx = arg >> 4
    else:
        idx = arg
    return symbols[idx] if 0 <= idx < len(symbols) else f"<cmp {arg}>"


def _format_value_repr(flag: int) -> str:
    conv = flag & 0x3
    has_spec = bool(flag & 0x4)
    parts = []
    if conv == 1: parts.append("str")
    elif conv == 2: parts.append("repr")
    elif conv == 3: parts.append("ascii")
    if has_spec: parts.append("with format")
    return ", ".join(parts) if parts else ""


def _make_function_repr(flag: int) -> str:
    parts = []
    if flag & 0x1: parts.append("defaults")
    if flag & 0x2: parts.append("keyword-only")
    if flag & 0x4: parts.append("annotations")
    if flag & 0x8: parts.append("closure")
    return ", ".join(parts) if parts else "No arguments"


def _repr_const(v: Any) -> str:
    """常量友好显示:PycCode 显示为 <code obj>;其余直接 repr。"""
    if isinstance(v, PycCode):
        return f"<code object {v.qualname}, line {v.first_line}>"
    return repr(v)
