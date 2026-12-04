"""二元运算 + in-place 运算 + 下标读。"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import BINARY_OP_TABLE, ASTBinary, ASTDelete, ASTStore, ASTSubscript, BinOp
from ..bytecode_iter import Instruction

# 3.10 及更早:25 个独立 BINARY_* / INPLACE_*。3.11+:一条 BINARY_OP_A 带 operand 表示运算。
_LEGACY_BIN_MAP = {
    "BINARY_ADD": BinOp.ADD, "BINARY_AND": BinOp.AND,
    "BINARY_FLOOR_DIVIDE": BinOp.FLOOR_DIVIDE, "BINARY_LSHIFT": BinOp.LSHIFT,
    "BINARY_MATRIX_MULTIPLY": BinOp.MAT_MULTIPLY, "BINARY_MULTIPLY": BinOp.MULTIPLY,
    "BINARY_MODULO": BinOp.MODULO, "BINARY_OR": BinOp.OR,
    "BINARY_POWER": BinOp.POWER, "BINARY_RSHIFT": BinOp.RSHIFT,
    "BINARY_SUBTRACT": BinOp.SUBTRACT, "BINARY_TRUE_DIVIDE": BinOp.TRUE_DIVIDE,
    "BINARY_XOR": BinOp.XOR,
    "BINARY_DIVIDE": BinOp.TRUE_DIVIDE,        # 2.x only;映射到 truediv
    "INPLACE_ADD": BinOp.IADD, "INPLACE_AND": BinOp.IAND,
    "INPLACE_FLOOR_DIVIDE": BinOp.IFLOOR_DIVIDE, "INPLACE_LSHIFT": BinOp.ILSHIFT,
    "INPLACE_MATRIX_MULTIPLY": BinOp.IMAT_MULTIPLY, "INPLACE_MULTIPLY": BinOp.IMULTIPLY,
    "INPLACE_MODULO": BinOp.IMODULO, "INPLACE_OR": BinOp.IOR,
    "INPLACE_POWER": BinOp.IPOWER, "INPLACE_RSHIFT": BinOp.IRSHIFT,
    "INPLACE_SUBTRACT": BinOp.ISUBTRACT, "INPLACE_TRUE_DIVIDE": BinOp.ITRUE_DIVIDE,
    "INPLACE_XOR": BinOp.IXOR,
}


@register(*_LEGACY_BIN_MAP.keys())
def _legacy_binary(state: BuilderState, ins: Instruction) -> None:
    """3.10 及更早:每运算独立 opcode。pop 两栈构 ASTBinary。"""
    op = _LEGACY_BIN_MAP[ins.opname]
    right = state.pop()
    left = state.pop()
    state.push(ASTBinary(left=left, right=right, op=op))


@register("BINARY_OP")
def _binary_op(state: BuilderState, ins: Instruction) -> None:
    """3.11+ 单一 opcode + operand 编码运算类型(BINARY_OP_TABLE 见 ast_nodes)。"""
    op = BINARY_OP_TABLE.get(ins.arg)
    if op is None:
        state.warnings.append(f"BINARY_OP at {ins.offset} unknown operand={ins.arg}")
        return
    right = state.pop()
    left = state.pop()
    state.push(ASTBinary(left=left, right=right, op=op))


@register("BINARY_SUBSCR")
def _binary_subscr(state: BuilderState, ins: Instruction) -> None:
    """obj[key]:pop key, pop obj, push obj[key]。"""
    key = state.pop()
    obj = state.pop()
    state.push(ASTSubscript(obj=obj, key=key))


@register("STORE_SUBSCR")
def _store_subscr(state: BuilderState, ins: Instruction) -> None:
    """obj[key] = value:栈布局 value/obj/key,emit ASTStore(ASTSubscript, value)。"""
    key = state.pop()
    obj = state.pop()
    value = state.pop()
    state.emit(ASTStore(dest=ASTSubscript(obj=obj, key=key), value=value))


@register("DELETE_SUBSCR")
def _delete_subscr(state: BuilderState, ins: Instruction) -> None:
    """del obj[key]:栈布局 obj/key。"""
    key = state.pop()
    obj = state.pop()
    state.emit(ASTDelete(target=ASTSubscript(obj=obj, key=key)))
