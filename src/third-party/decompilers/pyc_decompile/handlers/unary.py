"""一元运算:+/-/not/~。"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTUnary, UnaryOp
from ..bytecode_iter import Instruction

_MAP = {
    "UNARY_POSITIVE": UnaryOp.POSITIVE,
    "UNARY_NEGATIVE": UnaryOp.NEGATIVE,
    "UNARY_NOT": UnaryOp.NOT,
    "UNARY_INVERT": UnaryOp.INVERT,
}


@register(*_MAP.keys())
def _unary(state: BuilderState, ins: Instruction) -> None:
    """一元运算:pop 1 个构 ASTUnary。"""
    op = _MAP[ins.opname]
    operand = state.pop()
    state.push(ASTUnary(operand=operand, op=op))
