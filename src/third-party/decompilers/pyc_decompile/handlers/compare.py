"""比较:COMPARE_OP / IS_OP / CONTAINS_OP。

COMPARE_OP 编码各版本不同:
- 3.10-:operand 是 dis.cmp_op 索引(0=<, 1=<=, 2===, ...)
- 3.11:operand 直接是 cmp_op 索引(0=<, 1=<=, 2===, 3=!=, 4=>, 5=>=)
- 3.12+:operand 高 4 位是 cmp_op 索引,低 4 位是 specialization 缓存
- 3.13+:operand 高位是 cmp_op,bit 0 表示 LOAD_CONST 优化(TOS 是已知常量)

bytecode_iter 已按版本把 operand 解析为符号串("<", "<=", ...),这里直接读 argval。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTCompare, CompareOp
from ..bytecode_iter import Instruction

_SYM_MAP = {
    "<": CompareOp.LT, "<=": CompareOp.LE,
    "==": CompareOp.EQ, "!=": CompareOp.NE,
    ">": CompareOp.GT, ">=": CompareOp.GE,
    "in": CompareOp.IN, "not in": CompareOp.NOT_IN,
    "is": CompareOp.IS, "is not": CompareOp.IS_NOT,
    "exception match": CompareOp.EXC_MATCH,
}


@register("COMPARE_OP")
def _compare_op(state: BuilderState, ins: Instruction) -> None:
    """argval 是比较符号串;不认识的形态按前缀匹配。"""
    raw = str(ins.argval).strip()
    # 去尾部特化提示如 ' (int)' / ' bool'
    sym = raw.split(" ")[0] if raw not in _SYM_MAP else raw
    if sym not in _SYM_MAP:                                    # 兜底:用前缀匹配
        for k in _SYM_MAP:
            if raw.startswith(k):
                sym = k; break
    op = _SYM_MAP.get(sym, CompareOp.EQ)
    right = state.pop()
    left = state.pop()
    state.push(ASTCompare(left=left, right=right, op=op))


@register("IS_OP")
def _is_op(state: BuilderState, ins: Instruction) -> None:
    """operand=0 → is;operand=1 → is not。3.9+ 引入。"""
    op = CompareOp.IS_NOT if ins.arg == 1 else CompareOp.IS
    right = state.pop()
    left = state.pop()
    state.push(ASTCompare(left=left, right=right, op=op))


@register("CONTAINS_OP")
def _contains_op(state: BuilderState, ins: Instruction) -> None:
    """operand=0 → in;operand=1 → not in。3.9+ 引入。"""
    op = CompareOp.NOT_IN if ins.arg == 1 else CompareOp.IN
    right = state.pop()
    left = state.pop()
    state.push(ASTCompare(left=left, right=right, op=op))
