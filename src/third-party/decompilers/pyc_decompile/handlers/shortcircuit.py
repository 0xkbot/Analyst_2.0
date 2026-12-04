"""短路 and / or 真重建:JUMP_IF_FALSE_OR_POP / JUMP_IF_TRUE_OR_POP(3.10/3.11)。

CPython 3.10/3.11 编译 `a and b` 为:
  LOAD a
  JUMP_IF_FALSE_OR_POP target   # a 为 False → 保留 a 跳到 target;为 True → pop a
  LOAD b
  ; target

类似 `a or b` 用 JUMP_IF_TRUE_OR_POP。

重建流程:
- 见 JUMP_IF_*_OR_POP 时把 a 入 pending_shortcircuits[(op, a, target)]
- 主循环到 target 时 _collapse_shortcircuits 触发:pop right(=b),合 ASTBoolOp(op, [a, b])
- 嵌套同 op 链合并:`a and b and c` → ASTBoolOp("and", (a, b, c))
3.12+ CPython 改用 COPY + POP_JUMP_IF_* 编码,由 control_flow.py + fillers.py(COPY) 处理。
"""

from ..ast_builder import BuilderState, register
from ..bytecode_iter import Instruction


@register("JUMP_IF_FALSE_OR_POP")
def _jump_if_false_or_pop(state: BuilderState, ins: Instruction) -> None:
    """`a and b`:false → 保留 a 跳过 b,true → pop a 求 b。栈顶 a 移入 pending。"""
    if not state.stack:
        return
    left = state.pop()
    state.pending_shortcircuits.append(("and", left, int(ins.argval)))


@register("JUMP_IF_TRUE_OR_POP")
def _jump_if_true_or_pop(state: BuilderState, ins: Instruction) -> None:
    """`a or b`:true → 保留 a 跳过 b,false → pop a 求 b。"""
    if not state.stack:
        return
    left = state.pop()
    state.pending_shortcircuits.append(("or", left, int(ins.argval)))
