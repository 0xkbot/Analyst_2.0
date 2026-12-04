"""控制流:JUMP_* + POP_JUMP_IF_* + FOR_ITER + 块管理。

块栈语义:
- POP_JUMP_IF_FALSE/TRUE forward → 创建 BLK_IF,end_offset=target
- 主循环每条指令前检查 pos == curblock.end_offset → 关块
- JUMP_FORWARD + 当前是 BLK_IF → 切换为 BLK_ELSE chained 挂 IF.alternates
- POP_JUMP_*/JUMP_* backward → loop peeling 回跳,统一走 _backward_promote_if_to_while
- FOR_ITER → BLK_FOR,end=target;STORE_FAST 紧随把 loop var 捕获到 blk.target
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTBlock, ASTCompare, ASTName, ASTObject, ASTUnary, BlockType, CompareOp, UnaryOp
from ..bytecode_iter import Instruction


def _try_shortcircuit(state: BuilderState, ins: Instruction, op: str) -> bool:
    """COPY 1 armed → POP_JUMP_IF_* 是短路 a and/or b 的中段。
    弹栈顶副本,把原 a 入 pending_shortcircuits,标 skip_next_pop_top,不开 BLK_IF。
    返回 True 表示已按短路处理(调用方 return)。"""
    if not state.copy_shortcircuit_armed:
        return False
    state.copy_shortcircuit_armed = False
    if len(state.stack) < 2:
        return False
    state.pop()                                              # 弹 a 副本(COPY push 上来的)
    left = state.peek()                                      # 留原 a 在栈,POP_TOP 会弹
    state.pending_shortcircuits.append((op, left, int(ins.argval)))
    state.skip_next_pop_top = True
    return True


def _backward_promote_if_to_while(state: BuilderState) -> None:
    """循环回跳统一入口:升最近 IF 为 WHILE。

    规则(优先级从上到下,只执行一条命中的):
    - 已在 BLK_FOR/BLK_WHILE 内 → 这是 continue/loop-back,什么也不做
    - curblock 是空 body 的 BLK_IF → do-while 末尾的伪测试,弹掉
    最后:再找最近 BLK_IF 升 WHILE。冗余栈顶 cond(若有)弹一次。
    """
    if state.stack:
        state.pop()                                          # 弹栈顶冗余 cond(loop peeling 重复的)
    for blk in reversed(state.blocks):
        if blk.blktype in (BlockType.FOR, BlockType.WHILE):
            return
    if state.curblock.blktype == BlockType.IF and not state.curblock.body:
        state.blocks.pop()                                   # do-while 伪测试 IF
    for blk in reversed(state.blocks):
        if blk.blktype == BlockType.IF:
            blk.blktype = BlockType.WHILE
            return


@register("POP_JUMP_IF_FALSE", "POP_JUMP_FORWARD_IF_FALSE")
def _pop_jump_if_false(state: BuilderState, ins: Instruction) -> None:
    """if cond: 入口 / except clause cond 检查 / 短路 and。target 在前则是循环回跳。"""
    if _try_shortcircuit(state, ins, "and"):
        return
    if state.in_except_handler and state.pending_exc_type is not None:
        state.pop()                                          # 弹 CHECK_EXC_MATCH 的 True 占位
        exc_type = state.pending_exc_type
        state.pending_exc_type = None
        blk = ASTBlock(blktype=BlockType.EXCEPT, condition=exc_type,
                        end_offset=int(ins.argval), chained=True)
        # 挂到 last_try_block.alternates(BLK_TRY 已闭出 blocks 栈)
        if state.last_try_block is not None:
            state.last_try_block.alternates.append(blk)
        state.blocks.append(blk)
        state.except_just_opened = True
        return
    if int(ins.argval) < ins.offset:
        _backward_promote_if_to_while(state)
        return
    cond = state.pop()
    blk = ASTBlock(blktype=BlockType.IF, condition=cond, end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("POP_JUMP_IF_TRUE", "POP_JUMP_FORWARD_IF_TRUE")
def _pop_jump_if_true(state: BuilderState, ins: Instruction) -> None:
    """if not cond: 入口 / 短路 or。target 在前则是循环回跳。"""
    if _try_shortcircuit(state, ins, "or"):
        return
    if int(ins.argval) < ins.offset:
        _backward_promote_if_to_while(state)
        return
    cond = state.pop()
    blk = ASTBlock(blktype=BlockType.IF,
                    condition=ASTUnary(operand=cond, op=UnaryOp.NOT),
                    end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("POP_JUMP_BACKWARD_IF_FALSE", "POP_JUMP_BACKWARD_IF_TRUE")
def _pop_jump_backward_if(state: BuilderState, ins: Instruction) -> None:
    """3.11 only: 循环回跳条件(loop peeling 重复 cond)。"""
    _backward_promote_if_to_while(state)


@register("POP_JUMP_IF_NONE")
def _pop_jump_if_none(state: BuilderState, ins: Instruction) -> None:
    """3.11+:if cond is not None: ...(true 才跳过,即 cond is None 时跳)。"""
    cond = state.pop()
    test = ASTCompare(left=cond, right=ASTObject(value=None), op=CompareOp.IS_NOT)
    blk = ASTBlock(blktype=BlockType.IF, condition=test, end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("POP_JUMP_IF_NOT_NONE")
def _pop_jump_if_not_none(state: BuilderState, ins: Instruction) -> None:
    """3.11+:if cond is None: ...(cond 非 None 时跳)。"""
    cond = state.pop()
    test = ASTCompare(left=cond, right=ASTObject(value=None), op=CompareOp.IS)
    blk = ASTBlock(blktype=BlockType.IF, condition=test, end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("JUMP_FORWARD", "JUMP", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT", "JUMP_ABSOLUTE")
def _jump(state: BuilderState, ins: Instruction) -> None:
    """JUMP_FORWARD:if 跳 else / for-while break;JUMP_BACKWARD 由 _backward_promote_if_to_while 统一处理。
    JUMP_ABSOLUTE(3.10 及更早的循环回跳 / else 跳转):同样按 target 方向分派(回跳升 while,前跳切 else)。
    3.14 _JIT/_NO_JIT 变体由 py314.py alias 复用。"""
    target = int(ins.argval)
    if target < ins.offset:
        _backward_promote_if_to_while(state)
        return
    cur = state.curblock
    if cur.blktype == BlockType.IF:
        # 当前 IF 结束,切换为 ELSE
        state.blocks.pop()
        cur.end_offset = state.pos                     # IF 实际终点是 JUMP 处
        state.curblock.body.append(cur)
        elseblk = ASTBlock(blktype=BlockType.ELSE, end_offset=target, chained=True)
        cur.alternates.append(elseblk)
        state.blocks.append(elseblk)


@register("JUMP_IF_NOT_EXC_MATCH")
def _jump_if_not_exc_match(state: BuilderState, ins: Instruction) -> None:
    """3.9/3.10:except 子句类型匹配。栈顶两项 = (当前异常副本, 待匹配异常类型),
    CPython 两者都 pop(stack effect -2),不匹配则跳到下一个 handler(target)。

    pre-3.11 无 exception_table,完整 try/except 结构重建为 best-effort(见 legacy.py 说明):
    此处按 CPython stack effect pop 掉两项保持栈平衡,避免 "Unrecognized opcode" 级联失真。
    """
    if state.stack:
        state.pop()                                    # 待匹配的异常类型
    if state.stack:
        state.pop()                                    # 当前异常(DUP_TOP 压入的副本)


@register("GET_ITER")
def _get_iter(state: BuilderState, ins: Instruction) -> None:
    """iter(x):FOR_ITER 自己处理 iterable,这里 NOP。"""


@register("FOR_ITER")
def _for_iter(state: BuilderState, ins: Instruction) -> None:
    """开 BLK_FOR(iterable=栈顶, end=target),push for_var 哨兵供紧随 STORE_FAST 捕获 loop var;
    若紧随 UNPACK_SEQUENCE N,改 push N 个 unpack_for_var 哨兵,STORE 累积 ASTTuple 给 blk.target。"""
    iterable = state.pop()
    blk = ASTBlock(blktype=BlockType.FOR, iterable=iterable, end_offset=int(ins.argval))
    state.blocks.append(blk)
    state.push(ASTName(name="<for_var>", kind="for_var"))


@register("END_FOR")
def _end_for(state: BuilderState, ins: Instruction) -> None:
    """3.12+ for 循环结束。主循环的块结束检测会在 FOR_ITER.end_offset 处自然关 BLK_FOR,此 handler NOP。"""
