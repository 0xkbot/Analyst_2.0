"""pre-wordcode(Python 3.0-3.5)专属 opcode handler。

3.6+ 已删除或改语义的旧指令集中在此:显式块栈控制流(SETUP_LOOP/BREAK_LOOP/CONTINUE_LOOP/
SETUP_EXCEPT/END_FINALLY)、旧栈操作(ROT_*/DUP_TOP*/DUP_TOPX)、旧字典构造(STORE_MAP)、
旧调用/闭包变体在 call.py / function.py 内按版本分支,不在此处。

旧版控制流(while/try)为 **best-effort** —— 块栈语义
用 NOP + 依赖 control_flow.py 的 backward-jump 升 while / FOR_ITER 开 for;精确 try/finally 重建
未实装(旧版样本少见,失真只标 warning 不崩)。

注:ROT_TWO/ROT_THREE/ROT_FOUR/DUP_TOP/DUP_TOP_TWO 亦出现在 3.10 字节码(3.11 起被 COPY/SWAP 取代),
本模块注册它们同时修复了 3.10 的链式比较 / 多重赋值栈建模。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTList, ASTMap, ASTName, ASTSet, ASTTuple
from ..bytecode_iter import Instruction

# ============= 旧栈操作(3.0-3.10) =============

@register("ROT_TWO")
def _rot_two(state: BuilderState, ins: Instruction) -> None:
    """交换栈顶两项。"""
    if len(state.stack) >= 2:
        state.stack[-1], state.stack[-2] = state.stack[-2], state.stack[-1]


@register("ROT_THREE")
def _rot_three(state: BuilderState, ins: Instruction) -> None:
    """TOS 下沉到第三位:[.., a, b, c] → [.., c, a, b]。"""
    if len(state.stack) >= 3:
        c = state.stack.pop(); b = state.stack.pop(); a = state.stack.pop()
        state.stack.extend((c, a, b))


@register("ROT_FOUR")
def _rot_four(state: BuilderState, ins: Instruction) -> None:
    """TOS 下沉到第四位:[.., a, b, c, d] → [.., d, a, b, c]。"""
    if len(state.stack) >= 4:
        d = state.stack.pop(); c = state.stack.pop(); b = state.stack.pop(); a = state.stack.pop()
        state.stack.extend((d, a, b, c))


@register("DUP_TOP")
def _dup_top(state: BuilderState, ins: Instruction) -> None:
    if state.stack:
        state.push(state.stack[-1])


@register("DUP_TOP_TWO")
def _dup_top_two(state: BuilderState, ins: Instruction) -> None:
    """复制栈顶两项保持顺序:[.., a, b] → [.., a, b, a, b]。"""
    if len(state.stack) >= 2:
        state.push(state.stack[-2])
        state.push(state.stack[-1])


@register("DUP_TOPX")
def _dup_topx(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.1:复制栈顶 arg 项。3.2 起被 DUP_TOP_TWO 取代。"""
    n = ins.arg
    if n and len(state.stack) >= n:
        state.stack.extend(state.stack[-n:])


@register("ROT_N")
def _rot_n(state: BuilderState, ins: Instruction) -> None:
    """3.10:把 TOS 下沉到第 n 位,其余上移一格。[.., x_n..x_1](x_1=TOS)→ [.., x_1, x_n..x_2]。
    3.11 起被 SWAP 取代。多目标解包赋值 / 带星号赋值会用到。"""
    n = ins.arg
    if n and len(state.stack) >= n:
        seg = state.stack[-n:]
        state.stack[-n:] = [seg[-1]] + seg[:-1]


# ============= 旧块栈控制流(3.0-3.5) =============

@register("SETUP_LOOP", "SETUP_EXCEPT", "END_FINALLY", "STOP_CODE",
          "WITH_CLEANUP", "WITH_CLEANUP_START", "WITH_CLEANUP_FINISH", "SETUP_ASYNC_WITH",
          "BEGIN_FINALLY", "CALL_FINALLY", "POP_FINALLY")
def _legacy_block_nop(state: BuilderState, ins: Instruction) -> None:
    """块栈布设 / 清理骨架指令,对求值栈无净效果 → NOP。
    while/try 的实际结构由 control_flow.py 的跳转分支(backward-jump 升 while / POP_JUMP 开 if)best-effort 重建。
    SETUP_FINALLY / POP_BLOCK 已在 async_with.py 注册为 NOP。
    3.8 finally 三件套 BEGIN_FINALLY(push NULL 哨兵)/CALL_FINALLY(push 返址)/POP_FINALLY 与 END_FINALLY
    成对抵消,统一 NOP —— 精确 try/finally 结构重建为 best-effort(pre-3.11 无 exception_table)。"""


@register("ASYNC_GEN_WRAP")
def _async_gen_wrap(state: BuilderState, ins: Instruction) -> None:
    """3.11:异步生成器 yield 前包装 TOS。对反编译透明(值原样留栈)→ NOP。"""


@register("PREP_RERAISE_STAR")
def _prep_reraise_star(state: BuilderState, ins: Instruction) -> None:
    """3.11 except* :合并原异常与未处理子异常组。CPython stack effect -1(pop 2 push 1)。
    best-effort:pop 一项近似净效果,保栈平衡(except* 结构重建未实装)。"""
    if state.stack:
        state.pop()


@register("STORE_ANNOTATION")
def _store_annotation(state: BuilderState, ins: Instruction) -> None:
    """3.6 only:把 TOS 作为变量注解写入 __annotations__[name]。3.7 起改由编译期直接处理。
    实际赋值(x = ...)已由前面的 STORE_NAME/STORE_FAST emit;此处仅记类型标注 → 弹值即可
    (类型标注对样本分析价值低,不单独渲染 `x: T`)。"""
    if state.stack:
        state.pop()


@register("BREAK_LOOP")
def _break_loop(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.5:显式 break(3.6+ 改用 JUMP_ABSOLUTE 到循环出口)。裸名节点渲染为 `break` 语句。"""
    state.emit(ASTName(name="break", kind="keyword"))


@register("CONTINUE_LOOP")
def _continue_loop(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.5:跳回循环起点的 continue(arg = 目标 offset,重建时忽略)。"""
    state.emit(ASTName(name="continue", kind="keyword"))


# ============= 旧杂项(3.0-3.4) =============

@register("PRINT_EXPR")
def _print_expr(state: BuilderState, ins: Instruction) -> None:
    """交互模式回显 TOS。作为表达式语句 emit(反编译视角等价于裸表达式)。"""
    if state.stack:
        state.emit(state.pop())


@register("STORE_LOCALS")
def _store_locals(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.3 类体:把 locals dict 存入。运行时机制,反编译弹栈即可。"""
    if state.stack:
        state.pop()


@register("STORE_MAP")
def _store_map(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.4 dict 字面量逐项填充:栈 [.., map, value, key](key=TOS)→ map[key]=value,map 留栈。
    BUILD_MAP(pre-3.5)已 push 空 ASTMap;这里往里追加 (key, value)。"""
    if len(state.stack) < 3:
        state.warnings.append(f"STORE_MAP at {ins.offset} on short stack")
        return
    key = state.pop()
    value = state.pop()
    base = state.stack[-1]
    if isinstance(base, ASTMap):
        state.stack[-1] = ASTMap(items=base.items + ((key, value),))


# ============= 3.5 集合/字典解包构造 =============

@register("BUILD_LIST_UNPACK", "BUILD_TUPLE_UNPACK", "BUILD_TUPLE_UNPACK_WITH_CALL",
          "BUILD_SET_UNPACK", "BUILD_MAP_UNPACK", "BUILD_MAP_UNPACK_WITH_CALL")
def _build_unpack(state: BuilderState, ins: Instruction) -> None:
    """3.5-3.8 的 `[*a, *b]` / `{**x, **y}` / f(*a, *b) 解包构造:合并栈顶 arg 个可迭代/映射。
    best-effort:弹出 arg 项保栈平衡,合并已知容器字面量 → 单容器;元素为动态值时保留为占位。
    3.9 起被 LIST_EXTEND / DICT_MERGE 等增量指令取代(*_WITH_CALL 变体用于 f(*a) 实参展开)。"""
    n = ins.arg
    parts = [state.pop() for _ in range(n)][::-1]
    kind = ins.opname
    if kind in ("BUILD_MAP_UNPACK", "BUILD_MAP_UNPACK_WITH_CALL"):
        merged: tuple = ()
        for p in parts:
            if isinstance(p, ASTMap):
                merged += p.items
        state.push(ASTMap(items=merged))
        return
    items: tuple = ()
    for p in parts:
        if isinstance(p, (ASTList, ASTTuple, ASTSet)):
            items += p.items
        else:
            items += (p,)                              # 动态可迭代:保留原节点作占位
    if kind in ("BUILD_TUPLE_UNPACK", "BUILD_TUPLE_UNPACK_WITH_CALL"):
        state.push(ASTTuple(items=items))
    elif kind == "BUILD_SET_UNPACK":
        state.push(ASTSet(items=items))
    else:
        state.push(ASTList(items=items))
