"""杂项填充 opcode:栈操作 / 简单加载 / 别名指令(语义简单 + handler 短,集中放此处)。
覆盖 3.10-3.14 大半 missing。"""

from ..ast_builder import BuilderState, _store_capture_for_var, register
from ..ast_nodes import (
    ASTAttribute,
    ASTCall,
    ASTDelete,
    ASTList,
    ASTName,
    ASTObject,
    ASTPushNull,
    ASTRaise,
    ASTSlice,
    ASTStore,
    ASTSubscript,
    ASTTuple,
    BlockType,
)
from ..bytecode_iter import Instruction
from ..loader import MalformedPycError

# ============= 栈管理 =============

@register("COPY")
def _copy(state: BuilderState, ins: Instruction) -> None:
    """3.11+ COPY i:把栈中第 i(1-based 从顶往下)项复制到栈顶。
    COPY 1 是 3.12+ 短路 `a and/or b` 的入口标志(COPY + TO_BOOL + POP_JUMP_IF_* + POP_TOP),设 armed
    让后续 POP_JUMP_IF_* 走短路重建分支而非 BLK_IF。"""
    n = ins.arg
    if n < 1:
        raise MalformedPycError(f"COPY {n} at offset {ins.offset}")
    if n - 1 < len(state.stack):
        state.push(state.stack[-n])
        if n == 1:
            state.copy_shortcircuit_armed = True


@register("SWAP")
def _swap(state: BuilderState, ins: Instruction) -> None:
    """3.11+ SWAP i:交换栈顶和第 i 项。
    with body 末尾 SWAP 2 是 cleanup 入口 — 后续 LOAD None×3 + [PRECALL] + CALL + POP_TOP 都是骨架。
    3.11 多一条 PRECALL,3.12+ 无 PRECALL。"""
    n = ins.arg
    if n < 1:
        raise MalformedPycError(f"SWAP {n} at offset {ins.offset}")
    if n - 1 < len(state.stack):
        state.stack[-1], state.stack[-n] = state.stack[-n], state.stack[-1]
    if n == 2 and state.curblock.blktype == BlockType.WITH:
        precall_count = 1 if state.py_version[:2] == (3, 11) else 0
        state.skip_n_insts = 3 + precall_count + 1 + 1     # LOAD None * 3 + [PRECALL] + CALL + POP_TOP


@register("EXTENDED_ARG")
def _extended_arg(state: BuilderState, ins: Instruction) -> None:
    """EXTENDED_ARG 已由 bytecode_iter 并入下一指令 operand。"""


@register("RESERVED")
def _reserved(state: BuilderState, ins: Instruction) -> None:
    """3.12+ RESERVED 0:占位 opcode。NOP。"""


# ============= 简单加载 / 删除 =============

@register("DELETE_DEREF")
def _delete_deref(state: BuilderState, ins: Instruction) -> None:
    """del nonlocal/closure 变量。"""
    state.emit(ASTDelete(target=ASTName(name=str(ins.argval), kind="deref")))


@register("LOAD_FAST_LOAD_FAST")
def _load_fast_load_fast(state: BuilderState, ins: Instruction) -> None:
    """3.13+ 一条指令加载两个 fast。argval 解析为 (var1, var2)。"""
    argval = ins.argval
    if isinstance(argval, tuple) and len(argval) == 2:
        a, b = argval
    else:
        # 兜底:argrepr 形如 'x, y'
        parts = str(ins.argval).split(",")
        a = parts[0].strip()
        b = parts[1].strip() if len(parts) > 1 else "?"
    state.push(ASTName(name=a, kind="fast"))
    state.push(ASTName(name=b, kind="fast"))


@register("STORE_FAST_STORE_FAST")
def _store_fast_store_fast(state: BuilderState, ins: Instruction) -> None:
    """3.13+ 一条指令存两个 fast。栈布局 v1, v2 → STORE v2 → STORE v1。

    若 TOS 是 unpack_for_var 哨兵 → 用 for-loop target 捕获,不 emit。"""
    argval = ins.argval
    if isinstance(argval, tuple) and len(argval) == 2:
        a, b = argval
    else:
        parts = str(ins.argval).split(",")
        a = parts[0].strip() if parts else "?"
        b = parts[1].strip() if len(parts) > 1 else "?"

    class _FakeIns:
        offset = ins.offset
    ins_a = _FakeIns(); ins_a.argval = a
    ins_b = _FakeIns(); ins_b.argval = b
    # 第一次捕获(对 STORE a):TOS 是 unpack_for_var_1(后压);第二次(对 STORE b):TOS 是 unpack_for_var_0
    captured_a = _store_capture_for_var(state, ins_a, "fast")
    captured_b = _store_capture_for_var(state, ins_b, "fast")
    if captured_a and captured_b:
        return
    if captured_a or captured_b:
        # 不一致状态,回滚不可行——记 warning
        state.warnings.append(f"STORE_FAST_STORE_FAST at {ins.offset}: partial for-var capture")
        return
    v2 = state.pop()
    v1 = state.pop()
    state.emit(ASTStore(dest=ASTName(name=a, kind="fast"), value=v1))
    state.emit(ASTStore(dest=ASTName(name=b, kind="fast"), value=v2))


@register("STORE_FAST_LOAD_FAST")
def _store_fast_load_fast(state: BuilderState, ins: Instruction) -> None:
    """3.13+ STORE_FAST v1 + LOAD_FAST v2 合并。"""
    argval = ins.argval
    if isinstance(argval, tuple) and len(argval) == 2:
        store_name, load_name = argval
    else:
        store_name = load_name = "?"
    value = state.pop()
    state.emit(ASTStore(dest=ASTName(name=store_name, kind="fast"), value=value))
    state.push(ASTName(name=load_name, kind="fast"))


@register("LOAD_FROM_DICT_OR_DEREF")
def _load_from_dict_or_deref(state: BuilderState, ins: Instruction) -> None:
    """3.12+ PEP 695 类作用域:先查 class dict,再查 closure。简化为 LOAD_DEREF。"""
    state.push(ASTName(name=str(ins.argval), kind="deref"))


@register("LOAD_FROM_DICT_OR_GLOBALS")
def _load_from_dict_or_globals(state: BuilderState, ins: Instruction) -> None:
    """3.12+ PEP 695:先查 class dict,再查 globals。简化为 LOAD_GLOBAL。"""
    state.push(ASTName(name=str(ins.argval), kind="global"))


@register("LOAD_SUPER_ATTR")
def _load_super_attr(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 优化的 super().attr:栈 self, type, super_callable;push super(type, self).attr。"""
    self_obj = state.pop()
    type_obj = state.pop()
    super_callable = state.pop()
    # operand bit 0:是否含 NULL(对应 method-style 调用);bit 1:暂未用
    attr_name = str(ins.argval)
    super_call = ASTCall(func=super_callable, args=(type_obj, self_obj), kwargs=())
    attr = ASTAttribute(obj=super_call, attr=attr_name)
    if (ins.arg) & 0x1:
        state.push(ASTPushNull())
    state.push(attr)


# ============= 3.12+ slice 简化 op =============

@register("BINARY_SLICE")
def _binary_slice(state: BuilderState, ins: Instruction) -> None:
    """3.12+ obj[start:stop]:栈 obj, start, stop → obj[start:stop]。"""
    stop = state.pop()
    start = state.pop()
    obj = state.pop()
    state.push(ASTSubscript(obj=obj, key=ASTSlice(start=start, stop=stop, step=None)))


@register("STORE_SLICE")
def _store_slice(state: BuilderState, ins: Instruction) -> None:
    """3.12+ obj[start:stop] = value:栈 value, obj, start, stop。"""
    stop = state.pop()
    start = state.pop()
    obj = state.pop()
    value = state.pop()
    state.emit(ASTStore(
        dest=ASTSubscript(obj=obj, key=ASTSlice(start=start, stop=stop, step=None)),
        value=value,
    ))


# ============= 解包扩展 =============

@register("UNPACK_EX")
def _unpack_ex(state: BuilderState, ins: Instruction) -> None:
    """`a, *b, c = it`:operand 低 8 位 = 星号前的数,高 8 位 = 星号后的数。

    简化:用占位 ASTSubscript(it, i) 让 STORE_* 拿;星号变量占一格,后续 STORE 把它作为 "rest"。
    """
    before = (ins.arg) & 0xFF
    after = ((ins.arg) >> 8) & 0xFF
    iterable = state.pop()
    total = before + 1 + after
    for i in reversed(range(total)):
        state.push(ASTSubscript(obj=iterable, key=ASTObject(value=i)))


# ============= 标注 =============

@register("SETUP_ANNOTATIONS")
def _setup_annotations(state: BuilderState, ins: Instruction) -> None:
    """模块/类作用域有变量标注(`x: int`)时,确保 __annotations__ 存在。NOP。"""


@register("STORE_ANNOTATION")
def _store_annotation(state: BuilderState, ins: Instruction) -> None:
    """2.x/旧 3.x 的标注存储。NOP(变量名 → 标注存入 __annotations__)。"""
    state.pop()


# ============= raise =============

@register("RAISE_VARARGS")
def _raise_varargs(state: BuilderState, ins: Instruction) -> None:
    """raise / raise exc / raise exc from cause。operand 0/1/2 表示参数数。"""
    n = ins.arg
    if n == 0:
        state.emit(ASTRaise())
    elif n == 1:
        exc = state.pop()
        state.emit(ASTRaise(exc=exc))
    elif n == 2:
        cause = state.pop()
        exc = state.pop()
        state.emit(ASTRaise(exc=exc, cause=cause))


# ============= 迭代器辅助 =============

@register("GET_LEN")
def _get_len(state: BuilderState, ins: Instruction) -> None:
    """match 语句:取 TOS 长度推到栈顶(不弹 TOS)。"""
    if not state.stack:
        state.warnings.append(f"GET_LEN at {ins.offset} on empty stack")
        state.push(ASTObject(value=0))
        return
    tos = state.peek(0)
    state.push(ASTCall(func=ASTName(name="len", kind="builtin"), args=(tos,), kwargs=()))


@register("LIST_TO_TUPLE")
def _list_to_tuple(state: BuilderState, ins: Instruction) -> None:
    """3.9+ 优化:list → tuple。简化:把 ASTList 改成 ASTTuple。"""
    tos = state.pop()
    if isinstance(tos, ASTList):
        state.push(ASTTuple(items=tos.items))
    else:
        state.push(tos)                                # 兜底
