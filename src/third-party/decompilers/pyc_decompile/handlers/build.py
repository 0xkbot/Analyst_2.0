"""字面量构造:BUILD_TUPLE/LIST/SET/MAP/STRING + 扩展操作。"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import (
    ASTJoinedStr,
    ASTList,
    ASTMap,
    ASTName,
    ASTObject,
    ASTSet,
    ASTSlice,
    ASTSubscript,
    ASTTuple,
)
from ..bytecode_iter import Instruction


@register("BUILD_TUPLE")
def _build_tuple(state: BuilderState, ins: Instruction) -> None:
    n = ins.arg
    items = tuple(state.pop() for _ in range(n))[::-1]
    state.push(ASTTuple(items=items))


@register("BUILD_LIST")
def _build_list(state: BuilderState, ins: Instruction) -> None:
    n = ins.arg
    items = tuple(state.pop() for _ in range(n))[::-1]
    state.push(ASTList(items=items))


@register("BUILD_SET")
def _build_set(state: BuilderState, ins: Instruction) -> None:
    n = ins.arg
    items = tuple(state.pop() for _ in range(n))[::-1]
    state.push(ASTSet(items=items))


@register("BUILD_MAP")
def _build_map(state: BuilderState, ins: Instruction) -> None:
    """BUILD_MAP 两代语义:
      3.0-3.4:oparg 仅是尺寸预估,push **空** dict,随后 STORE_MAP 逐项填(见 legacy._store_map)。
      3.5+:  栈布局 k1, v1, ..., kn, vn,一次消费 2×n 个槽构造 dict。
    """
    if state.py_version < (3, 5):
        state.push(ASTMap(items=()))                   # STORE_MAP 会往里填(best-effort,见 legacy.py)
        return
    n = ins.arg
    pairs = []
    for _ in range(n):
        v = state.pop()
        k = state.pop()
        pairs.append((k, v))
    state.push(ASTMap(items=tuple(reversed(pairs))))


@register("BUILD_CONST_KEY_MAP")
def _build_const_key_map(state: BuilderState, ins: Instruction) -> None:
    """所有 key 都是常量时优化:keys 在 TOS(作为 tuple ASTObject),之前 n 个是 values。
    3.6+ 引入。"""
    keys_node = state.pop()
    n = ins.arg
    values = tuple(state.pop() for _ in range(n))[::-1]
    if isinstance(keys_node, ASTObject) and isinstance(keys_node.value, tuple):
        keys = tuple(ASTObject(value=k) for k in keys_node.value)
        pairs = tuple(zip(keys, values))
        state.push(ASTMap(items=pairs))
    else:
        # 退化:keys 是动态计算的,放弃 ASTMap 结构,标 warning
        state.warnings.append(f"BUILD_CONST_KEY_MAP at {ins.offset}: keys not constant tuple")
        state.push(ASTMap(items=()))


@register("BUILD_STRING")
def _build_string(state: BuilderState, ins: Instruction) -> None:
    """f-string 拼接:n 个组件(ASTObject(str) 或 ASTFormattedValue)合成 ASTJoinedStr。"""
    n = ins.arg
    parts = tuple(state.pop() for _ in range(n))[::-1]
    state.push(ASTJoinedStr(parts=parts))


@register("BUILD_SLICE")
def _build_slice(state: BuilderState, ins: Instruction) -> None:
    """slice(a, b) / slice(a, b, c):operand 2 → 二元 slice,3 → 含 step。"""
    if ins.arg == 3:
        step = state.pop()
        stop = state.pop()
        start = state.pop()
        state.push(ASTSlice(start=start, stop=stop, step=step))
    else:
        stop = state.pop()
        start = state.pop()
        state.push(ASTSlice(start=start, stop=stop, step=None))


# ---- in-place 累积(用于推导式/字面量 spread) ----

@register("LIST_EXTEND")
def _list_extend(state: BuilderState, ins: Instruction) -> None:
    """list 累积:TOS 是 iterable,TOS-1 是 list,扩展之。3.9+ 编译器把字面量 list 优化成
    `BUILD_LIST 0 + LOAD_CONST tuple + LIST_EXTEND`,这里要把 ASTObject(value=tuple) 还原。"""
    iterable = state.pop()
    base = state.peek(0)
    if not isinstance(base, ASTList):
        return
    if isinstance(iterable, (ASTTuple, ASTList)):
        state.stack[-1] = ASTList(items=base.items + iterable.items)
    elif isinstance(iterable, ASTObject) and isinstance(iterable.value, (tuple, list)):
        new_items = tuple(ASTObject(value=v) for v in iterable.value)
        state.stack[-1] = ASTList(items=base.items + new_items)
    else:
        state.warnings.append(f"LIST_EXTEND at {ins.offset}: cannot extend with {type(iterable).__name__}")


@register("LIST_APPEND")
def _list_append(state: BuilderState, ins: Instruction) -> None:
    """推导式:把 TOS append 到栈中 operand 深处的 list。简化:不重建 list comp,仅作 warning。"""
    state.warnings.append(f"LIST_APPEND at {ins.offset}: list comprehension todo")
    state.pop()                            # 丢掉要 append 的值,避免栈失衡


@register("SET_ADD")
def _set_add(state: BuilderState, ins: Instruction) -> None:
    state.warnings.append(f"SET_ADD at {ins.offset}: set comprehension todo")
    state.pop()


@register("MAP_ADD")
def _map_add(state: BuilderState, ins: Instruction) -> None:
    state.warnings.append(f"MAP_ADD at {ins.offset}: dict comprehension todo")
    state.pop(); state.pop()


@register("SET_UPDATE")
def _set_update(state: BuilderState, ins: Instruction) -> None:
    """3.9+ set 字面量优化:`BUILD_SET 0 + LOAD_CONST frozenset(...) + SET_UPDATE`。"""
    iterable = state.pop()
    base = state.peek(0)
    if not isinstance(base, ASTSet):
        return
    if isinstance(iterable, ASTObject) and isinstance(iterable.value, (frozenset, set, tuple, list)):
        new_items = tuple(ASTObject(value=v) for v in iterable.value)
        state.stack[-1] = ASTSet(items=base.items + new_items)
    elif isinstance(iterable, (ASTTuple, ASTList, ASTSet)):
        state.stack[-1] = ASTSet(items=base.items + iterable.items)


@register("DICT_UPDATE", "DICT_MERGE")
def _dict_update(state: BuilderState, ins: Instruction) -> None:
    """3.9+ dict 字面量 spread + **kwargs:简化 pop,不重建(todo)。"""
    state.pop()


# ---- 解包 ----

@register("UNPACK_SEQUENCE")
def _unpack_sequence(state: BuilderState, ins: Instruction) -> None:
    """`a, b, c = it`:operand=3 → 把 TOS(iterable)拆成 3 个,反向 push。

    若 TOS 是 for_var 哨兵(for 循环解包: `for k, v in d.items():`):
        pop 哨兵, push N 个 unpack_for_var 哨兵; 后续 N 个 STORE 把名字累积成 ASTTuple 设给 BLK_FOR.target
    否则: 普通解包赋值(`a, b = it`), pop iterable, push N 个 ASTSubscript(iterable, i)。
    """
    n = ins.arg
    if state.stack and isinstance(state.stack[-1], ASTName) and state.stack[-1].kind == "for_var":
        state.pop()
        for i in range(n):
            state.push(ASTName(name=f"<unpack_for_var_{i}>", kind="unpack_for_var"))
        return
    iterable = state.pop()
    for i in reversed(range(n)):
        state.push(ASTSubscript(obj=iterable, key=ASTObject(value=i)))
