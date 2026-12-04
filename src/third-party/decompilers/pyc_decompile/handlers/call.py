"""调用约定:CALL / KW_NAMES / PRECALL / CALL_FUNCTION_EX / CALL_KW。

3.11 调用约定彻底重构:
- 旧 (3.10-):栈是 func, arg1, ..., argN; CALL_FUNCTION N
- 新 (3.11+):栈是 NULL, func, arg1, ..., argN;PRECALL N + CALL N(3.11 单独 PRECALL,3.12+ 合并)
- 关键字参数:CALL 前一条 KW_NAMES idx 指定 keyword 名字 tuple(在 consts[idx])
- 3.13 引入 CALL_KW:把 KW_NAMES 合并进 CALL_KW 自身(取最后 1 个 arg 作 kw 名 tuple)
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTCall, ASTObject, ASTPushNull, ASTStarred
from ..bytecode_iter import Instruction
from ..loader import MalformedPycError


@register("KW_NAMES")
def _kw_names(state: BuilderState, ins: Instruction) -> None:
    """3.11/3.12 only:为下一条 CALL 设置 keyword 名字 tuple。argval 是 consts[arg]。"""
    if type(ins.argval) is not tuple or any(type(n) is not str for n in ins.argval):
        raise MalformedPycError(f"KW_NAMES at offset {ins.offset}: {ins.argval!r} is not a tuple of names")
    state.pending_kw_names = ins.argval


@register("PRECALL")
def _precall(state: BuilderState, ins: Instruction) -> None:
    """3.11 only;3.12 起被 CALL 吸收。NOP 即可。"""


@register("CALL")
def _call(state: BuilderState, ins: Instruction) -> None:
    """3.11+ CALL n_args:栈布局有两种(版本差异):
        3.11-3.13:  [..., NULL/self, callable, arg1, ..., argN]   (NULL 先 push)
        3.14+:      [..., callable, NULL/self, arg1, ..., argN]   (callable 先 push,改了)

    pop 顺序:n_args 个 args,然后剩两格中一格是 NULL/self 哨兵、一格是真 callable。
    两种顺序都判,识别 ASTPushNull 为 NULL slot,另一个为真 callable。

    KW_NAMES(之前 op)若有,把最后 len(kw_names) 个 args 作为 kwargs。
    """
    n_args = ins.arg
    args = [state.pop() for _ in range(n_args)][::-1]
    # 弹两格:其中一格是 NULL(ASTPushNull),另一格是真 callable。顺序不定。
    first = state.pop() if state.stack else None
    second = state.pop() if state.stack else None
    if isinstance(first, ASTPushNull):
        callee = second                                # 3.14+ 模式:callee 在更深处
    elif isinstance(second, ASTPushNull) or second is None:
        callee = first                                 # 3.11-3.13 模式:callee 是 first;second 是 NULL
    else:
        # 都不是 NULL:可能是方法调用(callee=method 节点, self 已在 LOAD_ATTR 时压);把 self 放回
        callee = first
        if second is not None:
            state.stack.append(second)
    # 提取 kwargs(如果之前有 KW_NAMES)
    kw_names = state.pending_kw_names
    state.pending_kw_names = None
    if kw_names:
        n_kw = len(kw_names)
        kwargs = tuple(zip(kw_names, args[-n_kw:]))
        pos_args = tuple(args[:-n_kw])
    else:
        kwargs = ()
        pos_args = tuple(args)
    state.push(ASTCall(func=callee, args=pos_args, kwargs=kwargs))


@register("CALL_KW")
def _call_kw(state: BuilderState, ins: Instruction) -> None:
    """3.13 新:把 KW_NAMES + CALL 合并。栈布局额外多 1 项:TOS 是 keyword 名字 tuple。"""
    n_args = ins.arg
    kw_names_node = state.pop()
    args = [state.pop() for _ in range(n_args)][::-1]
    callee = state.pop()
    _below = state.pop() if state.stack else None
    if not isinstance(_below, ASTPushNull) and _below is not None:
        state.stack.append(_below)
    if isinstance(kw_names_node, ASTObject) and isinstance(kw_names_node.value, tuple):
        kw_names = kw_names_node.value
        n_kw = len(kw_names)
        kwargs = tuple(zip(kw_names, args[-n_kw:]))
        pos_args = tuple(args[:-n_kw])
    else:
        kwargs = ()
        pos_args = tuple(args)
    state.push(ASTCall(func=callee, args=pos_args, kwargs=kwargs))


@register("CALL_FUNCTION")
def _call_function(state: BuilderState, ins: Instruction) -> None:
    """CALL_FUNCTION oparg 语义分两代:
      3.0-3.5:oparg = n_pos | (n_kw << 8);栈 func, pos..., (kw_name const, kw_val) × n_kw。
      3.6-3.10:oparg = 纯位置参数个数(kwargs 走 CALL_FUNCTION_KW);栈 func, arg1..argN。
    """
    if state.py_version < (3, 6):
        _call_function_pre36(state, ins, star=False, starstar=False)
        return
    n = ins.arg
    args = tuple(state.pop() for _ in range(n))[::-1]
    func = state.pop()
    state.push(ASTCall(func=func, args=args, kwargs=()))


@register("CALL_FUNCTION_VAR")
def _call_function_var(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.5 only:f(pos..., *args)。TOS 是 *args 可迭代;3.6 起并入 CALL_FUNCTION_EX。"""
    _call_function_pre36(state, ins, star=True, starstar=False)


@register("CALL_FUNCTION_VAR_KW")
def _call_function_var_kw(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.5 only:f(pos..., *args, **kwargs)。栈顶自上而下 = **kwargs, *args。"""
    _call_function_pre36(state, ins, star=True, starstar=True)


def _call_function_pre36(state: BuilderState, ins: Instruction, star: bool, starstar: bool) -> None:
    """3.0-3.5 CALL_FUNCTION 家族:oparg 低字节 = 位置参数数,高字节 = 关键字对数。
    栈(底→顶):func, pos_1..pos_n, kw_name_1, kw_val_1, ..., kw_name_m, kw_val_m, [*args], [**kwargs]。
    pop 顺序:**kwargs(若有)→ *args(若有)→ m 个 kw 对 → n 个 pos → func。
    *args / **kwargs 用 ASTStarred 承载,追加到 args 末尾(渲染 f(..., *a, **k))。"""
    oparg = ins.arg
    n_pos = oparg & 0xff
    n_kw = (oparg >> 8) & 0xff
    kwstar = state.pop() if starstar else None
    vstar = state.pop() if star else None
    kwargs = []
    for _ in range(n_kw):
        val = state.pop()
        name_node = state.pop()
        name = name_node.value if isinstance(name_node, ASTObject) else str(name_node)
        kwargs.append((name, val))
    kwargs.reverse()
    args = list(tuple(state.pop() for _ in range(n_pos))[::-1])
    func = state.pop()
    if vstar is not None:
        args.append(ASTStarred(value=vstar, double=False))
    if kwstar is not None:
        args.append(ASTStarred(value=kwstar, double=True))
    state.push(ASTCall(func=func, args=tuple(args), kwargs=tuple(kwargs)))


@register("CALL_METHOD")
def _call_method(state: BuilderState, ins: Instruction) -> None:
    """3.7-3.10 专用:LOAD_METHOD 后接 CALL_METHOD。栈布局对齐我们 LOAD_METHOD 的 push 顺序
    (push NULL 再 push attr):TOS 是 method 之上的 args,然后 method,然后 self_or_NULL。

    pop 顺序与 3.11+ CALL 同(由 LOAD_METHOD 已统一栈布局):args → callee(method) → NULL/self。
    """
    n = ins.arg
    args = tuple(state.pop() for _ in range(n))[::-1]
    callee = state.pop()
    next_below = state.pop() if state.stack else None
    if not isinstance(next_below, ASTPushNull) and next_below is not None:
        state.stack.append(next_below)
    state.push(ASTCall(func=callee, args=args, kwargs=()))


@register("CALL_FUNCTION_KW")
def _call_function_kw(state: BuilderState, ins: Instruction) -> None:
    """CALL_FUNCTION_KW 两代语义不同:
      3.0-3.5:f(pos..., **kwargs) —— TOS 是 **kwargs 映射(非名字 tuple);走 pre36 星号路径。
      3.6-3.10:TOS 是 keyword 名字 tuple,之前 n 个 args(末 m 个对应 kwargs)。
    """
    if state.py_version < (3, 6):
        _call_function_pre36(state, ins, star=False, starstar=True)
        return
    kw_names_node = state.pop()
    n = ins.arg
    args = [state.pop() for _ in range(n)][::-1]
    func = state.pop()
    if isinstance(kw_names_node, ASTObject) and isinstance(kw_names_node.value, tuple):
        kw_names = kw_names_node.value
        n_kw = len(kw_names)
        kwargs = tuple(zip(kw_names, args[-n_kw:]))
        pos_args = tuple(args[:-n_kw])
    else:
        kwargs = ()
        pos_args = tuple(args)
    state.push(ASTCall(func=func, args=pos_args, kwargs=kwargs))


@register("CALL_FUNCTION_EX")
def _call_function_ex(state: BuilderState, ins: Instruction) -> None:
    """f(*args, **kwargs)(3.6+):栈布局 [NULL,] func, args_iterable, [kwargs_mapping]。flag bit 0 = 含 kwargs。
    args_iterable / kwargs_mapping 是运行时拼好的序列/映射(可能来自 BUILD_TUPLE_UNPACK 等),
    用 ASTStarred 还原为 `*args` / `**kwargs` 追加到调用实参 —— 比丢弃成 f() 更贴近源码。"""
    kwmap = state.pop() if (ins.arg and (ins.arg & 1)) else None
    args_iter = state.pop()
    func = state.pop()
    # 弹掉 NULL 占位(3.11+ 总有)
    if state.stack and isinstance(state.stack[-1], ASTPushNull):
        state.pop()
    call_args = [ASTStarred(value=args_iter, double=False)]
    if kwmap is not None:
        call_args.append(ASTStarred(value=kwmap, double=True))
    state.push(ASTCall(func=func, args=tuple(call_args), kwargs=()))
