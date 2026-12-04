"""函数 / 类定义:MAKE_FUNCTION / SET_FUNCTION_ATTRIBUTE / COPY_FREE_VARS。

3.11/3.12:MAKE_FUNCTION 的 operand 是 bit-flag 集合(0x1=defaults, 0x2=kwdefaults, 0x4=annotations, 0x8=closure),
按位 pop 相应栈元素 → 构造一个"待装配的函数"(用 ASTFunction 表示),栈顶 code 也 pop。

3.13:MAKE_FUNCTION 只 push 函数对象(无 flag);属性 (defaults/closure/...) 由后续若干
SET_FUNCTION_ATTRIBUTE_A 指令逐个设置(operand 同上 bit 含义)。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTFunction, ASTName, ASTObject, ASTStore, ASTTuple
from ..bytecode_iter import Instruction
from ..loader import PycCode


def _peel_function(state: BuilderState, ins: Instruction, flag: int):
    """按 MAKE_FUNCTION/SET_FUNCTION_ATTRIBUTE 的 bit-flag 从栈弹出 closure/annotations/kwdefaults/defaults。
    返回 (defaults, kw_defaults, annotations, closure) tuple,缺失为 None/空元组。"""
    closure = annotations = kw_defaults = defaults = None
    if flag & 0x8:                                     # closure(cell-vars tuple)
        closure = state.pop()
    if flag & 0x4:                                     # annotations(dict 或 alternating tuple)
        annotations = state.pop()
    if flag & 0x2:                                     # kw-only defaults dict
        kw_defaults = state.pop()
    if flag & 0x1:                                     # positional defaults tuple
        defaults = state.pop()
    return defaults, kw_defaults, annotations, closure


@register("MAKE_CLOSURE")
def _make_closure(state: BuilderState, ins: Instruction) -> None:
    """3.0-3.5 only:与 MAKE_FUNCTION 同,但栈上 code 之下多一个 closure(cell tuple)。
    3.6 起 MAKE_CLOSURE 并入 MAKE_FUNCTION(flag 0x8)。"""
    _make_function_pre36(state, ins, is_closure=True)


def _make_function_pre36(state: BuilderState, ins: Instruction, is_closure: bool) -> None:
    """pre-wordcode(3.0-3.5)MAKE_FUNCTION / MAKE_CLOSURE。

    oparg 是**计数**(非 3.6+ 的 bit-flag):
      posdefaults    = oparg & 0xff
      kwdefaults     = (oparg >> 8) & 0xff       (栈上 name/value 成对,占 2×个槽)
      num_annotations= (oparg >> 16) & 0x7fff    (names tuple + 值,合计占 num_annotations 个槽)
    栈(底→顶)= [posdefaults...][kw pairs...][annotation slots...][closure?][code][qualname(3.3+)]
    pop 顺序:qualname(3.3+) → code → closure(MAKE_CLOSURE) → annotations → kwdefaults → posdefaults。
    注:annotation 槽位精确布局在旧版少见样本上少用,按 num_annotations 总槽数弹出以保栈平衡(best-effort)。
    """
    oparg = ins.arg
    py_ver = state.py_version
    if py_ver >= (3, 3):
        state.pop()                                    # qualname(3.3 起 MAKE_FUNCTION 才压)
    code_obj = state.pop()
    if is_closure and state.stack:
        state.pop()                                    # closure(cell tuple)
    num_annotations = (oparg >> 16) & 0x7fff
    for _ in range(num_annotations):
        if state.stack:
            state.pop()
    kwdefaults = (oparg >> 8) & 0xff
    for _ in range(2 * kwdefaults):
        if state.stack:
            state.pop()
    posdefaults = oparg & 0xff
    defaults = tuple(state.pop() for _ in range(posdefaults))[::-1]
    _push_function_node(state, ins, code_obj, defaults)


def _push_function_node(state: BuilderState, ins: Instruction, code_obj, defaults: tuple) -> None:
    """由已弹出的 code 对象 + defaults 构造 ASTFunction 压栈(MAKE_FUNCTION 各版本共用尾段)。"""
    code = code_obj.value if isinstance(code_obj, ASTObject) else None
    if not isinstance(code, PycCode):
        state.warnings.append(f"MAKE_FUNCTION at {ins.offset}: code obj not PycCode")
        state.push(ASTName(name="<unknown_function>", kind="builtin"))
        return
    args = code.var_names[:code.arg_count + code.posonly_arg_count]
    kwonly = code.var_names[code.arg_count + code.posonly_arg_count:
                              code.arg_count + code.posonly_arg_count + code.kwonly_arg_count]
    state.push(ASTFunction(
        name=code.name,
        args=tuple(args),
        kwonly=tuple(kwonly),
        defaults=tuple(defaults),
        body=None,
        is_async=bool(code.flags & (0x80 | 0x200)),         # CO_COROUTINE | CO_ASYNC_GENERATOR
        docstring=code.consts[0] if code.consts and isinstance(code.consts[0], str) else None,
    ))


@register("MAKE_FUNCTION")
def _make_function(state: BuilderState, ins: Instruction) -> None:
    """MAKE_FUNCTION 栈布局(实测对照 CPython ceval.c):

    3.0-3.5:  operand 是计数(posdefaults | kwdefaults<<8 | num_annotations<<16);见 _make_function_pre36
    3.10:  栈底→栈顶 = [defaults?][kw_defaults?][annotations?][closure?][code][qualname]
           pop 顺序:qualname → code → closure → annotations → kw_defaults → defaults
    3.11/3.12:同 3.10 但去掉 qualname(已并入 code.qualname);
                  栈布局 = [defaults?][kw_defaults?][annotations?][closure?][code]
                  pop 顺序:code → closure → annotations → kw_defaults → defaults
    3.13+:  operand=0(无 flag);只 pop code;属性由后续 SET_FUNCTION_ATTRIBUTE 绑定;
                  栈布局 = [code]
    """
    py_ver = state.py_version
    if py_ver < (3, 6):
        _make_function_pre36(state, ins, is_closure=False)
        return
    flag = ins.arg
    # 第一阶段:先 pop qualname(仅 3.10)/code,顺序对齐 CPython
    if py_ver < (3, 11):
        state.pop()                                    # qualname:已在 code.qualname,丢
    code_obj = state.pop()                             # TOS code
    # 第二阶段:按 flag 从 TOS 依次 pop closure / annotations / kw_defaults / defaults
    defaults, kw_defaults, annotations, closure = _peel_function(state, ins, flag)
    default_items = defaults.items if isinstance(defaults, ASTTuple) else ()
    _push_function_node(state, ins, code_obj, tuple(default_items))


@register("SET_FUNCTION_ATTRIBUTE")
def _set_function_attribute(state: BuilderState, ins: Instruction) -> None:
    """3.13+:operand=bit flag(0x1=defaults / 0x2=kw_defaults / 0x4=annotations / 0x8=closure)。

    CPython 栈布局(ceval.c):TOS 是 function,below 是 attribute。
    执行:pop attribute,绑到 function,**function 保留在栈顶**(供链式 SET_FUNCTION_ATTRIBUTE)。

    简化:pop attribute,function 保留;属性内容(defaults 等)暂不绑回 ASTFunction
    (printer 端未实现);function 必须留在栈顶,否则后续 STORE 会把属性值当成函数。
    """
    function = state.pop()
    _attr = state.pop()                                # attribute(defaults/closure/...),暂不绑
    state.push(function)                               # function 保留 TOS 供后续 STORE
    state.warnings.append(f"SET_FUNCTION_ATTRIBUTE at {ins.offset} (operand={ins.arg}): attr binding todo")


@register("COPY_FREE_VARS")
def _copy_free_vars(state: BuilderState, ins: Instruction) -> None:
    """闭包初始化:把 freevars 从 outer code 复制到 inner。运行时操作,反编译 NOP。"""


@register("LOAD_DEREF", "LOAD_CLASSDEREF")
def _load_deref(state: BuilderState, ins: Instruction) -> None:
    """LOAD_DEREF:闭包变量。"""
    state.push(ASTName(name=str(ins.argval), kind="deref"))


@register("STORE_DEREF")
def _store_deref(state: BuilderState, ins: Instruction) -> None:
    value = state.pop()
    state.emit(ASTStore(dest=ASTName(name=str(ins.argval), kind="deref"), value=value))


@register("LOAD_CLOSURE")
def _load_closure(state: BuilderState, ins: Instruction) -> None:
    """closure cell:push 变量名(为构造闭包 tuple 用)。"""
    state.push(ASTName(name=str(ins.argval), kind="cell"))


@register("MAKE_CELL")
def _make_cell(state: BuilderState, ins: Instruction) -> None:
    """3.11+ 初始化闭包 cell。运行时操作,NOP。"""
