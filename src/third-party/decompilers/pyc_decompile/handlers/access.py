"""属性 / 方法访问:LOAD_ATTR / LOAD_METHOD / STORE_ATTR / DELETE_ATTR。"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTAttribute, ASTDelete, ASTName, ASTPushNull, ASTStore, BlockType
from ..bytecode_iter import Instruction


@register("LOAD_ATTR")
def _load_attr(state: BuilderState, ins: Instruction) -> None:
    """obj.attr:pop obj, push obj.attr。

    3.12+ operand bit 0 表示"伴随 PUSH_NULL"(替代 3.11 的 LOAD_METHOD),为后续 CALL 准备。
    检测方式:argrepr 含 'NULL + attr' → 先 push NULL 再 push attr,栈布局对齐。
    """
    obj = state.pop()
    name = str(ins.argval)
    attr = ASTAttribute(obj=obj, attr=name)
    if "NULL + " in ins.argrepr or " + NULL" in ins.argrepr:
        # 3.12+ 隐式 PUSH_NULL:对应栈布局 NULL/method (CALL 时合并)
        state.push(ASTPushNull())
        state.push(attr)
    else:
        state.push(attr)


@register("LOAD_METHOD")
def _load_method(state: BuilderState, ins: Instruction) -> None:
    """3.7-3.11 专用:LOAD_METHOD 等价 LOAD_ATTR + NULL 隐式 push。3.12 已被 LOAD_ATTR(bit0=1) 取代。"""
    obj = state.pop()
    method = ASTAttribute(obj=obj, attr=str(ins.argval))
    state.push(ASTPushNull())
    state.push(method)


@register("STORE_ATTR")
def _store_attr(state: BuilderState, ins: Instruction) -> None:
    """obj.attr = value:栈布局 value/obj。"""
    obj = state.pop()
    value = state.pop()
    state.emit(ASTStore(dest=ASTAttribute(obj=obj, attr=str(ins.argval)), value=value))


@register("DELETE_ATTR")
def _delete_attr(state: BuilderState, ins: Instruction) -> None:
    obj = state.pop()
    state.emit(ASTDelete(target=ASTAttribute(obj=obj, attr=str(ins.argval))))


@register("DELETE_FAST")
def _delete_fast(state: BuilderState, ins: Instruction) -> None:
    """except clause 末尾 `del e` 是 CPython 自动 cleanup, NOP。"""
    if any(b.blktype == BlockType.EXCEPT and b.target is not None
            and b.target.name == str(ins.argval) for b in state.blocks):
        return
    state.emit(ASTDelete(target=ASTName(name=str(ins.argval), kind="fast")))


@register("DELETE_NAME")
def _delete_name(state: BuilderState, ins: Instruction) -> None:
    state.emit(ASTDelete(target=ASTName(name=str(ins.argval), kind="name")))


@register("DELETE_GLOBAL")
def _delete_global(state: BuilderState, ins: Instruction) -> None:
    state.emit(ASTDelete(target=ASTName(name=str(ins.argval), kind="global")))


@register("LOAD_BUILD_CLASS")
def _load_build_class(state: BuilderState, ins: Instruction) -> None:
    """class 定义的隐式 callable:`LOAD_BUILD_CLASS + LOAD_CONST <code> + ... + CALL` 等价 type(name, bases, ns)。
    用特殊 ASTName('__build_class__') 占位,call.py 检测它来还原 class。"""
    state.push(ASTName(name="__build_class__", kind="builtin"))


@register("LOAD_LOCALS")
def _load_locals(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 类定义中加载 locals dict;反编译为隐式不可见,push 占位避免栈错位。"""
    state.push(ASTName(name="<locals>", kind="builtin"))
