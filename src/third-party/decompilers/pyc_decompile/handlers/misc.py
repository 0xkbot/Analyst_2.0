"""杂项 opcode:TO_BOOL / CALL_INTRINSIC_* / SEND / END_SEND / CLEANUP_THROW / EXIT_INIT_CHECK 等。
多数是"语义透明"(bool 转换 / generator 协议 / init 检查)在源码无显式形态,做 NOP。"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import (
    ASTAwait,
    ASTBlock,
    ASTCall,
    ASTCompare,
    ASTName,
    ASTObject,
    ASTYieldFrom,
    BlockType,
    CompareOp,
)
from ..bytecode_iter import Instruction


@register("TO_BOOL", "TO_BOOL_BOOL", "TO_BOOL_INT", "TO_BOOL_LIST", "TO_BOOL_NONE",
            "TO_BOOL_STR", "TO_BOOL_ALWAYS_TRUE")
def _to_bool(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 引入,栈顶值 → bool(x)。

    `if x` / `while x` / `not x` 等上下文里 bool 是隐式的,源码不写 bool() → NOP,TOS 保持原值。
    特化变体(_BOOL/_INT/_LIST/...)行为等价。
    """


@register("CALL_INTRINSIC_1")
def _call_intrinsic_1(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 1-arg 内建函数。operand 决定哪个内建(见 cpython Include/internal/pycore_intrinsics.h):
        0 INTRINSIC_1_INVALID
        1 INTRINSIC_PRINT
        2 INTRINSIC_IMPORT_STAR
        3 INTRINSIC_STOPITERATION_ERROR
        4 INTRINSIC_ASYNC_GEN_WRAP
        5 INTRINSIC_UNARY_POSITIVE
        6 INTRINSIC_LIST_TO_TUPLE
        7 INTRINSIC_TYPEVAR
        8 INTRINSIC_PARAMSPEC
        9 INTRINSIC_TYPEVARTUPLE
        10 INTRINSIC_SUBSCRIPT_GENERIC
        11 INTRINSIC_TYPEALIAS
    多数情况下源码层不可见(如 IMPORT_STAR 的 wrap,运行时细节)。简化:pop 1, push 同值(NOP)
    + warning 标注哪个 intrinsic。
    """
    intrinsic_id = ins.arg
    name = f"INTRINSIC_1_{intrinsic_id}"
    if intrinsic_id == 2:                              # IMPORT_STAR
        # 已被 imports.py 的 IMPORT_STAR handler 处理(若到此说明字节码路径不同)
        state.pop()
        return
    if intrinsic_id in (7, 8, 9, 10, 11):              # TYPEVAR / TYPEALIAS 等 PEP 695 类型参数
        arg = state.pop()
        state.push(ASTCall(func=ASTName(name=str(name).replace("INTRINSIC_", "").lower(), kind="intrinsic"),
                            args=(arg,), kwargs=()))
        return
    # 其余:NOP(不弹也不推,可能造成栈失衡 — 加 warning)
    state.warnings.append(f"CALL_INTRINSIC_1 at {ins.offset} operand={intrinsic_id} ({name}): treated as NOP")


@register("CALL_INTRINSIC_2")
def _call_intrinsic_2(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 2-arg 内建:
        1 INTRINSIC_PREP_RERAISE_STAR
        2 INTRINSIC_TYPEVAR_WITH_BOUND
        3 INTRINSIC_TYPEVAR_WITH_CONSTRAINTS
        4 INTRINSIC_SET_FUNCTION_TYPE_PARAMS
        5 INTRINSIC_SET_TYPEPARAM_DEFAULT
    """
    intrinsic_id = ins.arg
    name = f"INTRINSIC_2_{intrinsic_id}"
    arg2 = state.pop()
    arg1 = state.pop()
    state.push(ASTCall(func=ASTName(name=str(name).replace("INTRINSIC_", "").lower(), kind="intrinsic"),
                        args=(arg1, arg2), kwargs=()))


@register("SEND", "SEND_GEN")
def _send(state: BuilderState, ins: Instruction) -> None:
    """generator/coroutine .send() 协议。3.11+ `yield from x` 编为:
        ...x...                      # iterable 在 TOS
        GET_YIELD_FROM_ITER
        LOAD_CONST None              # 第一次 send 的 value
        SEND target=end              # 关键: target 指向骨架结束
        YIELD_VALUE
        RESUME
        JUMP_BACKWARD_NO_INTERRUPT to SEND
      end:
        POP_TOP                      # 弹最终的 None
    SEND 时栈顶=None, 次顶=iter(/awaitable) → emit ASTYieldFrom 到 body,
    set skip_until = SEND.argval(end offset) 跳过骨架。
    """
    if len(state.stack) >= 2:
        top = state.stack[-1]
        sub = state.stack[-2]
        if isinstance(top, ASTObject) and top.value is None:
            state.pop()                                    # None
            iterable = state.pop()
            # await x 编译路径会先 GET_AWAITABLE 包 ASTAwait, 此时 iterable 是 ASTAwait
            if isinstance(iterable, ASTAwait):
                node = iterable                            # 已经是 await,直接用
            else:
                node = ASTYieldFrom(value=iterable)
            state.push(node)                               # 暂留在栈,RESUME 后 POP_TOP 触发 emit
            state.skip_until = int(ins.argval)
            return


@register("END_SEND")
def _end_send(state: BuilderState, ins: Instruction) -> None:
    """3.12+:配合 SEND 的清理。NOP。"""


@register("CLEANUP_THROW")
def _cleanup_throw(state: BuilderState, ins: Instruction) -> None:
    """3.13+ generator .throw() 清理路径。NOP。"""


@register("EXIT_INIT_CHECK")
def _exit_init_check(state: BuilderState, ins: Instruction) -> None:
    """3.13+ __init__ 必须返回 None 的运行时检查。源码层不显式,NOP。"""


@register("INTERPRETER_EXIT")
def _interpreter_exit(state: BuilderState, ins: Instruction) -> None:
    """3.13+ 顶层退出(replace SYS_EXIT)。源码无对应,NOP。"""


@register("GEN_START")
def _gen_start(state: BuilderState, ins: Instruction) -> None:
    """3.10 only:generator 入口标记。NOP(3.11+ 改 RESUME)。"""


@register("POP_JUMP_FORWARD_IF_NONE", "POP_JUMP_BACKWARD_IF_NONE")
def _pop_jump_if_none_v(state: BuilderState, ins: Instruction) -> None:
    """3.11 variant:与 POP_JUMP_IF_NONE 同语义,只是 forward/backward 区分。"""
    cond = state.pop()
    test = ASTCompare(left=cond, right=ASTObject(value=None), op=CompareOp.IS_NOT)
    blk = ASTBlock(blktype=BlockType.IF, condition=test, end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("POP_JUMP_FORWARD_IF_NOT_NONE", "POP_JUMP_BACKWARD_IF_NOT_NONE")
def _pop_jump_if_not_none_v(state: BuilderState, ins: Instruction) -> None:
    cond = state.pop()
    test = ASTCompare(left=cond, right=ASTObject(value=None), op=CompareOp.IS)
    blk = ASTBlock(blktype=BlockType.IF, condition=test, end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("CHECK_EG_MATCH", "CHECK_EXC_MATCH")
def _check_exc_match(state: BuilderState, ins: Instruction) -> None:
    """except 语法中匹配异常。栈顶 exc class,栈次顶 current exc;push True/False。
    在 except handler 区把 ExcType 暂存到 state.pending_exc_type,待 POP_JUMP_IF_FALSE 开 BLK_EXCEPT。"""
    if state.in_except_handler and state.stack:
        state.pending_exc_type = state.pop()
        state.push(ASTObject(value=True))                  # 占位 bool,POP_JUMP_IF_FALSE 弹掉


@register("RERAISE")
def _reraise(state: BuilderState, ins: Instruction) -> None:
    """3.11+ RERAISE arg=0: except 不匹配的重抛兜底(常在 RERAISE 之前是当前 except clause 结束)。
    在 except handler 内,关 BLK_EXCEPT 并清状态;其他场景 NOP(generator throw / cleanup tail dead code)。"""
    if state.in_except_handler and state.curblock.blktype == BlockType.EXCEPT:
        state.blocks.pop()
        state.pending_exc_type = None
        state.in_except_handler = False


@register("PUSH_EXC_INFO")
def _push_exc_info(state: BuilderState, ins: Instruction) -> None:
    """3.11+ 异常块入口标记。NOP — except handler 已在主循环 _enter_try_blocks 中标记。"""


@register("POP_EXCEPT")
def _pop_except(state: BuilderState, ins: Instruction) -> None:
    """3.11+ 异常块退出。运行时管理,源码层无对应。NOP。"""


@register("LOAD_ASSERTION_ERROR")
def _load_assertion_error(state: BuilderState, ins: Instruction) -> None:
    """assert 语句的隐式 AssertionError 类。push 这个名字。"""
    state.push(ASTName(name="AssertionError", kind="builtin"))


@register("RETURN_GENERATOR")
def _return_generator(state: BuilderState, ins: Instruction) -> None:
    """3.11+ generator function 入口,创建 generator object。NOP(源码层 def 函数体自然含 yield)。"""
