"""async / await / yield / with 语句相关 opcode。

多数与生成器协议相关的 opcode(GET_AITER/GET_ANEXT/GET_AWAITABLE)源码层只见
await / async for / yield 等关键字,opcode 本身视为透明 NOP 或简单包装。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import (
    ASTAwait,
    ASTBlock,
    ASTName,
    ASTYield,
    ASTYieldFrom,
    BlockType,
)
from ..bytecode_iter import Instruction, parse_exception_table

# ============= async iteration =============

@register("GET_AITER", "GET_ANEXT")
def _async_iter(state: BuilderState, ins: Instruction) -> None:
    """异步迭代器获取:运行时调 __aiter__/__anext__。源码层无关,NOP。"""


@register("GET_YIELD_FROM_ITER")
def _get_yield_from_iter(state: BuilderState, ins: Instruction) -> None:
    """`yield from x` / `await x` 的迭代器准备。NOP — 栈顶 iterable 保留,后续 SEND 触发真重建。"""


@register("END_ASYNC_FOR")
def _end_async_for(state: BuilderState, ins: Instruction) -> None:
    """async for 循环正常退出(StopAsyncIteration 抛出捕获)。NOP。"""


@register("GET_AWAITABLE")
def _get_awaitable(state: BuilderState, ins: Instruction) -> None:
    """`await x`:把 x 转 awaitable(运行时调 __await__)。源码层用 await,GET_AWAITABLE 视为
    标记 — 把栈顶包装成 ASTAwait,供下游 YIELD_FROM/SEND 协议链识别为 await 表达式。"""
    value = state.pop()
    state.push(ASTAwait(value=value))


# ============= yield / yield from =============

@register("YIELD_VALUE")
def _yield_value(state: BuilderState, ins: Instruction) -> None:
    """yield x:pop 1 push ASTYield。3.11+ 编译 `yield from` 经 SEND 协议而非 YIELD_FROM。"""
    value = state.pop()
    state.push(ASTYield(value=value))


@register("YIELD_FROM")
def _yield_from(state: BuilderState, ins: Instruction) -> None:
    """3.10- 专用:yield from gen。pop value+gen,push ASTYieldFrom。3.11+ 已删此 opcode,
    yield from 改用 SEND 循环实现。"""
    state.pop()                                # iter result(SubResult)
    iterable = state.pop()
    state.push(ASTYieldFrom(value=iterable))


# ============= with / async with =============

@register("BEFORE_WITH", "SETUP_WITH")
def _before_with(state: BuilderState, ins: Instruction) -> None:
    """with x: ... 入口。3.11+ BEFORE_WITH / 3.10 SETUP_WITH。
    - 从 exception_table 找 with body 范围 entry: BLK_WITH.end_offset = entry.target(覆盖到 source return)
    - 非嵌套时把异常 handler 段整段 skip(由后续 entry 标识)
    - push <with_var> 哨兵,紧随 STORE_FAST = `as x`,紧随 POP_TOP = 无 as
    """
    if not state.stack:
        return
    ctx_expr = state.pop()
    entries = parse_exception_table(state.code)
    body_entry = None
    handler_entry = None
    for e in entries:
        if e.start > ins.offset and body_entry is None:
            body_entry = e                                # with body 范围
            continue
        if body_entry is not None and e.start >= body_entry.target and handler_entry is None:
            handler_entry = e                             # with 异常 handler 段(POP_EXCEPT/RERAISE 围绕)
    if body_entry is None:
        state.warnings.append(f"BEFORE_WITH at {ins.offset}: no exception_table entry")
        state.push(ctx_expr)
        return
    blk = ASTBlock(blktype=BlockType.WITH, iterable=ctx_expr, end_offset=body_entry.target)
    state.blocks.append(blk)
    # 只在非嵌套(最外 with)时整段 skip 异常 handler — 嵌套 with 不 skip,内层 with 自身处理
    # 异常 handler 段 = [body_entry.target, handler_entry.end) — 不存在 handler_entry 时无 skip
    nested = any(b.blktype == BlockType.WITH for b in state.blocks[:-1])
    if not nested and handler_entry is not None and state.skip_until < handler_entry.end:
        state.skip_until = handler_entry.end
    state.push(ASTName(name="<with_var>", kind="with_var"))


@register("BEFORE_ASYNC_WITH")
def _before_async_with(state: BuilderState, ins: Instruction) -> None:
    """async with x:。push __aenter__ 返值的 awaitable。简化 NOP + warning。"""
    state.warnings.append(f"BEFORE_ASYNC_WITH at {ins.offset}: async-with reconstruction todo")


@register("WITH_EXCEPT_START")
def _with_except_start(state: BuilderState, ins: Instruction) -> None:
    """with 块中遇异常时调 __exit__。NOP。"""


@register("CLEANUP_WITH", "POP_BLOCK", "JUMP_NO_INTERRUPT", "SETUP_FINALLY", "SETUP_CLEANUP")
def _cleanup(state: BuilderState, ins: Instruction) -> None:
    """块清理类:运行时管理 with/try 块栈,源码无对应,NOP。"""
