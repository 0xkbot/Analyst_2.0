"""AST 重建主循环 + opcode 派发。

栈机器(模拟 CPython 求值栈) + 块栈(嵌套控制流) + handler dict[opname → fn]。
最小核心 opcode 在本文件,其余按主题拆 handlers/*.py(@register 装饰器装载)。
"""

from collections.abc import Callable
from dataclasses import dataclass, field

from .ast_nodes import (
    ASTBlock,
    ASTBoolOp,
    ASTCall,
    ASTName,
    ASTNode,
    ASTObject,
    ASTPushNull,
    ASTReturn,
    ASTStore,
    ASTTuple,
    BlockType,
)
from .bytecode_iter import Instruction, iter_instructions, parse_exception_table
from .loader import MalformedPycError, PycCode, PycModule

# 栈空时 pop 的占位:整段反编译不崩,标 warning 让用户知道局部信息丢失
_STACK_UNDERFLOW = ASTName(name="<?>", kind="underflow")


@dataclass
class TryEntry:
    """exception_table 顶层 entry 反映的 try-except 边界。
    start = try body 起点 offset(== exc handler 入口 offset, 即 entry.target)。
    end = try body 结束 offset(同 target — BLK_TRY 覆盖到 RETURN/JUMP 等终结指令前)。
    target = except handler 入口 offset。
    """
    start: int
    end: int
    target: int
    try_opened: bool = False
    except_opened: bool = False

# ============= handler 注册表 =============

HandlerFn = Callable[["BuilderState", Instruction], None]
_HANDLERS: dict[str, HandlerFn] = {}


def register(*opnames: str) -> Callable[[HandlerFn], HandlerFn]:
    """装饰器:把一个 handler 函数注册到若干 opname。同一 fn 可挂多个 opname(同语义不同名)。"""
    def deco(fn: HandlerFn) -> HandlerFn:
        for name in opnames:
            _HANDLERS[name] = fn
        return fn
    return deco


# ============= Builder 状态 =============

@dataclass
class BuilderState:
    """跨指令携带的状态。每个 PycCode 一份(嵌套子 code 时递归 build 各自独立)。"""
    code: PycCode
    py_version: tuple[int, int]
    stack: list[ASTNode] = field(default_factory=list)        # 求值栈
    blocks: list[ASTBlock] = field(default_factory=list)       # 块栈
    pos: int = 0                                                # 当前指令 offset
    warnings: list[str] = field(default_factory=list)
    # 短路求值挂起列表:(op, left_node, target_offset)。主循环到 target_offset 时合成 ASTBoolOp。
    pending_shortcircuits: list[tuple[str, ASTNode, int]] = field(default_factory=list)
    skip_until: int = 0                                  # yield_from / with-cleanup 骨架指令跳过到此 offset
    copy_shortcircuit_armed: bool = False                # COPY 1 之后即将 POP_JUMP_IF_FALSE → 短路 and
    skip_next_pop_top: bool = False                      # 短路模式下 POP_TOP 是骨架,不动栈
    # try/except 重建 — exception_table 主导
    try_entries: list["TryEntry"] = field(default_factory=list)
    in_except_handler: bool = False                       # 已进入 except handler 段,且当前 except clause 已开 BLK_EXCEPT
    pending_exc_type: ASTNode | None = None               # CHECK_EXC_MATCH 用,LOAD_GLOBAL ExcType 暂存
    last_try_block: ASTBlock | None = None                # 最近一个已关的 BLK_TRY,供 except 挂 alternates
    except_just_opened: bool = False                      # POP_JUMP_IF_FALSE 刚开 BLK_EXCEPT,下一条 STORE_FAST = `as e`
    skip_n_insts: int = 0                                  # 按指令数跳过(SWAP 2 启动覆盖 cleanup LOAD/CALL)
    pending_kw_names: tuple | None = None                  # KW_NAMES 设给紧跟 CALL 的 keyword 名字 tuple

    @property
    def curblock(self) -> ASTBlock:
        return self.blocks[-1]

    # ---- 栈操作快捷 ----
    def push(self, node: ASTNode) -> None:
        self.stack.append(node)

    def pop(self) -> ASTNode:
        if not self.stack:
            self.warnings.append(f"safe pop from empty stack at offset {self.pos}")
            return _STACK_UNDERFLOW
        return self.stack.pop()

    def peek(self, n: int = 0) -> ASTNode:
        """偷看栈顶(n=0)或更深(n=1 是次顶)。"""
        if n >= len(self.stack):
            raise MalformedPycError(f"stack underflow at offset {self.pos}: peek depth {n}, have {len(self.stack)}")
        return self.stack[-1 - n]

    # ---- 块操作快捷 ----
    def emit(self, stmt: ASTNode) -> None:
        """把一条语句追加到当前块的 body。"""
        self.curblock.body.append(stmt)


# ============= Builder 主体 =============

class ASTBuilder:
    """对一个 PycCode 跑栈机器 → 返回 BLK_MAIN(含 body)。"""

    def __init__(self, code: PycCode, py_version: tuple[int, int]):
        self.code = code
        self.state = BuilderState(code=code, py_version=py_version)

    def build(self) -> ASTBlock:
        main = ASTBlock(blktype=BlockType.MAIN)
        self.state.blocks.append(main)
        # depth=0 entries 是顶层 try-except;depth>0 是 except clause 内部异常路径(略过)
        all_excs = parse_exception_table(self.code)
        # BLK_TRY end = except handler 入口(target),覆盖到 RETURN/JUMP 等终结指令
        self.state.try_entries = [
            TryEntry(start=e.start, end=e.target, target=e.target)
            for e in all_excs if e.depth == 0
        ]
        for ins in iter_instructions(self.code, self.state.py_version):
            self.state.pos = ins.offset
            # 主循环顺序约束(不可换序):
            #   ① skip_until(offset 段跳过) + skip_n_insts(指令数跳过)
            #   ② try/except 块边界开关
            #   ③ 短路合成(到 target 时合 ASTBoolOp)
            #   ④ 块结束检测(end_offset 关块)
            #   ⑤ handler 派发
            if self.state.skip_until and ins.offset < self.state.skip_until:
                continue
            if self.state.skip_n_insts > 0:
                self.state.skip_n_insts -= 1
                continue
            self._enter_try_blocks(ins.offset)
            self._collapse_shortcircuits()
            self._close_finished_blocks()
            handler = _HANDLERS.get(ins.opname)
            if handler is None:
                # 未识别 opcode 不让整段反编译挂掉:记 warning 后跳过(栈可能不平衡,后续代码会有偏差)
                self.state.warnings.append(f"Unrecognized opcode at offset {ins.offset}: {ins.opname}")
                continue
            handler(self.state, ins)
        # 主循环结束:flush 剩余 shortcircuit + 关闭所有未关闭的块
        self.state.pos = 1 << 30
        self._collapse_shortcircuits()
        while len(self.state.blocks) > 1:
            self._pop_block()
        # 主循环结束:栈应空(完美反编译),非空说明有 unconsumed 表达式(常见于 unhandled jump)
        if self.state.stack:
            self.state.warnings.append(
                f"Build finished with {len(self.state.stack)} items left on stack — incomplete decompilation")
        return main


    def _enter_try_blocks(self, pos: int) -> None:
        """按 exception_table 顶层 entries 在 try_start 推 BLK_TRY、try_end 关 BLK_TRY 后进入 except 区。
        多 except clause 由 except handlers 内的 CHECK_EXC_MATCH 链增量开 BLK_EXCEPT。"""
        s = self.state
        for e in s.try_entries:
            if e.start == pos and not e.try_opened:
                blk = ASTBlock(blktype=BlockType.TRY, end_offset=e.end)
                s.blocks.append(blk)
                s.last_try_block = blk                     # 供 except 挂 alternates 用
                e.try_opened = True
            if e.target == pos and not e.except_opened:
                s.in_except_handler = True
                e.except_opened = True

    def _collapse_shortcircuits(self) -> None:
        """到达 target_offset 时把 (op, left) + 栈顶 right 合成 ASTBoolOp,推回栈顶。
        嵌套短路: a and b and c → 链合并 values:(a, b, c)。
        相邻同 op 的挂起合并,不同 op 嵌套 ASTBoolOp。"""
        s = self.state
        while s.pending_shortcircuits and s.pos >= s.pending_shortcircuits[-1][2]:
            op, left, _ = s.pending_shortcircuits.pop()
            if not s.stack:
                # right 还没产出(栈空),把 left 推回当占位
                s.push(left)
                continue
            right = s.pop()
            # 合并:若 right 已是同 op ASTBoolOp,链式展开
            if isinstance(right, ASTBoolOp) and right.op == op:
                values = (left,) + right.values
            else:
                values = (left, right)
            s.push(ASTBoolOp(op=op, values=values))

    def _close_finished_blocks(self) -> None:
        """逐层弹出 end_offset 已经被超越的块:把它们 emit 到上层 body。
        注意:while 循环的 BLK_FOR/BLK_WHILE 的 end_offset 是 END_FOR / 跳出 target,
        到那 offset 时关闭。"""
        while len(self.state.blocks) > 1:
            cur = self.state.curblock
            if cur.end_offset is None or self.state.pos < cur.end_offset:
                break
            self._pop_block()

    def _pop_block(self) -> None:
        """关闭 curblock,把它作为语句 append 到上一层 body(chained 块跳过 — 已挂在另一块 alternates 里)。"""
        cur = self.state.blocks.pop()
        if cur.chained:                                       # ELSE/ELIF 已被 JUMP 挂 IF.alternates,不再 emit
            return
        self.state.curblock.body.append(cur)


def build_all(module: PycModule) -> dict[str, tuple[ASTBlock, list[str]]]:
    """整模块构建:{qualname → (main_block, warnings)},递归嵌套子 code(函数 / 类 / 方法)。"""
    if module.code.name in _COMP_NAMES:
        raise MalformedPycError(f"top-level code object is a comprehension: {module.code.name}")
    out: dict[str, tuple[ASTBlock, list[str]]] = {}
    _walk(module.code, module.py_version, out)
    return out


_COMP_NAMES = {"<listcomp>", "<setcomp>", "<dictcomp>", "<genexpr>"}


def _walk(code: PycCode, py_version: tuple[int, int], out: dict) -> None:
    # comprehension 子 code 不单独 render(主调用处会替换为简洁占位)
    if code.name in _COMP_NAMES:
        return
    builder = ASTBuilder(code, py_version)
    block = builder.build()
    out[code.qualname] = (block, list(builder.state.warnings))
    for c in code.consts:
        if isinstance(c, PycCode):
            _walk(c, py_version, out)


# ============= 核心 opcode handler =============

@register("RESUME", "NOP", "CACHE")
def _nop(state: BuilderState, ins: Instruction) -> None:
    """RESUME(3.11+ 函数入口/await 恢复)/ CACHE(specialized 缓存桩) / NOP — 都对 AST 重建透明。"""


@register("PUSH_NULL")
def _push_null(state: BuilderState, ins: Instruction) -> None:
    """3.11+ CALL 约定:CALL 前栈布局是 [NULL, callable, args...];NULL 用 ASTPushNull 占位,CALL handler 消费。"""
    state.push(ASTPushNull())


@register("POP_TOP")
def _pop_top(state: BuilderState, ins: Instruction) -> None:
    """丢栈顶。源码层等价情况:
    - 表达式语句(`f()` 不接收返值)→ ASTCall 等有副作用的作为语句 emit
    - 无副作用的(LOAD_CONST/LOAD_FAST/NULL 等)→ 直接丢
    特殊路径:
    - skip_next_pop_top 被短路骨架前置置位 → 静默弹栈,不 emit
    - 栈顶 with_var 哨兵 → 不带 `as` 的 with 入口,弹哨兵
    - ASTCall(func=任意, args=(None,)*2 or (None,)*3) 在 BLK_WITH 内 → with cleanup `__exit__(None,None,None)` 返值
    """
    if state.skip_next_pop_top:
        state.skip_next_pop_top = False
        if state.stack:
            state.pop()
        return
    if not state.stack:
        state.warnings.append(f"POP_TOP at {ins.offset} on empty stack")
        return
    if (isinstance(state.stack[-1], ASTName) and state.stack[-1].kind == "with_var"
            and state.curblock.blktype == BlockType.WITH):
        state.pop()
        return
    node = state.pop()
    if (isinstance(node, ASTCall) and len(node.args) in (2, 3)
            and all(isinstance(a, ASTObject) and a.value is None for a in node.args)
            and any(b.blktype == BlockType.WITH for b in state.blocks)):
        return
    if isinstance(node, (ASTPushNull, ASTName, ASTObject)):
        return
    state.emit(node)


@register("LOAD_CONST")
def _load_const(state: BuilderState, ins: Instruction) -> None:
    """压入 co_consts[i](常量、字符串或嵌套 PycCode)。"""
    state.push(ASTObject(value=ins.argval))


@register("LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_AND_CLEAR")
def _load_fast(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 的 _CHECK / _AND_CLEAR 是特化变体,反编译视角与 LOAD_FAST 等价。"""
    state.push(ASTName(name=str(ins.argval), kind="fast"))


@register("LOAD_NAME")
def _load_name(state: BuilderState, ins: Instruction) -> None:
    state.push(ASTName(name=str(ins.argval), kind="name"))


@register("LOAD_GLOBAL")
def _load_global(state: BuilderState, ins: Instruction) -> None:
    """3.11+ LOAD_GLOBAL operand 低位 1 表示同时 PUSH_NULL(对齐 CALL 约定)。
    bytecode_iter 把"NULL + name"放到 argrepr 中作为标志。"""
    name = str(ins.argval)
    if "NULL + " in ins.argrepr or ins.argrepr.startswith("NULL + "):
        state.push(ASTPushNull())
    state.push(ASTName(name=name, kind="global"))


def _store_capture_for_var(state: "BuilderState", ins: Instruction, kind: str) -> bool:
    """若 TOS 是 for-loop 哨兵,把名字捕获给 BLK_FOR.target 而不是 emit ASTStore。
    返回 True 表示已被捕获,调用方应直接 return。
    哨兵 kind 区分:
      "for_var"        → 单变量循环, blk.target = ASTName
      "unpack_for_var" → tuple 解包循环, blk.target 累积为 ASTTuple(顺序按 STORE 次序追加)
    """
    if not state.stack:
        return False
    top = state.stack[-1]
    if not (isinstance(top, ASTName) and top.kind in ("for_var", "unpack_for_var")):
        return False
    blk = None
    for b in reversed(state.blocks):
        if b.blktype == BlockType.FOR:
            blk = b
            break
    if blk is None:
        return False
    state.pop()
    name_node = ASTName(name=str(ins.argval), kind=kind)
    if top.kind == "for_var":
        blk.target = name_node
        return True
    if isinstance(blk.target, ASTTuple):
        blk.target = ASTTuple(items=blk.target.items + (name_node,))
    else:
        blk.target = ASTTuple(items=(name_node,))
    return True


@register("STORE_FAST")
def _store_fast(state: BuilderState, ins: Instruction) -> None:
    """STORE_FAST 多语义路径:
    - TOS 是 for-loop 哨兵 → 捕获为 BLK_FOR.target,不 emit
    - 紧随 POP_JUMP_IF_FALSE 开 BLK_EXCEPT(except_just_opened) → except 的 `as <name>`
    - TOS 是 with_var 哨兵 → with 的 `as <name>`
    - BLK_EXCEPT 内 `<as_name> = None` 模式 → CPython cleanup 自动生成,弹 None,不 emit
    - 默认 → emit ASTStore
    """
    if _store_capture_for_var(state, ins, "fast"):
        return
    if state.except_just_opened and state.curblock.blktype == BlockType.EXCEPT:
        state.except_just_opened = False
        state.curblock.target = ASTName(name=str(ins.argval), kind="fast")
        if state.stack:
            state.pop()
        return
    if (state.stack and isinstance(state.stack[-1], ASTName) and state.stack[-1].kind == "with_var"
            and state.curblock.blktype == BlockType.WITH):
        state.pop()
        state.curblock.target = ASTName(name=str(ins.argval), kind="fast")
        return
    if (state.curblock.blktype == BlockType.EXCEPT
            and state.curblock.target is not None
            and str(ins.argval) == state.curblock.target.name
            and state.stack
            and isinstance(state.stack[-1], ASTObject) and state.stack[-1].value is None):
        state.pop()
        return
    if not state.stack:
        state.warnings.append(f"STORE_FAST at {ins.offset} on empty stack")
        return
    value = state.pop()
    dest = ASTName(name=str(ins.argval), kind="fast")
    state.emit(ASTStore(dest=dest, value=value))


@register("STORE_NAME")
def _store_name(state: BuilderState, ins: Instruction) -> None:
    if _store_capture_for_var(state, ins, "name"):
        return
    if not state.stack:
        state.warnings.append(f"STORE_NAME at {ins.offset} on empty stack")
        return
    value = state.pop()
    state.emit(ASTStore(dest=ASTName(name=str(ins.argval), kind="name"), value=value))


@register("STORE_GLOBAL")
def _store_global(state: BuilderState, ins: Instruction) -> None:
    if not state.stack:
        state.warnings.append(f"STORE_GLOBAL at {ins.offset} on empty stack")
        return
    value = state.pop()
    state.emit(ASTStore(dest=ASTName(name=str(ins.argval), kind="global"), value=value))


@register("RETURN_VALUE")
def _return_value(state: BuilderState, ins: Instruction) -> None:
    """RETURN_VALUE:返回 TOS。函数末尾的隐式 `return None` 也可能由此指令承担。"""
    if not state.stack:
        state.warnings.append(f"RETURN_VALUE at {ins.offset} on empty stack")
        state.emit(ASTReturn(value=None))
        return
    state.emit(ASTReturn(value=state.pop()))


@register("RETURN_CONST")
def _return_const(state: BuilderState, ins: Instruction) -> None:
    """3.12+ 引入:直接返回 co_consts[i](省 LOAD_CONST + RETURN_VALUE 两步)。"""
    state.emit(ASTReturn(value=ASTObject(value=ins.argval)))
