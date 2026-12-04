"""Python 3.14 新增 / 改名 opcode 适配。

3.14 引入大量 specialized adaptive 变体(BINARY_OP_ADD_INT 等)和若干真正新指令。
specialized 变体语义与 base 等价,通过 register alias 复用现有 handler。
真正新增的几个 opcode(BUILD_INTERPOLATION/TEMPLATE / LOAD_SMALL_INT / LOAD_COMMON_CONSTANT /
JUMP_IF_FALSE/TRUE / NOT_TAKEN / POP_ITER / RESUME_CHECK / LOAD_FAST_BORROW)在本文件实现。

3.14 删除的(BINARY_SUBSCR/BUILD_CONST_KEY_MAP/RETURN_CONST/LOAD_METHOD/...)由
specialized 替代,不需要手动迁移。
"""

from ..ast_builder import _HANDLERS, BuilderState, register
from ..ast_nodes import ASTBlock, ASTFormattedValue, ASTName, ASTObject, ASTUnary, BlockType, UnaryOp
from ..bytecode_iter import Instruction

# ============= specialized opcode 别名(复用现有 handler) =============

def _alias(specialized_names: list[str], base_name: str) -> None:
    """把若干 specialized opcode 注册成 base opcode 的别名。"""
    base = _HANDLERS[base_name]
    for sn in specialized_names:
        _HANDLERS[sn] = base


# BINARY_OP 家族:13 个 specialized
_alias([
    "BINARY_OP_ADD_INT", "BINARY_OP_ADD_FLOAT", "BINARY_OP_ADD_UNICODE",
    "BINARY_OP_INPLACE_ADD_UNICODE",
    "BINARY_OP_MULTIPLY_INT", "BINARY_OP_MULTIPLY_FLOAT",
    "BINARY_OP_SUBTRACT_INT", "BINARY_OP_SUBTRACT_FLOAT",
    "BINARY_OP_EXTEND",
], "BINARY_OP")

# BINARY_SUBSCR 家族(3.14 删原 BINARY_SUBSCR,但 specialized 仍叫这套):映射到通用 subscript
_alias([
    "BINARY_OP_SUBSCR_DICT", "BINARY_OP_SUBSCR_GETITEM",
    "BINARY_OP_SUBSCR_LIST_INT", "BINARY_OP_SUBSCR_LIST_SLICE",
    "BINARY_OP_SUBSCR_STR_INT", "BINARY_OP_SUBSCR_TUPLE_INT",
], "BINARY_SUBSCR")

# COMPARE_OP 家族
_alias(["COMPARE_OP_INT", "COMPARE_OP_FLOAT", "COMPARE_OP_STR"], "COMPARE_OP")

# CONTAINS_OP
_alias(["CONTAINS_OP_DICT", "CONTAINS_OP_SET"], "CONTAINS_OP")

# CALL 家族(3.14 拆得很细)
_alias([
    "CALL_PY_GENERAL", "CALL_PY_EXACT_ARGS",
    "CALL_NON_PY_GENERAL", "CALL_BUILTIN_CLASS", "CALL_BUILTIN_FAST",
    "CALL_BUILTIN_FAST_WITH_KEYWORDS", "CALL_BUILTIN_O",
    "CALL_BOUND_METHOD_GENERAL", "CALL_BOUND_METHOD_EXACT_ARGS",
    "CALL_METHOD_DESCRIPTOR_FAST", "CALL_METHOD_DESCRIPTOR_FAST_WITH_KEYWORDS",
    "CALL_METHOD_DESCRIPTOR_NOARGS", "CALL_METHOD_DESCRIPTOR_O",
    "CALL_ISINSTANCE", "CALL_LEN", "CALL_STR_1", "CALL_TUPLE_1", "CALL_TYPE_1",
    "CALL_LIST_APPEND", "CALL_ALLOC_AND_ENTER_INIT",
], "CALL")

# CALL_KW 家族
_alias(["CALL_KW_PY", "CALL_KW_NON_PY", "CALL_KW_BOUND_METHOD"], "CALL_KW")

# LOAD_ATTR 家族(3.14 14 个特化)
_alias([
    "LOAD_ATTR_INSTANCE_VALUE", "LOAD_ATTR_MODULE", "LOAD_ATTR_WITH_HINT",
    "LOAD_ATTR_SLOT", "LOAD_ATTR_CLASS", "LOAD_ATTR_CLASS_WITH_METACLASS_CHECK",
    "LOAD_ATTR_PROPERTY", "LOAD_ATTR_GETATTRIBUTE_OVERRIDDEN",
    "LOAD_ATTR_METHOD_LAZY_DICT", "LOAD_ATTR_METHOD_NO_DICT",
    "LOAD_ATTR_METHOD_WITH_VALUES",
    "LOAD_ATTR_NONDESCRIPTOR_NO_DICT", "LOAD_ATTR_NONDESCRIPTOR_WITH_VALUES",
], "LOAD_ATTR")

_alias(["LOAD_GLOBAL_BUILTIN", "LOAD_GLOBAL_MODULE"], "LOAD_GLOBAL")
_alias(["LOAD_SUPER_ATTR_ATTR", "LOAD_SUPER_ATTR_METHOD"], "LOAD_SUPER_ATTR")
_alias(["LOAD_FAST_BORROW"], "LOAD_FAST")
_alias(["LOAD_FAST_BORROW_LOAD_FAST_BORROW"], "LOAD_FAST_LOAD_FAST")

# STORE_ATTR / SUBSCR specialized
_alias(["STORE_ATTR_INSTANCE_VALUE", "STORE_ATTR_SLOT", "STORE_ATTR_WITH_HINT"], "STORE_ATTR")
_alias(["STORE_SUBSCR_DICT", "STORE_SUBSCR_LIST_INT"], "STORE_SUBSCR")

# FOR_ITER 特化
_alias(["FOR_ITER_LIST", "FOR_ITER_TUPLE", "FOR_ITER_RANGE", "FOR_ITER_GEN"], "FOR_ITER")

# TO_BOOL 特化(已在 misc.py 实现)
# UNPACK_SEQUENCE 特化
_alias(["UNPACK_SEQUENCE_LIST", "UNPACK_SEQUENCE_TUPLE", "UNPACK_SEQUENCE_TWO_TUPLE"], "UNPACK_SEQUENCE")

# SEND 特化
_alias(["SEND_GEN"], "SEND")

# JUMP_BACKWARD 特化(JIT 相关)
_alias(["JUMP_BACKWARD_JIT", "JUMP_BACKWARD_NO_JIT"], "JUMP_BACKWARD")


# ============= 3.14 真正新增的 opcode handler =============

@register("LOAD_SMALL_INT")
def _load_small_int(state: BuilderState, ins: Instruction) -> None:
    """3.14+ 优化:直接编码小整数到操作数,免去常量池查找。operand 就是整数值。"""
    state.push(ASTObject(value=ins.arg))


@register("LOAD_COMMON_CONSTANT")
def _load_common_constant(state: BuilderState, ins: Instruction) -> None:
    """3.14+ 加载常用常量(AssertionError/NotImplementedError 等)。bytecode_iter 不解析此 operand,argval 是原始索引。"""
    state.push(ASTObject(value=ins.argval))


@register("JUMP_IF_FALSE")
def _jump_if_false(state: BuilderState, ins: Instruction) -> None:
    """3.14+ 推测性跳转(adaptive interpreter 用),不弹栈。
    源码层视角等价 POP_JUMP_IF_FALSE 的"未弹版"——保持 TOS,但下游 POP_TOP 会清。"""
    cond = state.peek(0)
    blk = ASTBlock(blktype=BlockType.IF, condition=cond, end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("JUMP_IF_TRUE")
def _jump_if_true(state: BuilderState, ins: Instruction) -> None:
    cond = state.peek(0)
    blk = ASTBlock(blktype=BlockType.IF,
                    condition=ASTUnary(operand=cond, op=UnaryOp.NOT),
                    end_offset=int(ins.argval))
    state.blocks.append(blk)


@register("NOT_TAKEN", "INSTRUMENTED_NOT_TAKEN")
def _not_taken(state: BuilderState, ins: Instruction) -> None:
    """3.14+ adaptive interpreter 分支提示:JIT 优化"未走的分支"标记。NOP。"""


@register("POP_ITER", "INSTRUMENTED_POP_ITER")
def _pop_iter(state: BuilderState, ins: Instruction) -> None:
    """3.14+ for 循环结束清理 iter。NOP(等价老 END_FOR)。"""


@register("RESUME_CHECK")
def _resume_check(state: BuilderState, ins: Instruction) -> None:
    """3.14+ generator/coroutine 恢复时的 sanity check。NOP。"""


@register("LOAD_SPECIAL")
def _load_special(state: BuilderState, ins: Instruction) -> None:
    """3.14+ load 特殊属性(__enter__/__exit__ 等)。argval 是字符串名。"""
    state.push(ASTName(name=str(ins.argval), kind="special"))


@register("BUILD_INTERPOLATION")
def _build_interpolation(state: BuilderState, ins: Instruction) -> None:
    """3.14+ PEP 750 t-string interpolation(模板字符串内插值占位)。

    operand 编码 conversion+spec 信息。栈布局:value [, spec, str_value]。
    简化:pop 全部,push 个 ASTFormattedValue 占位 — t-string 源码层有 t"..." 语法,真重建 todo。
    """
    flag = ins.arg
    has_spec = bool(flag & 0x4)
    has_str = bool(flag & 0x10)
    if has_str:
        state.pop()                                     # str_value
    if has_spec:
        state.pop()
    value = state.pop()
    state.push(ASTFormattedValue(value=value, conversion=None, spec=None))


@register("BUILD_TEMPLATE")
def _build_template(state: BuilderState, ins: Instruction) -> None:
    """3.14+ PEP 750 t-string 整体构造(string.templatelib.Template object)。

    栈布局:strings_tuple, interps_tuple。简化:pop 两栈,push ASTName('Template') 占位。
    """
    state.pop()                                        # interps
    state.pop()                                        # strings
    state.push(ASTName(name="<Template>", kind="builtin"))


@register("ANNOTATIONS_PLACEHOLDER")
def _annotations_placeholder(state: BuilderState, ins: Instruction) -> None:
    """3.14+ PEP 649 deferred annotations 占位。NOP。"""


@register("TRACE_RECORD")
def _trace_record(state: BuilderState, ins: Instruction) -> None:
    """3.14+ JIT trace 记录点。NOP。"""


@register("INSTRUMENTED_END_ASYNC_FOR")
def _instr_end_async_for(state: BuilderState, ins: Instruction) -> None:
    """instrumented 调试 hook 版本。NOP。"""
