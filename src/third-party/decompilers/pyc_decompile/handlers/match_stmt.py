"""match-case 语句(3.10+):MATCH_KEYS / MATCH_MAPPING / MATCH_SEQUENCE / MATCH_CLASS。

match-case 字节码用一组 MATCH_* 测试 subject + 跳转构造分支。源码完整重建需要全块管理(每个
case 是一条独立 if 链),当前仅注册 handler 防 unrecognized warning。真正"重建为 match-case 语法" todo。

简化策略:MATCH_* 视为产 bool 的"comparison",push 一个占位 ASTName 让 POP_JUMP_IF_FALSE
能 pop 它;不进 BlockType.MATCH 块栈。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTName, ASTObject
from ..bytecode_iter import Instruction


@register("MATCH_MAPPING", "MATCH_SEQUENCE", "MATCH_CLASS")
def _match_test(state: BuilderState, ins: Instruction) -> None:
    """match-case 子句的类型测试。push True/False 形态的占位,
    供下一条 POP_JUMP_IF_FALSE 消费(我们用 ASTName('<match_test>') 哨兵)。"""
    state.push(ASTName(name="<match_test>", kind="builtin"))


@register("MATCH_KEYS")
def _match_keys(state: BuilderState, ins: Instruction) -> None:
    """`{key1: x, key2: y}` 模式:验证 mapping 含所有 keys。pop tuple of keys,push tuple of values。
    简化:维持栈占位(实际产 sub-values + True/False)。"""
    keys = state.pop()
    # 简化:push 占位 sub-values tuple + None(失败时占位)
    state.push(ASTName(name="<match_values>", kind="builtin"))
    state.push(ASTObject(value=None))


@register("COPY_DICT_WITHOUT_KEYS")
def _copy_dict_without_keys(state: BuilderState, ins: Instruction) -> None:
    """match dict pattern 的 `**rest` 部分:从 mapping 中复制剩余 keys。简化 NOP。"""
