"""f-string 与值转换:FORMAT_VALUE(3.6-3.12)/ FORMAT_SIMPLE / FORMAT_WITH_SPEC(3.13+)/ CONVERT_VALUE。

3.6-3.12:
- `FORMAT_VALUE` flag bit 0-1 = conversion(0/1/2/3 = none/str/repr/ascii),bit 2 = 是否有 spec
3.13+:把 FORMAT_VALUE 拆为:
- `CONVERT_VALUE` operand 1/2/3 → str/repr/ascii
- `FORMAT_SIMPLE` 简单 `__format__(value, "")`
- `FORMAT_WITH_SPEC` 带格式 spec `__format__(value, spec)`

用 ASTFormattedValue 统一表示。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTFormattedValue
from ..bytecode_iter import Instruction

_CONV_MAP = {1: "str", 2: "repr", 3: "ascii"}


@register("FORMAT_VALUE")
def _format_value(state: BuilderState, ins: Instruction) -> None:
    """3.6-3.12 通用 f-string 单插值。flag 解码:
    bit 0-1 = conversion(0/1/2/3 = none/str/repr/ascii)
    bit 2 = 是否有 spec(spec 在栈顶,value 在下)
    """
    flag = ins.arg
    conv_id = flag & 0x3
    has_spec = bool(flag & 0x4)
    spec = state.pop() if has_spec else None
    value = state.pop()
    conv = _CONV_MAP.get(conv_id)
    state.push(ASTFormattedValue(value=value, conversion=conv, spec=spec))


@register("CONVERT_VALUE")
def _convert_value(state: BuilderState, ins: Instruction) -> None:
    """3.13+ f"{x!r}"/!s/!a。仅做转换不格式化:value → __conv__(value)。

    通常后面跟 FORMAT_SIMPLE/FORMAT_WITH_SPEC;此处先 push 一个临时 ASTFormattedValue
    (conversion 已绑定,spec 待定),后续 FORMAT_* 会拿到它再追加 spec。
    """
    value = state.pop()
    conv = _CONV_MAP.get(ins.arg)
    state.push(ASTFormattedValue(value=value, conversion=conv, spec=None))


@register("FORMAT_SIMPLE")
def _format_simple(state: BuilderState, ins: Instruction) -> None:
    """3.13+ f"{x}":简单 __format__(value, "")。

    如果 TOS 已经是 ASTFormattedValue(CONVERT_VALUE 已产),保留其 conversion;
    否则把 plain value 包成 ASTFormattedValue。
    """
    value = state.pop()
    if isinstance(value, ASTFormattedValue):
        state.push(value)                              # CONVERT_VALUE 已经包好
    else:
        state.push(ASTFormattedValue(value=value, conversion=None, spec=None))


@register("FORMAT_WITH_SPEC")
def _format_with_spec(state: BuilderState, ins: Instruction) -> None:
    """3.13+ f"{x:>10.2f}":带 spec 格式化。栈布局 value(or wrapped) / spec。"""
    spec = state.pop()
    value = state.pop()
    if isinstance(value, ASTFormattedValue):
        # CONVERT_VALUE 已经包了 conversion,这里补 spec
        state.push(ASTFormattedValue(value=value.value, conversion=value.conversion, spec=spec))
    else:
        state.push(ASTFormattedValue(value=value, conversion=None, spec=spec))
