"""import 语句:IMPORT_NAME / IMPORT_FROM / IMPORT_STAR。

import x          → IMPORT_NAME x; STORE_NAME x
from y import z   → IMPORT_NAME y(operand=consts[fromlist 与 level]); IMPORT_FROM z; STORE_NAME z
import x.y as z   → IMPORT_NAME x.y; LOAD_ATTR y; STORE_NAME z

简化:把每条独立 import 重建为 ASTImport;复杂 from 形态留 todo。
"""

from ..ast_builder import BuilderState, register
from ..ast_nodes import ASTAttribute, ASTImport, ASTObject
from ..bytecode_iter import Instruction
from ..loader import MalformedPycError


@register("IMPORT_NAME")
def _import_name(state: BuilderState, ins: Instruction) -> None:
    """IMPORT_NAME:栈布局 fromlist, level → push module object。
    fromlist 是 tuple of str(from-import 列表)或 None;level 是 int(from . import 的层数)。"""
    fromlist_node = state.pop()
    level_node = state.pop()
    module_name = str(ins.argval)
    fromlist = fromlist_node.value if isinstance(fromlist_node, ASTObject) else None
    level = level_node.value if isinstance(level_node, ASTObject) else 0
    fromlist_ok = fromlist is None or (type(fromlist) is tuple and all(type(n) is str for n in fromlist))
    if type(level) is not int or not fromlist_ok:
        raise MalformedPycError(f"IMPORT_NAME at offset {ins.offset}: level {level!r}, fromlist {fromlist!r}")
    if fromlist:                                       # from X import ...
        names = tuple((n, None) for n in fromlist)
        node = ASTImport(module=module_name, names=names, level=level)
    else:                                              # import X(or import X.Y)
        node = ASTImport(module=module_name, names=(), level=level)
    state.push(ASTObject(value=node))                  # 包成 ASTObject 让 STORE_NAME 当值接住


@register("IMPORT_FROM")
def _import_from(state: BuilderState, ins: Instruction) -> None:
    """IMPORT_FROM name:peek TOS(module),push 模块的 name 属性。"""
    module = state.peek(0)
    state.push(ASTAttribute(obj=module, attr=str(ins.argval)))


@register("IMPORT_STAR")
def _import_star(state: BuilderState, ins: Instruction) -> None:
    """from X import *:pop module,emit `from <module> import *`。"""
    module = state.pop()
    # 简化:把 module 作为字符串提取(可能是 ASTObject 包的 ASTImport,或 ASTName)
    if isinstance(module, ASTObject) and isinstance(module.value, ASTImport):
        state.emit(ASTImport(module=module.value.module, names=(("*", None),), level=module.value.level))
    else:
        state.warnings.append(f"IMPORT_STAR at {ins.offset}: cannot determine module")
