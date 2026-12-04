"""opcode handler 子模块集。

每个子模块 `import` 时副作用注册 handler 到 ast_builder._HANDLERS;
所以本 __init__ 只需 import 各子模块即触发注册。

主题切分:
- binary    BINARY_OP_A + 25 个旧 BINARY_* + INPLACE_*
- unary     UNARY_POSITIVE/NEGATIVE/NOT/INVERT
- compare   COMPARE_OP / IS_OP / CONTAINS_OP
- access    LOAD_ATTR / LOAD_METHOD / BINARY_SUBSCR / STORE_ATTR / STORE_SUBSCR
- build     BUILD_TUPLE/LIST/SET/MAP/STRING / LIST_EXTEND / DICT_UPDATE / ...
- call      CALL / KW_NAMES / PRECALL / CALL_FUNCTION_EX / CALL_KW
- function  MAKE_FUNCTION / SET_FUNCTION_ATTRIBUTE
- control_flow JUMP_* / POP_JUMP_IF_* / FOR_ITER / GET_ITER / END_FOR
- imports   IMPORT_NAME / IMPORT_FROM
"""

# 3.14 别名会覆盖前面已注册的 base handler,必须最后导入
from . import (  # noqa: F401
    access,
    async_with,
    binary,
    build,
    call,
    compare,
    control_flow,
    fillers,
    fstring,
    function,
    imports,
    legacy,
    match_stmt,
    misc,
    py314,  # noqa: F401
    shortcircuit,
    unary,
)
