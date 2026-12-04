"""跨版本 opcode 表索引(运行时按 (major, minor) 取对应版本表)。

覆盖范围:Python 3.0 - 3.14。
- 3.0-3.5 是 **pre-wordcode**:无参 opcode 占 1 字节,带参(opcode >= HAVE_ARGUMENT=90)占 3 字节
  (opcode + 2 字节 LE arg);跳转目标是**字节偏移**。bytecode_iter 走 legacy 分支解码。
- 3.6-3.9 是 **wordcode**(定长 2 字节),但跳转目标仍是字节偏移。
- 3.10+ 跳转目标改为**指令(word)索引**(×2 还原字节偏移)。
"""

from . import v30, v31, v32, v33, v34, v35, v36, v37, v38, v39, v310, v311, v312, v313, v314

_TABLES = {
    (3, 0): v30,
    (3, 1): v31,
    (3, 2): v32,
    (3, 3): v33,
    (3, 4): v34,
    (3, 5): v35,
    (3, 6): v36,
    (3, 7): v37,
    (3, 8): v38,
    (3, 9): v39,
    (3, 10): v310,
    (3, 11): v311,
    (3, 12): v312,
    (3, 13): v313,
    (3, 14): v314,
}


def get_table(version: tuple[int, int]) -> object:
    return _TABLES[version]
