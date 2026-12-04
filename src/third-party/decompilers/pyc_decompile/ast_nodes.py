"""AST 节点定义(仿 pycdc ASTNode.h,精简 35 → 27 个,去 2.x 专属 PRINT/EXEC)。

按用途分两类:
- **表达式节点**:作为栈上的值参与运算/被消费,不可变(frozen=True)。
- **语句/块节点**:挂在 ASTBlock.body 里,有顺序、可累积,故 mutable。

设计取舍:
- 节点不持有 offset/line(那是字节码层的;AST 重建后用 line_table 反查附加)。
- 节点 __str__ 不实现完整 Python 打印——交给 printer.py 的 visitor(便于按版本/风格调整缩进/换行)。
- ASTBlock 既是节点又是控制流容器(if/while/for/try/with/main/lambda),靠 blktype 区分。
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# ============= 块类型 =============

class BlockType(Enum):
    MAIN = "main"            # 顶层 module / 函数体
    IF = "if"
    ELIF = "elif"
    ELSE = "else"
    FOR = "for"
    WHILE = "while"
    TRY = "try"
    EXCEPT = "except"
    FINALLY = "finally"
    WITH = "with"
    ASYNC_WITH = "async_with"
    ASYNC_FOR = "async_for"
    LAMBDA = "lambda"
    FUNCTION = "function"
    CLASS = "class"
    CONTAINER = "container"  # try-try 的外壳(模拟 pycdc BLK_CONTAINER)


# ============= 二元 / 一元 / 比较运算符 =============

class BinOp(Enum):
    """对应 CPython 字节码 3.11+ 的 BINARY_OP 操作数(0-12 为普通,13-25 为 in-place)。"""
    ADD = "+"
    AND = "&"
    FLOOR_DIVIDE = "//"
    LSHIFT = "<<"
    MAT_MULTIPLY = "@"
    MULTIPLY = "*"
    MODULO = "%"
    OR = "|"
    POWER = "**"
    RSHIFT = ">>"
    SUBTRACT = "-"
    TRUE_DIVIDE = "/"
    XOR = "^"
    # in-place(operand 13-25)
    IADD = "+="
    IAND = "&="
    IFLOOR_DIVIDE = "//="
    ILSHIFT = "<<="
    IMAT_MULTIPLY = "@="
    IMULTIPLY = "*="
    IMODULO = "%="
    IOR = "|="
    IPOWER = "**="
    IRSHIFT = ">>="
    ISUBTRACT = "-="
    ITRUE_DIVIDE = "/="
    IXOR = "^="


# 3.11+ BINARY_OP operand 整数 → BinOp 映射(见 cpython Lib/dis.py:_nb_ops)
BINARY_OP_TABLE: dict[int, BinOp] = {
    0: BinOp.ADD, 1: BinOp.AND, 2: BinOp.FLOOR_DIVIDE, 3: BinOp.LSHIFT,
    4: BinOp.MAT_MULTIPLY, 5: BinOp.MULTIPLY, 6: BinOp.MODULO, 7: BinOp.OR,
    8: BinOp.POWER, 9: BinOp.RSHIFT, 10: BinOp.SUBTRACT, 11: BinOp.TRUE_DIVIDE,
    12: BinOp.XOR,
    13: BinOp.IADD, 14: BinOp.IAND, 15: BinOp.IFLOOR_DIVIDE, 16: BinOp.ILSHIFT,
    17: BinOp.IMAT_MULTIPLY, 18: BinOp.IMULTIPLY, 19: BinOp.IMODULO, 20: BinOp.IOR,
    21: BinOp.IPOWER, 22: BinOp.IRSHIFT, 23: BinOp.ISUBTRACT, 24: BinOp.ITRUE_DIVIDE,
    25: BinOp.IXOR,
}


class UnaryOp(Enum):
    POSITIVE = "+"
    NEGATIVE = "-"
    NOT = "not"
    INVERT = "~"


class CompareOp(Enum):
    LT = "<"
    LE = "<="
    EQ = "=="
    NE = "!="
    GT = ">"
    GE = ">="
    IN = "in"
    NOT_IN = "not in"
    IS = "is"
    IS_NOT = "is not"
    EXC_MATCH = "<exc match>"        # 仅异常处理用


# ============= 节点基类与表达式节点 =============

class ASTNode:
    """所有节点共同基类。

    **故意不是 dataclass**:让子类自由选择 frozen(表达式不可变,可哈希复用)或 mutable
    (ASTBlock 的 body 要累积)。Python dataclass 限制 frozen 子类必须继承自 frozen 父类,
    用普通基类回避此限制。
    """
    __slots__ = ()


@dataclass(frozen=True, slots=True)
class ASTObject(ASTNode):
    """字面量常量(int/str/bytes/None/True/False/tuple/嵌套 PycCode)。"""
    value: Any                            # 可能是 PycCode(子函数/类的 code 对象)


@dataclass(frozen=True, slots=True)
class ASTName(ASTNode):
    """变量名引用:LOAD_FAST/LOAD_NAME/LOAD_GLOBAL/LOAD_DEREF 等都构造此节点。"""
    name: str
    kind: str = "local"                   # local / global / name / deref / cell / fast


@dataclass(frozen=True, slots=True)
class ASTBinary(ASTNode):
    left: ASTNode
    right: ASTNode
    op: BinOp


@dataclass(frozen=True, slots=True)
class ASTUnary(ASTNode):
    operand: ASTNode
    op: UnaryOp


@dataclass(frozen=True, slots=True)
class ASTCompare(ASTNode):
    left: ASTNode
    right: ASTNode
    op: CompareOp


@dataclass(frozen=True, slots=True)
class ASTAttribute(ASTNode):
    """obj.attr 属性访问。"""
    obj: ASTNode
    attr: str


@dataclass(frozen=True, slots=True)
class ASTSubscript(ASTNode):
    """obj[key] 下标。"""
    obj: ASTNode
    key: ASTNode


@dataclass(frozen=True, slots=True)
class ASTSlice(ASTNode):
    """obj[start:stop:step] —— 单独的 slice 表达式(配合 ASTSubscript 用)。"""
    start: ASTNode | None
    stop: ASTNode | None
    step: ASTNode | None


@dataclass(frozen=True, slots=True)
class ASTTuple(ASTNode):
    items: tuple[ASTNode, ...]


@dataclass(frozen=True, slots=True)
class ASTStarred(ASTNode):
    """解包实参:`*value`(double=False)/ `**value`(double=True)。
    3.0-3.5 的 CALL_FUNCTION_VAR/VAR_KW、3.5 BUILD_*_UNPACK 的 `*a`/`**kw` 用它承载。"""
    value: ASTNode
    double: bool = False


@dataclass(frozen=True, slots=True)
class ASTList(ASTNode):
    items: tuple[ASTNode, ...]


@dataclass(frozen=True, slots=True)
class ASTSet(ASTNode):
    items: tuple[ASTNode, ...]


@dataclass(frozen=True, slots=True)
class ASTMap(ASTNode):
    """字典字面量。items 为 (key, value) 对的元组。"""
    items: tuple[tuple[ASTNode, ASTNode], ...]


@dataclass(frozen=True, slots=True)
class ASTCall(ASTNode):
    """func(args, **kwargs)。kwargs 为 (name, value) 对元组。"""
    func: ASTNode
    args: tuple[ASTNode, ...]
    kwargs: tuple[tuple[str, ASTNode], ...] = ()


@dataclass(frozen=True, slots=True)
class ASTFormattedValue(ASTNode):
    """f-string 单插值:f"{value!conv:spec}"。"""
    value: ASTNode
    conversion: str | None = None         # "str" / "repr" / "ascii" / None
    spec: ASTNode | None = None           # format spec(可含嵌套 f-string)


@dataclass(frozen=True, slots=True)
class ASTJoinedStr(ASTNode):
    """f-string 整体:由若干 ASTObject(str) 与 ASTFormattedValue 拼接。"""
    parts: tuple[ASTNode, ...]


@dataclass(frozen=True, slots=True)
class ASTAwait(ASTNode):
    value: ASTNode


@dataclass(frozen=True, slots=True)
class ASTYield(ASTNode):
    value: ASTNode | None                 # None 表示 bare `yield`


@dataclass(frozen=True, slots=True)
class ASTYieldFrom(ASTNode):
    value: ASTNode


@dataclass(frozen=True, slots=True)
class ASTBoolOp(ASTNode):
    """短路布尔运算 a and b / a or b / a and b and c。op 为 'and' / 'or';values 至少 2 个。"""
    op: str
    values: tuple[ASTNode, ...]


@dataclass(frozen=True, slots=True)
class ASTPushNull(ASTNode):
    """3.11+ CALL 之前会 PUSH_NULL 作为 callable-slot 占位;打印时省略,但栈机器需要。"""


# ============= 语句节点 =============

@dataclass(frozen=True, slots=True)
class ASTReturn(ASTNode):
    value: ASTNode | None                 # None 表示 `return`(无值)


@dataclass(frozen=True, slots=True)
class ASTStore(ASTNode):
    """赋值 dest = value。dest 可能是 ASTName / ASTAttribute / ASTSubscript / ASTTuple(unpack)。"""
    dest: ASTNode
    value: ASTNode


@dataclass(frozen=True, slots=True)
class ASTDelete(ASTNode):
    target: ASTNode


@dataclass(frozen=True, slots=True)
class ASTRaise(ASTNode):
    exc: ASTNode | None = None            # None 表示裸 raise
    cause: ASTNode | None = None          # raise X from Y


@dataclass(frozen=True, slots=True)
class ASTImport(ASTNode):
    """import / from X import Y。
    `module` 为 import 的模块名;`names` 为 from-import 的成员列表(空表示 `import module`)。
    `level` 为 from . import 的层数(0 = absolute)。"""
    module: str
    names: tuple[tuple[str, str | None], ...] = ()   # (name, asname); asname=None
    level: int = 0


@dataclass(frozen=True, slots=True)
class ASTPass(ASTNode):
    """空语句占位(块体强制有内容时用)。"""


# ============= 块节点(可变,承载控制流) =============

@dataclass
class ASTBlock(ASTNode):
    """if/for/while/try/with/lambda/function/class/main 的通用容器。

    `blktype` 决定打印形态;`condition` 用于 if/while/elif;`iterable` 用于 for;
    `body` 是块体(顺序),`alternates` 是同层兄弟块(elif/else 链)。
    """
    blktype: BlockType
    body: list[ASTNode] = field(default_factory=list)
    condition: ASTNode | None = None              # if/elif/while 用
    iterable: ASTNode | None = None               # for 用
    target: ASTNode | None = None                 # for 的循环变量、except 的捕获变量
    alternates: list["ASTBlock"] = field(default_factory=list)   # elif/else / except 链
    end_offset: int | None = None                 # 字节码层结束 offset(块管理用)
    chained: bool = False                         # True = 已挂在另一块 alternates 中,_pop_block 不再独立 emit
    # 函数 / 类 / lambda 专用
    func_name: str | None = None
    func_args: tuple[str, ...] = ()
    defaults: tuple[ASTNode, ...] = ()
    decorators: tuple[ASTNode, ...] = ()


# ============= 函数(打印为顶层 def,本质 ASTBlock 的便捷构造) =============

@dataclass(frozen=True, slots=True)
class ASTFunction(ASTNode):
    """def name(args, *, kwargs=defaults): body 的顶层视图。

    body 是已重建的 ASTBlock(BLK_FUNCTION)。args 含全部参数名(pos / kwonly / 默认值在 defaults)。
    """
    name: str
    args: tuple[str, ...]
    kwonly: tuple[str, ...] = ()
    defaults: tuple[ASTNode, ...] = ()
    kw_defaults: tuple[tuple[str, ASTNode], ...] = ()
    body: ASTBlock | None = None
    decorators: tuple[ASTNode, ...] = ()
    is_async: bool = False
    docstring: str | None = None
