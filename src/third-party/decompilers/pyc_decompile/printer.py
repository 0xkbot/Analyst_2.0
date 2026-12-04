"""ASTBlock → Python 伪源码字符串(functools.singledispatch 按节点类型分发)。
缩进 4 空格,空块体 → `pass`,优先级处理粗暴(高优先级用括号包)。"""

from functools import singledispatch

from .ast_nodes import (
    ASTAttribute,
    ASTAwait,
    ASTBinary,
    ASTBlock,
    ASTBoolOp,
    ASTCall,
    ASTCompare,
    ASTDelete,
    ASTFormattedValue,
    ASTFunction,
    ASTImport,
    ASTJoinedStr,
    ASTList,
    ASTMap,
    ASTName,
    ASTNode,
    ASTObject,
    ASTPass,
    ASTPushNull,
    ASTRaise,
    ASTReturn,
    ASTSet,
    ASTSlice,
    ASTStarred,
    ASTStore,
    ASTSubscript,
    ASTTuple,
    ASTUnary,
    ASTYield,
    ASTYieldFrom,
    BinOp,
    BlockType,
)
from .loader import PycCode

_INDENT = "    "

# 类作用域 CPython 自动注入的 __dunder__,源码不可见;render_module 阶段隐藏
_CLASS_DUNDER_AUTOSTORE = {
    "__module__", "__qualname__", "__firstlineno__", "__static_attributes__",
    "__doc__", "__annotations__",
}


# 渲染上下文:render_module 入口设定,_stmt_to_str 等用作 def/class 内联查找
# 模块/类 → 函数体的 inline 化让 module body 重组成层次化 .py 源码
class _RenderContext:
    __slots__ = ("sections", "consumed")
    def __init__(self, sections: dict):
        self.sections = sections                                          # qualname → (ASTBlock, warnings)
        self.consumed: set[str] = set()                                   # 已 inline 的 qualname


_ctx: _RenderContext | None = None                                       # 渲染期间临时设置


def _block_to_lines(block: ASTBlock, indent: int, qualname_prefix: str = "") -> str:
    """块体打印:逐 statement 一行。空块输出 `pass`。
    qualname_prefix 用于在类作用域内查找子 code:例如 prefix='AgentTransport' 时,
    `__init__ = <def __init__>` 会 inline 查找 sections['AgentTransport.__init__']。"""
    if not block.body:
        return _INDENT * indent + "pass"
    # 函数/方法/module/class body 末尾隐式 `return None` 隐藏(CPython 编译期自动 emit)
    body = list(block.body)
    if block.blktype == BlockType.MAIN and body and _is_implicit_return_none(body[-1]):
        body = body[:-1]
    lines: list[str] = []
    pending_imports: list[tuple[str, int, list[tuple[str, str | None]]]] = []
    for stmt in body:
        # ① 类作用域 dunder 元数据 store 隐藏(__module__ / __qualname__ / __firstlineno__ / ...)
        if qualname_prefix and _is_class_dunder(stmt):
            continue
        # ② import 序列合并:相邻 ASTStore(name, ASTAttribute(ASTObject(ASTImport), name)) 合一条
        imp = _try_extract_import_store(stmt)
        if imp is not None:
            _accumulate_import(pending_imports, imp)
            continue
        if pending_imports:
            for line in _flush_imports(pending_imports, indent):
                lines.append(line)
            pending_imports.clear()
        # ③ inline def / class
        inlined = _try_inline_def_or_class(stmt, indent, qualname_prefix)
        if inlined is not None:
            lines.append(inlined)
            continue
        lines.append(_stmt_to_str(stmt, indent, qualname_prefix))
    if pending_imports:
        for line in _flush_imports(pending_imports, indent):
            lines.append(line)
    if not lines:
        return _INDENT * indent + "pass"
    return "\n".join(lines)


def _is_class_dunder(stmt: ASTNode) -> bool:
    return (isinstance(stmt, ASTStore) and isinstance(stmt.dest, ASTName)
            and stmt.dest.name in _CLASS_DUNDER_AUTOSTORE)


def _looks_like_class_scope(prefix: str) -> bool:
    """启发:类作用域 qualname 不含 `.`,且首字母大写。`<module>` 单独判。"""
    if not prefix or prefix == "<module>":
        return False
    last = prefix.rsplit(".", 1)[-1]
    return bool(last) and last[0].isupper()


def _is_implicit_return_none(stmt: ASTNode) -> bool:
    return isinstance(stmt, ASTReturn) and (
        stmt.value is None
        or (isinstance(stmt.value, ASTObject) and stmt.value.value is None)
    )


def _try_extract_import_store(stmt: ASTNode):
    """识别 `name = <ImportObj>.attr` / `name = <ImportObj>` 两类 import emit。
    返回 (module_str, level, [(name, asname)]) 或 None。"""
    if not isinstance(stmt, ASTStore):
        return None
    name = stmt.dest.name if isinstance(stmt.dest, ASTName) else None
    if name is None:
        return None
    val = stmt.value
    # 形态 A: `import X`/`import X.Y as Z` → ASTStore(name, ASTObject(ASTImport(module, names=())))
    if isinstance(val, ASTObject) and isinstance(val.value, ASTImport) and not val.value.names:
        imp = val.value
        # `import X as Z` 时,name 是 Z 而 imp.module 是 X
        asname = None if name == imp.module else name
        return (imp.module, imp.level, [(imp.module, asname)])
    # 形态 B: `from X import a, b` → ASTStore(a, ASTAttribute(ASTObject(ASTImport(X, names=...)), 'a'))
    if (isinstance(val, ASTAttribute)
            and isinstance(val.obj, ASTObject)
            and isinstance(val.obj.value, ASTImport)):
        imp = val.obj.value
        attr = val.attr
        asname = None if name == attr else name
        return (imp.module, imp.level, [(attr, asname)])
    return None


def _accumulate_import(buffer: list, imp: tuple) -> None:
    """合并同 (module, level) 的相邻 from-import 行。"""
    module, level, names = imp
    if buffer and buffer[-1][0] == module and buffer[-1][1] == level:
        # 同模块连续合并(避免重复)
        existing = buffer[-1][2]
        for n in names:
            if n not in existing:
                existing.append(n)
    else:
        buffer.append((module, level, list(names)))


def _flush_imports(buffer: list, indent: int) -> list[str]:
    pad = _INDENT * indent
    out: list[str] = []
    for module, level, names in buffer:
        dots = "." * level
        # 单条 `import module`(or `import module as X`)
        if len(names) == 1 and names[0][0] == module:
            n, a = names[0]
            out.append(f"{pad}import {dots}{module}" + (f" as {a}" if a else ""))
            continue
        joined = ", ".join(n if a is None else f"{n} as {a}" for n, a in names)
        out.append(f"{pad}from {dots}{module} import {joined}")
    return out


def _try_inline_def_or_class(stmt: ASTNode, indent: int, prefix: str) -> str | None:
    """ASTStore → 若 value 是 def-stub / class-stub,inline 出完整 def/class 块;否则返回 None。"""
    if not isinstance(stmt, ASTStore) or not isinstance(stmt.dest, ASTName):
        return None
    name = stmt.dest.name
    val = stmt.value
    # def
    if isinstance(val, ASTFunction):
        return _inline_function(val, indent, prefix)
    # class: __build_class__(<def C>, 'C', *bases, **kw)
    if (isinstance(val, ASTCall) and isinstance(val.func, ASTName)
            and val.func.name == "__build_class__"
            and len(val.args) >= 2 and isinstance(val.args[0], ASTFunction)
            and isinstance(val.args[1], ASTObject) and val.args[1].value == name):
        bases = val.args[2:]
        return _inline_class(name, val.args[0], bases, val.kwargs, indent, prefix)
    return None


def _inline_function(func, indent: int, prefix: str) -> str:
    pad = _INDENT * indent
    keyword = "async def" if func.is_async else "def"
    args = list(func.args)
    if func.kwonly:
        args.append("*")
        args.extend(func.kwonly)
    sig = f"{pad}{keyword} {func.name}({', '.join(args)}):"
    qualname = f"{prefix}.{func.name}" if prefix and prefix != "<module>" else func.name
    body_lines = _lookup_and_render(qualname, indent + 1)
    return f"{sig}\n{body_lines}"


def _inline_class(name: str, code_func, bases: tuple, kwargs: tuple, indent: int, prefix: str) -> str:
    pad = _INDENT * indent
    header_parts = [_expr_to_str(b) for b in bases]
    header_parts += [f"{k}={_expr_to_str(v)}" for k, v in kwargs]
    header = f"({', '.join(header_parts)})" if header_parts else ""
    qualname = f"{prefix}.{name}" if prefix and prefix != "<module>" else name
    body_lines = _lookup_and_render(qualname, indent + 1)
    return f"{pad}class {name}{header}:\n{body_lines}"


def _lookup_and_render(qualname: str, indent: int) -> str:
    """在 _ctx.sections 找 qualname 的 block + 递归渲染。找不到 → 占位 `pass + 注释`。"""
    pad = _INDENT * indent
    if qualname not in _ctx.sections:
        return f"{pad}pass    # body of {qualname!r} not found"
    block, _warnings = _ctx.sections[qualname]
    _ctx.consumed.add(qualname)
    return _block_to_lines(block, indent, qualname_prefix=qualname)


def _stmt_to_str(node: ASTNode, indent: int, qualname_prefix: str = "") -> str:
    """语句打印:加缩进。对块节点递归调 _block_to_lines。"""
    pad = _INDENT * indent
    if isinstance(node, ASTReturn):
        if node.value is None:
            return f"{pad}return"
        return f"{pad}return {_expr_to_str(node.value)}"
    if isinstance(node, ASTStore):
        if isinstance(node.value, ASTBinary) and node.value.left == node.dest and node.value.op in {
            BinOp.IADD, BinOp.IAND, BinOp.IFLOOR_DIVIDE, BinOp.ILSHIFT, BinOp.IMAT_MULTIPLY,
            BinOp.IMULTIPLY, BinOp.IMODULO, BinOp.IOR, BinOp.IPOWER, BinOp.IRSHIFT,
            BinOp.ISUBTRACT, BinOp.ITRUE_DIVIDE, BinOp.IXOR,
        }:
            return f"{pad}{_expr_to_str(node.dest)} {node.value.op.value} {_expr_to_str(node.value.right)}"
        return f"{pad}{_expr_to_str(node.dest)} = {_expr_to_str(node.value)}"
    if isinstance(node, ASTDelete):
        return f"{pad}del {_expr_to_str(node.target)}"
    if isinstance(node, ASTPass):
        return f"{pad}pass"
    if isinstance(node, ASTRaise):
        if node.exc is None:
            return f"{pad}raise"
        if node.cause is not None:
            return f"{pad}raise {_expr_to_str(node.exc)} from {_expr_to_str(node.cause)}"
        return f"{pad}raise {_expr_to_str(node.exc)}"
    if isinstance(node, ASTBlock):
        return _nested_block_to_str(node, indent, qualname_prefix)
    if isinstance(node, ASTFunction):
        return _function_to_str(node, indent)
    if isinstance(node, ASTImport):
        return _import_to_str(node, indent)
    if isinstance(node, ASTObject) and isinstance(node.value, ASTImport):
        return _import_to_str(node.value, indent)
    # 表达式语句(POP_TOP 后被 emit 的 ASTCall 等)
    return f"{pad}{_expr_to_str(node)}"


def _nested_block_to_str(block: ASTBlock, indent: int, qualname_prefix: str = "") -> str:
    """嵌套块(if/for/while/...)打印。"""
    pad = _INDENT * indent
    bt = block.blktype
    if bt == BlockType.IF:
        header = f"{pad}if {_expr_to_str(block.condition)}:"
        body = _block_to_lines(block, indent + 1, qualname_prefix)
        out = [header, body]
        for alt in block.alternates:
            out.append(_alternate_to_str(alt, indent, qualname_prefix))
        return "\n".join(out)
    if bt == BlockType.FOR:
        target = _expr_to_str(block.target) if block.target else "_"
        header = f"{pad}for {target} in {_expr_to_str(block.iterable)}:"
        return f"{header}\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if bt == BlockType.WHILE:
        header = f"{pad}while {_expr_to_str(block.condition)}:"
        return f"{header}\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if bt == BlockType.ELSE:
        return f"{pad}else:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if bt == BlockType.TRY:
        header = f"{pad}try:"
        body = _block_to_lines(block, indent + 1, qualname_prefix)
        out = [header, body]
        for alt in block.alternates:
            out.append(_alternate_to_str(alt, indent, qualname_prefix))
        return "\n".join(out)
    if bt == BlockType.EXCEPT:
        cond_str = ""
        if block.condition is not None:
            cond_str = " " + _expr_to_str(block.condition)
        if block.target is not None:
            cond_str += " as " + _expr_to_str(block.target)
        return f"{pad}except{cond_str}:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if bt == BlockType.FINALLY:
        return f"{pad}finally:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if bt == BlockType.WITH:
        head = _expr_to_str(block.iterable) if block.iterable is not None else "?"
        if block.target is not None:
            head += " as " + _expr_to_str(block.target)
        return f"{pad}with {head}:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if bt == BlockType.ASYNC_WITH:
        head = _expr_to_str(block.iterable) if block.iterable is not None else "?"
        if block.target is not None:
            head += " as " + _expr_to_str(block.target)
        return f"{pad}async with {head}:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    header = f"{pad}# <BlockType.{bt.name} (todo)>"
    return f"{header}\n{_block_to_lines(block, indent + 1, qualname_prefix)}"


def _alternate_to_str(block: ASTBlock, indent: int, qualname_prefix: str = "") -> str:
    """IF 的 alternates 链:ELSE/ELIF/EXCEPT/FINALLY。"""
    pad = _INDENT * indent
    if block.blktype == BlockType.ELSE:
        return f"{pad}else:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if block.blktype == BlockType.ELIF:
        return f"{pad}elif {_expr_to_str(block.condition)}:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if block.blktype == BlockType.EXCEPT:
        cond_str = ""
        if block.condition is not None:
            cond_str = " " + _expr_to_str(block.condition)
        if block.target is not None:
            cond_str += " as " + _expr_to_str(block.target)
        return f"{pad}except{cond_str}:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    if block.blktype == BlockType.FINALLY:
        return f"{pad}finally:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"
    return f"{pad}# alternate {block.blktype.name}:\n{_block_to_lines(block, indent + 1, qualname_prefix)}"


def _function_to_str(node: ASTFunction, indent: int) -> str:
    """def name(args): body。被 _inline_function 替代;此处只用作 ASTBlock 内非 STORE 场景的兜底。"""
    pad = _INDENT * indent
    keyword = "async def" if node.is_async else "def"
    args = list(node.args)
    if node.kwonly:
        args.append("*")
        args.extend(node.kwonly)
    args_str = ", ".join(args)
    return f"{pad}{keyword} {node.name}({args_str}):    # body in '{node.name}' section"


def _import_to_str(node: ASTImport, indent: int) -> str:
    pad = _INDENT * indent
    if node.names:
        names = ", ".join(n if a is None else f"{n} as {a}" for n, a in node.names)
        dots = "." * node.level
        return f"{pad}from {dots}{node.module} import {names}"
    return f"{pad}import {node.module}"


# ============= 表达式打印(singledispatch) =============

@singledispatch
def _expr_to_str(node: ASTNode) -> str:
    """兜底:节点类型未实现 → 给注释式占位,不崩。"""
    return f"<{type(node).__name__}>"


@_expr_to_str.register
def _(node: ASTObject) -> str:
    v = node.value
    if isinstance(v, PycCode):
        return f"<code {v.qualname}>"
    return repr(v)


@_expr_to_str.register
def _(node: ASTName) -> str:
    return node.name


@_expr_to_str.register
def _(node: ASTPushNull) -> str:
    """打印时不出现——CALL 应已消费它。出现则记一下,但不崩。"""
    return ""


@_expr_to_str.register
def _(node: ASTBinary) -> str:
    return f"({_expr_to_str(node.left)} {node.op.value} {_expr_to_str(node.right)})"


@_expr_to_str.register
def _(node: ASTUnary) -> str:
    sym = node.op.value
    sep = " " if sym == "not" else ""
    return f"({sym}{sep}{_expr_to_str(node.operand)})"


@_expr_to_str.register
def _(node: ASTCompare) -> str:
    return f"({_expr_to_str(node.left)} {node.op.value} {_expr_to_str(node.right)})"


_COMP_BRACES = {
    "<listcomp>": ("[", "]"),
    "<setcomp>": ("{", "}"),
    "<dictcomp>": ("{", "}"),
    "<genexpr>": ("(", ")"),
}


@_expr_to_str.register
def _(node: ASTCall) -> str:
    # comprehension `<def <listcomp>>(iterable)` 简化为 `[... for ... in iterable]` 占位
    if isinstance(node.func, ASTFunction) and node.func.name in _COMP_BRACES:
        lb, rb = _COMP_BRACES[node.func.name]
        iterable = _expr_to_str(node.args[0]) if node.args else "?"
        return f"{lb}... for ... in {iterable}{rb}"
    args = [_expr_to_str(a) for a in node.args]
    kwargs = [f"{k}={_expr_to_str(v)}" for k, v in node.kwargs]
    return f"{_expr_to_str(node.func)}({', '.join(args + kwargs)})"


@_expr_to_str.register
def _(node: ASTStarred) -> str:
    return f"{'**' if node.double else '*'}{_expr_to_str(node.value)}"


@_expr_to_str.register
def _(node: ASTAttribute) -> str:
    return f"{_expr_to_str(node.obj)}.{node.attr}"


@_expr_to_str.register
def _(node: ASTSubscript) -> str:
    return f"{_expr_to_str(node.obj)}[{_expr_to_str(node.key)}]"


@_expr_to_str.register
def _(node: ASTSlice) -> str:
    parts = []
    parts.append(_expr_to_str(node.start) if node.start else "")
    parts.append(_expr_to_str(node.stop) if node.stop else "")
    if node.step:
        parts.append(_expr_to_str(node.step))
    return ":".join(parts)


@_expr_to_str.register
def _(node: ASTTuple) -> str:
    items = ", ".join(_expr_to_str(i) for i in node.items)
    if len(node.items) == 1:
        return f"({items},)"
    return f"({items})"


@_expr_to_str.register
def _(node: ASTList) -> str:
    return f"[{', '.join(_expr_to_str(i) for i in node.items)}]"


@_expr_to_str.register
def _(node: ASTSet) -> str:
    if not node.items:
        return "set()"
    return f"{{{', '.join(_expr_to_str(i) for i in node.items)}}}"


@_expr_to_str.register
def _(node: ASTMap) -> str:
    if not node.items:
        return "{}"
    pairs = [f"{_expr_to_str(k)}: {_expr_to_str(v)}" for k, v in node.items]
    return f"{{{', '.join(pairs)}}}"


@_expr_to_str.register
def _(node: ASTFunction) -> str:
    """ASTFunction 在右值位置(STORE_NAME f = <ASTFunction>):打印为 `<def f>` 占位。
    真正的 `def f(...):` 打印由 build_all 把同名 code 段分开 render(printer.render_module 处理)。"""
    return f"<def {node.name}>"


@_expr_to_str.register
def _(node: ASTBoolOp) -> str:
    """短路 a and b / a or b / a and b and c。子项用 () 包,避免与外层运算混淆。"""
    return "(" + f" {node.op} ".join(_expr_to_str(v) for v in node.values) + ")"


@_expr_to_str.register
def _(node: ASTYield) -> str:
    if node.value is None:
        return "(yield)"
    return f"(yield {_expr_to_str(node.value)})"


@_expr_to_str.register
def _(node: ASTYieldFrom) -> str:
    return f"(yield from {_expr_to_str(node.value)})"


@_expr_to_str.register
def _(node: ASTAwait) -> str:
    return f"(await {_expr_to_str(node.value)})"


@_expr_to_str.register
def _(node: ASTRaise) -> str:
    """ASTRaise 在表达式位置(通常是 emit 给 stmt)。"""
    if node.exc is None:
        return "raise"
    if node.cause is not None:
        return f"raise {_expr_to_str(node.exc)} from {_expr_to_str(node.cause)}"
    return f"raise {_expr_to_str(node.exc)}"


@_expr_to_str.register
def _(node: ASTJoinedStr) -> str:
    """f"...":逐部分拼接。str 字面量直接 inline,ASTFormattedValue 经 _format_part 渲染。"""
    parts = []
    for p in node.parts:
        if isinstance(p, ASTObject) and isinstance(p.value, str):
            parts.append(p.value)
        else:
            parts.append(_format_part(p))
    return 'f"' + "".join(parts).replace('"', '\\"') + '"'


def _format_part(node: ASTNode) -> str:
    """f-string 单个插值的 {...} 部分:`{value!conv:spec}`。spec 如果是字符串字面量,inline 裸文本。"""
    if isinstance(node, ASTFormattedValue):
        inner = _expr_to_str(node.value)
        conv = f"!{node.conversion[0]}" if node.conversion else ""
        spec = _format_spec(node.spec) if node.spec is not None else ""
        return f"{{{inner}{conv}{spec}}}"
    return _expr_to_str(node)


def _format_spec(spec: ASTNode) -> str:
    """spec 写成 `:>10.2f` 形态:字面量字符串直接 inline(不 repr),其他表达式 fallback。"""
    if isinstance(spec, ASTObject) and isinstance(spec.value, str):
        return f":{spec.value}"
    return f":{_expr_to_str(spec)}"


@_expr_to_str.register
def _(node: ASTFormattedValue) -> str:
    """独立 ASTFormattedValue 作为表达式(`return f"{obj!r}"` 单插值优化掉 BUILD_STRING):
    包装为 f"{...}" 单段 f-string。"""
    return 'f"' + _format_part(node) + '"'


# ============= 整模块汇总 =============

def render_module(module_decompiled: dict[str, tuple[ASTBlock, list[str]]]) -> str:
    """把 ast_builder.build_all 的输出整成层次化 .py 源码:
    - 从 `<module>` 入口,把所有 `name = <def name>` 替换为嵌入的 `def name(...): body`
    - `name = __build_class__(<def name>, 'name', ...)` 替换为嵌入的 `class name: body`
    - import 序列合并成 `from M import a, b` / `import M`
    - 类作用域自动 __module__/__qualname__/__firstlineno__/__static_attributes__ 隐藏
    - 末尾 implicit `return None`(module / class 顶层) 隐藏
    - 未被 inline 的 section 在末尾以 `# --- qualname ---` 形式列出(罕见,如顶层独立 lambda)
    """
    global _ctx
    _ctx = _RenderContext(module_decompiled)
    try:
        # 入口 <module> — 若缺失退化为按顺序列出
        entry = "<module>"
        if entry not in module_decompiled:
            entry = next(iter(module_decompiled))
        block, warnings = module_decompiled[entry]
        _ctx.consumed.add(entry)
        lines: list[str] = []
        if warnings:
            for w in warnings[:5]:
                lines.append(f"# ! {w}")
            if len(warnings) > 5:
                lines.append(f"# ! ... {len(warnings) - 5} more warnings")
        lines.append(_block_to_lines(block, 0, qualname_prefix=entry))
        # 漏 inline 的 section(应该极少,通常是 lambda / 异常断链)
        leftovers = [q for q in module_decompiled if q not in _ctx.consumed]
        for q in leftovers:
            blk, wns = module_decompiled[q]
            lines.append("")
            lines.append(f"# --- unattached section: {q} ---")
            if wns:
                for w in wns[:3]:
                    lines.append(f"#   ! {w}")
            lines.append(_block_to_lines(blk, 0, qualname_prefix=q))
        return "\n".join(lines)
    finally:
        _ctx = None
