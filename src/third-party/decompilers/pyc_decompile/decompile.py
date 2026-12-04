"""CPython 3.0-3.14 .pyc 反编译:自实现 marshal 解析、字节码迭代、AST 重建与源码打印,只用标准库。"""

# handlers 在导入时把 opcode handler 注册进 ast_builder 的派发表,必须先于任何反编译调用导入
from . import handlers  # noqa: F401
from .ast_builder import build_all
from .loader import MalformedPycError, load_pyc
from .printer import render_module


def decompile_pyc(data: bytes) -> dict[str, object]:  # Result
    try:
        source = render_module(build_all(load_pyc(data)))
    except MalformedPycError as exc:
        return {
            "status": False,
            "python_version_magic": data[:4].hex(),
            "detail": f"{type(exc).__name__}: {exc}",
        }
    return {"status": True, "source": source}
