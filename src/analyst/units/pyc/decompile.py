from pathlib import Path

import pyc_decompile

PYC_DECOMPILE_WALL_S = 120.0  # 单次函数 worker 调用的物理墙钟，不新增设置键


def decompile_to_source(content_path: str) -> dict[str, object]:  # Result；同步函数 worker 入口
    return pyc_decompile.decompile_pyc(Path(content_path).read_bytes())
