from pathlib import Path

import offline_scylla

# 函数 worker 直接导入本模块；与依赖 runtime.state 的 pe.py 分开，避免 state → registry → 单元的导入环。
# 重建整份映像的内存与 CPU 开销留在 worker，engine 线程只做只读布局判定。


def rebuild_memory_image(source_path: str, target_path: str, api_pointers: list[dict]) -> dict:
    # Result：True 时 target_path 已完整写成，另带库交回的 import_slot_count 或 import_detail
    rebuild = offline_scylla.rebuild_image(Path(source_path).read_bytes(), api_pointers)
    if not rebuild["status"]:
        return {"status": False}
    content = rebuild["data"]
    target = Path(target_path)
    try:
        target.write_bytes(content)
    except BaseException:
        # A half-written target must not be published by a caller that never sees this call return.
        target.unlink(missing_ok=True)
        raise
    return {key: value for key, value in rebuild.items() if key != "data"}
