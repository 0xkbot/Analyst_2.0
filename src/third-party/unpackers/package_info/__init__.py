"""定制 7zz / unrar 解包时同次写出的包信息文件：开关与读取。契约见 docs/third-party/7zip.md 与 unrar.md。"""

import json
from pathlib import Path

SEVENZIP_INFO_SWITCH = "-zpkg"
UNRAR_INFO_SWITCH = "-ji"


def read_package_info(info_path: Path) -> dict:
    """{package?, items, is_closed}：package 是包级记录，items 是逐项记录，is_closed 表示目录已走完（有结束记录）。

    工具每写完一条记录就落盘；被中止的运行可能留下不以换行结束的半行，只读完整记录。
    """
    info = {"items": [], "is_closed": False}
    if not info_path.is_file():
        return info
    with info_path.open("rb") as info_file:
        for line in info_file:
            if not line.endswith(b"\n"):
                break
            record = json.loads(line)
            if record["record"] == "package":
                info["package"] = record
            elif record["record"] == "item":
                info["items"].append(record)
            else:
                info["is_closed"] = True
    return info
