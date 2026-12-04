"""函数 worker 入口：只依赖标准库与 analyst.core.contract，不得导入 engine 侧模块。"""
import codecs
import re
from pathlib import Path

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_OK

# UTF-8 BOM 先判；FF FE 00 00（UTF-32LE）按 UTF-16LE 解出 NUL，由控制字符检查拒绝。
_BOM_ENCODINGS = ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16le"), (codecs.BOM_UTF16_BE, "utf-16be"))
# Unicode Cc 全集（C0、DEL、C1）去掉制表、换行、换页、回车。
_REJECTED_CONTROL_PATTERN = re.compile("[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")


def parse_text_infos(content_path: str) -> dict[str, object]:  # Result
    data = Path(content_path).read_bytes()
    encoding = next((name for bom, name in _BOM_ENCODINGS if data.startswith(bom)), "utf-8")
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError as error:
        return {"status": TOOL_STATUS_FAILED, "detail": f"按 {encoding} 严格解码失败：{error}"}
    if rejected := _REJECTED_CONTROL_PATTERN.search(text):
        return {"status": TOOL_STATUS_FAILED, "detail": (
            f"按 {encoding} 解码后第 {rejected.start()} 个字符是不接受的控制字符 U+{ord(rejected.group()):04X}")}
    return {"status": TOOL_STATUS_OK, "infos": {"encoding": encoding}}
