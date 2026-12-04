# 函数 worker 侧：PE / ELF / Mach-O 解析入口共用的字节熵与私有 Result 装配。
import numpy

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK


def measure_entropy(data: bytes, file_offset: int, file_size: int) -> float | None:
    """声明范围完整落在输入内时返回 Shannon 熵；越界返回 None，由调用方省略 entropy 并写 detail。"""
    if file_offset < 0 or file_offset + file_size > len(data):
        return None
    if file_size == 0:
        return 0.0
    counts = numpy.bincount(numpy.frombuffer(data, dtype=numpy.uint8, count=file_size, offset=file_offset),
                            minlength=256)
    probabilities = counts[counts > 0] / file_size
    return max(float(-(probabilities * numpy.log2(probabilities)).sum()), 0.0) if len(probabilities) > 1 else 0.0


def build_parse_result(infos: dict, strings: list[dict] | None, details: list[str]) -> dict[str, object]:
    if not infos:
        return {"status": TOOL_STATUS_FAILED, "detail": "；".join(details)}
    result: dict[str, object] = {"status": TOOL_STATUS_LIMITED if details else TOOL_STATUS_OK, "infos": infos}
    if strings is not None:
        result["strings"] = strings
    if details:
        result["detail"] = "；".join(details)
    return result

