import re
from datetime import datetime, timezone
from typing import TypedDict

AnalysisId = str
UserId = str
NodeId = str
StageId = str
EdgeId = str
TaskId = str
CallId = str

ANALYSIS_ID_PREFIX = "analysis_id"
USER_ID_PREFIX = "user_id"
NODE_ID_PREFIX = "node_id"
STAGE_ID_PREFIX = "stage_id"
_EDGE_ID_PREFIX = "edge_id"
TASK_ID_PREFIX = "task_id"
CALL_ID_PREFIX = "call_id"

ROOT_TASK_ID = "task_id:0"
ROOT_NODE_ID = "node_id:0"

# int(n, 16) alone would also accept uppercase, sign, whitespace and underscores; fullmatch also rejects a trailing newline.
_ID_NUMBER_PATTERN = re.compile(r"[0-9a-f]+")


def build_utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_id(prefix: str, number: int) -> str:
    return f"{prefix}:{number:x}"


def read_id_number(id_value: str) -> int:
    return int(id_value.split(":")[1], 16)


def normalize_id(id_value: str, prefix: str) -> str | None:
    type_id, _, numbers = id_value.partition(":")
    segments = numbers.split("_")
    if type_id != prefix or len(segments) != (3 if prefix == _EDGE_ID_PREFIX else 1):
        return None
    if not all(_ID_NUMBER_PATTERN.fullmatch(segment) for segment in segments):
        return None
    return f"{prefix}:" + "_".join(f"{int(segment, 16):x}" for segment in segments)


def build_edge_id(source_id: str, target_id: str, relationship_number: int) -> EdgeId:
    return f"{_EDGE_ID_PREFIX}:{read_id_number(source_id):x}_{read_id_number(target_id):x}_{relationship_number:x}"


def split_edge_id(edge_id: EdgeId) -> dict:  # {source_number, target_number, relationship_number}
    source_number, target_number, relationship_number = edge_id.split(":")[1].split("_")
    return {"source_number": int(source_number, 16), "target_number": int(target_number, 16),
            "relationship_number": int(relationship_number, 16)}


def build_edge_sort_key(edge_id: EdgeId) -> tuple[int, int, int]:
    """按 (source, target, relationship) 编号排序边的键。"""
    edge_numbers = split_edge_id(edge_id)
    return edge_numbers["source_number"], edge_numbers["target_number"], edge_numbers["relationship_number"]


TOOL_STATUS_OK = "ok"
TOOL_STATUS_LIMITED = "limited"
TOOL_STATUS_FAILED = "failed"


class Diagnostic(TypedDict):
    source: str
    message: str
    detail: str


ISSUE_KIND_WARN = "warn"
ISSUE_KIND_ERROR = "error"

RAW_CODE_ARCHITECTURE_X86 = "x86"
RAW_CODE_ARCHITECTURE_X64 = "x64"
RAW_CODE_ARCHITECTURE_ARM = "arm"
RAW_CODE_ARCHITECTURE_ARM64 = "arm64"
RAW_CODE_ARCHITECTURE_X86_16 = "x86-16"
RAW_CODE_ARCHITECTURES = frozenset({RAW_CODE_ARCHITECTURE_X86, RAW_CODE_ARCHITECTURE_X64,
                                    RAW_CODE_ARCHITECTURE_ARM, RAW_CODE_ARCHITECTURE_ARM64, RAW_CODE_ARCHITECTURE_X86_16})
# 没有仿真来源时的装载基址：16 位实模式代码是 MBR / VBR 引导代码，BIOS 固定把它装到 0x7C00。
RAW_CODE_BASE_ADDRESSES = {RAW_CODE_ARCHITECTURE_X86: 0, RAW_CODE_ARCHITECTURE_X64: 0, RAW_CODE_ARCHITECTURE_ARM: 0,
                           RAW_CODE_ARCHITECTURE_ARM64: 0, RAW_CODE_ARCHITECTURE_X86_16: 0x7C00}

# file_view.authenticode_status 的闭集：L4 验签单元写入，L3 任务准入与文件排序读取。
AUTHENTICODE_STATUS_VALID = "valid"
AUTHENTICODE_STATUS_INVALID = "invalid"
AUTHENTICODE_STATUS_UNSIGNED = "unsigned"
