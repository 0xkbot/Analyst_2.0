import json

import analyst.core.runtime.state as state
from analyst.core.contract import (
    AUTHENTICODE_STATUS_INVALID,
    AUTHENTICODE_STATUS_UNSIGNED,
    AUTHENTICODE_STATUS_VALID,
    StageId,
    TaskId,
)
from analyst.core.llm.prompt import escape_line_value
from analyst.core.sandbox.launcher import FENCE_ALLOW_NETWORK
from analyst.core.store.content import OSSLSIGNCODE_PATH

_VERIFY_LIMITS = {"wall_s": 30.0, "cpu_s": 30.0, "memory_bytes": 2 * 1024 ** 3, "file_size_bytes": 1024 ** 3,
                  "fence": FENCE_ALLOW_NETWORK}
_PUBLISHED_RECEIPT_KEYS = ("detail", "signatures", "integrity", "trust", "timestamp", "revocation", "publisher")


async def verify_authenticode(source_task_id: TaskId | None, stage_id: StageId) -> None:
    """定制 osslsigncode 验签，把可判定的结论与回执字段原子保存到 authenticode_*。"""
    relative_path = state.g_file_graph.get_stage(stage_id)["relative_path"]
    content_path = str((state.g_content_dir / relative_path).absolute())
    execution = await state.g_process_pool.run_child({
        "argv": [OSSLSIGNCODE_PATH, "verify", "-in", content_path], "limits": _VERIFY_LIMITS, "cwd": "/", "env": {}})
    diagnostics = execution["diagnostics"]
    authenticode_status = None
    if "stdout" not in execution:
        detail = "未读到 osslsigncode 的完整 stdout"
    else:
        # 回执由定制 osslsigncode 按契约写出，是合法 JSON 即可直接使用。
        try:
            receipt = json.loads(execution["stdout"])
        except ValueError as exception:
            detail = f"stdout 不是 JSON：{exception}"
        else:
            if receipt["success"]:
                authenticode_status = AUTHENTICODE_STATUS_VALID
            elif receipt["signatures"]:
                authenticode_status = AUTHENTICODE_STATUS_INVALID
            elif receipt["integrity"] == "not_present":
                authenticode_status = AUTHENTICODE_STATUS_UNSIGNED
            else:
                detail = f"验签在读取签名前失败：{receipt['detail']}"
    if authenticode_status is None:
        diagnostics = (*diagnostics, {"source": "units.signature.authenticode", "message": "Authenticode 验签结论未取得", "detail": (
            f"{detail}\nexit_code: {execution.get('exit_code')}\nstdout: {execution.get('stdout')!r}")})
    state.add_diagnostic_lines(source_task_id, diagnostics, relative_path)
    if authenticode_status is not None:
        await state.g_file_graph.save_stage_file_view(stage_id, {
            "authenticode_status": authenticode_status,
            **{f"authenticode_{key}": receipt[key] for key in _PUBLISHED_RECEIPT_KEYS}})


_AUTHENTICODE_LABELS = {AUTHENTICODE_STATUS_VALID: "valid signature", AUTHENTICODE_STATUS_INVALID: "invalid signature",
                        AUTHENTICODE_STATUS_UNSIGNED: "confirmed unsigned"}


def render_authenticode_lines(file_view: dict) -> list[str]:
    """原生、.NET 与安装器预览共用的 File information 验签行；值在这里转义，未取得时行内即是说明。"""
    if "authenticode_status" not in file_view:
        return ["Authenticode: verification not obtained; this does not show that the file is unsigned"]
    status = file_view["authenticode_status"]
    if status == AUTHENTICODE_STATUS_UNSIGNED:
        return [f"Authenticode: {_AUTHENTICODE_LABELS[status]}"]
    lines = [f"Authenticode: {_AUTHENTICODE_LABELS[status]}; "
             f"integrity {file_view['authenticode_integrity']}, trust {file_view['authenticode_trust']}, "
             f"timestamp {file_view['authenticode_timestamp']}, revocation {file_view['authenticode_revocation']} (unknown means not evaluated)"]
    lines.append(f"Authenticode detail: {escape_line_value(file_view['authenticode_detail'])}")
    for signature in file_view["authenticode_signatures"]:
        identity = " / ".join(part for part in (signature["publisher"]["common_name"], signature["publisher"]["organization"]) if part)
        lines.append(f"Signer: {escape_line_value(identity)}; {'verified' if signature['verified'] else 'not verified'}; "
                     f"integrity {signature['integrity']}; trust {signature['trust']}; "
                     f"timestamp {signature['timestamp']}; revocation {signature['revocation']}")
    return lines
