from abc import ABC, abstractmethod

from analyst.core.contract import StageId, TaskId

ANALYSIS_INVESTIGATE_UNIT_ID = "analysis.investigate"
USER_MESSAGES_LINE_KIND = "user_messages"
USER_QUESTION_LINE_KIND = "user_question"
# engine 入口已交付本次执行失败的 Issue；总控据此避免为问答执行重复写错误。
ENGINE_EXIT_REPORTED_FAILURE = 2

UNIT_STATUS_SUCCESS = "success"
UNIT_STATUS_FAILED = "failed"
UNIT_STATUS_CANCEL = "cancel"
UNIT_STATUSES = frozenset({UNIT_STATUS_SUCCESS, UNIT_STATUS_FAILED, UNIT_STATUS_CANCEL})

class DeterministicUnit(ABC):
    unit_id: str  # 类型级身份，写 <domain>.<verb>；family 归属与执行顺序由 L4 Route 表拥有

    @abstractmethod
    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        """source_task_id 是真实发起归属，根准备为 None。"""


# Route · tuple[str, ...]，每项是实际 unit_id；确定性前缀在对象物化时执行，适用时末项为专属 ReAct（docs/modules/L3-runtime/state.md）

# Page 在还有下一窗时把续窗说明写在截断处：带 content 的结果写成 content 末行，其余结果写成 has_more 字段值。
HAS_MORE_LINE = "# has_more: this window is truncated here; call again with the same arguments for the next window"

UNIT_MODE_WORK = "work"
UNIT_MODE_RECONCILE = "reconcile"
UNIT_MODE_REPORT_ONLY = "report_only"

# TaskView · dict：新 Task 为 {}；driver 启动 LLM 前写 analysis_stage_id / analysis_unit_id（docs/modules/L3-runtime/state.md）
# DependencyTaskResult · dict：{edge_id, task_id, verdict: Verdict}
# DependencyBlocked · dict：{edge_id, task_id, reason: str}
