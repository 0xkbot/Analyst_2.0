import time

from analyst.core.classify.contract import CONTAINER_FAMILIES


class BudgetLedger:
    def __init__(self, family: str, settings: dict[str, object]) -> None:
        self._complex_time_s = settings["time_complex_s"]
        self._complex_cost_milli = settings["cost_complex_milli"]
        if family in CONTAINER_FAMILIES:
            self._time_s = self._complex_time_s
            self._cost_milli = self._complex_cost_milli
        else:
            self._time_s = settings["time_normal_s"]
            self._cost_milli = settings["cost_normal_milli"]
        self._spent_cost_milli = 0
        self._started_at = time.monotonic()

    def set_complex_budget(self) -> None:
        self._time_s = self._complex_time_s
        self._cost_milli = self._complex_cost_milli

    def get_remaining_time_s(self) -> float:
        return max(0.0, self._time_s - (time.monotonic() - self._started_at))

    def get_remaining_cost_milli(self) -> int:
        return max(0, self._cost_milli - self._spent_cost_milli)

    # 上限 0 表示该维度不设上限：时间照常计时、花费照常记账，但不参与耗尽判定，也不向模型展示余量。
    def has_time_limit(self) -> bool:
        return self._time_s > 0

    def has_cost_limit(self) -> bool:
        return self._cost_milli > 0

    def is_time_exhausted(self) -> bool:
        return self.has_time_limit() and self.get_remaining_time_s() <= 0

    def is_budget_exhausted(self) -> bool:
        return self.is_time_exhausted() or (self.has_cost_limit() and self.get_remaining_cost_milli() <= 0)

    def describe_remaining(self) -> str:
        parts = ([f"{self.get_remaining_time_s():.1f} s remaining"] if self.has_time_limit() else []) + (
            [f"{self.get_remaining_cost_milli()} milli remaining"] if self.has_cost_limit() else [])
        return ", ".join(parts)

    def charge_cost(self, cost_milli: int) -> None:
        self._spent_cost_milli += cost_milli
