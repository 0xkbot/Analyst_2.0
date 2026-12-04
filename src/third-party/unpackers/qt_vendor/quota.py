class MemberQuota:
    """按声明长度在读取或解压前核对调用方的 limits；拒绝说明交回调用方，由它写到自己契约的落点。"""

    def __init__(self, limits: dict) -> None:
        self.limits = limits
        self.members = 0
        self.total_bytes = 0
        # 成员数已满：之后的成员一律拒绝，读者据此停止遍历。
        self.full = False

    def admit(self, name: str, size: int) -> dict:  # Result {status} | {status, detail}
        if self.full or self.members >= self.limits["max_members"]:
            self.full = True
            return {"status": False, "detail": f"member count reached max_members={self.limits['max_members']}; this and later members were not obtained"}
        if size > self.limits["max_member_bytes"]:
            return {"status": False, "detail": f"declared size {size} exceeds max_member_bytes={self.limits['max_member_bytes']}; not obtained"}
        if self.total_bytes + size > self.limits["max_total_bytes"]:
            return {"status": False, "detail": f"declared size {size} exceeds the remaining max_total_bytes quota "
                                               f"{self.limits['max_total_bytes'] - self.total_bytes}; not obtained"}
        self.members += 1
        self.total_bytes += size
        return {"status": True}
