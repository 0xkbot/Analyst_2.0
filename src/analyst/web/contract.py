SERVICE_STATUS_OK = "ok"
SERVICE_STATUS_NOT_FOUND = "not_found"
SERVICE_STATUS_INVALID = "invalid"


def build_invalid_result(messages: list[str]) -> dict[str, object]:  # Result
    return {"status": SERVICE_STATUS_INVALID, "messages": messages}


def build_not_found_result(messages: list[str]) -> dict[str, object]:  # Result
    return {"status": SERVICE_STATUS_NOT_FOUND, "messages": messages}
