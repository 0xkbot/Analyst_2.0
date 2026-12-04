import base64
import hashlib
import hmac
import json

from analyst.core.contract import UserId
from analyst.core.graph.sqlite import Database, is_password_correct
from analyst.web.contract import SERVICE_STATUS_OK, build_invalid_result

SESSION_COOKIE_NAME = "analyst_session"

_INVALID_SESSION_MESSAGE = "会话无效或已失效。"


def _build_user_view(user: dict) -> dict[str, object]:  # UserView
    return {"user_id": user["user_id"], "username": user["username"], "created_at": user["created_at"]}


def _build_session_cookie(user_id: UserId, session_generation: int, signing_key: bytes) -> str:
    payload = json.dumps({"session_generation": session_generation, "user_id": user_id},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    body = _encode_base64url(payload)
    return f"{body}.{_encode_base64url(_sign_session_body(body, signing_key))}"


def get_session_user(database: Database, cookie_value: str, signing_key: bytes) -> dict[str, object]:  # Result
    parts = cookie_value.split(".")
    if len(parts) != 2:
        return build_invalid_result([_INVALID_SESSION_MESSAGE])
    body, signature = parts
    # 比较的是签名的 base64url 文本：不先解码外部字节，非法字符与填充差异都自然判不等。
    expected_signature = _encode_base64url(_sign_session_body(body, signing_key))
    if not hmac.compare_digest(expected_signature.encode("ascii"), signature.encode("utf-8")):
        return build_invalid_result([_INVALID_SESSION_MESSAGE])
    # 签名相符即是 _build_session_cookie 写下的固定体。
    session = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    rows = database.query_rows("SELECT * FROM users WHERE user_id = ?", (session["user_id"],))
    if not rows or rows[0]["session_generation"] != session["session_generation"]:
        return build_invalid_result([_INVALID_SESSION_MESSAGE])
    return {"status": SERVICE_STATUS_OK, "user": _build_user_view(rows[0])}


def login_user(database: Database, username: str, password: str, signing_key: bytes) -> dict[str, object]:  # Result
    rows = database.query_rows("SELECT * FROM users WHERE username = ?", (username,))
    if not rows or not is_password_correct(password, rows[0]["password_hash"]):
        return build_invalid_result(["用户名或口令错误。"])
    user = rows[0]
    return {"status": SERVICE_STATUS_OK, "user": _build_user_view(user),
            "session_cookie": _build_session_cookie(user["user_id"], user["session_generation"], signing_key)}


def change_user_password(database: Database, user_id: UserId, current_password: str,
                         new_password: str, signing_key: bytes) -> dict[str, object]:  # Result
    rows = database.query_rows("SELECT * FROM users WHERE user_id = ?", (user_id,))
    if not rows:
        return build_invalid_result([_INVALID_SESSION_MESSAGE])
    if not is_password_correct(current_password, rows[0]["password_hash"]):
        return build_invalid_result(["当前口令不正确。"])
    updated = database.users.set_user_password(user_id, new_password)
    if not updated["status"]:
        return build_invalid_result([updated["detail"]])
    return {"status": SERVICE_STATUS_OK,
            "session_cookie": _build_session_cookie(user_id, updated["session_generation"], signing_key)}


def _sign_session_body(body: str, signing_key: bytes) -> bytes:
    return hmac.new(signing_key, body.encode("utf-8"), hashlib.sha256).digest()


def _encode_base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
