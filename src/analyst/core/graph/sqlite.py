import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from analyst.core.contract import (
    ANALYSIS_ID_PREFIX,
    USER_ID_PREFIX,
    AnalysisId,
    UserId,
    build_utc_timestamp,
)
from analyst.core.graph.contract import (
    ANALYSIS_STATUS_CANCELLED,
    ANALYSIS_STATUS_COMPLETED,
    ANALYSIS_STATUS_FAILED,
    ANALYSIS_STATUS_QUEUED,
    ANALYSIS_STATUS_RUNNING,
)
from analyst.core.store.content import build_upload_path, create_analysis_dir

_SCHEMA_PATH = Path(__file__).with_name("schema.sql")
_BUSY_TIMEOUT_MS = 30000
_SCRYPT_N = 2 ** 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16

_ANALYSIS_COLUMNS = ("analysis_id", "sample_file_name", "root_sha256", "root_md5", "root_size", "owner_id",
                     "created_at", "status")
_OPTIONAL_ANALYSIS_COLUMNS = ("finished_at", "root_type", "verdict_label")
# create_analysis 追加查重条件，insert_analysis 追加 RETURNING；两者绑定同一组值。
_INSERT_QUEUED_ANALYSIS_SQL = (
    "INSERT INTO analyses(analysis_id, sample_file_name, root_sha256, root_md5, root_size, owner_id,"
    " created_at, custom_parameters_json, status) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?")


def _open_connection(database_path: Path) -> sqlite3.Connection:
    # isolation_level=None 把事务边界交给显式 BEGIN；foreign_keys 与 busy_timeout 是每连接属性。
    connection = sqlite3.connect(database_path, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


@contextmanager
def _open_write_transaction(database_path: Path) -> Iterator[sqlite3.Connection]:
    with closing(_open_connection(database_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        with connection:
            yield connection


def _take_next_id(connection: sqlite3.Connection, id_type: str, prefix: str) -> str:
    number = connection.execute(
        "UPDATE sequences SET last = last + 1 WHERE id_type = ? RETURNING last", (id_type,)).fetchone()["last"]
    return f"{prefix}:{number:x}"


def build_analysis(row: sqlite3.Row | dict) -> dict:  # Analysis
    analysis = {column: row[column] for column in _ANALYSIS_COLUMNS}
    analysis["custom_parameters"] = json.loads(row["custom_parameters_json"])
    for column in _OPTIONAL_ANALYSIS_COLUMNS:
        if row[column] is not None:
            analysis[column] = row[column]
    return analysis


def _build_password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)


def _build_password_hash(password: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    return f"{salt.hex()}${_build_password_digest(password, salt).hex()}"


def is_password_correct(password: str, password_hash: str) -> bool:
    salt, digest = password_hash.split("$")
    return hmac.compare_digest(_build_password_digest(password, bytes.fromhex(salt)), bytes.fromhex(digest))


class Database:
    def __init__(self, database_path: Path) -> None:
        self._database_path = database_path
        with closing(_open_connection(database_path)) as connection:
            connection.executescript(_SCHEMA_PATH.read_text(encoding="utf-8"))
            connection.execute("PRAGMA journal_mode=WAL")
        self.analyses = AnalysisTable(database_path)
        self.users = UserTable(database_path)
        self.settings = SettingsTable(database_path)

    def query_rows(self, sql: str, parameters: tuple) -> list[dict]:
        return self.query_rows_batch([(sql, parameters)])[0]

    def query_page(self, sql: str, parameters: tuple, offset: int, limit: int) -> dict:  # {items, total}
        sql = sql.rstrip().removesuffix(";")
        # 分页窗口按位置追加在业务参数之后。
        items, counts = self.query_rows_batch([
            (f"SELECT * FROM ({sql}) LIMIT ? OFFSET ?", (*parameters, limit, offset)),
            (f"SELECT COUNT(*) AS total FROM ({sql})", parameters),
        ])
        return {"items": items, "total": counts[0]["total"]}

    def query_rows_batch(self, queries: list[tuple[str, tuple]]) -> list[list[dict]]:
        with closing(_open_connection(self._database_path)) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            with connection:
                return [[dict(row) for row in connection.execute(sql, parameters)] for sql, parameters in queries]

    def delete_user(self, user_id: UserId) -> dict[str, object]:  # Result
        with _open_write_transaction(self._database_path) as connection:
            analysis_ids = [row["analysis_id"] for row in connection.execute(
                "SELECT analysis_id FROM analyses WHERE owner_id = ?", (user_id,))]
            deleted = connection.execute("DELETE FROM users WHERE user_id = ?", (user_id,)).rowcount == 1
        if not deleted:
            return {"status": False, "detail": f"账号 {user_id} 不存在。"}
        return {"status": True, "analysis_ids": analysis_ids}


class AnalysisTable:
    def __init__(self, database_path: Path) -> None:
        self._database_path = database_path

    def requeue_interrupted(self) -> None:
        with _open_write_transaction(self._database_path) as connection:
            connection.execute(
                "UPDATE analyses SET status = ?, finished_at = NULL, root_type = NULL, verdict_label = NULL"
                " WHERE status = ?", (ANALYSIS_STATUS_QUEUED, ANALYSIS_STATUS_RUNNING))

    def _take_analysis_id(self) -> AnalysisId:
        with _open_write_transaction(self._database_path) as connection:
            return _take_next_id(connection, "analysis", ANALYSIS_ID_PREFIX)

    def create_analysis(self, data_root: Path, incoming_upload_path: Path, sample_file_name: str,
                        root_sha256: str, root_md5: str, root_size: int, owner_id: UserId,
                        custom_parameters: dict[str, object]) -> dict[str, object]:
        analysis_id = self._take_analysis_id()
        analysis_dir = create_analysis_dir(data_root, analysis_id)
        # created 只在插行提交后为真；其余出口（查重命中或任何异常）都回收本次目录。
        created = False
        try:
            os.replace(incoming_upload_path, build_upload_path(analysis_dir))
            with _open_write_transaction(self._database_path) as connection:
                inserted = connection.execute(
                    _INSERT_QUEUED_ANALYSIS_SQL + " WHERE NOT EXISTS"
                    " (SELECT 1 FROM analyses WHERE owner_id = ? AND root_sha256 = ?)",
                    (analysis_id, sample_file_name, root_sha256, root_md5, root_size, owner_id, build_utc_timestamp(),
                     json.dumps(custom_parameters), ANALYSIS_STATUS_QUEUED, owner_id, root_sha256),
                ).rowcount == 1
                # 号是无前导零小写十六进制、前缀恒定：先比长度再比文本即数值序。
                row = connection.execute(
                    "SELECT * FROM analyses WHERE owner_id = ? AND root_sha256 = ?"
                    " ORDER BY created_at, length(analysis_id), analysis_id LIMIT 1",
                    (owner_id, root_sha256)).fetchone()
            created = inserted
        finally:
            if not created:
                shutil.rmtree(analysis_dir)
        return {"analysis": build_analysis(row), "created": created}

    def insert_analysis(self, data_root: Path, source_upload_path: Path, sample_file_name: str,
                        root_sha256: str, root_md5: str, root_size: int, owner_id: UserId,
                        custom_parameters: dict[str, object]) -> dict[str, object]:  # Result
        analysis_id = self._take_analysis_id()
        analysis_dir = create_analysis_dir(data_root, analysis_id)
        inserted = False
        try:
            try:
                os.link(source_upload_path, build_upload_path(analysis_dir))
            except FileNotFoundError:
                # 目标目录刚由本方法建立，此处缺失只可能是源输入已被删除。
                return {"status": False, "detail": f"源输入 {source_upload_path} 已不存在。"}
            with _open_write_transaction(self._database_path) as connection:
                row = connection.execute(
                    _INSERT_QUEUED_ANALYSIS_SQL + " RETURNING *",
                    (analysis_id, sample_file_name, root_sha256, root_md5, root_size, owner_id, build_utc_timestamp(),
                     json.dumps(custom_parameters), ANALYSIS_STATUS_QUEUED),
                ).fetchone()
            inserted = True
        finally:
            if not inserted:
                shutil.rmtree(analysis_dir)
        return {"status": True, "analysis": build_analysis(row)}

    def set_root_type(self, analysis_id: AnalysisId, root_type: str) -> None:
        with _open_write_transaction(self._database_path) as connection:
            connection.execute("UPDATE analyses SET root_type = ? WHERE analysis_id = ?", (root_type, analysis_id))

    def delete_analysis(self, analysis_id: AnalysisId) -> bool:
        with _open_write_transaction(self._database_path) as connection:
            return connection.execute("DELETE FROM analyses WHERE analysis_id = ?", (analysis_id,)).rowcount == 1

    def claim_next_queued_analysis(self) -> dict[str, object]:  # Result
        with _open_write_transaction(self._database_path) as connection:
            row = connection.execute(
                "UPDATE analyses SET status = ? WHERE analysis_id = (SELECT analysis_id FROM analyses WHERE status = ?"
                " ORDER BY length(analysis_id), analysis_id LIMIT 1) RETURNING analysis_id",
                (ANALYSIS_STATUS_RUNNING, ANALYSIS_STATUS_QUEUED)).fetchone()
        if row is None:
            return {"status": False}
        return {"status": True, "analysis_id": row["analysis_id"]}

    def mark_cancelled(self, analysis_id: AnalysisId, finished_at: str) -> dict[str, object]:  # Result
        with _open_write_transaction(self._database_path) as connection:
            connection.execute(
                "UPDATE analyses SET status = ?, finished_at = ? WHERE analysis_id = ? AND status IN (?, ?)",
                (ANALYSIS_STATUS_CANCELLED, finished_at, analysis_id, ANALYSIS_STATUS_QUEUED, ANALYSIS_STATUS_RUNNING))
            row = connection.execute("SELECT * FROM analyses WHERE analysis_id = ?", (analysis_id,)).fetchone()
        if row is None:
            return {"status": False, "detail": f"分析 {analysis_id} 不存在。"}
        return {"status": True, "analysis": build_analysis(row)}

    def mark_completed(self, analysis_id: AnalysisId, finished_at: str, verdict_label: str) -> None:
        with _open_write_transaction(self._database_path) as connection:
            connection.execute(
                "UPDATE analyses SET status = ?, finished_at = ?, verdict_label = ? WHERE analysis_id = ? AND status = ?",
                (ANALYSIS_STATUS_COMPLETED, finished_at, verdict_label, analysis_id, ANALYSIS_STATUS_RUNNING))

    def mark_failed(self, analysis_id: AnalysisId, finished_at: str) -> None:
        with _open_write_transaction(self._database_path) as connection:
            connection.execute(
                "UPDATE analyses SET status = ?, finished_at = ? WHERE analysis_id = ? AND status = ?",
                (ANALYSIS_STATUS_FAILED, finished_at, analysis_id, ANALYSIS_STATUS_RUNNING))


class UserTable:
    def __init__(self, database_path: Path) -> None:
        self._database_path = database_path

    def insert_user(self, username: str, password: str) -> dict[str, object]:  # Result
        password_hash = _build_password_hash(password)
        try:
            with _open_write_transaction(self._database_path) as connection:
                user_id = _take_next_id(connection, "user", USER_ID_PREFIX)
                row = connection.execute(
                    "INSERT INTO users(user_id, username, created_at, password_hash) VALUES(?, ?, ?, ?) RETURNING *",
                    (user_id, username, build_utc_timestamp(), password_hash)).fetchone()
                connection.execute("INSERT INTO settings_user(username, overrides_json) VALUES(?, '{}')", (username,))
        except sqlite3.IntegrityError:
            # 唯一可触发的约束是 username UNIQUE；整个事务回滚，号段推进一并撤销。
            return {"status": False, "detail": f"用户名 {username} 已被占用。"}
        return {"status": True, "user": dict(row)}

    def set_user_password(self, user_id: UserId, password: str) -> dict[str, object]:  # Result
        password_hash = _build_password_hash(password)
        with _open_write_transaction(self._database_path) as connection:
            row = connection.execute(
                "UPDATE users SET password_hash = ?, session_generation = session_generation + 1"
                " WHERE user_id = ? RETURNING *", (password_hash, user_id)).fetchone()
        if row is None:
            return {"status": False, "detail": f"账号 {user_id} 不存在。"}
        return {"status": True, **dict(row)}

    def increment_session_generation(self, user_id: UserId) -> int:
        with _open_write_transaction(self._database_path) as connection:
            return connection.execute(
                "UPDATE users SET session_generation = session_generation + 1 WHERE user_id = ?"
                " RETURNING session_generation", (user_id,)).fetchone()["session_generation"]


class SettingsTable:
    def __init__(self, database_path: Path) -> None:
        self._database_path = database_path

    def set_user_override(self, username: str, key: str, value: object) -> dict[str, object]:
        with _open_write_transaction(self._database_path) as connection:
            overrides = _read_user_overrides(connection, username)
            overrides[key] = value
            _write_user_overrides(connection, username, overrides)
        return overrides

    def delete_user_override(self, username: str, key: str) -> dict[str, object]:
        with _open_write_transaction(self._database_path) as connection:
            overrides = _read_user_overrides(connection, username)
            overrides.pop(key, None)
            _write_user_overrides(connection, username, overrides)
        return overrides


def _read_user_overrides(connection: sqlite3.Connection, username: str) -> dict[str, object]:
    return json.loads(connection.execute(
        "SELECT overrides_json FROM settings_user WHERE username = ?", (username,)).fetchone()["overrides_json"])


def _write_user_overrides(connection: sqlite3.Connection, username: str, overrides: dict[str, object]) -> None:
    connection.execute("UPDATE settings_user SET overrides_json = ? WHERE username = ?",
                       (json.dumps(overrides), username))
