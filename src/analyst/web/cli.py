import argparse
import getpass
import sys
from pathlib import Path

from analyst.core.contract import build_utc_timestamp
from analyst.core.graph.sqlite import Database
from analyst.core.store.analysis_log import add_system_line, build_exception_detail
from analyst.core.store.content import ensure_database_path, remove_analysis_files

_EXIT_OK = 0
_EXIT_CRASHED = 1
_EXIT_REJECTED = 2


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m analyst.web.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("create-user", "reset-user-password", "delete-user"):
        command_parser = commands.add_parser(command)
        command_parser.add_argument("--data-root", type=Path, required=True)
        command_parser.add_argument("--username", required=True)
        if command != "delete-user":
            # 部署脚本建默认账号时直接给口令；不给时走终端安全输入并重复确认。
            command_parser.add_argument("--password")
    arguments = parser.parse_args()
    data_root = arguments.data_root.resolve()
    try:
        database = Database(ensure_database_path(data_root))
        if arguments.command == "create-user":
            password = _read_new_password(arguments.password)
            if not password["status"]:
                return _report_outcome(password)
            return _report_outcome(database.users.insert_user(arguments.username, password["password"]))
        rows = database.query_rows("SELECT user_id FROM users WHERE username = ?", (arguments.username,))
        if not rows:
            print(f"账号 {arguments.username} 不存在。", file=sys.stderr)
            return _EXIT_REJECTED
        if arguments.command == "reset-user-password":
            password = _read_new_password(arguments.password)
            if not password["status"]:
                return _report_outcome(password)
            return _report_outcome(database.users.set_user_password(rows[0]["user_id"], password["password"]))
        deletion = database.delete_user(rows[0]["user_id"])
        if deletion["status"]:
            for analysis_id in deletion["analysis_ids"]:
                remove_analysis_files(data_root, analysis_id)
        return _report_outcome(deletion)
    except Exception as exception:
        add_system_line(data_root, {"occurred_at": build_utc_timestamp(), "kind": "exception",
                                    "detail": build_exception_detail(exception)})
        return _EXIT_CRASHED


def _read_new_password(given_password: str | None) -> dict:  # Result：True → {password}；False → {detail}
    if given_password is not None:
        return {"status": True, "password": given_password}
    password = getpass.getpass("新口令：")
    if password != getpass.getpass("再次输入新口令："):
        return {"status": False, "detail": "两次输入的口令不一致。"}
    return {"status": True, "password": password}


def _report_outcome(outcome: dict[str, object]) -> int:
    if not outcome["status"]:
        print(outcome["detail"], file=sys.stderr)
        return _EXIT_REJECTED
    return _EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
