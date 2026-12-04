import json

from analyst.core.graph.sqlite import Database
from analyst.core.settings import SECRET_SETTING_KEYS, SETTING_ENTRIES, build_settings


def build_settings_view(database: Database, username: str) -> dict:  # SettingsView
    rows = database.query_rows("SELECT overrides_json FROM settings_user WHERE username = ?", (username,))
    return _build_settings_view(json.loads(rows[0]["overrides_json"]))


def set_setting_override(database: Database, username: str, key: str, value: object) -> dict:  # SettingsView
    return _build_settings_view(database.settings.set_user_override(username, key, value))


def delete_setting_override(database: Database, username: str, key: str) -> dict:  # SettingsView
    return _build_settings_view(database.settings.delete_user_override(username, key))


def _build_settings_view(overrides: dict[str, object]) -> dict:  # SettingsView
    return {"settings": _project_secrets(build_settings(overrides, {})), "overrides": _project_secrets(overrides),
            "setting_entries": SETTING_ENTRIES}


def _project_secrets(values: dict[str, object]) -> dict[str, object]:
    return {key: {"has_secret": bool(value)} if key in SECRET_SETTING_KEYS else value for key, value in values.items()}
