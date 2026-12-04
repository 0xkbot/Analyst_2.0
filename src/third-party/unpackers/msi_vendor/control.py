"""MSI control tables and inline scripts; bytes remain evidence, never relational keys or paths."""

SEQUENCE_TABLES = (
    "InstallExecuteSequence",
    "InstallUISequence",
    "AdminExecuteSequence",
    "AdminUISequence",
    "AdvtExecuteSequence",
)
CONTROL_TABLES = frozenset({"CustomAction", *SEQUENCE_TABLES, "Registry", "ServiceInstall", "ServiceControl", "Property"})
# CustomAction.Type 低 3 位是基本动作；代码类动作的 0x30 位是来源类别，内联脚本（5/6 + 0x20）的正文在 Target 列。
_BASE_LABELS = {1: "dll", 2: "exe", 3: "text_data", 5: "jscript", 6: "vbscript", 7: "nested_install"}
_SOURCE_LABELS = {0x00: "binary", 0x10: "file", 0x20: "directory_or_inline", 0x30: "property"}
_CODE_BASES = frozenset({1, 2, 5, 6})
_REGISTRY_ROOTS = {-1: "HKCU/HKLM(ALLUSERS)", 0: "HKCR", 1: "HKCU", 2: "HKLM", 3: "HKU"}
_SERVICE_TYPE_BITS = {
    0x01: "SERVICE_KERNEL_DRIVER",
    0x02: "SERVICE_FILE_SYSTEM_DRIVER",
    0x10: "SERVICE_WIN32_OWN_PROCESS",
    0x20: "SERVICE_WIN32_SHARE_PROCESS",
    0x100: "SERVICE_INTERACTIVE_PROCESS",
}
_START_TYPES = {
    0: "SERVICE_BOOT_START", 1: "SERVICE_SYSTEM_START", 2: "SERVICE_AUTO_START",
    3: "SERVICE_DEMAND_START", 4: "SERVICE_DISABLED",
}
_ERROR_CONTROLS = {0: "SERVICE_ERROR_IGNORE", 1: "SERVICE_ERROR_NORMAL", 2: "SERVICE_ERROR_SEVERE", 3: "SERVICE_ERROR_CRITICAL"}
_ERROR_CONTROL_VITAL = 0x8000
_SERVICE_EVENT_BITS = {
    0x01: "msidbServiceControlEventStart",
    0x02: "msidbServiceControlEventStop",
    0x08: "msidbServiceControlEventDelete",
    0x10: "msidbServiceControlEventUninstallStart",
    0x20: "msidbServiceControlEventUninstallStop",
    0x80: "msidbServiceControlEventUninstallDelete",
}
# Component.Attributes 0x4 / 0x20：KeyPath 指 Registry 或 ODBCDataSource 行，而非 File 行。
_KEY_PATH_NOT_FILE = 0x24


def render_msi_control(
    tables: dict[str, list[dict]], member_names: dict[str, str]
) -> tuple[str, list[tuple[str, str | bytes]]]:
    scripts: list[tuple[str, str | bytes]] = []
    sections = [("CustomAction", _render_custom_actions(tables.get("CustomAction", []), member_names, scripts))]
    for table in SEQUENCE_TABLES:
        rows = sorted(
            (row for row in tables.get(table, []) if isinstance(row.get("Sequence"), int)),
            key=lambda row: row["Sequence"],
        )
        sections.append((table, [_join_fields(str(row["Sequence"]), _quote_field("action", row.get("Action")),
                                              _quote_field("condition", row.get("Condition"))) for row in rows]))
    sections.append(("Registry", [_render_registry(row) for row in tables.get("Registry", [])]))
    sections.append(("ServiceInstall", _render_service_installs(tables, member_names)))
    sections.append(("ServiceControl", [_render_service_control(row) for row in tables.get("ServiceControl", [])]))
    sections.append(("Property", [_join_fields(_quote_field("property", row.get("Property")), _quote_field("value", row.get("Value")))
                                  for row in tables.get("Property", [])]))
    blocks = ["\n".join([f"[{table}]", *lines]) for table, lines in sections if lines]
    text = "\n\n".join(blocks) + "\n" if blocks else ""
    return text, scripts


def _render_custom_actions(
    rows: list[dict], member_names: dict[str, str], scripts: list[tuple[str, str | bytes]]
) -> list[str]:
    lines = []
    for index, row in enumerate(rows):
        action = row.get("Action") or ""
        action_type = row.get("Type")
        source = row.get("Source") or ""
        target = row.get("Target") or ""
        if not isinstance(action_type, int):
            lines.append(_join_fields(_quote_field("action", action), "type=null", _quote_field("source", source), _quote_field("target", target)))
            continue
        base = action_type & 0x07
        source_kind = action_type & 0x30
        fields = [_quote_field("action", action), f"type=0x{action_type:x}", f"base={_BASE_LABELS.get(base, base)}"]
        if base in _CODE_BASES:
            fields.append(f"source_kind={_SOURCE_LABELS[source_kind]}")
        flags = _list_flags(action_type)
        if flags:
            fields.append(f"flags={','.join(flags)}")
        fields.append(_quote_field("source", source))
        if base in (5, 6) and source_kind == 0x20 and target:
            # Row index gives unknown or duplicate action names a stable, distinct output name.
            script_name = f"customaction_{index}_{_sanitize_name(action) if isinstance(action, str) else 'bytes'}.{'js' if base == 5 else 'vbs'}"
            scripts.append((script_name, target))
            fields.append(f"script_member={script_name}")
        else:
            fields.append(_quote_field("target", target))
            if base in _CODE_BASES and source_kind == 0x00 and isinstance(source, str) and source:
                fields.append(_quote_field("member", f"Binary.{source}"))
            elif base in _CODE_BASES and source_kind == 0x10 and isinstance(source, str) and source:
                if source in member_names:
                    fields.append(_quote_field("member", member_names[source]))
        lines.append("\t".join(fields))
    return lines


def _render_registry(row: dict) -> str:
    # Name 为空写入键的默认值；Name 为 + / - / * 时是键的创建删除标记，照原文呈现。
    root = row.get("Root")
    name = row.get("Name")
    return _join_fields(
        _quote_field("registry", row.get("Registry")),
        f"root={_REGISTRY_ROOTS.get(root, root) if isinstance(root, int) else root}",
        f"key={row.get('Key') or ''!r}",
        f"name={name!r}" if name else "name=(default)",
        _quote_field("value", row.get("Value")),
        _quote_field("component", row.get("Component_")),
    )


def _render_service_installs(tables: dict[str, list[dict]], member_names: dict[str, str]) -> list[str]:
    key_paths = {
        row.get("Component"): row.get("KeyPath")
        for row in tables.get("Component", [])
        if isinstance(row.get("Component"), str) and isinstance(row.get("KeyPath"), str)
        and not (row.get("Attributes") or 0) & _KEY_PATH_NOT_FILE
    }
    lines = []
    for row in tables.get("ServiceInstall", []):
        component = row.get("Component_") or ""
        key_path = key_paths.get(component) if isinstance(component, str) else None
        binary = member_names.get(key_path) if isinstance(key_path, str) else None
        start_type = row.get("StartType")
        lines.append(_join_fields(
            _quote_field("name", row.get("Name")),
            _quote_field("display", row.get("DisplayName")),
            f"type={_name_bits(row.get('ServiceType'), _SERVICE_TYPE_BITS)}",
            f"start={_START_TYPES.get(start_type, start_type) if isinstance(start_type, int) else start_type}",
            f"error_control={_render_error_control(row.get('ErrorControl'))}",
            _quote_field("arguments", row.get("Arguments")),
            _quote_field("account", row.get("StartName")),
            _quote_field("component", component),
            _quote_field("member", binary),
        ))
    return lines


def _render_service_control(row: dict) -> str:
    wait = row.get("Wait")
    return _join_fields(
        _quote_field("name", row.get("Name")),
        f"event={_name_bits(row.get('Event'), _SERVICE_EVENT_BITS)}",
        _quote_field("arguments", row.get("Arguments")),
        f"wait={wait}" if wait is not None else "",
        _quote_field("component", row.get("Component_")),
    )


def _render_error_control(value: object) -> str:
    if not isinstance(value, int) or value & ~(_ERROR_CONTROL_VITAL | 0x3):
        return str(value)
    name = _ERROR_CONTROLS[value & 0x3]
    return f"{name}|msidbServiceInstallErrorControlVital" if value & _ERROR_CONTROL_VITAL else name


def _name_bits(value: object, names: dict[int, str]) -> str:
    """按位拆出常量名；拆不出的剩余位以十六进制保留，0 或 NULL 原样呈现。"""
    if not isinstance(value, int) or value <= 0:
        return str(value)
    parts = [name for bit, name in names.items() if value & bit]
    rest = value & ~sum(bit for bit in names if value & bit)
    if rest:
        parts.append(f"0x{rest:x}")
    return "|".join(parts)


def _quote_field(label: str, value: object) -> str:
    if value is None:
        return f"{label}=null"
    return f"{label}={repr(value) if isinstance(value, (str, bytes)) else value!s}"


def _join_fields(*fields: str) -> str:
    return "\t".join(field for field in fields if field)


def _list_flags(action_type: int) -> list[str]:
    flags = []
    if action_type & 0x400:
        flags.append("deferred")
        if action_type & 0x100:
            flags.append("rollback")
        if action_type & 0x200:
            flags.append("commit")
    if action_type & 0x800:
        flags.append("no_impersonate")
    if action_type & 0x40:
        flags.append("continue")
    if action_type & 0x80:
        flags.append("async")
    return flags


def _sanitize_name(name: str) -> str:
    return "".join(character if character.isalnum() or character in "._-" else "_" for character in name)
