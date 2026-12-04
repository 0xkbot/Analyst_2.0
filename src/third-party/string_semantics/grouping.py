import re

from string_semantics.categories import TEXT_CATEGORY_NETWORK, TEXT_CATEGORY_PATH, read_public_suffix

TEXT_GROUP_KIND_SINGLE = "single"
TEXT_GROUP_KIND_EXACT_VALUE = "exact_value"
TEXT_GROUP_KIND_SIMILAR_TEXT = "similar_text"

# 变量 = 两侧不接字母数字、且含数字的整段十六进制词（GUID 段、哈希、地址），其余十进制数字段。
# 变量边界在原文识别，避免删除分隔符后把多个数字或十六进制词拼成一个变量；比较键是变量之间删除分隔符后的固定正文。
_VARIABLE_RUN_RE = re.compile(r"(?<![0-9A-Za-z])(?=[0-9A-Fa-f]*[0-9])[0-9A-Fa-f]+(?![0-9A-Za-z])|[0-9]+")
_SEPARATOR_RUN_RE = re.compile(r"[\s_./\\:;|,\-]+")
# 除变量外至少要剩这么多固定字符：纯数字、纯哈希只剩变量，彼此没有共同文本可言。
_MIN_PATTERN_LITERAL_CHARS = 3
# 目录前缀 = 到最后一个分隔符为止的原文；末段非空才是目录下的条目。
_DIRECTORY_ENTRY_RE = re.compile(r"(.*[\\/])([^\\/]+)")


def group_items(items: list[dict]) -> list[dict]:
    # 分类是原值的纯函数，按 (category, value) 分桶即不跨类型。
    by_value: dict[tuple[str, str], list[int]] = {}
    for index, item in enumerate(items):
        by_value.setdefault((item["category"], item["value"]), []).append(index)
    by_pattern: dict[tuple, list[tuple[str, str]]] = {}
    for identity in by_value:
        literal_parts = tuple(_SEPARATOR_RUN_RE.sub("", part) for part in _VARIABLE_RUN_RE.split(identity[1]))
        if sum(map(len, literal_parts)) >= _MIN_PATTERN_LITERAL_CHARS:
            by_pattern.setdefault((identity[0], *literal_parts), []).append(identity)
    groups: list[dict] = []
    _collect_similar_groups(by_pattern.values(), by_value, groups)
    # 数字模式之外按组件边界：路径以同一目录前缀（原文）下的末段区分，裸域名以「子域 + 注册名 + .」为前缀、公共后缀区分。
    by_prefix: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for identity in by_value:
        prefix = _read_component_prefix(*identity)
        if prefix is not None and len(_SEPARATOR_RUN_RE.sub("", prefix)) >= _MIN_PATTERN_LITERAL_CHARS:
            by_prefix.setdefault((identity[0], prefix), []).append(identity)
    _collect_similar_groups(by_prefix.values(), by_value, groups)
    for indices in by_value.values():
        kind = TEXT_GROUP_KIND_EXACT_VALUE if len(indices) > 1 else TEXT_GROUP_KIND_SINGLE
        groups.append({"kind": kind, "member_indices": indices})
    groups.sort(key=lambda group: group["member_indices"][0])
    return groups


def _collect_similar_groups(buckets, by_value: dict[tuple[str, str], list[int]], groups: list[dict]) -> None:
    for identities in buckets:
        if len(identities) < 2:
            continue
        indices = sorted(index for identity in identities for index in by_value.pop(identity))
        groups.append({"kind": TEXT_GROUP_KIND_SIMILAR_TEXT, "member_indices": indices})


def _read_component_prefix(category: str, value: str) -> str | None:
    if category == TEXT_CATEGORY_PATH:
        entry = _DIRECTORY_ENTRY_RE.fullmatch(value)
        return entry.group(1) if entry is not None else None
    if category == TEXT_CATEGORY_NETWORK:
        suffix = read_public_suffix(value)
        return value[:-len(suffix)] if suffix is not None else None
    return None
