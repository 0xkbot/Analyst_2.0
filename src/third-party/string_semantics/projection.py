import heapq
import re
from collections import Counter
from collections.abc import Callable, Container

import regex
import wordninja
from wordfreq import zipf_frequency

from string_semantics.categories import (
    TEXT_CATEGORY_COMMAND,
    TEXT_CATEGORY_NETWORK,
    TEXT_CATEGORY_OTHER,
    TEXT_CATEGORY_PATH,
    TEXT_CATEGORY_REGISTRY,
    list_text_matches,
)
from string_semantics.grouping import TEXT_GROUP_KIND_SIMILAR_TEXT, group_items
from string_semantics.libraries import contains_library_source_path, is_library_message, remove_library_source_paths
from string_semantics.library_text import LIBRARY_PARTS, LIBRARY_PREFIXES, LIBRARY_VALUES
from string_semantics.symbols import is_symbol_text

_CATEGORY_WEIGHTS = {
    TEXT_CATEGORY_NETWORK: 40.0, TEXT_CATEGORY_REGISTRY: 40.0, TEXT_CATEGORY_COMMAND: 35.0,
    TEXT_CATEGORY_PATH: 25.0, TEXT_CATEGORY_OTHER: 0.0,
}
_EXTRA_MATCH_BONUS = 5.0
_EXTRA_MATCH_CAP = 10.0
_WORD_WEIGHT = 10.0
# 样板与公共基础设施域名只降内容分的一部分：公共服务地址仍可能是样本实际使用的端点。
_BOILERPLATE_FACTOR = 0.5
_LENGTH_WEIGHT = 4.0
_LENGTH_SATURATION = 64

_MIN_WORD_COUNT = 2
_MIN_WORD_CHARS = 3
# zipf 3.5 ≈ 每百万词 3 次：低于这条的是拼写碎片与缩写。
_MIN_WORD_ZIPF = 3.5
# 六个字母以上才拆拼接词：短 token 交给 wordninja 只会被切成两个更短的伪词。
_MIN_SPLIT_CHARS = 6
_MIN_WORD_COVERAGE = 0.7
_SHORT_PUNCTUATION_RUN_RE = regex.compile(r"(?<!\p{P})\p{P}{1,2}(?!\p{P})")
_ALPHA_TOKEN_RE = re.compile(rf"[A-Za-z]{{{_MIN_WORD_CHARS},}}")

_MAX_ITEMS_PER_CATEGORY = 100
# 覆盖键权重：具体分支（注册域、路径前两层、命令程序）比类型标签更值得新开；同一键每重复一次收益减半。
# 原值本身不是覆盖键：否则每个只差数字的变体都拿到永不饱和的新信息奖励。
_COVERAGE_CATEGORY_WEIGHT = 0.5
_BRANCH_WEIGHT = 1.0
_SIMILAR_GROUP_WEIGHT = 0.5
_SATURATION_FACTOR = 0.5
# 覆盖全部饱和后仍保留的基础收益份额：高优先级事实不因同类已选就归零，但让位给新分支。
_NOVELTY_FLOOR = 0.05


def _build_phrase_pattern(phrases: tuple[str, ...]) -> re.Pattern[str]:
    """按前缀树合并的字面量交替：上千条片段平铺成 a|b|c 时，re 在每个位置逐条尝试，Go 的几十 KB 拼接块要跑数秒。"""
    trie: dict = {}
    for phrase in phrases:
        node = trie
        for character in phrase.lower():
            node = node.setdefault(character, {})
        node[""] = {}

    def render(node: dict) -> str:
        if list(node) == [""]:
            return ""
        alternatives = []
        for character, child in node.items():
            if not character:
                continue
            # 没有分叉也没有终点的单链并成一段字面量：递归深度只随分叉点增长，上千字符的整句不会撞到递归上限。
            literal = character
            while len(child) == 1 and "" not in child:
                (next_character, child), = child.items()
                literal += next_character
            alternatives.append(re.escape(literal) + render(child))
        body = alternatives[0] if len(alternatives) == 1 else "(?:" + "|".join(alternatives) + ")"
        return "(?:" + body + ")?" if "" in node else body

    return re.compile(render(trie), re.IGNORECASE)


_BOILERPLATE_RE = _build_phrase_pattern(LIBRARY_PARTS)
# 比的是注册域本身，不是子串：子串匹配下 `evilmicrosoft.com` 也算。只降排序，不是过滤或安全白名单。
_INFRASTRUCTURE_DOMAINS = frozenset({
    "microsoft.com", "windowsupdate.com", "msftncsi.com", "msn.com", "live.com", "office.com", "windows.com",
    "w3.org", "xmlsoap.org", "openxmlformats.org", "oasis-open.org", "purl.org", "ietf.org", "iana.org",
    "unicode.org", "apache.org", "mozilla.org", "python.org", "nodejs.org", "npmjs.com", "openssl.org",
    "curl.se", "haxx.se", "qt.io", "qt-project.org", "chromium.org", "googlesource.com", "sqlite.org",
    "google.com", "googleapis.com", "gstatic.com", "android.com", "apple.com", "adobe.com", "intel.com", "nvidia.com",
    "digicert.com", "verisign.com", "thawte.com", "geotrust.com", "entrust.net", "globalsign.com", "globalsign.net",
    "sectigo.com", "comodoca.com", "usertrust.com", "godaddy.com", "starfieldtech.com", "amazontrust.com",
    "letsencrypt.org", "identrust.com", "symantec.com", "rapidssl.com", "certum.pl", "actalis.it", "quovadisglobal.com",
})


def project_strings(
    items: list[dict],
    values: dict[int, str],
    measure_value: Callable[[str], int],
    budget_bytes: int,
    item_limit: int,
    filter_text: bool,
    filter_symbols: bool,
    dependencies: frozenset[str],
    order_key: Callable[[dict], tuple],
) -> dict:
    """{lines: 展示行 [{value, item_index}], unselected: 有展示资格但未入选的候选数}；item_index 是该行展示的 items 下标。"""
    if not values:
        return {"lines": [], "unselected": 0}
    ranked, shown_from, analyses = _rank_items(items, values, filter_text, filter_symbols, dependencies, order_key)
    records = [{"value": items[position]["value"], "category": analyses[items[position]["value"]]["category"]}
               for position in ranked]
    shown = {index: values[shown_from[position]] for index, position in enumerate(ranked) if position in shown_from}
    groups = group_items(records)
    for group in groups:
        # 同值成员只在展示值确有差异（如长字符串引用的定位）时各占一个代表。
        group["display_limit"] = len({shown[position] for position in group["member_indices"] if position in shown})
    item_costs = {position: measure_value(value) for position, value in shown.items()}
    selected, candidate_count = _select_positions(records, groups, item_costs, analyses, budget_bytes, item_limit)
    lines: dict[str, int] = {}
    for position in selected:
        lines.setdefault(shown[position], ranked[position])
    return {"lines": [{"value": value, "item_index": item_index} for value, item_index in lines.items()],
            "unselected": candidate_count - len(selected)}


def rank_strings(
    items: list[dict],
    displayable: Container[int],
    filter_text: bool,
    filter_symbols: bool,
    dependencies: frozenset[str],
    order_key: Callable[[dict], tuple],
) -> list[int]:
    return _rank_items(items, displayable, filter_text, filter_symbols, dependencies, order_key)[0]


def _rank_items(
    items: list[dict],
    displayable: Container[int],
    filter_text: bool,
    filter_symbols: bool,
    dependencies: frozenset[str],
    order_key: Callable[[dict], tuple],
) -> tuple[list[int], dict[int, int], dict[str, dict]]:  # (保留项下标按阅读顺序, 保留项 → 首个可展示的同身份下标, 原值分析)
    kept: dict[tuple[int, str, str], int] = {}
    shown_from: dict[int, int] = {}
    for position, item in enumerate(items):
        first = kept.setdefault((item["file_offset"], item["encoding"], item["value"]), position)
        if position in displayable:
            shown_from.setdefault(first, position)
    word_measures: dict[str, tuple[int, int]] = {}
    analyses: dict[str, dict] = {}
    for position in kept.values():
        value = items[position]["value"]
        if value not in analyses:
            analyses[value] = _analyze_value(value, filter_text, filter_symbols, dependencies, word_measures)

    def read_segment(position: int) -> tuple[bool, str]:
        analysis = analyses[items[position]["value"]]
        return position not in shown_from or not analysis["eligible"], analysis["category"]

    def read_rank_key(position: int) -> tuple:
        item = items[position]
        analysis = analyses[item["value"]]
        return (read_segment(position)[0], not analysis["admitted"], -analysis["score"],
                item["file_offset"], item["encoding"], analysis["category"], item["value"])

    # 不可展示的排在最后；同一展示资格、同类别的连续区段内按调用方顺序键稳定重排，区段顺序与边界不变。
    reordered: list[int] = []
    run: list[int] = []
    for position in sorted(kept.values(), key=read_rank_key):
        if run and read_segment(position) != read_segment(run[0]):
            reordered.extend(sorted(run, key=lambda member: order_key(items[member])))
            run = []
        run.append(position)
    reordered.extend(sorted(run, key=lambda member: order_key(items[member])))
    return reordered, shown_from, analyses


def _analyze_value(value: str, filter_text: bool, filter_symbols: bool, dependencies: frozenset[str],
                   word_measures: dict[str, tuple[int, int]]) -> dict:
    """一个不同原值的类型、覆盖分支、基础优先级与阅读资格只看正文，与两个开关无关；开关只决定展示资格 eligible。"""
    matches = list_text_matches(value)
    category = next(iter(matches))
    score = _CATEGORY_WEIGHTS[category] + min(_EXTRA_MATCH_CAP, _EXTRA_MATCH_BONUS * max(len(matches) - 1, 0))
    lowered = value.strip().lower()
    whole_boilerplate = (lowered in LIBRARY_VALUES or lowered.startswith(LIBRARY_PREFIXES)
                         or is_library_message(value.strip()))
    # 混在正文中的库源码路径按样板片段剔除。
    boilerplate = (whole_boilerplate or _BOILERPLATE_RE.search(value) is not None
                   or contains_library_source_path(value))
    if boilerplate or not matches.get(TEXT_CATEGORY_NETWORK, set()).isdisjoint(_INFRASTRUCTURE_DOMAINS):
        score *= _BOILERPLATE_FACTOR
    words, coverage = _measure_words(value, word_measures)
    score += _WORD_WEIGHT * coverage + _LENGTH_WEIGHT * min(len(value), _LENGTH_SATURATION) / _LENGTH_SATURATION
    content_matches = matches
    if boilerplate:
        # 混有样板片段的正文只按剔除样板后的实际内容准入：独立端点、路径或参数仍保留阅读资格；整条固定正文不留内容。
        remainder = "" if whole_boilerplate else _BOILERPLATE_RE.sub(" ", remove_library_source_paths(value))
        content_matches = list_text_matches(remainder)
        words, coverage = _measure_words(remainder, word_measures)
    admitted = TEXT_CATEGORY_OTHER not in content_matches or (words >= _MIN_WORD_COUNT and coverage >= _MIN_WORD_COVERAGE)
    return {"category": category, "matches": matches, "score": score, "admitted": admitted,
            "eligible": (not filter_text or admitted) and not (filter_symbols and is_symbol_text(value, dependencies))}


def _measure_words(value: str, word_measures: dict[str, tuple[int, int]]) -> tuple[int, float]:
    words = 0
    covered = 0
    # 数字和未识别字符也占用正文，不能靠删去它们把偶然命中的短词放大成完整词义；
    # 连续不超过两个的标点（冒号、括号、选项连字符）不计入分母，三个及以上的连续标点是分隔线或填充，仍计入。
    characters = sum(not char.isspace() for char in value) - sum(
        len(run) for run in _SHORT_PUNCTUATION_RUN_RE.findall(value))
    for token in _ALPHA_TOKEN_RE.findall(value):
        lowered = token.lower()
        if lowered not in word_measures:
            word_measures[lowered] = _measure_word_token(lowered)
        token_words, token_covered = word_measures[lowered]
        words += token_words
        covered += token_covered
    return words, covered / characters if characters else 0.0


def _measure_word_token(token: str) -> tuple[int, int]:
    parts = ([token] if len(token) < _MIN_SPLIT_CHARS or zipf_frequency(token, "en") >= _MIN_WORD_ZIPF
             else wordninja.split(token))
    recognized = [part for part in parts if len(part) >= _MIN_WORD_CHARS
                  and zipf_frequency(part.lower(), "en") >= _MIN_WORD_ZIPF]
    return len(recognized), sum(map(len, recognized))


def _select_positions(
    records: list[dict],
    groups: list[dict],
    item_costs: dict[int, int],
    analyses: dict[str, dict],
    budget_bytes: int,
    item_limit: int,
) -> tuple[list[int], int]:
    group_of = {position: index for index, group in enumerate(groups) for position in group["member_indices"]}
    candidates = {}
    for position in sorted(item_costs):
        group_index = group_of[position]
        analysis = analyses[records[position]["value"]]
        if groups[group_index]["display_limit"] == 0 or not analysis["eligible"]:
            continue
        keys = []
        for category, branches in analysis["matches"].items():
            keys.append((("category", category), _COVERAGE_CATEGORY_WEIGHT))
            keys.extend((("branch", category, branch), _BRANCH_WEIGHT) for branch in branches)
        if groups[group_index]["kind"] == TEXT_GROUP_KIND_SIMILAR_TEXT:
            keys.append((("group", group_index), _SIMILAR_GROUP_WEIGHT))
        candidates[position] = {"base": 1.0 + analysis["score"], "keys": keys}

    coverage: Counter[tuple] = Counter()
    group_counts: Counter[int] = Counter()
    category_counts: Counter[str] = Counter()
    # 相似组内同一原值只展示一次，重复位置不再占名额。
    shown_values: set[tuple[int, str]] = set()
    chosen: list[int] = []
    remaining = budget_bytes

    def compute_ratio(position: int) -> float:
        candidate = candidates[position]
        total = sum(weight for _, weight in candidate["keys"])
        novelty = sum(weight * _SATURATION_FACTOR ** coverage[key] for key, weight in candidate["keys"]) / total if total else 1.0
        return candidate["base"] * (_NOVELTY_FLOOR + (1 - _NOVELTY_FLOOR) * novelty) / item_costs[position]

    # 惰性贪心：覆盖只会饱和，存下的比值是上界。
    heap = [(-compute_ratio(position), position) for position in candidates]
    heapq.heapify(heap)
    while heap and len(chosen) < item_limit:
        _, position = heapq.heappop(heap)
        record = records[position]
        group_index = group_of[position]
        group = groups[group_index]
        if (position in chosen or category_counts[record["category"]] >= _MAX_ITEMS_PER_CATEGORY
                or group_counts[group_index] >= group["display_limit"]
                or (group_index, record["value"]) in shown_values):
            continue
        cost = item_costs[position]
        if cost > remaining:
            continue
        ratio = compute_ratio(position)
        if heap and (-ratio, position) > heap[0]:
            heapq.heappush(heap, (-ratio, position))
            continue
        remaining -= cost
        chosen.append(position)
        category_counts[record["category"]] += 1
        if group["kind"] == TEXT_GROUP_KIND_SIMILAR_TEXT:
            shown_values.add((group_index, record["value"]))
        for key, _ in candidates[position]["keys"]:
            coverage[key] += 1
        group_counts[group_index] += 1
    return sorted(chosen), len(candidates)
