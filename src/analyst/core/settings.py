_SETTING_CATEGORY_ANALYSIS = "analysis"
_SETTING_CATEGORY_INPUT = "input"
_SETTING_CATEGORY_UNIT = "unit"
_SETTING_CATEGORY_PROMPT = "prompt"
_SETTING_CATEGORY_LLM = "llm"

_SETTING_VALUE_KIND_BOOL = "bool"
_SETTING_VALUE_KIND_INT = "int"
_SETTING_VALUE_KIND_STR = "str"

DIALECT_OPENAI = "openai"
DIALECT_DEEPSEEK = "deepseek"
DIALECT_QWEN = "qwen"
DIALECT_GLM = "glm"
DIALECT_GENERIC = "generic"

REASONING_EFFORT_OFF = "off"

SCRIPT_WATCHDOG_MARGIN_S = 5.0

# 各项取值范围与校验规则见 docs/modules/L1-foundation/model/settings.md；后端只合并与读取。
SETTING_ENTRIES = [
    {"key": "time_normal_s", "category": _SETTING_CATEGORY_ANALYSIS, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
    {"key": "time_complex_s", "category": _SETTING_CATEGORY_ANALYSIS, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
    {"key": "cost_normal_milli", "category": _SETTING_CATEGORY_ANALYSIS, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
    {"key": "cost_complex_milli", "category": _SETTING_CATEGORY_ANALYSIS, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
    {"key": "deep_analyze_signed", "category": _SETTING_CATEGORY_ANALYSIS, "value_kind": _SETTING_VALUE_KIND_BOOL, "secret": False, "default": False},
    {"key": "engine_timeout_s", "category": _SETTING_CATEGORY_ANALYSIS, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 7200},
    {"key": "initial_command", "category": _SETTING_CATEGORY_INPUT, "value_kind": _SETTING_VALUE_KIND_STR, "secret": False},
    {"key": "script_wall_s", "category": _SETTING_CATEGORY_UNIT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 120},
    {"key": "emulation_wall_s", "category": _SETTING_CATEGORY_UNIT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 120},
    {"key": "session_operation_deadline_s", "category": _SETTING_CATEGORY_UNIT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 180},
    {"key": "session_open_deadline_s", "category": _SETTING_CATEGORY_UNIT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 1800},
    {"key": "format_parse_wall_s", "category": _SETTING_CATEGORY_UNIT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 90},
    {"key": "working_context_tokens", "category": _SETTING_CATEGORY_PROMPT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 750000},
    {"key": "initial_command_max_percent", "category": _SETTING_CATEGORY_PROMPT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 25},
    {"key": "call_budget_s", "category": _SETTING_CATEGORY_PROMPT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 600},
    {"key": "eviction_trigger_percent", "category": _SETTING_CATEGORY_PROMPT, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 70},
    {"key": "base_url", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_STR, "secret": False},
    {"key": "model_name", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_STR, "secret": False},
    {"key": "api_key", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_STR, "secret": True},
    {"key": "dialect", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_STR, "secret": False, "default": DIALECT_GENERIC},
    {"key": "reasoning_effort", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_STR, "secret": False, "default": REASONING_EFFORT_OFF},
    {"key": "stream", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_BOOL, "secret": False, "default": False},
    {"key": "price_input_milli_per_million_tokens", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
    {"key": "price_cached_input_milli_per_million_tokens", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
    {"key": "price_output_milli_per_million_tokens", "category": _SETTING_CATEGORY_LLM, "value_kind": _SETTING_VALUE_KIND_INT, "secret": False, "default": 0},
]
# 读回设置时只报告是否已配置、不回显值的键。
SECRET_SETTING_KEYS = frozenset(setting_entry["key"] for setting_entry in SETTING_ENTRIES if setting_entry["secret"])


def build_settings(
    user_overrides: dict[str, object],
    analysis_overrides: dict[str, object],
) -> dict[str, object]:  # Settings
    defaults = {setting_entry["key"]: setting_entry["default"] for setting_entry in SETTING_ENTRIES if "default" in setting_entry}
    return defaults | user_overrides | analysis_overrides
