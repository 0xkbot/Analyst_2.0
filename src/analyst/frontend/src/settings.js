export const setting_copy = {
  base_url: ["OpenAI 兼容地址", "模型服务的 API 基地址。"],
  model_name: ["远端模型名称", "填写接入端提供的模型 ID。"],
  api_key: ["API 密钥", "支持多个密钥，以英文逗号分隔；每次启动分析进程时轮流使用。留空保留已保存密钥；保存后仅显示凭证状态。"],
  dialect: ["协议方言", "选择接入端使用的请求与用量协议。"],
  reasoning_effort: ["推理强度", "off 关闭推理，其余选项为低、中、高。"],
  stream: ["流式请求", "默认关闭。开启后，普通对话与历史压缩均使用流式请求。"],
  price_input_milli_per_million_tokens: [
    "普通输入单价",
    "每百万输入 token 的千分之一元价格；允许为 0。",
  ],
  price_cached_input_milli_per_million_tokens: [
    "缓存输入单价",
    "每百万缓存输入 token 的千分之一元价格；允许为 0。",
  ],
  price_output_milli_per_million_tokens: [
    "输出单价",
    "每百万输出 token 的千分之一元价格，包含推理 token；允许为 0。",
  ],
  time_normal_s: ["普通分析目标时长", "普通样本的时间预算，单位秒；0 表示不设上限。"],
  time_complex_s: [
    "复杂分析目标时长",
    "复杂样本的时间预算，单位秒；0 表示不设上限，设限时不能小于普通时长。",
  ],
  cost_normal_milli: ["普通分析金额预算", "千分之一元，1000 表示 ¥1；0 表示不设上限。"],
  cost_complex_milli: ["复杂分析金额预算", "千分之一元；0 表示不设上限，设限时不能小于普通预算。"],
  deep_analyze_signed: [
    "深析有效签名文件",
    "显式提交时继续调查已通过签名验证的独立对象；自动提交始终跳过有效签名文件。",
  ],
  engine_timeout_s: ["分析进程时限", "分析引擎进程的墙钟上限，单位秒。"],
  initial_command: [
    "初始命令",
    "可选。指定分析目标和约束，保留原文；长度受上下文百分比约束。",
  ],
  script_wall_s: ["单次脚本时限", "一次脚本执行的墙钟上限，单位秒。"],
  emulation_wall_s: ["单次仿真时限", "受控仿真的墙钟上限，单位秒。"],
  session_operation_deadline_s: [
    "跨进程操作截止时间",
    "必须至少比脚本时限多 5 秒。",
  ],
  session_open_deadline_s: [
    "会话打开时限",
    "长会话打开的墙钟上限（含 IDB 首建自动分析），单位秒。",
  ],
  format_parse_wall_s: [
    "基础解析时限",
    "一次文本识别、基础解析或文档抽取的墙钟上限，单位秒。",
  ],
  working_context_tokens: [
    "工作上下文",
    "每轮希望维持的 token 数；所有长度百分比与驱逐触发线的分母。",
  ],
  initial_command_max_percent: [
    "初始命令长度",
    "工作上下文的 1–99%，按 UTF-8 字节保守估算。",
  ],
  call_budget_s: ["单次模型调用预算", "连接与读取等待时限，单位秒；流式读取按等待下一块数据的时间计算。"],
  eviction_trigger_percent: ["历史驱逐触发线", "工作上下文的 1–99%。"],
};
export const setting_options = {
  dialect: ["generic", "openai", "deepseek", "qwen", "glm"],
  reasoning_effort: ["off", "low", "medium", "high"],
};
// 预算上限 0 表示不设限，与价格一样允许为 0；其余 int 设置必须是正整数。
const BUDGET_LIMIT_KEYS = new Set([
  "time_normal_s",
  "time_complex_s",
  "cost_normal_milli",
  "cost_complex_milli",
]);
function allowsZero(key) {
  return key.startsWith("price_") || BUDGET_LIMIT_KEYS.has(key);
}

export function cast_setting(item, value) {
  if (item.value_kind === "int") return value === "" ? NaN : Number(value);
  return value;
}

function setting_label(key) {
  return setting_copy[key]?.[0] ?? key;
}

export function validate_settings(view, values, complete) {
  const issues = [];
  const directory = new Map(view.setting_entries.map((item) => [item.key, item]));
  for (const [key, value] of Object.entries(values)) {
    const item = directory.get(key);
    if (!item) {
      issues.push({ key, message: "未知设置。" });
      continue;
    }
    if (item.secret && typeof value === "object") {
      if (complete && !value.has_secret) issues.push({ key, message: "尚未配置。" });
      continue;
    }
    if (item.value_kind === "bool" && typeof value !== "boolean")
      issues.push({ key, message: "必须是布尔值。" });
    if (
      item.value_kind === "str" &&
      (typeof value !== "string" || !value.trim())
    )
      issues.push({ key, message: "必须是非空字符串。" });
    if (
      item.value_kind === "int" &&
      (!Number.isSafeInteger(value) || value < (allowsZero(key) ? 0 : 1))
    )
      issues.push({ key, message: `必须是${allowsZero(key) ? "非负" : "正"}整数。` });
    if (key.endsWith("_percent") && !(value >= 1 && value <= 99))
      issues.push({ key, message: "须在 1–99% 之间。" });
    if (setting_options[key] && !setting_options[key].includes(value))
      issues.push({ key, message: "的取值不在目录约束中。" });
  }
  if (complete)
    for (const item of view.setting_entries)
      if (!Object.hasOwn(values, item.key) && item.key !== "initial_command")
        issues.push({ key: item.key, message: "尚未配置。" });
  for (const [low, high, margin] of [
    ["time_normal_s", "time_complex_s", 0],
    ["cost_normal_milli", "cost_complex_milli", 0],
    ["script_wall_s", "session_operation_deadline_s", 5],
  ]) {
    // 预算上限 0 表示不设限，两档关系只在都设了上限时检查。
    if (
      Object.hasOwn(values, low) &&
      Object.hasOwn(values, high) &&
      !(BUDGET_LIMIT_KEYS.has(low) && (values[low] === 0 || values[high] === 0)) &&
      values[high] < values[low] + margin
    )
      issues.push({
        key: high,
        message: `必须${margin ? `至少比${setting_label(low)}大 ${margin}` : `不小于${setting_label(low)}`}。`,
      });
  }
  if (Object.hasOwn(values, "working_context_tokens")) {
    for (const key of ["initial_command_max_percent"])
      if (
        Object.hasOwn(values, key) &&
        Math.floor((values.working_context_tokens * values[key]) / 100) < 1
      )
        issues.push({ key, message: "派生的长度预算必须大于零。" });
    if (
      Object.hasOwn(values, "initial_command") &&
      Object.hasOwn(values, "initial_command_max_percent") &&
      new TextEncoder().encode(values.initial_command).length >
        Math.floor(
          (values.working_context_tokens * values.initial_command_max_percent) / 100,
        )
    )
      issues.push({ key: "initial_command", message: "超过上下文长度预算。" });
  }
  return issues.map(({ key, message }) => `${setting_label(key)} ${message}`);
}
