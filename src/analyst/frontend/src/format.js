const LABELS = {
  queued: "等待开始",
  running: "分析中",
  completed: "已完成",
  ok: "成功",
  limited: "结果受限",
  failed: "失败",
  cancelled: "已取消",
  cancel: "已停止",
  malicious: "恶意",
  suspicious: "可疑",
  benign: "良性",
  unjudged: "未形成判定",
  confirmed: "已确认",
  likely: "较可信",
  possible: "可能",
  network: "网络",
  registry: "注册表",
  path: "路径",
};
export function format_status(value) {
  return LABELS[value] || value;
}
export function format_preview(value, limit = 160) {
  const text = value.trim();
  return `${text.slice(0, limit).replace(/\s+/g, " ")}${text.length > limit ? "…" : ""}`;
}
export function format_bytes(value) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let amount = value,
    unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit++;
  }
  return `${amount.toFixed(unit ? 1 : 0)} ${units[unit]}`;
}
export function format_date(value, detailed = false) {
  if (!value) return "—";
  return new Intl.DateTimeFormat(
    "zh-CN",
    detailed
      ? {
          year: "numeric",
          month: "2-digit",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
          hour12: false,
        }
      : {
          month: "2-digit",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
          hour12: false,
        },
  ).format(new Date(value));
}
export function format_short_hash(value) {
  return `${value.slice(0, 10)}…${value.slice(-8)}`;
}
export function get_id_number(value) {
  return parseInt(value.split(":")[1], 16);
}
// FileGraph 边的端点是 StageId，TaskEdge 的端点是 TaskId。
export function get_edge_endpoints(edge_id, id_prefix) {
  return edge_id
    .split(":")[1]
    .split("_")
    .slice(0, 2)
    .map((value) => `${id_prefix}:${value}`);
}
export function is_active_analysis(analysis) {
  return ["queued", "running"].includes(analysis.status);
}
export function build_analysis_location(analysis) {
  return `/analyses/${encodeURIComponent(analysis.analysis_id)}/${is_active_analysis(analysis) ? "process" : "result"}`;
}
export function build_sample_location(root_sha256) {
  return `/samples/${encodeURIComponent(root_sha256)}`;
}
export function get_duration_seconds(analysis, now = Date.now()) {
  return Math.max(
    0,
    Math.floor(
      ((analysis.finished_at ? new Date(analysis.finished_at).getTime() : now) -
        new Date(analysis.created_at).getTime()) /
        1000,
    ),
  );
}
export function format_duration(seconds) {
  return seconds < 60
    ? `${seconds} 秒`
    : `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`;
}
