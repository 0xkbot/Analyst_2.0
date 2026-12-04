const TACTIC_LABELS = {
  reconnaissance: "侦察",
  "resource-development": "资源开发",
  "initial-access": "初始访问",
  execution: "执行",
  persistence: "持久化",
  "privilege-escalation": "权限提升",
  stealth: "隐蔽",
  "defense-impairment": "防御削弱",
  "defense-evasion": "防御规避",
  "credential-access": "凭据访问",
  discovery: "发现",
  "lateral-movement": "横向移动",
  collection: "收集",
  "command-and-control": "命令与控制",
  exfiltration: "数据渗出",
  impact: "影响",
  "network-effects": "网络影响",
  "remote-service-effects": "远程服务影响",
};

export function format_tactic(value) {
  return TACTIC_LABELS[value] || value;
}

// 指标或技术 ID → 提交它的 completed Task 所属文件的当前路径，按 Task 号顺序。
function build_source_paths(result, read_values) {
  const paths = new Map();
  for (const summary of result.nodes)
    for (const task_id of summary.task_ids)
      paths.set(task_id, summary.current_stage.relative_path);
  const sources = new Map();
  for (const task of result.tasks) {
    if (task.status !== "completed") continue;
    const path = paths.get(task.task_id);
    for (const value of read_values(task.verdict)) {
      if (!sources.has(value)) sources.set(value, []);
      if (!sources.get(value).includes(path)) sources.get(value).push(path);
    }
  }
  return sources;
}

export function group_iocs(result) {
  const sources = build_source_paths(result, (verdict) =>
    verdict.iocs.map((ioc) => ioc.value),
  );
  const buckets = new Map();
  for (const ioc of result.iocs) {
    if (!buckets.has(ioc.type))
      buckets.set(ioc.type, { type: ioc.type, items: [] });
    buckets.get(ioc.type).items.push({
      value: ioc.value,
      description: ioc.description,
      sourcePaths: sources.get(ioc.value),
    });
  }
  return [...buckets.values()];
}

export function build_technique_rows(result) {
  const sources = build_source_paths(
    result,
    (verdict) => verdict.technique_ids,
  );
  return result.techniques.map((entry) => ({
    ...entry,
    sourcePaths: sources.get(entry.technique_id),
  }));
}
