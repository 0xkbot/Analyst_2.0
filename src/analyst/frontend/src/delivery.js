export function get_root_summary(result) {
  return result.nodes.find(
    (summary) => !Object.hasOwn(summary, "parent_node_id"),
  );
}

export function find_root_report(tasks) {
  const root = tasks.find((task) => task.task_id === "task_id:0");
  return root?.status === "completed" ? root.verdict.report : null;
}
