import { ref } from "vue";
import { build_analysis_path, describe_error, request_json } from "./api.js";
import { validate_settings } from "./settings.js";

export function use_analysis_actions({ requests, router, after_delete }) {
  const busy = ref(false), errors = ref([]), notices = ref([]);

  async function run_action(operation) {
    busy.value = true;
    errors.value = [];
    notices.value = [];
    try {
      await requests.run_request("action", operation);
    } catch (error) {
      if (error.name !== "AbortError") errors.value = describe_error(error);
    } finally {
      busy.value = false;
    }
  }

  function reanalyze(item) {
    return run_action(async (signal) => {
      const view = await request_json("GET", "/api/settings", { signal });
      const violations = validate_settings(view, view.settings, true);
      if (violations.length) {
        errors.value = ["请先在运行设置中完成配置。", ...violations];
        return;
      }
      const response = await request_json(
        "POST",
        build_analysis_path(item.analysis_id, "/reanalyses"),
        { body: {}, signal },
      );
      await router.push({
        path: `/analyses/${encodeURIComponent(response.analysis.analysis_id)}/process`,
        state: { submission_message: "已创建分析" },
      });
    });
  }

  function remove_analysis(item) {
    return run_action(async (signal) => {
      await request_json("DELETE", build_analysis_path(item.analysis_id), { signal });
      notices.value = ["分析及过程数据已删除。"];
      await after_delete();
    });
  }

  return { busy, errors, notices, reanalyze, remove_analysis };
}
