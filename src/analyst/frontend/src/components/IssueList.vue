<script setup>
import { ref, watch, onBeforeUnmount } from "vue";
import NoticeStack from "./NoticeStack.vue";
import {
  use_requests,
  request_json,
  build_analysis_path,
  build_query_path,
  describe_error,
} from "../api.js";
import { format_date } from "../format.js";
const props = defineProps({
  analysis_id: { type: String, required: true },
  observing: Boolean,
});
const emit = defineEmits(["count"]);
const requests = use_requests(),
  page = ref(null),
  offset = ref(0),
  expanded = ref(false),
  errors = ref([]);
let timer,
  disposed = false,
  expansionChosen = false,
  issueGeneration = 0;
async function load_issues() {
  const generation = ++issueGeneration;
  clearTimeout(timer);
  try {
    page.value = await requests.run_request("issues", (signal) =>
      request_json(
        "GET",
        build_query_path(build_analysis_path(props.analysis_id, "/issues"), {
          offset: offset.value,
          limit: 20,
        }),
        { signal },
      ),
    );
    if (!expansionChosen && page.value.items.some((issue) => issue.kind === "error"))
      expanded.value = true;
    emit("count", page.value.total);
    errors.value = [];
  } catch (error) {
    if (error.name !== "AbortError") errors.value = describe_error(error);
  } finally {
    if (props.observing && !disposed && generation === issueGeneration)
      timer = setTimeout(load_issues, 5000);
  }
}
watch(() => props.observing, load_issues, { immediate: true });
watch(offset, () => {
  page.value = null;
  load_issues();
});
onBeforeUnmount(() => {
  disposed = true;
  clearTimeout(timer);
});
</script>
<template>
  <NoticeStack :messages="errors" />
  <details
    v-if="page && page.total"
    class="process-alert"
    :open="expanded"
    @toggle="expanded = $event.target.open"
  >
    <summary @click="expansionChosen = true">
      运行问题 <span>{{ page.total }}</span>
    </summary>
    <ul class="issues-list">
      <li
        v-for="(entry, index) in page.items"
        :key="index"
        :class="`issue-${entry.kind}`"
      >
        <small
          >{{ entry.task_id ?? "分析执行" }} ·
          {{ format_date(entry.occurred_at, true) }}</small
        >
        <p v-for="message in entry.messages" :key="message">
          {{ message }}
        </p>
      </li>
    </ul>
    <footer class="pagination">
      <span>第 {{ offset / 20 + 1 }} 页 · 共 {{ page.total }} 条</span>
      <div>
        <button
          class="button button--small"
          :disabled="offset === 0"
          @click="offset -= 20"
        >
          上一页</button
        ><button
          class="button button--small"
          :disabled="offset + 20 >= page.total"
          @click="offset += 20"
        >
          下一页
        </button>
      </div>
    </footer>
  </details>
</template>
