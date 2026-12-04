<script setup>
import { ref, watch } from "vue";
import { use_requests, load_node_result, describe_error } from "../api.js";
import NoticeStack from "./NoticeStack.vue";
const PAGE_ITEMS = 50;
const props = defineProps({
  analysis_id: String,
  node_id: String,
  snapshot: Object,
});
const requests = use_requests(),
  loaded = ref([]),
  total = ref(null),
  loading = ref(false),
  errors = ref([]);
let active_read, refresh_pending = true;
async function read_children(refresh) {
  const read = {};
  active_read = read;
  const { analysis_id, node_id } = props;
  const offset = refresh ? 0 : loaded.value.length;
  const windows = refresh ? Math.max(1, Math.ceil(loaded.value.length / PAGE_ITEMS)) : 1;
  loading.value = true;
  errors.value = [];
  try {
    // 刷新先读完已展示的窗口，再一次替换，保留同 ID 子树的展开状态。
    const response = await requests.run_request("children", async (signal) => {
      const items = [];
      let count;
      for (let page = 0; page < windows; page++) {
        const start = offset + page * PAGE_ITEMS;
        const response = await load_node_result(analysis_id, node_id, start, PAGE_ITEMS, signal);
        signal.throwIfAborted();
        items.push(...response.children.items);
        count = response.children.total;
        if (start + PAGE_ITEMS >= count) break;
      }
      return { items, total: count };
    });
    if (active_read !== read) return;
    loaded.value = refresh ? response.items : [...loaded.value, ...response.items];
    total.value = response.total;
    refresh_pending = false;
  } catch (error) {
    if (active_read === read && error.name !== "AbortError")
      errors.value = describe_error(error);
  } finally {
    if (active_read === read) loading.value = false;
  }
}
function load_more() {
  return read_children(refresh_pending);
}
watch(
  () => [props.analysis_id, props.node_id, props.snapshot],
  (current, previous) => {
    if (!previous || current[0] !== previous[0] || current[1] !== previous[1]) {
      loaded.value = [];
      total.value = null;
    }
    refresh_pending = true;
    read_children(true);
  },
  { immediate: true },
);
</script>
<template>
  <div>
    <NoticeStack :messages="errors" />
    <slot :items="loaded" />
    <p v-if="total === null && loading" class="muted">正在读取成员…</p>
    <button
      v-if="errors.length || (total !== null && loaded.length < total)"
      class="button button--small"
      :disabled="loading"
      @click="load_more"
    >
      {{
        loading
          ? "正在读取…"
          : `${errors.length ? "重新读取" : "继续读取"}成员（已读 ${loaded.length} / ${total ?? "?"}）`
      }}
    </button>
  </div>
</template>
