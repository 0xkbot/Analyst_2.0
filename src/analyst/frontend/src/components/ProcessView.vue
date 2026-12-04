<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { PhCaretRight, PhFolderOpen, PhTreeStructure } from "@phosphor-icons/vue";
import {
  build_analysis_path,
  build_query_path,
  request_json,
  describe_error,
  use_requests,
} from "../api.js";
import {
  get_id_number,
  get_edge_endpoints,
  format_date,
  format_duration,
  format_preview,
} from "../format.js";
import IssueList from "./IssueList.vue";
import AnalysisFiles from "./AnalysisFiles.vue";
import LlmExchangeCard from "./LlmExchangeCard.vue";
import RawAudit from "./RawAudit.vue";
import StructuredValue from "./StructuredValue.vue";
import StatusPill from "./StatusPill.vue";
import NoticeStack from "./NoticeStack.vue";
const props = defineProps({
  analysis_id: String,
  analysis: Object,
  tasks: { default: null },
  task_edges: { default: null },
  nodes: { default: null },
  ready: Boolean,
  settled: Boolean,
  duration: Number,
  focus_tool: { default: null },
});
const emit = defineEmits(["refresh-stable"]);
const route = useRoute(),
  router = useRouter(),
  requests = use_requests();
const ids = ref([]),
  selected_task_id = ref(""),
  agent = ref(""),
  metadata = ref([]),
  toolMetadata = ref([]),
  llmChunk = ref(null),
  toolChunk = ref(null);
const errors = ref([]),
  llmErrors = ref([]),
  toolErrors = ref([]),
  sessionHead = ref(null),
  sessionState = ref("loading"),
  issueTotal = ref(null),
  loading = ref(false),
  toolsLoading = ref(false);
const searchQuery = ref(""),
  searchKind = ref("llm"),
  searchResults = ref([]),
  searchChunks = ref([]),
  searching = ref(false),
  searchErrors = ref([]),
  searchOpen = ref({});
let timer,
  disposed = false,
  taskGeneration = 0,
  llmGeneration = 0,
  toolGeneration = 0,
  searchGeneration = 0;
const sessionOpen = ref(false),
  processMode = ref("timeline"),
  filesVisited = ref(false),
  collapsedTasks = ref(new Set()),
  focusedTool = ref(null);
const selected = computed(() =>
  props.tasks?.find((task) => task.task_id === selected_task_id.value),
);
function get_unit(task) {
  return task.task_view.analysis_unit_id ?? "尚无执行事实";
}
const agents = computed(() =>
  props.tasks ? [...new Set(props.tasks.map(get_unit))] : [],
);
// branch 是任务树，link 只列为等待依赖；未取得结束图时保留日志目录。
const taskTree = computed(() => {
  const parents = new Map(), children = new Map(), waits = new Map();
  for (const edge of props.task_edges ?? []) {
    const [source, target] = get_edge_endpoints(edge.edge_id, "task_id");
    if (edge.kind === "branch") {
      parents.set(target, source);
      children.set(source, [...(children.get(source) ?? []), target]);
    } else waits.set(source, [...(waits.get(source) ?? []), target]);
  }
  return { parents, children, waits };
});
function get_task_path(task_id) {
  const path = [task_id];
  while (taskTree.value.parents.has(path[0]))
    path.unshift(taskTree.value.parents.get(path[0]));
  return path;
}
const selectedPath = computed(() => selected_task_id.value ? get_task_path(selected_task_id.value) : []);
const taskRows = computed(() => {
  if (!props.tasks)
    return ids.value.map((task_id) => ({ task: { task_id }, depth: 0, waits: [], has_children: false, context: false }));
  const tasks = new Map(props.tasks.map((task) => [task.task_id, task]));
  const included = new Set();
  for (const task of props.tasks)
    if (!agent.value || get_unit(task) === agent.value)
      for (const task_id of get_task_path(task.task_id)) included.add(task_id);
  const rows = [];
  const visit = (task_id, depth) => {
    if (!included.has(task_id)) return;
    const task = tasks.get(task_id);
    const children = (taskTree.value.children.get(task_id) ?? [])
      .filter((id) => included.has(id)).sort((a, b) => get_id_number(a) - get_id_number(b));
    rows.push({ task, depth, has_children: children.length > 0,
      context: Boolean(agent.value && get_unit(task) !== agent.value),
      waits: [...(taskTree.value.waits.get(task_id) ?? [])].sort((a, b) => get_id_number(a) - get_id_number(b)),
    });
    if (!collapsedTasks.value.has(task_id))
      for (const child of children) visit(child, depth + 1);
  };
  for (const task of [...props.tasks].sort((a, b) => get_id_number(a.task_id) - get_id_number(b.task_id)))
    if (!taskTree.value.parents.has(task.task_id)) visit(task.task_id, 0);
  return rows;
});
function toggle_task(task_id) {
  if (collapsedTasks.value.has(task_id)) collapsedTasks.value.delete(task_id);
  else collapsedTasks.value.add(task_id);
}
function show_files() {
  filesVisited.value = true;
  processMode.value = "files";
}
function open_task(task_id) {
  select_task(task_id);
  router.replace({ query: { task_id } });
}
const turns = computed(() => {
  const calls = new Map();
  for (const item of metadata.value) {
    if (!calls.has(item.number))
      calls.set(item.number, {
        number: item.number,
        records: [],
        summary: null,
        failure: null,
        preview: "",
      });
    const turn = calls.get(item.number);
    turn.records.push(item);
    if (item.kind === "llm_call") turn.summary = item.summary;
    if (item.kind === "llm_failure") turn.failure = { message: item.message };
    if (item.kind === "llm_response") turn.preview = item.preview;
  }
  return [...calls.values()].sort((a, b) => a.number - b.number);
});
function merge_llm_records(chunk) {
  const records = chunk.items
    .filter((item) => Object.hasOwn(item.line.detail, "llm_call_number"))
    .map((item) => ({
      offset: item.offset,
      kind: item.line.kind,
      occurred_at: item.line.occurred_at,
      number: item.line.detail.llm_call_number,
      ...(item.line.kind === "llm_call" ? { summary: item.line.detail } : {}),
      ...(item.line.kind === "llm_failure"
        ? { message: item.line.detail.message }
        : {}),
      ...(item.line.kind === "llm_response"
        ? {
            preview: format_preview(item.line.detail.response.text) ||
              item.line.detail.response.tool_calls.slice(0, 3)
                .map((call) => call.tool_name).join(" · ") || "空正文回复",
          }
        : {}),
    }));
  const all = new Map(metadata.value.map((item) => [item.offset, item]));
  for (const item of records) all.set(item.offset, item);
  metadata.value = [...all.values()].sort((a, b) => a.offset - b.offset);
  const earliest = llmChunk.value?.items[0];
  llmChunk.value = {
    items:
      earliest &&
      (!chunk.items.length || earliest.offset < chunk.items[0].offset)
        ? [earliest]
        : chunk.items.slice(0, 1).map((item) => ({ offset: item.offset })),
    next_cursor: Math.max(llmChunk.value?.next_cursor || 0, chunk.next_cursor),
    file_size: chunk.file_size,
  };
}
function merge_tool_records(chunk) {
  const records = chunk.items.map(({ offset, line }) => ({
    offset,
    call_id: line.call_id,
    task_id: line.task_id,
    number: line.llm_call_number,
    source: line.source,
    status: line.status,
    preview: format_preview(line.detail || line.content || ""),
  }));
  const all = new Map(toolMetadata.value.map((item) => [item.offset, item]));
  for (const item of records) all.set(item.offset, item);
  toolMetadata.value = [...all.values()].sort(
    (a, b) => get_id_number(a.call_id) - get_id_number(b.call_id),
  );
  const earliest = toolChunk.value?.items[0];
  toolChunk.value = {
    items:
      earliest &&
      (!chunk.items.length || earliest.offset < chunk.items[0].offset)
        ? [earliest]
        : chunk.items.slice(0, 1).map((item) => ({ offset: item.offset })),
    next_cursor: Math.max(toolChunk.value?.next_cursor || 0, chunk.next_cursor),
    file_size: chunk.file_size,
  };
}
async function load_task_ids() {
  try {
    const response = await requests.run_request("ids", (signal) =>
      request_json(
        "GET",
        build_analysis_path(props.analysis_id, "/process-tasks"),
        { signal },
      ),
    );
    ids.value = [...new Set([...ids.value, ...response.task_ids])].sort(
      (a, b) => get_id_number(a) - get_id_number(b),
    );
    if (!selected_task_id.value && ids.value.length)
      select_task(
        ids.value.includes(route.query.task_id)
          ? route.query.task_id
          : ids.value[0],
      );
  } catch (error) {
    if (error.name !== "AbortError") errors.value = describe_error(error);
  }
}
async function load_llm_records(direction = "next") {
  if (!selected_task_id.value || loading.value) return;
  loading.value = true;
  llmErrors.value = [];
  const generation = ++llmGeneration;
  const parameters =
    direction === "earlier"
      ? { before: llmChunk.value.items[0].offset, limit: 40 }
      : llmChunk.value
        ? { cursor: llmChunk.value.next_cursor, limit: 40 }
        : { before: Number.MAX_SAFE_INTEGER, limit: 40 };
  try {
    const chunk = await requests.run_request("llm", (signal) =>
      request_json(
        "GET",
        build_query_path(
          build_analysis_path(
            props.analysis_id,
            `/tasks/${encodeURIComponent(selected_task_id.value)}/llm-records`,
          ),
          parameters,
        ),
        { signal },
      ),
    );
    merge_llm_records(chunk);
  } catch (error) {
    if (error.name !== "AbortError") {
      llmErrors.value =
        error.http_status === 404
          ? ["尚无模型交换归档。"]
          : describe_error(error);
    }
  } finally {
    if (generation === llmGeneration) loading.value = false;
  }
}
async function load_tool_records(direction = "next") {
  if (toolsLoading.value) return;
  toolsLoading.value = true;
  toolErrors.value = [];
  const generation = ++toolGeneration;
  const parameters =
    direction === "earlier"
      ? { before: toolChunk.value.items[0].offset, limit: 40 }
      : toolChunk.value
        ? { cursor: toolChunk.value.next_cursor, limit: 40 }
        : { before: Number.MAX_SAFE_INTEGER, limit: 40 };
  try {
    const chunk = await requests.run_request("tools", (signal) =>
      request_json(
        "GET",
        build_query_path(
          build_analysis_path(props.analysis_id, "/tool-records"),
          parameters,
        ),
        { signal },
      ),
    );
    merge_tool_records(chunk);
  } catch (error) {
    if (error.name !== "AbortError")
      toolErrors.value =
        error.http_status === 404 ? ["尚无工具归档。"] : describe_error(error);
  } finally {
    if (generation === toolGeneration) toolsLoading.value = false;
  }
}
async function load_session() {
  sessionHead.value = null;
  sessionState.value = "loading";
  const generation = taskGeneration;
  try {
    sessionHead.value = await requests.run_request("session", (signal) =>
      request_json(
        "GET",
        build_analysis_path(
          props.analysis_id,
          `/tasks/${encodeURIComponent(selected_task_id.value)}/session`,
        ),
        { signal },
      ),
    );
    sessionState.value = "ready";
  } catch (error) {
    if (error.name !== "AbortError" && generation === taskGeneration) {
      sessionState.value = error.http_status === 404 ? "missing" : "error";
      if (error.http_status !== 404) llmErrors.value = describe_error(error);
    }
  }
}
function clear_search() {
  searchGeneration++;
  requests.cancel_request("search");
  searchResults.value = [];
  searchChunks.value = [];
  searchErrors.value = [];
  searchOpen.value = {};
  searching.value = false;
}
function select_task(task_id) {
  processMode.value = "timeline";
  for (const ancestor_id of get_task_path(task_id)) collapsedTasks.value.delete(ancestor_id);
  if (agent.value && props.tasks && get_unit(props.tasks.find((task) => task.task_id === task_id)) !== agent.value)
    agent.value = "";
  taskGeneration++;
  requests.cancel_request("llm");
  requests.cancel_request("session");
  clear_search();
  selected_task_id.value = task_id;
  focusedTool.value = null;
  metadata.value = [];
  llmChunk.value = null;
  loading.value = false;
  sessionHead.value = null;
  sessionState.value = "unloaded";
  load_llm_records();
  if (sessionOpen.value) load_session();
}
async function observe_process() {
  clearTimeout(timer);
  await Promise.all([
    load_task_ids(),
    load_llm_records(),
    toolChunk.value ? load_tool_records() : Promise.resolve(),
    sessionOpen.value &&
    sessionState.value === "missing" &&
    selected_task_id.value
      ? load_session()
      : Promise.resolve(),
  ]);
  if (!props.settled && !disposed) timer = setTimeout(observe_process, 5000);
}
function matches_log_query(value, query) {
  if (typeof value === "string") return value.includes(query);
  if (Array.isArray(value))
    return value.some((item) => matches_log_query(item, query));
  if (value !== null && typeof value === "object")
    return Object.entries(value).some(
      ([key, item]) => key.includes(query) || matches_log_query(item, query),
    );
  return String(value).includes(query);
}
async function search_log_block(earlier = false) {
  if (!searchQuery.value.trim() || !selected_task_id.value || searching.value)
    return;
  searching.value = true;
  searchErrors.value = [];
  const generation = searchGeneration;
  const path =
    searchKind.value === "llm"
      ? build_analysis_path(
          props.analysis_id,
          `/tasks/${encodeURIComponent(selected_task_id.value)}/llm-records`,
        )
      : build_analysis_path(props.analysis_id, "/tool-records");
  const before =
    earlier && searchChunks.value.length
      ? searchChunks.value.at(-1).items[0]?.offset
      : ((searchKind.value === "llm"
          ? llmChunk.value?.next_cursor
          : toolChunk.value?.next_cursor) ?? Number.MAX_SAFE_INTEGER);
  try {
    const chunk = await requests.run_request("search", (signal) =>
      request_json("GET", build_query_path(path, { before, limit: 40 }), {
        signal,
      }),
    );
    const hits = chunk.items.filter((item) =>
      matches_log_query(item.line, searchQuery.value),
    );
    if (searchKind.value === "llm") merge_llm_records(chunk);
    else merge_tool_records(chunk);
    searchResults.value.push(
      ...hits.map(({ offset, line }) => ({
        offset,
        kind: line.kind,
        number: line.detail?.llm_call_number,
        task_id: line.task_id,
        call_id: line.call_id,
      })),
    );
    searchChunks.value.push({
      items: chunk.items.map((item) => ({ offset: item.offset })),
      next_cursor: chunk.next_cursor,
    });
  } catch (error) {
    if (error.name !== "AbortError") searchErrors.value = describe_error(error);
  } finally {
    if (generation === searchGeneration) searching.value = false;
  }
}
watch(() => [searchQuery.value, searchKind.value], clear_search);
watch(agent, () => {
  for (const task of props.tasks ?? [])
    if (!agent.value || get_unit(task) === agent.value)
      for (const ancestor_id of get_task_path(task.task_id))
        collapsedTasks.value.delete(ancestor_id);
});
watch(
  () => props.focus_tool,
  (tool) => {
    if (!tool) return;
    select_task(tool.task_id);
    focusedTool.value = tool;
  },
  { immediate: true },
);
watch(
  () => route.query.task_id,
  (task_id) => {
    if (
      typeof task_id === "string" &&
      (ids.value.includes(task_id) ||
        props.tasks?.some((task) => task.task_id === task_id)) &&
      task_id !== selected_task_id.value
    )
      select_task(task_id);
  },
);
watch(
  () => props.tasks,
  (tasks) => {
    if (tasks && !selected_task_id.value && tasks.length)
      select_task(
        tasks.some((task) => task.task_id === route.query.task_id)
          ? route.query.task_id
          : tasks[0].task_id,
      );
  },
);
watch(
  () => props.settled,
  async (settled) => {
    if (settled) {
      clearTimeout(timer);
      llmGeneration++;
      toolGeneration++;
      requests.cancel_request("llm");
      requests.cancel_request("tools");
      loading.value = false;
      toolsLoading.value = false;
      await observe_process();
    }
  },
);
onMounted(() => {
  if (props.tasks?.length && !selected_task_id.value)
    select_task(
      props.tasks.some((task) => task.task_id === route.query.task_id)
        ? route.query.task_id
        : props.tasks[0].task_id,
    );
  observe_process();
});
onBeforeUnmount(() => {
  disposed = true;
  clearTimeout(timer);
});
</script>
<template>
  <div class="process-view process-workspace">
    <NoticeStack :messages="errors" />
    <header class="process-workspace-head">
      <div><p class="eyebrow">任务执行与原始记录</p><h2>分析过程</h2></div>
      <div class="process-overview">
        <span :title="`创建时间：${format_date(analysis.created_at, true)}`"><strong>{{ format_duration(duration) }}</strong> 分析历时</span>
        <span><strong>{{ tasks ? tasks.length : settled ? '尚未取得' : '等待收尾' }}</strong> 完整任务</span>
        <span><strong>{{ tasks ? agents.filter((value) => value !== '尚无执行事实').length : '等待收尾' }}</strong> 分析单元</span>
        <span><strong>{{ issueTotal ?? '读取中' }}</strong> 运行问题</span>
      </div>
    </header>
    <nav class="process-mode-tabs" aria-label="过程工作区">
      <button :aria-pressed="processMode === 'timeline'" @click="processMode = 'timeline'"><PhTreeStructure :size="17" />任务与调用</button>
      <button :aria-pressed="processMode === 'files'" @click="show_files"><PhFolderOpen :size="17" />分析文件</button>
    </nav>
    <IssueList :analysis_id="analysis_id" observing @count="issueTotal = $event" />
    <div v-show="processMode === 'timeline'" class="process-columns">
      <aside class="process-task-sidebar" aria-label="分析任务层级">
        <header><h3>任务层级</h3><span>{{ tasks ? `${tasks.length} 个任务` : '过程日志目录' }}</span></header>
        <label v-if="tasks" class="process-agent-filter">分析单元
          <select v-model="agent" aria-label="筛选任务分析单元"><option value="">全部分析单元</option><option v-for="value in agents" :key="value" :value="value">{{ value }} · {{ tasks.filter((task) => get_unit(task) === value).length }}</option></select>
        </label>
        <p class="process-tree-hint">{{ tasks ? (agent ? '保留匹配任务及其上级路径' : '按派生关系展开，关联等待单独列出') : '任务层级与状态在分析收尾后呈现' }}</p>
        <div class="process-task-tree">
          <article v-for="{ task, depth, waits, has_children, context } in taskRows" :key="task.task_id" class="process-task-row" :class="{ 'process-task-row--context': context }" :style="{ '--task-depth': depth }">
            <div class="process-task-choice">
              <button v-if="has_children" class="process-task-toggle" :aria-expanded="!collapsedTasks.has(task.task_id)" :aria-label="`${collapsedTasks.has(task.task_id) ? '展开' : '收起'} ${task.task_id} 的派生任务`" @click="toggle_task(task.task_id)"><PhCaretRight :size="13" :class="{ 'process-task-caret--open': !collapsedTasks.has(task.task_id) }" /></button>
              <span v-else class="process-task-toggle" />
              <button class="process-task-select" :aria-pressed="selected_task_id === task.task_id" @click="open_task(task.task_id)">
                <span class="process-task-identity"><code>{{ task.task_id }}</code><small v-if="context">上级路径</small><small v-else-if="tasks">{{ depth ? '派生' : '根任务' }}</small></span>
                <small v-if="tasks">{{ get_unit(task) }}</small>
                <small v-if="tasks">入口 {{ task.stage_id }}</small><small v-else>已取得该 Task 的日志</small>
                <StatusPill v-if="tasks" :value="task.status" />
              </button>
            </div>
            <div v-if="waits.length" class="process-task-waits"><span>关联等待</span><button v-for="target in waits" :key="target" @click="open_task(target)">{{ target }}</button></div>
          </article>
        </div>
        <p v-if="!taskRows.length" class="empty-state">尚无可选 Task。</p>
        <button v-if="settled && !tasks" class="button" @click="emit('refresh-stable')">读取完整任务</button>
      </aside>
      <section class="panel process-detail">
        <header>
          <h3>{{ selected_task_id || "选择一个 Task" }}</h3>
          <StatusPill v-if="selected" :value="selected.status" />
        </header>
        <div v-if="selected_task_id" class="task-meta">
          <span v-if="selected"
            >入口 <code>{{ selected.stage_id }}</code></span
          ><span v-if="selected?.task_view.analysis_stage_id"
            >实际输入
            <code>{{ selected.task_view.analysis_stage_id }}</code></span
          ><span v-if="selected?.task_view.analysis_unit_id"
            >单元 <code>{{ selected.task_view.analysis_unit_id }}</code></span
          ><span>{{ turns.length }} 次交换已加载</span
          ><span
            >{{
              toolMetadata.filter((item) => item.task_id === selected_task_id)
                .length
            }}
            条工具归档已加载</span
          >
        </div>
        <nav v-if="selectedPath.length" class="process-task-breadcrumb" aria-label="所选任务路径"><template v-for="(task_id, index) in selectedPath" :key="task_id"><span v-if="index" aria-hidden="true">/</span><button :aria-current="task_id === selected_task_id ? 'page' : undefined" @click="open_task(task_id)">{{ task_id }}</button></template></nav>
    <section class="process-search">
      <label
        ><input
          v-model="searchQuery"
          placeholder="按字面搜索所选日志块…"
          aria-label="过程日志搜索" /></label
      ><select v-model="searchKind" aria-label="搜索日志类型">
        <option value="llm">所选 Task 模型日志</option>
        <option value="tools">分析级工具日志</option></select
      ><button
        class="button"
        :disabled="searching || !searchQuery.trim() || !selected_task_id"
        @click="
          clear_search();
          search_log_block();
        "
      >
        搜索</button
      ><button
        class="button"
        @click="
          searchQuery = '';
          clear_search();
        "
      >
        清空
      </button>
      <div class="process-search-results">
        <NoticeStack :messages="searchErrors" />
        <p v-if="searchChunks.length">
          已搜索 {{ searchChunks.length }} 个完整记录块 ·
          {{ searchResults.length }} 个命中 · 范围
          {{ searchChunks.at(-1).items[0]?.offset ?? 0 }}–{{
            searchChunks[0].next_cursor
          }}
          字节
        </p>
        <button
          v-if="searchChunks.length"
          class="button button--small"
          :disabled="
            searching ||
            !searchChunks.at(-1).items.length ||
            searchChunks.at(-1).items[0].offset === 0
          "
          @click="search_log_block(true)"
        >
          继续搜索更早一块
        </button>
        <details
          v-for="hit in searchResults"
          :key="hit.offset"
          @toggle="searchOpen[hit.offset] = $event.target.open"
        >
          <summary>{{ hit.kind }} · 位置 {{ hit.offset }}</summary>
          <RawAudit
            v-if="searchOpen[hit.offset] && searchKind === 'llm' && hit.number"
            :analysis_id="analysis_id"
            :task_id="selected_task_id"
            :call_number="hit.number"
            :offsets="[hit.offset]"
          /><RawAudit
            v-else-if="searchOpen[hit.offset] && hit.call_id"
            :analysis_id="analysis_id"
            :tool="hit"
          /><RawAudit
            v-else-if="searchOpen[hit.offset]"
            :analysis_id="analysis_id"
            :task_id="selected_task_id"
            :record-offset="hit.offset"
          />
        </details>
      </div>
    </section>
        <template v-if="selected_task_id">
          <section v-if="focusedTool?.call_id && focusedTool.offset !== undefined" class="tool-observation focused-tool">
            <header>
              <h4>{{ focusedTool.source }} · {{ focusedTool.call_id }}</h4>
              <button class="button button--small" @click="focusedTool = null">收起定位</button>
            </header>
            <RawAudit :analysis_id="analysis_id" :tool="focusedTool" />
          </section>
          <details
            class="session-head"
            @toggle="
              sessionOpen = $event.target.open;
              sessionOpen
                ? load_session()
                : (requests.cancel_request('session'), (sessionHead = null));
            "
          >
            <summary>原始首轮输入</summary>
            <p v-if="sessionState === 'missing'" class="muted">
              尚无首次模型请求。
            </p>
            <p
              v-else-if="['loading', 'unloaded'].includes(sessionState)"
              class="muted"
            >
              尚未加载。
            </p>
            <div v-if="sessionHead" class="wire-structured" tabindex="0">
              <StructuredValue :value="sessionHead" />
            </div>
          </details>
          <div class="round-list">
            <header>
              <h4>LLM 与工具时间线</h4>
              <span
                >观察至 {{ llmChunk?.next_cursor ?? "尚未读取" }} /
                {{ llmChunk?.file_size ?? "—" }} 字节</span
              >
            </header>
            <NoticeStack :messages="llmErrors" />
            <p v-if="!turns.length" class="empty-state">
              {{
                loading
                  ? "正在读取模型交换…"
                  : llmChunk
                    ? "已追平当前可见日志，尚无模型交换。"
                    : "尚未加载模型交换。"
              }}
            </p>
            <div class="log-actions">
              <button
                class="button button--small"
                :disabled="
                  loading ||
                  !llmChunk?.items.length ||
                  llmChunk.items[0].offset === 0
                "
                @click="load_llm_records('earlier')"
              >
                加载更早一块</button
              ><button
                class="button button--small"
                :disabled="loading"
                @click="load_llm_records()"
              >
                续读新增记录
              </button>
            </div>
            <LlmExchangeCard
              v-for="turn in turns"
              :key="`${selected_task_id}:${turn.number}`"
              :analysis_id="analysis_id"
              :task_id="selected_task_id"
              :turn="turn"
              :focused="focusedTool?.llm_call_number === turn.number"
              :tools="
                toolMetadata.filter(
                  (item) =>
                    item.task_id === selected_task_id &&
                    item.number === turn.number,
                )
              "
              :tools-loaded="toolChunk !== null"
              @load-tools="!toolChunk && load_tool_records()"
            />
            <section class="tool-observation">
              <h4>分析级工具观察</h4>
              <NoticeStack :messages="toolErrors" />
              <p>
                {{ toolMetadata.length }} 条归档已加载 · 观察至
                {{ toolChunk?.next_cursor ?? "尚未读取" }} /
                {{ toolChunk?.file_size ?? "—" }} 字节
              </p>
              <button
                class="button button--small"
                :disabled="
                  toolsLoading ||
                  !toolChunk?.items.length ||
                  toolChunk.items[0].offset === 0
                "
                @click="load_tool_records('earlier')"
              >
                加载更早工具块</button
              ><button
                class="button button--small"
                :disabled="toolsLoading"
                @click="load_tool_records()"
              >
                {{ toolChunk ? "续读新增工具" : "读取尾部工具块" }}
              </button>
            </section>
          </div></template
        >
      </section>
    </div>
    <section v-if="filesVisited" v-show="processMode === 'files'" class="process-files-panel">
      <AnalysisFiles :analysis_id="analysis_id" :ready="ready" :settled="settled" :nodes="nodes" :tasks="tasks" @show-task="open_task" />
    </section>
  </div>
</template>
<style scoped>
.process-search {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto auto;
  gap: .45rem;
  padding: 0;
  border: 0;
  background: transparent;
  margin: 1rem 1.4rem;
}

.process-search label input {
  width: 100%;
}

.process-search-results {
  grid-column: 1 / -1;
  font-size: 0.74rem;
}

.process-search-results:empty {
  display: none;
}

.process-search-results details {
  margin-top: 0.5rem;
  border-top: 1px solid var(--border);
  padding: 0.5rem;
}

.process-columns {
  display: grid;
  grid-template-columns: minmax(16rem, 21%) minmax(0, 1fr);
  align-items: start;
  gap: 1.5rem;
  margin-top: 0;
}

.process-detail {
  min-height: 30rem;
  background: var(--surface);
  border-radius: 10px;
  min-width: 0;
}

.process-detail > header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: .75rem;
  padding: 1rem 1.4rem .75rem;
  border-radius: 10px 10px 0 0;
  color: var(--muted);
}

.process-detail h3 {
  margin: 0;
  font-size: 1rem;
  font-weight: 550;
}

.task-meta {
  display: flex;
  flex-wrap: wrap;
  gap: .4rem 1rem;
  padding: 0 1.4rem .85rem;
  font-size: var(--font-size-small);
  color: var(--muted);
  line-height: 1.7;
  border-bottom: 1px solid var(--border);
}

.session-head {
  padding: 1rem 0;
  border-bottom: 1px solid var(--border);
  font-size: .73rem;
  margin: 0 1.4rem;
  color: var(--muted);
}

.session-head summary {
  cursor: pointer;
}

.round-list {
  padding: 1.25rem 1.4rem 1.4rem;
}

.round-list > header {
  display: flex;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 1rem;
  align-items: baseline;
}

.round-list h4 {
  margin: 0;
  font-size: .82rem;
  font-weight: 550;
}

.round-list > header > span {
  font-size: var(--font-size-small);
  color: var(--muted);
}

.log-actions {
  display: flex;
  gap: .45rem;
  margin-bottom: 1rem;
  flex-wrap: wrap;
}

.tool-observation {
  margin-top: 1.4rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
}

.tool-observation > p {
  color: var(--muted);
  font-size: var(--font-size-small);
  line-height: 1.7;
}

.process-workspace {
  display: grid;
  gap: 0;
}

.process-workspace-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1.4rem;
  padding: .3rem 0 1.25rem;
}

.process-workspace-head h2 {
  margin: .35rem 0 0;
  font-size: 1.25rem;
  font-weight: 550;
}

.process-overview {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: .65rem 1.3rem;
  color: var(--muted);
  font-size: .72rem;
}

.process-overview strong {
  color: var(--text);
  font-weight: 500;
  margin-right: .3rem;
}

.process-mode-tabs {
  display: flex;
  gap: 1.4rem;
  border-bottom: 1px solid var(--border);
  margin-bottom: 1.25rem;
}

.process-mode-tabs button {
  display: flex;
  align-items: center;
  gap: .45rem;
  padding: .7rem .15rem;
  border: 0;
  border-bottom: 2px solid transparent;
  background: none;
  color: var(--muted);
  font-size: .8rem;
}
.process-mode-tabs button:hover {
  color: var(--text);
}

.process-mode-tabs button[aria-pressed="true"] {
  color: var(--text);
  border-bottom-color: #818cf8;
}

.process-task-sidebar {
  position: sticky;
  top: 4rem;
  max-height: calc(100dvh - 5rem);
  overflow: auto;
  min-width: 0;
  padding: .35rem 1.1rem 1rem 0;
  border-right: 1px solid var(--border);
}

.process-task-sidebar > header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: .6rem;
}

.process-task-sidebar h3 {
  margin: 0;
  font-size: .85rem;
  font-weight: 550;
}

.process-task-sidebar > header > span {
  font-size: var(--font-size-small);
  color: var(--muted);
}

.process-agent-filter {
  display: grid;
  gap: .45rem;
  margin: 1rem 0 .65rem;
  color: var(--muted);
  font-size: var(--font-size-small);
}

.process-agent-filter select {
  width: 100%;
  font-size: var(--font-size-small);
}

.process-tree-hint {
  margin: .75rem 0 1rem;
  color: var(--muted);
  font-size: var(--font-size-small);
  line-height: 1.65;
}

.process-task-tree {
  overflow: auto;
  padding: 2px;
}

.process-task-row {
  margin-left: calc(var(--task-depth) * .7rem);
  min-width: 12rem;
  border-left: 1px solid var(--border);
}

.process-task-choice {
  display: flex;
  align-items: flex-start;
}

.process-task-toggle {
  display: grid;
  place-items: center;
  width: 1rem;
  height: 2.1rem;
  flex: none;
  background: none;
  border: 0;
  color: var(--muted);
  padding: 0;
}

.process-task-toggle svg {
  transition: transform .15s;
}

.process-task-caret--open {
  transform: rotate(90deg);
}

.process-task-select {
  display: grid;
  gap: .25rem;
  min-width: 0;
  flex: 1;
  padding: .65rem .65rem;
  text-align: left;
  background: none;
  border: 0;
  border-radius: 6px;
  color: var(--text);
}

.process-task-select:hover {
  background: rgb(148 163 184 / .06);
}

.process-task-select[aria-pressed="true"] {
  background: rgb(99 102 241 / .18);
  box-shadow: inset 3px 0 #818cf8;
}

.process-task-identity {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: .4rem;
}

.process-task-identity code {
  font-size: .72rem;
}

.process-task-select small {
  color: var(--muted);
  font-size: var(--font-size-small);
  overflow-wrap: anywhere;
  line-height: 1.6;
}

.process-task-select > :deep(.status-pill) {
  justify-self: start;
  font-size: var(--font-size-small);
}

.process-task-row--context .process-task-select:not([aria-pressed="true"]) {
  color: var(--muted);
}

.process-task-waits {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: .4rem;
  padding: 0 .5rem .7rem 1.5rem;
  color: var(--muted);
  font-size: var(--font-size-small);
}

.process-task-waits button {
  padding: .1rem .3rem;
  border: 1px solid var(--border-strong);
  border-radius: 4px;
  color: #c7d2fe;
  background: none;
  font-size: inherit;
}

.task-meta code {
  font-size: var(--font-size-small);
}

.process-task-breadcrumb {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: .5rem;
  padding: 1rem 1.4rem .2rem;
  color: var(--subtle);
  font-size: var(--font-size-small);
}

.process-task-breadcrumb button {
  border: 0;
  background: none;
  color: var(--muted);
  padding: .2rem 0;
  font: inherit;
}

.process-task-breadcrumb button[aria-current="page"] {
  color: #c7d2fe;
}

.process-search input {
  font-size: var(--font-size-small);
}

.process-search select {
  font-size: var(--font-size-small);
}

.process-search .button {
  font-size: var(--font-size-small);
  padding: .35rem .55rem;
}

.process-search-results > p {
  color: var(--muted);
  font-size: var(--font-size-small);
  line-height: 1.7;
}

.session-head .wire-structured {
  margin-top: .9rem;
}

.log-actions .button {
  font-size: var(--font-size-small);
}

.tool-observation > .button {
  margin: .2rem .4rem .2rem 0;
  font-size: var(--font-size-small);
}

.focused-tool {
  margin: 1.1rem 1.4rem;
  padding: 1rem;
  border: 1px solid var(--border-strong);
  border-radius: 8px;
}

.focused-tool > header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 1rem;
}

.focused-tool h4 {
  margin: 0;
  font-size: .75rem;
}

.process-files-panel {
  min-width: 0;
}

.process-detail :deep(.wire-structured) {
  max-height: none;
  overflow: visible;
}
</style>
