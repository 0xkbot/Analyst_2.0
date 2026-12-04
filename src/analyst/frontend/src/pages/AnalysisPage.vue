<script setup>
import { computed, inject, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import TopBar from "../components/TopBar.vue";
import StatusPill from "../components/StatusPill.vue";
import NoticeStack from "../components/NoticeStack.vue";
import ConfirmDialog from "../components/ConfirmDialog.vue";
import ResultView from "../components/ResultView.vue";
import ProcessView from "../components/ProcessView.vue";
import GraphView from "../components/GraphView.vue";
import IssueList from "../components/IssueList.vue";
import ConversationWindow from "../components/ConversationWindow.vue";
import {
  use_requests,
  request_json,
  build_analysis_path,
  describe_error,
} from "../api.js";
import {
  is_active_analysis,
  format_bytes,
  format_date,
  get_duration_seconds,
  format_duration,
  build_sample_location,
} from "../format.js";
import { get_root_summary } from "../delivery.js";
const route = useRoute(),
  router = useRouter(),
  requests = use_requests();
const offline = inject("offline", false);
const analysis_id = route.params.analysis_id;
const view = computed(() => route.params.view || "result");
const analysis = ref(null),
  result = ref(null),
  focusedTool = ref(null);
const notices = ref(
  window.history.state?.submission_message
    ? [window.history.state.submission_message]
    : [],
);
const readState = ref("loading"),
  errors = ref([]),
  cancelling = ref(false),
  deleting = ref(false),
  deleteConfirm = ref(false),
  now = ref(Date.now());
const settled = computed(() =>
  ["ready", "missing", "gone"].includes(readState.value),
);
const duration = computed(() =>
  analysis.value ? get_duration_seconds(analysis.value, now.value) : 0,
);
let timer,
  clockTimer,
  disposed = false,
  reading = false;
async function observe_analysis() {
  if (disposed || cancelling.value || reading) return;
  clearTimeout(timer);
  reading = true;
  try {
    const response = await requests.run_request("detail", (signal) =>
      request_json("GET", build_analysis_path(analysis_id), { signal }),
    );
    analysis.value = response.analysis;
    errors.value = [];
    if (is_active_analysis(analysis.value)) readState.value = "waiting";
    else if (!settled.value) {
      try {
        const response = await requests.run_request("stable", (signal) =>
          request_json("GET", build_analysis_path(analysis_id, "/result"), {
            signal,
          }),
        );
        result.value = response;
        readState.value = "ready";
      } catch (error) {
        if (error.name === "AbortError") return;
        if (error.http_status === 409) readState.value = "finishing";
        else if (error.http_status === 404) {
          readState.value = "missing";
          errors.value = describe_error(error);
        } else {
          readState.value = "error";
          errors.value = describe_error(error);
        }
      }
    }
  } catch (error) {
    if (error.name !== "AbortError") {
      errors.value = describe_error(error);
      if (error.http_status === 404) readState.value = "gone";
    }
  } finally {
    reading = false;
    if (!disposed && !settled.value && !cancelling.value)
      timer = setTimeout(observe_analysis, 5000);
    if (settled.value) clearInterval(clockTimer);
  }
}
async function refresh_stable_results() {
  readState.value = "loading";
  await observe_analysis();
}
function show_process(tool) {
  focusedTool.value = tool;
  router.replace({
    name: "analysis",
    params: { analysis_id, view: "process" },
    query: { task_id: tool.task_id },
  });
}
async function cancel_analysis() {
  cancelling.value = true;
  clearTimeout(timer);
  requests.cancel_request("detail");
  requests.cancel_request("stable");
  try {
    const response = await requests.run_request("cancel", (signal) =>
      request_json("POST", build_analysis_path(analysis_id, "/cancel"), {
        signal,
      }),
    );
    analysis.value = response.analysis;
    readState.value = "finishing";
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    cancelling.value = false;
    if (!disposed) timer = setTimeout(observe_analysis, 0);
  }
}
async function delete_analysis() {
  const samplePath = build_sample_location(analysis.value.root_sha256);
  deleteConfirm.value = false;
  deleting.value = true;
  try {
    await requests.run_request("delete", (signal) =>
      request_json("DELETE", build_analysis_path(analysis_id), { signal }),
    );
    router.replace(samplePath);
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    deleting.value = false;
  }
}
watch(view, (selectedView) => {
  if (selectedView !== "process") focusedTool.value = null;
});
onMounted(() => {
  if (notices.value.length)
    window.history.replaceState(
      { ...window.history.state, submission_message: null },
      "",
    );
  if (!route.params.view)
    router.replace({ ...route, params: { ...route.params, view: "result" } });
  observe_analysis();
  clockTimer = setInterval(() => {
    now.value = Date.now();
  }, 1000);
});
onBeforeUnmount(() => {
  disposed = true;
  clearTimeout(timer);
  clearInterval(clockTimer);
});
</script>
<template>
  <TopBar
    v-if="!offline"
    :analysis_id="analysis_id"
    :root_sha256="analysis?.root_sha256 || ''"
  />
  <main id="main-content" class="analysis-page">
    <NoticeStack :messages="notices" tone="success" />
    <NoticeStack :messages="errors" />
    <div v-if="!analysis" class="panel empty-state">
      {{ readState === "gone" ? "分析资源不存在。" : "正在读取分析详情…" }}
    </div>
    <template v-else>
      <header class="analysis-hero">
        <div class="analysis-identity">
          <p class="eyebrow">样本分析工作区</p>
          <h1 :title="analysis.sample_file_name">{{ analysis.sample_file_name }}</h1>
          <div class="analysis-identity-facts">
            <span>{{ analysis.root_type ?? "尚未取得类型" }}</span>
            <span>{{ format_bytes(analysis.root_size) }}</span>
            <time>{{ format_date(analysis.created_at, true) }}</time>
            <code>{{ analysis.analysis_id }}</code>
          </div>
        </div>
        <div class="analysis-hero-meta">
          <div class="analysis-status-line">
            <StatusPill :value="analysis.verdict_label ?? 'unjudged'" />
            <StatusPill :value="analysis.status" />
          </div>
          <span>分析历时 {{ format_duration(duration) }}</span>
          <div v-if="!offline" class="analysis-management">
            <button v-if="is_active_analysis(analysis)" class="button button--danger button--small" :disabled="cancelling" @click="cancel_analysis">{{ cancelling ? "正在取消…" : "取消分析" }}</button>
            <button class="button button--text-danger button--small" :disabled="deleting" @click="deleteConfirm = true">{{ deleting ? "正在删除…" : "删除分析" }}</button>
          </div>
        </div>
      </header>
      <p v-if="readState !== 'ready'" class="analysis-read-state" role="status">{{ {
        loading: "正在读取分析结果…",
        waiting: "分析执行中，可在分析过程查看当前进度。",
        finishing: "分析正在收尾，稍后读取结果。",
        missing: "本次分析未形成完整根结果。",
        gone: "分析资源不存在。",
        error: "结果读取失败。",
      }[readState] }}</p>
      <details class="analysis-facts">
        <summary><strong>样本详情</strong><span>上传指纹与当前形态</span></summary>
        <dl class="analysis-facts-grid">
          <div><dt>上传 MD5</dt><dd><code>{{ analysis.root_md5 }}</code></dd></div>
          <div class="wide-fact"><dt>上传 SHA-256</dt><dd><code>{{ analysis.root_sha256 }}</code></dd></div>
          <div><dt>原始输入</dt><dd>{{ analysis.root_type ?? "尚未取得类型" }} · {{ format_bytes(analysis.root_size) }}</dd></div>
          <div><dt>提交时间</dt><dd>{{ format_date(analysis.created_at, true) }}</dd></div>
          <div v-if="result" class="wide-fact"><dt>当前根形态</dt><dd><code>{{ get_root_summary(result).current_stage.relative_path }}</code> · {{ get_root_summary(result).current_stage.family }}</dd></div>
        </dl>
      </details>
      <div class="analysis-navigation"><nav class="analysis-tabs" aria-label="分析视图">
        <button
          v-for="[key, label] in [
            ['result', '分析结果'],
            ['process', '分析过程'],
            ['graph', '文件关系'],
          ].filter(([key]) => !offline || key !== 'process')"
          :key="key"
          :aria-current="view === key ? 'page' : undefined"
          @click="
            router.replace({
              name: 'analysis',
              params: { analysis_id, view: key },
            })
          "
        >
          {{ label }}
        </button>
      </nav>
      <ConversationWindow v-if="!offline" :analysis_id="analysis_id" @show-process="show_process" @refresh-stable="refresh_stable_results" />
      </div>
      <section class="analysis-view">
        <div v-if="view !== 'process' && readState !== 'ready' && !result" class="panel empty-state">
          {{
            readState === "missing"
              ? "未形成可读取的根结果；已有过程与文件仍可在分析过程查看。"
              : readState === "gone"
                ? "分析资源不存在。"
                : readState === "finishing"
                  ? "分析正在收尾，稍后读取稳定结果。"
                  : "等待分析执行和收尾完成。"
          }}<button
            v-if="readState === 'error'"
            class="button"
            @click="observe_analysis"
          >
            重试读取
          </button>
        </div>
        <KeepAlive>
          <ResultView
            v-if="view === 'result'"
            :key="analysis_id"
            :result="result"
            :analysis_id="analysis_id"
          />
        </KeepAlive>
        <ProcessView
          v-if="view === 'process'"
          :analysis_id="analysis_id"
          :analysis="analysis"
          :tasks="result?.tasks ?? null"
          :nodes="result?.nodes ?? null"
          :task_edges="result?.task_edges ?? null"
          :ready="readState === 'ready'"
          :settled="settled"
          :duration="duration"
          :focus_tool="focusedTool"
          @refresh-stable="refresh_stable_results"
        />
        <GraphView
          v-if="view === 'graph' && result"
          :result="result"
          :analysis_id="analysis_id"
        />
        <IssueList
          v-if="view === 'graph' && !result"
          :analysis_id="analysis_id"
          :observing="!settled"
        />
      </section>
    </template>
  </main>
  <ConfirmDialog
    :open="deleteConfirm"
    title="删除分析"
    description="将终止正在运行的分析，并移除本次分析与过程数据。"
    confirm-label="删除分析"
    @cancel="deleteConfirm = false"
    @confirm="delete_analysis"
  />
</template>
<style scoped>
.analysis-navigation { display: flex; align-items: center; justify-content: space-between; gap: 1.5rem; margin-top: 1.4rem; padding-bottom: .15rem; border-bottom: 1px solid var(--border); }
.analysis-navigation > .analysis-tabs { flex: 1; min-width: 0; margin: 0; border: 0; }
</style>
