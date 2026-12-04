<script setup>
import { onMounted, reactive, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { PhArrowLeft, PhClockCounterClockwise } from "@phosphor-icons/vue";
import TopBar from "../components/TopBar.vue";
import StatusPill from "../components/StatusPill.vue";
import NoticeStack from "../components/NoticeStack.vue";
import ConfirmDialog from "../components/ConfirmDialog.vue";
import {
  build_query_path,
  describe_error,
  request_json,
  use_requests,
} from "../api.js";
import {
  build_analysis_location,
  format_bytes,
  format_date,
  is_active_analysis,
} from "../format.js";
import { use_analysis_actions } from "../use_analysis_actions.js";

const root_sha256 = useRoute().params.root_sha256;
const router = useRouter(),
  requests = use_requests();
const { busy, errors, notices, reanalyze, remove_analysis } = use_analysis_actions({
  requests,
  router,
  after_delete: () => {
    offset.value = 0;
    return load_history();
  },
});
const firstAnalysis = ref(null),
  latest = ref({ analysis: null, loading: false, errors: [] }),
  historyPage = ref(null),
  offset = ref(0),
  loading = ref(true),
  historyErrors = ref([]);
const confirm = reactive({ open: false, item: null });

async function load_latest(total) {
  const read = latest.value;
  read.loading = true;
  try {
    const page = await requests.run_request("latest", (signal) =>
      request_json(
        "GET",
        build_query_path(`/api/samples/${root_sha256}/analyses`, {
          offset: total - 1,
          limit: 1,
        }),
        { signal },
      ),
    );
    read.analysis = page.items[0] ?? null;
  } catch (error) {
    if (error.name !== "AbortError") read.errors = describe_error(error);
  } finally {
    read.loading = false;
  }
}
async function load_history() {
  loading.value = true;
  historyPage.value = null;
  historyErrors.value = [];
  if (offset.value === 0) {
    firstAnalysis.value = null;
    requests.cancel_request("latest");
    latest.value = { analysis: null, loading: false, errors: [] };
  }
  try {
    const page = await requests.run_request("history", (signal) =>
      request_json(
        "GET",
        build_query_path(`/api/samples/${root_sha256}/analyses`, {
          offset: offset.value,
          limit: 20,
        }),
        { signal },
      ),
    );
    historyPage.value = page;
    if (offset.value === 0) {
      firstAnalysis.value = page.items[0] ?? null;
      if (page.total <= 20) latest.value.analysis = page.items.at(-1) ?? null;
      else load_latest(page.total);
    }
  } catch (error) {
    if (error.name !== "AbortError")
      historyErrors.value = describe_error(error);
  } finally {
    loading.value = false;
  }
}
function refresh_history() {
  offset.value = 0;
  load_history();
}
function move_page(delta) {
  offset.value += delta * 20;
  load_history();
}
function delete_analysis() {
  confirm.open = false;
  return remove_analysis(confirm.item);
}
onMounted(load_history);
</script>
<template>
  <TopBar />
  <main id="main-content" class="catalog-main sample-main">
    <div class="sample-page-navigation">
      <RouterLink class="back-link" to="/"><PhArrowLeft :size="17" />返回样本库</RouterLink>
      <button class="button button--small" :disabled="loading || busy" @click="refresh_history">刷新记录</button>
    </div>
    <NoticeStack :messages="errors" />
    <NoticeStack :messages="notices" tone="success" />
    <section class="sample-overview">
      <header>
        <span class="eyebrow">样本档案</span>
        <h1>{{ firstAnalysis?.sample_file_name || "样本分析记录" }}</h1>
        <div v-if="firstAnalysis" class="analysis-identity-facts">
          <span>{{ firstAnalysis.root_type ?? "尚未取得类型" }}</span>
          <span>{{ format_bytes(firstAnalysis.root_size) }}</span>
          <span>首次提交 {{ format_date(firstAnalysis.created_at, true) }}</span>
          <span>{{ historyPage?.total ?? "—" }} 次分析</span>
        </div>
        <p v-else-if="loading">正在读取样本与分析记录…</p>
        <p v-else-if="historyErrors.length">样本与分析记录读取失败。</p>
        <p v-else>当前账号下没有该样本的分析记录。</p>
      </header>
      <details class="analysis-facts sample-facts">
        <summary><strong>样本详情</strong><span>原始上传信息与文件指纹</span></summary>
        <dl class="analysis-facts-grid">
          <div v-if="firstAnalysis"><dt>上传 MD5</dt><dd><code>{{ firstAnalysis.root_md5 }}</code></dd></div>
          <div class="wide-fact"><dt>上传 SHA-256</dt><dd><code>{{ root_sha256 }}</code></dd></div>
        </dl>
      </details>
    </section>
    <header class="sample-records-heading">
      <div><h2><PhClockCounterClockwise :size="21" />分析记录</h2><p>每次分析独立保留结果、执行过程与文件关系。</p></div>
      <button
        v-if="latest.analysis"
        class="button button--primary"
        :disabled="busy"
        @click="reanalyze(latest.analysis)"
      >
        重新分析
      </button>
    </header>
    <NoticeStack :messages="latest.errors" />
    <p v-if="latest.loading" class="sample-latest" role="status">正在读取最新分析…</p>
    <section v-else-if="latest.analysis" class="sample-latest">
      <div>
        <p class="eyebrow">最新分析 · {{ latest.analysis.analysis_id }}</p>
        <div class="sample-latest-state">
          <StatusPill :value="latest.analysis.verdict_label ?? 'unjudged'" />
          <StatusPill :value="latest.analysis.status" />
        </div>
        <p class="sample-latest-time">
          提交于 {{ format_date(latest.analysis.created_at, true) }}
          <template v-if="latest.analysis.finished_at">
            · 结束于 {{ format_date(latest.analysis.finished_at, true) }}
          </template>
        </p>
      </div>
      <RouterLink class="button button--primary" :to="build_analysis_location(latest.analysis)">
        {{ is_active_analysis(latest.analysis) ? "查看分析进度" : "查看分析结果" }} →
      </RouterLink>
    </section>
    <section class="sample-history-panel">
      <header class="sample-history-heading"><h3>全部记录</h3><span v-if="historyPage" class="sample-history-count">{{ historyPage.total }} 次</span><span class="sample-history-order">首次 → 最新</span></header>
      <NoticeStack :messages="historyErrors" />
      <div class="table-scroll" tabindex="0" aria-label="历次分析表格">
        <table class="sample-history-table">
          <thead><tr><th>分析记录</th><th>判定与状态</th><th>提交 / 结束时间</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-if="loading"><td colspan="4" class="empty-cell">正在读取历次分析…</td></tr>
            <tr v-else-if="historyErrors.length"><td colspan="4" class="empty-cell"><button class="button" @click="load_history">重新读取历次分析</button></td></tr>
            <tr v-else-if="!historyPage?.items.length"><td colspan="4" class="empty-cell">当前范围没有分析记录。</td></tr>
            <tr v-for="(item, index) in historyPage?.items" :key="item.analysis_id" :class="{ 'sample-history-latest': offset + index + 1 === historyPage.total }">
              <td><RouterLink :to="build_analysis_location(item)"><code>{{ item.analysis_id }}</code></RouterLink><span v-if="offset + index + 1 === historyPage.total" class="history-badge">最新</span><small>{{ offset + index === 0 ? "首次分析" : `第 ${offset + index} 次重新分析` }}</small></td>
              <td><div class="sample-record-status"><StatusPill :value="item.verdict_label ?? 'unjudged'" /><StatusPill :value="item.status" /></div></td>
              <td><time>{{ format_date(item.created_at, true) }}</time><small>{{ item.finished_at ? `结束 ${format_date(item.finished_at, true)}` : "尚未结束" }}</small></td>
              <td><div class="row-actions analysis-row-actions">
                <RouterLink class="button button--primary button--small" :to="build_analysis_location(item)">{{ is_active_analysis(item) ? "查看进度" : "查看结果" }}</RouterLink>
                <button class="button button--small" :disabled="busy" @click="reanalyze(item)">重新分析</button>
                <button class="button button--text-danger button--small" :disabled="busy" @click="Object.assign(confirm, { open: true, item })">删除分析</button>
              </div></td>
            </tr>
          </tbody>
        </table>
      </div>
      <footer class="pagination"><span>共 {{ historyPage?.total ?? "—" }} 次 · 第 {{ offset / 20 + 1 }} 页</span><div>
        <button class="button button--small" :disabled="loading || busy || offset === 0" @click="move_page(-1)">上一页</button>
        <button class="button button--small" :disabled="loading || busy || !historyPage || offset + 20 >= historyPage.total" @click="move_page(1)">下一页</button>
      </div></footer>
    </section>
  </main>
  <ConfirmDialog :open="confirm.open" title="删除分析" :description="`删除 ${confirm.item?.analysis_id}，终止正在运行的分析，并移除该分析及过程数据。`" confirm-label="删除分析" @cancel="confirm.open = false" @confirm="delete_analysis" />
</template>
