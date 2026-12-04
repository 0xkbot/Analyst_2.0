<script setup>
import {
  computed,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
  watch,
} from "vue";
import { useRouter } from "vue-router";
import {
  PhArchiveBox,
  PhCaretDown,
  PhCopy,
  PhCpu,
  PhDownloadSimple,
  PhHardDrive,
  PhMemory,
  PhFolderOpen,
  PhUploadSimple,
} from "@phosphor-icons/vue";
import TopBar from "../components/TopBar.vue";
import StatusPill from "../components/StatusPill.vue";
import NoticeStack from "../components/NoticeStack.vue";
import ConfirmDialog from "../components/ConfirmDialog.vue";
import {
  describe_error,
  request_json,
  submit_analysis,
  use_requests,
  build_query_path,
  open_download,
} from "../api.js";
import {
  format_bytes,
  format_date,
  is_active_analysis,
  format_status,
  build_analysis_location,
  build_sample_location,
} from "../format.js";
import { validate_settings } from "../settings.js";
import { copy_text } from "../clipboard.js";
import { use_analysis_actions } from "../use_analysis_actions.js";
const router = useRouter(),
  requests = use_requests();
const { busy, errors, notices, reanalyze, remove_analysis } = use_analysis_actions({
  requests,
  router,
  after_delete: () => Promise.all([load_catalog(), load_export_options()]),
});
const samples = ref(null),
  metrics = ref(null),
  loading = ref(true),
  stale = ref(false);
const catalogErrors = ref([]),
  metricsErrors = ref([]),
  deliveries = ref([]);
const dragActive = ref(false),
  fileInput = ref(null),
  folderInput = ref(null),
  uploadProgress = ref(null);
const filters = reactive({
  q: "",
  verdict: "",
  status: "",
  sort: "newest",
  offset: 0,
});
const confirm = reactive({ open: false, item: null });
// 范围输入与请求参数都只写编号。
const exportRange = reactive({ start_number: "", stop_number: "" }),
  exportOptions = ref([]),
  exporting = ref(false);
const pageNumber = ref(1);
const currentPage = computed(() => filters.offset / 20 + 1);
const pageCount = computed(() =>
  Math.max(1, Math.ceil((samples.value?.total || 0) / 20)),
);
let filterTimer,
  metricsTimer,
  catalogGeneration = 0,
  disposed = false;
async function load_catalog() {
  const generation = ++catalogGeneration;
  loading.value = true;
  pageNumber.value = currentPage.value;
  catalogErrors.value = [];
  try {
    samples.value = await requests.run_request("catalog", (signal) =>
      request_json(
        "GET",
        build_query_path("/api/samples", {
          offset: filters.offset,
          limit: 20,
          sort: filters.sort,
          ...(filters.q ? { q: filters.q } : {}),
          ...(filters.verdict ? { verdict: filters.verdict } : {}),
          ...(filters.status ? { status: filters.status } : {}),
        }),
        { signal },
      ),
    );
  } catch (error) {
    if (error.name !== "AbortError")
      catalogErrors.value = describe_error(error);
  } finally {
    if (!disposed && generation === catalogGeneration) loading.value = false;
  }
}
async function load_metrics() {
  try {
    metrics.value = await requests.run_request("metrics", (signal) =>
      request_json("GET", "/api/system/metrics", { signal }),
    );
    stale.value = false;
    metricsErrors.value = [];
  } catch (error) {
    if (error.name !== "AbortError") {
      stale.value = Boolean(metrics.value);
      metricsErrors.value = describe_error(error);
    }
  } finally {
    if (!disposed) metricsTimer = setTimeout(load_metrics, 5000);
  }
}
function schedule_catalog() {
  catalogGeneration++;
  requests.cancel_request("catalog");
  samples.value = null;
  loading.value = true;
  clearTimeout(filterTimer);
  filters.offset = 0;
  pageNumber.value = 1;
  filterTimer = setTimeout(load_catalog, 180);
}
function go_to_page(page) {
  filters.offset = (page - 1) * 20;
  load_catalog();
}
async function read_dropped_entry(entry, parent_path, files) {
  const name = `${parent_path}${entry.name}`;
  try {
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) =>
        entry.file(resolve, reject),
      );
      files.push({ file, name });
      return;
    }
    const reader = entry.createReader();
    while (!disposed) {
      const entries = await new Promise((resolve, reject) =>
        reader.readEntries(resolve, reject),
      );
      if (!entries.length) return;
      for (const child of entries) {
        if (disposed) return;
        await read_dropped_entry(child, `${name}/`, files);
      }
    }
  } catch (error) {
    if (!disposed) errors.value.push(`无法读取 ${name}：${error.message}`);
  }
}
function drop_samples(event) {
  dragActive.value = false;
  if (busy.value) return;
  // 拖放项只能在当前事件内取得；目录内容随后异步读取。
  const items = [...event.dataTransfer.items]
    .filter((item) => item.kind === "file")
    .map((item) => ({
      entry: item.webkitGetAsEntry?.(),
      file: item.getAsFile(),
    }));
  upload_samples(async () => {
    const files = [];
    for (const item of items) {
      if (disposed) return files;
      if (item.entry) await read_dropped_entry(item.entry, "", files);
      else if (item.file) files.push({ file: item.file, name: item.file.name });
    }
    return files;
  });
}
function select_files(event) {
  const files = [...event.target.files].map((file) => ({
    file,
    name: file.webkitRelativePath || file.name,
  }));
  event.target.value = "";
  upload_samples(async () => files);
}
async function upload_samples(read_files) {
  if (busy.value) return;
  busy.value = true;
  errors.value = [];
  deliveries.value = [];
  uploadProgress.value = { message: "正在读取文件…" };
  try {
    const files = await read_files();
    if (disposed) return;
    if (!files.length) {
      errors.value.push("没有可上传的文件，请选择文件或非空文件夹。");
      return;
    }
    uploadProgress.value = { message: "正在检查运行设置…" };
    await requests.run_request("submit", async (signal) => {
      const view = await request_json("GET", "/api/settings", { signal });
      const violations = validate_settings(view, view.settings, true);
      if (violations.length) {
        errors.value = ["请先在运行设置中完成配置。", ...violations];
        return;
      }
      for (const [index, item] of files.entries()) {
        uploadProgress.value = {
          message: `正在上传 ${index + 1} / ${files.length}：${item.name}`,
          percent: null,
        };
        try {
          const response = await submit_analysis(item.file, signal, (percent) => {
            if (!disposed) uploadProgress.value.percent = percent;
          });
          deliveries.value.push({
            name: item.name,
            response,
            messages: [response.created ? "已创建分析" : "已返回既有分析"],
          });
        } catch (error) {
          if (error.name === "AbortError") throw error;
          deliveries.value.push({
            name: item.name,
            messages: describe_error(error),
          });
        }
      }
      uploadProgress.value = null;
      const single =
        files.length === 1 && !errors.value.length && deliveries.value[0].response;
      if (single)
        router.push({
          path: single.created
            ? `/analyses/${encodeURIComponent(single.analysis.analysis_id)}/process`
            : build_analysis_location(single.analysis),
          state: {
            submission_message: single.created
              ? "已创建分析"
              : "已返回既有分析",
          },
        });
      else await Promise.all([load_catalog(), load_export_options()]);
    });
  } catch (error) {
    if (error.name !== "AbortError") errors.value = describe_error(error);
  } finally {
    uploadProgress.value = null;
    busy.value = false;
  }
}
function delete_analysis() {
  confirm.open = false;
  return remove_analysis(confirm.item);
}
async function load_export_options() {
  try {
    const response = await requests.run_request("export-options", (signal) =>
      request_json("GET", "/api/analyses", { signal }),
    );
    exportOptions.value = response.items.map((item) => ({
      number: item.analysis_id.split(":")[1],
      sample_file_name: item.sample_file_name,
    }));
  } catch (error) {
    if (error.name !== "AbortError") errors.value = describe_error(error);
  }
}
async function export_reports() {
  exporting.value = true;
  errors.value = [];
  try {
    await requests.run_request("export", (signal) =>
      open_download(
        build_query_path("/api/analyses/export", {
          start_id: exportRange.start_number.trim(),
          stop_id: exportRange.stop_number.trim(),
        }),
        "analyses-export.zip",
        signal,
      ),
    );
  } catch (error) {
    if (error.name !== "AbortError") errors.value = describe_error(error);
  } finally {
    exporting.value = false;
  }
}
async function copy_hash(value) {
  errors.value = [];
  notices.value = [];
  try {
    const result = await copy_text(value);
    if (result.status === "ok") notices.value = ["MD5 已复制。"];
    else errors.value = ["复制失败，请手动选择并复制 MD5。"];
  } catch (error) {
    errors.value = describe_error(error);
  }
}
watch(
  () => [filters.q, filters.verdict, filters.status, filters.sort],
  schedule_catalog,
);
onMounted(() => {
  load_catalog();
  load_metrics();
  load_export_options();
});
onBeforeUnmount(() => {
  disposed = true;
  clearTimeout(filterTimer);
  clearTimeout(metricsTimer);
});
</script>
<template>
  <TopBar />
  <main id="main-content" class="catalog-main catalog-library">
    <header class="catalog-page-heading">
      <span class="eyebrow">样本管理</span>
      <h1>样本库</h1>
      <p>查看样本的最新分析，进入档案追溯全部记录。</p>
    </header>
    <NoticeStack :messages="errors" />
    <NoticeStack :messages="notices" tone="success" />
    <RouterLink v-if="errors.length" class="settings-link" to="/settings">前往运行设置</RouterLink>
    <NoticeStack :messages="metricsErrors" />
    <details class="catalog-resources" :class="{ 'is-stale': stale }">
      <summary>
        <strong>系统资源</strong>
        <template v-if="metrics">
          <span>CPU {{ metrics.cpu.percent.toFixed(1) }}%</span>
          <span>内存 {{ metrics.memory.percent.toFixed(1) }}%</span>
          <span>磁盘 {{ metrics.disk.percent.toFixed(1) }}%</span>
          <span>全系统运行 {{ metrics.analyses_running }} · 排队 {{ metrics.queue }}</span>
        </template>
        <span v-else>{{ metricsErrors.length ? "运行概况读取失败" : "正在读取运行概况…" }}</span>
        <span v-if="stale">数据已陈旧</span>
        <span class="catalog-resources-toggle"><span class="when-closed">展开详情</span><span class="when-open">收起详情</span><PhCaretDown :size="15" /></span>
      </summary>
      <div class="resource-grid" aria-label="系统资源详情">
        <article class="resource-card">
          <div><span>CPU 使用率</span><PhCpu :size="18" /></div>
          <p><strong>{{ metrics ? `${metrics.cpu.percent.toFixed(1)}%` : "—" }}</strong><small>{{ metrics?.cpu.logical_cores ?? "—" }} 个逻辑核心</small></p>
          <i><b :style="{ width: `${metrics?.cpu.percent || 0}%` }" /></i>
        </article>
        <article class="resource-card">
          <div><span>内存使用率</span><PhMemory :size="18" /></div>
          <p><strong>{{ metrics ? `${metrics.memory.percent.toFixed(1)}%` : "—" }}</strong><small>{{ metrics ? `${format_bytes(metrics.memory.used_bytes)} / ${format_bytes(metrics.memory.total_bytes)}` : "等待数据" }}</small></p>
          <i><b :style="{ width: `${metrics?.memory.percent || 0}%` }" /></i>
        </article>
        <article class="resource-card">
          <div><span>磁盘使用率</span><PhHardDrive :size="18" /></div>
          <p><strong>{{ metrics ? `${metrics.disk.percent.toFixed(1)}%` : "—" }}</strong><small>{{ metrics ? `${format_bytes(metrics.disk.used_bytes)} / ${format_bytes(metrics.disk.total_bytes)}` : "等待数据" }}</small></p>
          <i><b :style="{ width: `${metrics?.disk.percent || 0}%` }" /></i>
        </article>
      </div>
    </details>
    <section
      class="upload-panel"
      :class="{ 'is-dragging': dragActive }"
      :aria-busy="Boolean(uploadProgress)"
      aria-label="样本上传"
      @dragover.prevent="dragActive = !busy"
      @dragleave.prevent="dragActive = false"
      @drop.prevent="drop_samples"
    >
      <div class="upload-copy">
        <span class="upload-icon"><PhUploadSimple :size="24" /></span>
        <div><h2>上传样本，开始分析</h2><p>拖入文件或文件夹，选择后自动提交。</p></div>
      </div>
      <div class="upload-controls">
        <input ref="fileInput" type="file" multiple :disabled="busy" aria-label="选择样本文件" @change="select_files" />
        <input ref="folderInput" type="file" webkitdirectory multiple :disabled="busy" aria-label="选择样本文件夹" @change="select_files" />
        <button class="button button--primary" :disabled="busy" @click="fileInput.click()"><PhUploadSimple :size="17" />上传样本</button>
        <button class="button" :disabled="busy" @click="folderInput.click()"><PhFolderOpen :size="17" />上传文件夹</button>
      </div>
      <div v-if="uploadProgress" class="upload-progress" role="status" aria-live="polite">
        <div><span>{{ uploadProgress.message }}</span><strong v-if="uploadProgress.percent != null">{{ Math.floor(uploadProgress.percent) }}%</strong></div>
        <progress v-if="Object.hasOwn(uploadProgress, 'percent')" :value="uploadProgress.percent === null ? undefined : uploadProgress.percent" max="100" aria-label="当前文件上传进度" />
        <small v-if="uploadProgress.percent === 100">上传完成，等待服务端处理…</small>
      </div>
    </section>
    <div v-if="deliveries.length" class="panel upload-results">
      <article v-for="(item, index) in deliveries" :key="index">
        <strong>{{ item.name }}</strong>
        <span v-for="message in item.messages" :key="message">{{ message }}</span>
        <RouterLink v-if="item.response" :to="build_analysis_location(item.response.analysis)" class="button button--small">查看分析</RouterLink>
      </article>
    </div>
    <section class="catalog-panel" aria-labelledby="catalog-list-heading">
      <header class="catalog-panel-head">
        <h2 id="catalog-list-heading"><PhArchiveBox :size="21" />全部样本</h2>
        <span class="catalog-sample-count">{{ samples?.total ?? "—" }} 个样本</span>
      </header>
      <details class="catalog-export-panel">
        <summary><PhDownloadSimple :size="16" />按编号范围导出报告<PhCaretDown :size="14" /></summary>
        <div class="catalog-export">
          <p>按分析编号范围导出，与当前样本筛选条件独立。</p>
          <label>起始分析编号<input v-model="exportRange.start_number" list="export-analysis-numbers" placeholder="起始编号" /></label>
          <label>结束分析编号<input v-model="exportRange.stop_number" list="export-analysis-numbers" placeholder="结束编号" /></label>
          <datalist id="export-analysis-numbers"><option v-for="option in exportOptions" :key="option.number" :value="option.number" :label="`${option.number} · ${option.sample_file_name}`" /></datalist>
          <button class="button" :disabled="exporting || !exportRange.start_number.trim() || !exportRange.stop_number.trim()" @click="export_reports"><PhDownloadSimple :size="16" />{{ exporting ? "正在导出…" : "导出报告" }}</button>
        </div>
      </details>
      <div class="catalog-filters">
        <label class="catalog-search">搜索样本<input v-model="filters.q" type="search" placeholder="输入文件名 / MD5" /></label>
        <label>判定<select v-model="filters.verdict"><option value="">全部判定</option><option v-for="value in ['malicious', 'suspicious', 'benign', 'unjudged']" :key="value" :value="value">{{ format_status(value) }}</option></select></label>
        <label>状态<select v-model="filters.status"><option value="">全部状态</option><option v-for="value in ['queued', 'running', 'completed', 'failed', 'cancelled']" :key="value" :value="value">{{ format_status(value) }}</option></select></label>
        <label>排序<select v-model="filters.sort"><option value="newest">最新提交</option><option value="oldest">最早提交</option><option value="largest">大小从高到低</option><option value="smallest">大小从低到高</option><option value="name">文件名 A–Z</option></select></label>
      </div>
      <NoticeStack :messages="catalogErrors" />
      <div class="table-scroll" tabindex="0" aria-label="样本表格">
        <table class="sample-table">
          <thead><tr><th scope="col">样本</th><th scope="col">最新判定与状态</th><th scope="col">提交时间</th><th scope="col">操作</th></tr></thead>
          <tbody>
            <tr v-if="loading"><td colspan="4" class="empty-cell">正在读取样本库…</td></tr>
            <tr v-else-if="catalogErrors.length"><td colspan="4" class="empty-cell"><button class="button" @click="load_catalog">重新读取样本库</button></td></tr>
            <tr v-else-if="samples && !samples.items.length"><td colspan="4" class="empty-cell">当前筛选下没有样本。</td></tr>
            <template v-else>
              <tr v-for="sample in samples?.items" :key="sample.root_sha256">
                <td>
                  <div class="catalog-sample-identity">
                    <RouterLink class="sample-link" :to="build_sample_location(sample.root_sha256)">{{ sample.sample_file_name }}</RouterLink>
                    <div class="hash-cell catalog-sample-md5"><code aria-label="上传 MD5">{{ sample.root_md5 }}</code><button aria-label="复制上传 MD5" title="复制上传 MD5" @click="copy_hash(sample.root_md5)"><PhCopy :size="15" /></button></div>
                  </div>
                  <div class="catalog-sample-meta"><span>{{ sample.latest_analysis.root_type ?? "尚未取得类型" }}</span><span>{{ format_bytes(sample.root_size) }}</span><RouterLink :to="build_sample_location(sample.root_sha256)">{{ sample.analysis_count }} 次分析</RouterLink></div>
                </td>
                <td><div class="sample-record-status"><StatusPill :value="sample.latest_analysis.verdict_label ?? 'unjudged'" /><StatusPill :value="sample.latest_analysis.status" /></div><small class="catalog-analysis-id"><code>{{ sample.latest_analysis.analysis_id }}</code></small></td>
                <td class="catalog-submitted"><time :datetime="sample.latest_analysis.created_at">最新 {{ format_date(sample.latest_analysis.created_at) }}</time><small><time :datetime="sample.first_submitted_at">首次 {{ format_date(sample.first_submitted_at) }}</time></small></td>
                <td>
                  <div class="row-actions analysis-row-actions">
                    <RouterLink class="button button--primary button--small" :to="build_analysis_location(sample.latest_analysis)">{{ is_active_analysis(sample.latest_analysis) ? "查看进度" : "查看结果" }}</RouterLink>
                    <button class="button button--small" :disabled="busy" @click="reanalyze(sample.latest_analysis)">重新分析</button>
                    <button class="button button--text-danger button--small" :disabled="busy" @click="Object.assign(confirm, { open: true, item: sample.latest_analysis })">删除最新分析</button>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <footer class="pagination catalog-pagination">
        <span>当前筛选 {{ samples?.total ?? "—" }} 个样本 · 每页 20 条</span>
        <form class="catalog-page-controls" aria-label="样本库分页" @submit.prevent="go_to_page(pageNumber)">
          <button type="button" class="button button--small" :disabled="loading || filters.offset === 0" @click="go_to_page(currentPage - 1)">上一页</button>
          <div class="catalog-page-editor">
            <label for="catalog-page-number">第</label>
            <input
              id="catalog-page-number"
              v-model.number="pageNumber"
              class="catalog-page-input"
              type="number"
              inputmode="numeric"
              min="1"
              :max="pageCount"
              step="1"
              required
              :disabled="loading || !samples || pageCount === 1"
              aria-label="目标页码"
              aria-describedby="catalog-page-total"
            />
            <span id="catalog-page-total">/ {{ samples ? pageCount : "—" }} 页</span>
            <button type="submit" class="button button--primary button--small" :disabled="loading || !samples || pageCount === 1">跳转</button>
          </div>
          <button type="button" class="button button--small" :disabled="loading || !samples || filters.offset + 20 >= samples.total" @click="go_to_page(currentPage + 1)">下一页</button>
        </form>
      </footer>
    </section>
  </main>
  <ConfirmDialog :open="confirm.open" title="删除最新分析" :description="`删除 ${confirm.item?.analysis_id}，终止正在运行的分析，并移除该分析及过程数据。`" confirm-label="删除分析" @cancel="confirm.open = false" @confirm="delete_analysis" />
</template>
