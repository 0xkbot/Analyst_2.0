<script setup>
import { computed, reactive, ref, watch } from "vue";
import { PhArrowLeft, PhDownloadSimple, PhFile, PhFolder, PhMagnifyingGlass } from "@phosphor-icons/vue";
import {
  build_analysis_path,
  build_query_path,
  use_requests,
  request_json,
  open_download,
  describe_error,
} from "../api.js";
import { format_bytes } from "../format.js";
import NoticeStack from "./NoticeStack.vue";

const props = defineProps({
  analysis_id: String,
  ready: Boolean,
  settled: Boolean,
  nodes: { default: null },
  tasks: { default: null },
});
const emit = defineEmits(["show-task"]);
const requests = use_requests();
const selectedGroup = ref(0);
const downloads = reactive(new Map());
const groups = reactive([
  { path: "content", title: "分析材料" },
  { path: "work", title: "内部工作文件" },
].map((group) => ({
  ...group,
  directory: group.path,
  query: "",
  submittedQuery: "",
  offset: 0,
  page: null,
  loading: false,
  errors: [],
  selected: null,
  preview: null,
  previewLoading: false,
  previewErrors: [],
})));
const current = computed(() => groups[selectedGroup.value]);
const breadcrumbs = computed(() => {
  const segments = current.value.directory.split("/");
  return segments.map((name, index) => ({ name, path: segments.slice(0, index + 1).join("/") }));
});
const associatedNode = computed(() => current.value.selected
  ? props.nodes?.find((node) => `content/${node.current_stage.relative_path}` === current.value.selected.path)
  : null);
const associatedTasks = computed(() => associatedNode.value
  ? props.tasks?.filter((task) => associatedNode.value.task_ids.includes(task.task_id)) ?? []
  : []);

function file_name(path) {
  return path.split("/").at(-1);
}
function file_type(item) {
  if (item.kind === "directory") return "目录";
  const node = props.nodes?.find((entry) => `content/${entry.current_stage.relative_path}` === item.path);
  if (node) return node.current_stage.family;
  const name = file_name(item.path);
  const extension = name.includes(".") ? name.split(".").at(-1) : "";
  return extension ? extension.toUpperCase() : "文件";
}
async function load_files(group) {
  group.loading = true;
  group.errors = [];
  try {
    group.page = await requests.run_request(`files:${group.path}`, (signal) =>
      request_json("GET", build_query_path(build_analysis_path(props.analysis_id, "/files"), {
        path: group.directory,
        offset: group.offset,
        limit: 20,
        ...(group.submittedQuery ? { q: group.submittedQuery } : {}),
      }), { signal }),
    );
  } catch (error) {
    if (error.name === "AbortError") return;
    group.errors = describe_error(error);
  }
  group.loading = false;
}
function clear_selection(group) {
  requests.cancel_request(`preview:${group.path}`);
  group.selected = null;
  group.preview = null;
  group.previewLoading = false;
  group.previewErrors = [];
}
function navigate_directory(path) {
  const group = current.value;
  group.directory = path;
  group.offset = 0;
  group.query = "";
  group.submittedQuery = "";
  group.page = null;
  clear_selection(group);
  load_files(group);
}
function select_group(index) {
  selectedGroup.value = index;
  if (!current.value.page && !current.value.loading && (props.ready || props.settled)) load_files(current.value);
}
function search_files() {
  const group = current.value;
  group.submittedQuery = group.query.trim();
  group.offset = 0;
  group.page = null;
  clear_selection(group);
  load_files(group);
}
function clear_search() {
  current.value.query = "";
  search_files();
}
function move_page(delta) {
  const group = current.value;
  group.offset += delta * 20;
  group.page = null;
  clear_selection(group);
  load_files(group);
}
async function select_file(item) {
  if (item.kind === "directory") {
    navigate_directory(item.path);
    return;
  }
  const group = current.value;
  clear_selection(group);
  group.selected = item;
  group.previewLoading = true;
  try {
    group.preview = await requests.run_request(`preview:${group.path}`, (signal) =>
      request_json("GET", build_query_path(build_analysis_path(props.analysis_id, "/files/preview"), {
        path: item.path,
      }), { signal }),
    );
  } catch (error) {
    if (error.name === "AbortError") return;
    group.previewErrors = describe_error(error);
  }
  group.previewLoading = false;
}
async function download_file(path) {
  const operation = reactive({ pending: true, errors: [] });
  downloads.set(path, operation);
  try {
    await requests.run_request(`download:${path}`, (signal) =>
      open_download(build_query_path(build_analysis_path(props.analysis_id, "/files/download"), {
        path,
      }), file_name(path), signal),
    );
    downloads.delete(path);
  } catch (error) {
    if (error.name === "AbortError") downloads.delete(path);
    else operation.errors = describe_error(error);
  } finally {
    operation.pending = false;
  }
}
watch(() => props.ready || props.settled, (readable) => {
  if (readable) load_files(current.value);
}, { immediate: true });
</script>

<template>
  <section class="analysis-files" aria-labelledby="analysis-files-title">
    <header class="files-heading">
      <div><p class="eyebrow">材料与工作区</p><h3 id="analysis-files-title">分析文件</h3><p>浏览分析材料与内部工作文件，选择文件查看属性和内容。</p></div>
      <button class="button button--small" :disabled="current.loading || (!ready && !settled)" @click="load_files(current)">刷新目录</button>
    </header>
    <div class="files-toolbar">
      <nav class="files-groups" aria-label="文件分类">
        <button v-for="(group, index) in groups" :key="group.path" :aria-pressed="selectedGroup === index" @click="select_group(index)">{{ group.title }}</button>
      </nav>
      <form class="files-search" @submit.prevent="search_files">
        <label><PhMagnifyingGlass :size="16" aria-hidden="true" /><input v-model="current.query" aria-label="搜索当前目录及子目录中的文件路径" placeholder="搜索当前目录及子目录…" :disabled="!ready && !settled" /></label>
        <button class="button button--small" type="submit" :disabled="current.loading || (!ready && !settled)">搜索</button>
        <button v-if="current.submittedQuery" class="button button--small" type="button" :disabled="current.loading" @click="clear_search">清空</button>
      </form>
    </div>
    <section v-if="downloads.size" class="files-downloads" aria-label="文件下载">
      <article v-for="[path, operation] in downloads" :key="path">
        <p role="status"><span>{{ operation.pending ? '正在下载' : '下载失败' }}</span><code>{{ path }}</code></p>
        <NoticeStack :messages="operation.errors" />
        <div v-if="!operation.pending" class="files-download-actions">
          <button class="button button--small" @click="download_file(path)">重新下载</button>
          <button class="button button--small" @click="downloads.delete(path)">关闭提示</button>
        </div>
      </article>
    </section>
    <nav class="files-breadcrumbs" aria-label="文件目录">
      <button v-if="current.directory !== current.path" class="files-back" aria-label="返回上一级目录" @click="navigate_directory(current.directory.split('/').slice(0, -1).join('/'))"><PhArrowLeft :size="15" /></button>
      <template v-for="(entry, index) in breadcrumbs" :key="entry.path">
        <span v-if="index" aria-hidden="true">/</span>
        <button :aria-current="entry.path === current.directory ? 'location' : undefined" @click="navigate_directory(entry.path)">{{ index === 0 ? current.title : entry.name }}</button>
      </template>
      <span v-if="current.page" class="files-directory-count">{{ current.page.total }} {{ current.submittedQuery ? '个匹配文件' : '个项目' }}</span>
    </nav>
    <p v-if="current.submittedQuery" class="files-search-scope">当前目录及其子目录中，路径包含“{{ current.submittedQuery }}”的文件。</p>
    <NoticeStack :messages="current.errors" />
    <div class="files-columns">
      <section class="files-list" aria-label="目录内容">
        <div class="table-scroll" tabindex="0" aria-label="分析文件列表">
          <table class="files-table">
            <thead><tr><th>名称 / 路径</th><th>类型</th><th>大小</th></tr></thead>
            <tbody>
              <tr v-if="current.loading"><td colspan="3" class="files-empty">正在读取目录…</td></tr>
              <tr v-else-if="current.errors.length"><td colspan="3" class="files-empty"><button class="button button--small" @click="load_files(current)">重新读取目录</button></td></tr>
              <tr v-else-if="!current.page"><td colspan="3" class="files-empty">{{ ready || settled ? '尚未读取目录。' : '等待分析收尾后读取文件。' }}</td></tr>
              <tr v-else-if="!current.page.items.length"><td colspan="3" class="files-empty">{{ current.submittedQuery ? '没有匹配的文件。' : '当前目录为空。' }}</td></tr>
              <tr v-for="item in current.page?.items ?? []" v-else :key="item.path" :class="{ 'file-row--selected': current.selected?.path === item.path }">
                <td><button class="files-name" :aria-pressed="item.kind === 'file' ? current.selected?.path === item.path : undefined" @click="select_file(item)"><PhFolder v-if="item.kind === 'directory'" :size="19" aria-hidden="true" /><PhFile v-else :size="19" aria-hidden="true" /><span><strong>{{ file_name(item.path) }}</strong><small v-if="current.submittedQuery">{{ item.path }}</small><small v-else-if="item.kind === 'directory'">打开目录</small></span></button></td>
                <td>{{ file_type(item) }}</td><td>{{ item.kind === 'file' ? format_bytes(item.size) : '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <footer v-if="current.page" class="files-pagination">
          <span>第 {{ current.offset / 20 + 1 }} 页 · 共 {{ current.page.total }} 项</span><div><button class="button button--small" :disabled="current.loading || current.offset === 0" @click="move_page(-1)">上一页</button><button class="button button--small" :disabled="current.loading || current.offset + 20 >= current.page.total" @click="move_page(1)">下一页</button></div>
        </footer>
      </section>
      <aside class="files-inspector" aria-label="所选文件详情">
        <div v-if="!current.selected" class="files-unselected"><PhFile :size="30" aria-hidden="true" /><h4>选择文件查看详情</h4><p>目录中选择文件后，可查看属性、关联与文本预览。</p></div>
        <template v-else>
          <header><p class="eyebrow">所选文件</p><h4>{{ file_name(current.selected.path) }}</h4></header>
          <dl class="file-properties"><div><dt>完整路径</dt><dd><code>{{ current.selected.path }}</code></dd></div><div><dt>类型 / 大小</dt><dd>{{ file_type(current.selected) }} · {{ format_bytes(current.selected.size) }}</dd></div><div v-if="associatedNode"><dt>文件节点</dt><dd><code>{{ associatedNode.node_id }}</code> · {{ associatedNode.current_stage.family }}</dd></div><div v-if="associatedTasks.length"><dt>关联分析任务</dt><dd><button v-for="task in associatedTasks" :key="task.task_id" class="files-task-link" @click="emit('show-task', task.task_id)"><code>{{ task.task_id }}</code><span>{{ task.task_view.analysis_unit_id ?? '尚无执行事实' }}</span></button></dd></div></dl>
          <div class="files-actions"><RouterLink v-if="associatedNode" class="files-node-link" :to="{ name: 'analysis', params: { analysis_id, view: 'graph' }, query: { node_id: associatedNode.node_id } }">查看文件节点</RouterLink><button class="button button--primary button--small" :disabled="downloads.get(current.selected.path)?.pending" @click="download_file(current.selected.path)"><PhDownloadSimple :size="15" aria-hidden="true" />{{ downloads.get(current.selected.path)?.pending ? '正在下载…' : '下载完整文件' }}</button></div>
          <section class="file-preview" aria-labelledby="file-preview-title">
            <header><h4 id="file-preview-title">内容预览</h4><span v-if="current.preview?.kind === 'text'">{{ current.preview.encoding }}</span></header>
            <NoticeStack :messages="current.previewErrors" />
            <p v-if="current.previewLoading" class="files-preview-message">正在读取内容…</p>
            <template v-else-if="current.preview?.kind === 'text'"><p class="files-preview-range" role="status">已读取前 {{ format_bytes(current.preview.preview_bytes) }} / {{ format_bytes(current.preview.size) }}{{ current.preview.preview_bytes < current.preview.size ? '，下载完整文件可查看其余内容。' : '，已显示完整内容。' }}</p><pre v-if="current.preview.text" tabindex="0" aria-label="文件文本预览"><code>{{ current.preview.text }}</code></pre><p v-else class="files-preview-message">文件内容为空。</p></template>
            <p v-else-if="current.preview" class="files-preview-message">此文件不支持文本预览，可下载完整文件，或在关联节点中查看解析信息。</p>
            <button v-else-if="current.previewErrors.length" class="button button--small" @click="select_file(current.selected)">重新读取预览</button>
          </section>
        </template>
      </aside>
    </div>
  </section>
</template>

<style scoped>
.analysis-files{min-width:0}
.files-heading{display:flex;justify-content:space-between;align-items:center;gap:1.5rem;margin-bottom:1.15rem}
.files-heading h3{margin:.3rem 0;font-size:1.12rem;font-weight:600}
.files-heading p:last-child{margin:.4rem 0 0;color:var(--muted);font-size:.76rem}
.files-toolbar{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1.25rem;flex-wrap:wrap}
.files-groups{display:flex;gap:.35rem}
.files-groups button{padding:.5rem .8rem;border:0;border-radius:6px;background:transparent;color:var(--muted);font-size:.76rem}
.files-groups button[aria-pressed="true"]{background:var(--surface);color:var(--text);box-shadow:inset 0 -2px #818cf8}
.files-groups button:hover{color:var(--text)}
.files-search{display:flex;gap:.45rem;align-items:center}
.files-search label{display:flex;align-items:center;gap:.5rem;border:1px solid var(--border-strong);border-radius:6px;padding:0 .65rem;color:var(--muted);background:var(--bg)}
.files-search input{width:15rem;border:0;background:transparent;padding-inline:0;font-size:.72rem}
.files-downloads{display:grid;gap:.75rem;margin-bottom:1rem;padding:1rem;border:1px solid var(--border);border-radius:7px;background:var(--surface)}
.files-downloads p{display:flex;align-items:baseline;flex-wrap:wrap;gap:.4rem .7rem;margin:0;color:var(--muted);font-size:var(--font-size-small)}
.files-downloads code{font-size:inherit;overflow-wrap:anywhere}
.files-download-actions{display:flex;gap:.5rem;margin-top:.6rem}
.files-breadcrumbs{display:flex;align-items:center;flex-wrap:wrap;gap:.65rem;min-height:2rem;margin-bottom:1rem;color:var(--subtle);font-size:.73rem}
.files-breadcrumbs button{border:0;background:transparent;padding:.3rem 0;color:var(--muted);font-size:inherit;overflow-wrap:anywhere}
.files-breadcrumbs button:hover,.files-breadcrumbs button[aria-current]{color:var(--text)}
.files-back{display:flex;align-items:center}
.files-directory-count{margin-left:auto;color:var(--muted)}
.files-search-scope{margin:0 0 1rem;color:var(--muted);font-size:.72rem}
.files-columns{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(18rem,.85fr);gap:1.5rem;align-items:start}
.files-list{min-width:0}
.files-table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.73rem;text-align:left}
.files-table th{padding:.7rem .6rem;color:var(--muted);font-weight:400;font-size: var(--font-size-small);border-bottom:1px solid var(--border)}
.files-table th:first-child{width:68%}
.files-table th:nth-child(2){width:14%}
.files-table th:last-child{width:18%}
.files-table td{padding:.7rem .6rem;vertical-align:middle;border-bottom:1px solid var(--border);overflow-wrap:anywhere}
.files-name{display:flex;align-items:flex-start;gap:.65rem;border:0;background:transparent;color:var(--text);padding:.2rem 0;text-align:left;width:100%;font-size:inherit}
.files-name>svg{flex:none;color:var(--muted);margin-top:.1rem}
.files-name>span{min-width:0}
.files-name strong{font-weight:500;overflow-wrap:anywhere}
.files-name small{display:block;margin-top:.35rem;color:var(--muted);font-size: var(--font-size-small);overflow-wrap:anywhere}
.files-table tbody tr:not(.file-row--selected):hover{background:rgb(148 163 184 / .04)}
.file-row--selected{background:rgb(99 102 241 / .16)}
.file-row--selected td:first-child{box-shadow:inset 3px 0 #818cf8}
.files-empty{height:10rem;text-align:center;color:var(--muted);font-size:.76rem}
.files-pagination{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-top:1rem;color:var(--muted);font-size: var(--font-size-small)}
.files-pagination>div{display:flex;gap:.4rem}
.files-inspector{min-width:0;border-radius:10px;background:var(--surface);padding:1.2rem}
.files-inspector h4{margin:.3rem 0 0;overflow-wrap:anywhere;font-size:.9rem;font-weight:600}
.files-unselected{padding:2.5rem .75rem;color:var(--muted);text-align:center}
.files-unselected svg{color:var(--subtle);margin-bottom:.75rem}
.files-unselected h4{color:var(--text);font-size:.86rem}
.files-unselected p{font-size:.73rem;line-height:1.8;margin:.7rem 0 0}
.file-properties{display:grid;gap:.8rem;margin:1.1rem 0}
.file-properties dt{font-size: var(--font-size-small);color:var(--muted);margin-bottom:.2rem}
.file-properties dd{margin:0;font-size:.74rem;overflow-wrap:anywhere;line-height:1.7;min-width:0}
.file-properties code{font-size: var(--font-size-small);line-height:1.8}
.files-task-link{display:flex;flex-wrap:wrap;gap:.4rem .7rem;align-items:baseline;background:transparent;border:0;color:#a5b4fc;padding:.25rem 0;font-size: var(--font-size-small);text-align:left}
.files-task-link span{color:var(--muted)}
.files-actions{display:flex;flex-wrap:wrap;align-items:center;gap:1rem;padding-top:1rem;border-top:1px solid var(--border)}
.files-actions .button{display:inline-flex;align-items:center;gap:.4rem}
.files-node-link{font-size:.72rem}
.file-preview{border-top:1px solid var(--border);margin-top:1.1rem;padding-top:.9rem}
.file-preview>header{display:flex;justify-content:space-between;align-items:center;gap:1rem}
.file-preview h4{font-size:.78rem;margin:0}
.file-preview>header>span{font-size: var(--font-size-small);color:var(--muted)}
.files-preview-range,.files-preview-message{font-size: var(--font-size-small);color:var(--muted);line-height:1.8;margin:.8rem 0}
.file-preview pre{margin:.85rem 0 0;padding:.9rem;border:1px solid var(--border);border-radius:7px;background:var(--bg);max-height:27rem;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.file-preview pre code{font-size: var(--font-size-small);line-height:1.8}
</style>
