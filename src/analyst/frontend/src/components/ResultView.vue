<script setup>
import { computed, inject, ref } from "vue";
import NoticeStack from "./NoticeStack.vue";
import { find_root_report } from "../delivery.js";
import {
  build_technique_rows,
  group_iocs,
  format_tactic,
} from "../intelligence.js";
import { format_status } from "../format.js";
import { render_markdown } from "../markdown.js";
import { copy_text } from "../clipboard.js";
import {
  use_requests,
  build_analysis_path,
  open_download,
  describe_error,
} from "../api.js";
const props = defineProps({
  result: Object,
  analysis_id: String,
});
const report = computed(() => props.result ? find_root_report(props.result.tasks) : null);
const techniques = computed(() => props.result ? build_technique_rows(props.result) : []);
const iocGroups = computed(() => props.result ? group_iocs(props.result) : []);
const requests = use_requests();
const offline = inject("offline", false);
const errors = ref([]),
  copied = ref(""),
  exporting = ref(false);
async function copy_intelligence(label, text) {
  copied.value = "";
  errors.value = [];
  try {
    const result = await copy_text(text);
    if (result.status === "ok") copied.value = label;
    else errors.value = [`复制失败，请手动选择并复制 ${label} 内容。`];
  } catch (error) {
    errors.value = describe_error(error);
  }
}
async function export_report() {
  exporting.value = true;
  try {
    await requests.run_request("export", (signal) =>
      open_download(
        build_analysis_path(props.analysis_id, "/result/export"),
        "analysis-report.md",
        signal,
      ),
    );
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    exporting.value = false;
  }
}
</script>
<template>
  <div class="result-view">
    <NoticeStack :messages="errors" />
    <div v-if="result" class="result-overview" aria-label="分析范围">
      <span><strong>{{ result.node_count }}</strong>文件节点</span>
      <span><strong>{{ techniques.length }}</strong>ATT&amp;CK 技术</span>
      <span><strong>{{ result.iocs.length }}</strong>IOC 指标</span>
      <RouterLink :to="{ name: 'analysis', params: { analysis_id, view: 'graph' } }">查看文件关系 →</RouterLink>
    </div>
    <div class="result-content-grid">
    <section v-if="report !== null" class="panel result-card result-report-card">
      <header class="section-head">
        <h2>分析报告</h2>
        <button
          v-if="!offline"
          class="result-count result-count--action"
          :disabled="exporting"
          @click="export_report"
        >
          导出分析报告
        </button>
      </header>
      <div class="narrative-card__body">
        <article
          class="narrative-report markdown-body"
          v-html="render_markdown(report)"
        />
      </div>
    </section>
    <section v-else-if="result" class="panel result-card result-report-card empty-state">本次分析未形成完整根报告。可在分析过程查看已有任务与工具记录。</section>
    <aside v-if="result" class="result-intelligence" aria-label="分析情报">
      <section class="result-card">
        <header class="section-head">
          <h3>MITRE ATT&CK</h3>
          <div class="section-head__aside">
            <button
              class="intel-action"
              aria-label="复制全部 ATT&CK 技术"
              aria-live="polite"
              :disabled="!techniques.length"
              @click="copy_intelligence(
                'ATT&CK',
                techniques.map((item) => `${item.technique_id}\t${item.name}`).join('\n'),
              )"
            >
              {{ copied === 'ATT&CK' ? '已复制' : '复制全部' }}
            </button>
            <span class="result-count">{{ result.attack_version }} · {{ techniques.length }}</span>
          </div>
        </header>
        <div
          class="result-card__scroll"
          tabindex="0"
          aria-label="ATT&CK 技术"
        >
          <p v-if="!techniques.length" class="result-empty">
            没有提交的 ATT&CK 技术。
          </p>
          <article
            v-for="item in techniques"
            :key="item.technique_id"
            class="mitre-row"
          >
            <header>
              <code>{{ item.technique_id }}</code
              ><strong>{{ item.name }}</strong>
            </header>
            <div class="mitre-tactics">
              <span v-for="tactic in item.tactics" :key="tactic">{{
                format_tactic(tactic)
              }}</span>
            </div>
            <p class="mitre-description">{{ item.description }}</p>
            <p class="mitre-source">
              <code>{{ item.sourcePaths.join(" / ") }}</code>
            </p>
          </article>
        </div>
      </section>
      <section class="result-card">
        <header class="section-head">
          <h3>IOC 指标</h3>
          <div class="section-head__aside">
            <button
              class="intel-action"
              aria-label="复制全部 IOC"
              aria-live="polite"
              :disabled="!result.iocs.length"
              @click="copy_intelligence('IOC', result.iocs.map((ioc) => ioc.value).join('\n'))"
            >
              {{ copied === 'IOC' ? '已复制' : '复制全部' }}</button
            ><span class="result-count">{{ result.iocs.length }}</span>
          </div>
        </header>
        <div
          class="result-card__scroll"
          tabindex="0"
          aria-label="IOC 指标"
        >
          <p v-if="!result.iocs.length" class="result-empty">
            没有提交的 IOC。
          </p>
          <details
            v-for="group in iocGroups"
            :key="group.type"
            class="ioc-group"
            open
          >
            <summary>
              <strong>{{ format_status(group.type) }}</strong
              ><span>{{ group.items.length }}</span>
            </summary>
            <div class="ioc-list">
              <div
                v-for="item in group.items"
                :key="item.value"
                class="ioc-item"
              >
                <code>{{ item.value }}</code
                ><span v-if="item.description">{{ item.description }}</span
                ><small
                  ><code>{{ item.sourcePaths.join(" / ") }}</code></small
                >
              </div>
            </div>
          </details>
        </div>
      </section>
    </aside>
    </div>
  </div>
</template>

<style scoped>
.result-view {
  display: grid;
  gap: 1.5rem;
}
.result-overview {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.75rem 1.6rem;
  color: var(--muted);
  font-size: 0.74rem;
}
.result-overview > span {
  display: inline-flex;
  align-items: baseline;
  gap: 0.5rem;
}
.result-overview strong {
  color: var(--text);
  font-size: 1.3rem;
  font-weight: 500;
}
.result-overview > a {
  margin-left: auto;
  font-size: 0.73rem;
}
.result-content-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(340px, 29%);
  align-items: start;
  gap: 1.6rem;
}
.result-card {
  min-width: 0;
  overflow: hidden;
}
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--border);
}
.result-report-card > .section-head {
  min-height: 64px;
  gap: 1rem;
  padding: .85rem 1.4rem;
}
.result-report-card > .section-head h2 {
  margin: 0;
  font-size: 1.1rem;
  font-weight: 600;
}
.result-count {
  padding: 0.1rem 0.45rem;
  border: 1px solid var(--border-strong);
  border-radius: 999px;
  color: var(--muted);
  font-size: var(--font-size-small);
  white-space: nowrap;
}
.result-count--action {
  padding: 0.35rem 0.6rem;
  border-color: var(--brand);
  border-radius: 6px;
  background: var(--brand);
  color: white;
  cursor: pointer;
}
.result-count--action:hover:not(:disabled) {
  border-color: #6366f1;
  background: #6366f1;
}
.narrative-card__body {
  padding: 1.4rem 1.6rem 1.6rem;
}
.narrative-report {
  max-width: 50rem;
  margin: 0 auto;
  font-size: 0.9rem;
  line-height: 1.85;
}
.narrative-report :deep(> :first-child) {
  margin-top: 0;
}
.narrative-report :deep(> p) {
  margin-block: .8em;
}
.narrative-report :deep(> :is(ul, ol)) {
  padding-left: 1.5em;
}
.narrative-report :deep(> :is(ul, ol) > li + li) {
  margin-top: .35em;
}
.narrative-report :deep(pre) {
  padding: .85rem 1rem;
  line-height: 1.7;
}
.result-intelligence {
  display: grid;
  gap: 1.4rem;
  min-width: 0;
  padding-left: 1.15rem;
  border-left: 1px solid var(--border);
}
.result-intelligence .section-head {
  min-height: 48px;
  gap: 0.65rem;
  padding: 0 0 .75rem;
}
.section-head h3 {
  flex-shrink: 0;
  margin: 0;
  font-size: 0.85rem;
  font-weight: 600;
}
.section-head > span {
  color: var(--muted);
  font-size: var(--font-size-small);
  text-align: right;
}
.section-head__aside {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 0.4rem;
}
.section-head__aside small {
  color: var(--good);
}
.result-card__scroll {
  max-height: 20rem;
  overflow: auto;
  overscroll-behavior: contain;
  scrollbar-gutter: stable;
}
.mitre-row {
  display: grid;
  gap: 0.4rem;
  padding: 0.85rem .2rem 0.85rem 0;
  border-bottom: 1px solid var(--border);
}
.mitre-row header {
  display: grid;
  align-items: baseline;
  gap: 0.35rem;
}
.mitre-row header strong {
  font-size: 0.76rem;
  line-height: 1.6;
}
.mitre-row header code {
  color: #a5b4fc;
  font-size: 0.72rem;
}
.mitre-tactics {
  display: flex;
  flex-wrap: wrap;
  gap: 0.3rem;
}
.mitre-tactics span {
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  background: rgb(99 102 241 / 0.13);
  font-size: var(--font-size-small);
  color: #c7d2fe;
}
.mitre-description {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  color: var(--muted);
  font-size: 0.72rem;
  line-height: 1.6;
  margin: 0;
}
.mitre-source {
  margin: 0.2rem 0 0;
  color: var(--muted);
  font-size: var(--font-size-small);
  line-height: 1.7;
  overflow-wrap: anywhere;
}
.mitre-source code {
  margin: 0;
  font-size: inherit;
}
.intel-action {
  min-width: calc(4em + 0.8rem + 2px);
  min-height: 1.75rem;
  padding: 0.25rem 0.45rem;
  border: 1px solid var(--border-strong);
  border-radius: 4px;
  background: transparent;
  color: var(--text);
  font-size: var(--font-size-small);
}
.intel-action:hover:not(:disabled) {
  border-color: #818cf8;
  background: rgb(99 102 241 / .1);
}
.ioc-group {
  border: 1px solid var(--border);
  border-radius: 7px;
  margin: 0.9rem 0 0;
}
.ioc-group summary {
  display: flex;
  justify-content: space-between;
  padding: 0.5rem 0.6rem;
  cursor: pointer;
  font-size: 0.74rem;
  gap: .6rem;
  align-items: baseline;
}
.ioc-list {
  display: grid;
  gap: 0.4rem;
  padding: 0.5rem;
  border-top: 1px solid var(--border);
}
.ioc-item {
  display: grid;
  gap: 0.35rem;
  padding: 0.35rem 0;
}
.ioc-item > code {
  padding: 0.4rem;
  background: #020617;
  border: 1px solid var(--border);
  border-radius: 5px;
  font-size: var(--font-size-small);
  line-height: 1.7;
  overflow-wrap: anywhere;
}
.ioc-item > span {
  font-size: 0.74rem;
}
.ioc-item small {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  color: var(--muted);
  font-size: var(--font-size-small);
  line-height: 1.7;
  min-width: 0;
}
.ioc-item small code {
  font-size: var(--font-size-small);
}
.result-empty {
  margin: 0;
  color: var(--muted);
  font-size: 0.78rem;
}
</style>
