<script setup>
import { computed, ref, watch } from "vue";
import { PhCaretRight } from "@phosphor-icons/vue";
import RawAudit from "./RawAudit.vue";
import StatusPill from "./StatusPill.vue";
import { format_date } from "../format.js";
const props = defineProps({
  analysis_id: String,
  task_id: String,
  turn: Object,
  tools: Array,
  toolsLoaded: Boolean,
  focused: Boolean,
});
const emit = defineEmits(["load-tools"]);
const opened = ref(false),
  toolOpen = ref({});
const hasResponse = computed(() =>
  props.turn.records.some((item) => item.kind === "llm_response"),
);
const hasRequest = computed(() =>
  props.turn.records.some((item) => ["llm_request", "llm_json_request"].includes(item.kind)),
);
function toggle_exchange(event) {
  opened.value = event.target.open;
  if (opened.value) emit("load-tools");
  else toolOpen.value = {};
}
watch(
  () => props.focused,
  (focused) => {
    if (focused) {
      opened.value = true;
      emit("load-tools");
    }
  },
  { immediate: true },
);
</script>
<template>
  <details class="llm-exchange" :open="opened" @toggle.self="toggle_exchange">
    <summary>
      <PhCaretRight class="exchange-caret" :class="{ 'exchange-caret--open': opened }" aria-hidden="true" />
      <code class="llm-exchange-identity">LLM #{{ turn.number }}</code
      ><span class="llm-exchange-copy"
        ><strong>{{
          turn.failure?.message || turn.preview || "回复尚未加载"
        }}</strong
        ><small>{{
          turn.summary
            ? `${turn.summary.model} · ${turn.summary.input_tokens} 输入 / ${turn.summary.output_tokens} 输出 · ${turn.summary.duration_ms} ms · ¥${(turn.summary.cost_milli / 1000).toFixed(3)} · 尝试 ${turn.summary.attempt} 次`
            : "回复或结算尚未加载"
        }}</small><small>{{ toolsLoaded ? `${tools.length} 条本轮工具已加载` : "工具尚未加载" }}</small></span
      ><time>{{ format_date(turn.records[0].occurred_at) }}</time>
    </summary>
    <div v-if="opened" class="llm-exchange-body">
      <dl v-if="turn.summary" class="exchange-facts">
        <div><dt>模型</dt><dd>{{ turn.summary.model }}</dd></div>
        <div><dt>输入 / 输出</dt><dd>{{ turn.summary.input_tokens }} / {{ turn.summary.output_tokens }} tokens</dd></div>
        <div><dt>耗时</dt><dd>{{ turn.summary.duration_ms }} ms</dd></div>
        <div><dt>费用 / 尝试</dt><dd>¥{{ (turn.summary.cost_milli / 1000).toFixed(3) }} / {{ turn.summary.attempt }} 次</dd></div>
      </dl>
      <header class="exchange-section-heading"><h5>请求、思考与正文</h5><span>本次调用的完整归档</span></header>
      <RawAudit
        :analysis_id="analysis_id"
        :task_id="task_id"
        :call_number="turn.number"
        :offsets="turn.records.map((item) => item.offset)"
      />
      <p v-if="!hasRequest" class="wire-empty">Request 尚未加载。</p>
      <p v-if="!hasResponse" class="wire-empty">有效 Response 尚未加载。</p>
      <p v-if="!turn.summary" class="wire-empty">结算尚未加载。</p>
      <section class="llm-exchange-tools">
        <header><h5>工具调用与结果</h5><span>{{ tools.length }} 条已加载</span></header>
        <p v-if="!toolsLoaded" class="wire-empty">工具归档尚未加载。</p>
        <p v-else-if="!tools.length" class="wire-empty">
          已加载范围中没有本轮工具；可以继续读取更早工具块。
        </p>
        <details
          v-for="tool in tools"
          :key="tool.call_id"
          class="wire-tool-exchange"
          @toggle.self="toolOpen[tool.call_id] = $event.target.open"
        >
          <summary>
            <PhCaretRight class="exchange-caret" :class="{ 'exchange-caret--open': toolOpen[tool.call_id] }" aria-hidden="true" />
            <span class="wire-tool-copy"><strong>{{ tool.source }}</strong><small>{{ tool.preview || tool.call_id }}</small></span>
            <code>{{ tool.call_id }}</code>
            <StatusPill :value="tool.status" />
          </summary>
          <RawAudit
            v-if="toolOpen[tool.call_id]"
            :analysis_id="analysis_id"
            :tool="tool"
          />
        </details>
      </section>
    </div>
  </details>
</template>
<style scoped>
.llm-exchange {
  overflow: hidden;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: rgb(2 6 23 / .16);
  margin-top: .8rem;
}

.llm-exchange > summary {
  display: grid;
  grid-template-columns: .8rem 4.8rem minmax(0, 1fr) auto;
  align-items: baseline;
  gap: .65rem;
  padding: .85rem 1rem;
  cursor: pointer;
  list-style: none;
}
.llm-exchange > summary::-webkit-details-marker,
.wire-tool-exchange > summary::-webkit-details-marker {
  display: none;
}
.llm-exchange > summary:hover,
.wire-tool-exchange > summary:hover {
  background: rgb(148 163 184 / .05);
}

.llm-exchange-identity {
  white-space: nowrap;
  color: #a5b4fc;
  font-size: var(--font-size-small);
  line-height: 1.6;
}

.exchange-caret {
  margin-top: .15rem;
  color: var(--muted);
  transition: transform 120ms ease;
  width: .8rem;
  height: .8rem;
  align-self: start;
}

.exchange-caret--open {
  transform: rotate(90deg);
}

.llm-exchange-copy {
  display: grid;
  min-width: 0;
  gap: 0.3rem;
}

.llm-exchange-copy strong {
  font-size: .76rem;
  font-weight: 500;
  line-height: 1.7;
}

.llm-exchange-copy small {
  font-size: var(--font-size-small);
  color: var(--muted);
  margin-top: .35rem;
  line-height: 1.7;
}

.llm-exchange > summary > time {
  color: var(--muted);
  font-size: var(--font-size-small);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.llm-exchange-body {
  display: grid;
  gap: 0.6rem;
  padding: 1rem;
  border-top: 1px solid var(--border);
}

.llm-exchange-body > * {
  min-width: 0;
}

.llm-exchange-tools > header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 0.45rem;
  color: var(--muted);
  font-size: var(--font-size-small);
  gap: 1rem;
  margin: 1rem 0 .7rem;
}

.llm-exchange-tools h5 {
  margin: 0;
  color: var(--text);
  font-size: .76rem;
  font-weight: 550;
}

.wire-tool-exchange {
  border: 1px solid var(--border);
  border-radius: 6px;
  margin: .7rem 0 0;
}

.wire-tool-exchange > summary {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto auto;
  align-items: center;
  justify-content: space-between;
  gap: .6rem;
  padding: .8rem;
  cursor: pointer;
  font-size: var(--font-size-small);
  list-style: none;
}
.wire-tool-exchange > summary > code {
  max-width: 16ch;
  overflow-wrap: anywhere;
  line-height: 1.6;
}

.wire-tool-copy {
  display: grid;
  min-width: 0;
  gap: 0.25rem;
}

.wire-tool-copy strong {
  overflow-wrap: anywhere;
  font-size: var(--font-size-small);
  font-weight: 500;
}

.wire-tool-copy small {
  color: var(--muted);
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: var(--font-size-small);
  line-height: 1.7;
}

.exchange-facts {
  display: flex;
  flex-wrap: wrap;
  gap: .8rem 1.4rem;
  margin: 0 0 1.3rem;
}

.exchange-facts > div {
  display: grid;
  gap: .3rem;
}

.exchange-facts dt {
  color: var(--muted);
  font-size: var(--font-size-small);
}

.exchange-facts dd {
  margin: 0;
  color: var(--text);
  font-size: var(--font-size-small);
  overflow-wrap: anywhere;
}

.exchange-section-heading {
  display: flex;
  justify-content: space-between;
  gap: 1rem;
  align-items: baseline;
  margin: 1rem 0 .7rem;
}

.exchange-section-heading h5 {
  margin: 0;
  font-weight: 550;
  font-size: .76rem;
}

.exchange-section-heading > span {
  font-size: var(--font-size-small);
  color: var(--muted);
}

.llm-exchange-tools > header > span {
  font-size: var(--font-size-small);
  color: var(--muted);
}

.llm-exchange-tools {
  margin-top: 1.3rem;
  padding-top: .8rem;
  border-top: 1px solid var(--border);
}

.wire-tool-exchange > summary > code {
  font-size: var(--font-size-small);
}

.wire-tool-exchange :deep(.wire-document) {
  margin: .7rem;
}

.wire-empty {
  line-height: 1.8;
}
</style>
