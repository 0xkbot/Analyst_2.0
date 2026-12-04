<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { build_analysis_path, describe_error, request_json, use_requests } from "../api.js";
import { format_status } from "../format.js";
import { render_markdown } from "../markdown.js";
import { use_conversation } from "../use_conversation.js";
import NoticeStack from "./NoticeStack.vue";

const props = defineProps({ analysis_id: String, visible: { type: Boolean, default: true } });
const emit = defineEmits(["show-process", "refresh-stable", "waiting-change", "drag-start"]);
const requests = use_requests();
const history = use_conversation(props.analysis_id);
const { active, timeline, messages, waitingQuestion, notices, hasEarlier, historyLoading, historyNotice } = history;
const input = ref(""),
  expandedOutputs = ref(new Set()),
  failedMessages = ref([]),
  sent = ref(false),
  scrollContainer = ref(null),
  messageInput = ref(null),
  followLatest = ref(true),
  restoringHistory = ref(false);
let sendNumber = 0, scrollPosition = 0, scrollResize;
const outputPreviews = new Map();

function preview_output(entry) {
  if (!outputPreviews.has(entry.key)) {
    const preview = document.createElement("div");
    preview.innerHTML = render_markdown(entry.text);
    for (const block of preview.querySelectorAll("p, li, br, h1, h2, h3, h4, h5, h6, pre, blockquote, td, th")) {
      block.after(" ");
    }
    outputPreviews.set(entry.key, preview.textContent.replace(/\s+/g, " ").trim());
  }
  return outputPreviews.get(entry.key);
}

async function load_earlier() {
  const container = scrollContainer.value;
  const top = container.getBoundingClientRect().top;
  const anchor = [...container.querySelectorAll("[data-entry-key]")]
    .find((element) => element.getBoundingClientRect().bottom > top);
  const anchorTop = anchor?.getBoundingClientRect().top;
  const previousHeight = container.scrollHeight;
  restoringHistory.value = true;
  try {
    await history.loadEarlier();
    await nextTick();
    const currentAnchor = anchor && container.querySelector(`[data-entry-key="${CSS.escape(anchor.dataset.entryKey)}"]`);
    container.scrollTop += currentAnchor
      ? currentAnchor.getBoundingClientRect().top - anchorTop
      : container.scrollHeight - previousHeight;
    update_scroll();
  } finally {
    restoringHistory.value = false;
  }
}

async function send_message(content = input.value, failed = null) {
  if (!content.trim()) return;
  if (!failed) input.value = "";
  sent.value = false;
  const number = ++sendNumber;
  try {
    await requests.run_request(`send:${number}`, (signal) =>
      request_json("POST", build_analysis_path(props.analysis_id, "/messages"), {
        body: { content }, signal,
      }),
    );
    if (failed) failedMessages.value = failedMessages.value.filter((item) => item !== failed);
    sent.value = true;
    emit("refresh-stable");
    await history.observe();
  } catch (error) {
    if (error.name !== "AbortError") {
      if (failed) failed.messages = describe_error(error);
      else failedMessages.value.push({ key: number, content, messages: describe_error(error) });
    }
  }
}

async function toggle_output(offset, open) {
  if (open) {
    expandedOutputs.value.add(offset);
    followLatest.value = false;
  } else expandedOutputs.value.delete(offset);
  await nextTick();
  scrollPosition = scrollContainer.value.scrollTop;
}
function update_scroll() {
  if (!active.value || !props.visible) return;
  const container = scrollContainer.value;
  scrollPosition = container.scrollTop;
  followLatest.value = container.scrollHeight - container.clientHeight - container.scrollTop < 48;
}
async function scroll_to_latest() {
  followLatest.value = true;
  await nextTick();
  scrollContainer.value.scrollTop = scrollContainer.value.scrollHeight;
  scrollPosition = scrollContainer.value.scrollTop;
  messageInput.value.focus({ preventScroll: true });
}
function open_process(tool) {
  emit("show-process", tool);
}
function show_question_process() {
  open_process({ task_id: "task_id:0", llm_call_number: history.questionCall(waitingQuestion.value) });
}
watch(timeline, () => {
  if (!active.value || !props.visible || historyLoading.value || restoringHistory.value || !followLatest.value) return;
  scrollContainer.value.scrollTop = scrollContainer.value.scrollHeight;
  scrollPosition = scrollContainer.value.scrollTop;
}, { flush: "post" });
watch(input, () => { sent.value = false; });
watch(waitingQuestion, (question) => emit("waiting-change", Boolean(question)), { immediate: true });
watch(() => props.visible, async (visible) => {
  if (!visible) return;
  await nextTick();
  scrollContainer.value.scrollTop = followLatest.value ? scrollContainer.value.scrollHeight : scrollPosition;
});
onMounted(() => {
  scrollResize = new ResizeObserver(() => {
    if (props.visible && followLatest.value && !restoringHistory.value)
      scrollContainer.value.scrollTop = scrollContainer.value.scrollHeight;
  });
  scrollResize.observe(scrollContainer.value);
  return history.activate();
});
onBeforeUnmount(() => {
  scrollResize.disconnect();
  history.deactivate();
});
defineExpose({ focus_input: () => messageInput.value.focus({ preventScroll: true }) });
</script>

<template>
  <section class="conversation" aria-labelledby="conversation-title">
    <header class="conversation-heading" title="拖动标题栏可移动交流窗口" @pointerdown="emit('drag-start', $event)">
      <div class="conversation-heading-copy"><h3 id="conversation-title">交流与分析</h3><small><code>{{ analysis_id }}</code><span v-if="waitingQuestion">· 等待你的回复</span><span v-else-if="messages.length">· 已加载 {{ messages.length }} 条交流</span></small></div>
      <slot name="window-controls" />
    </header>
    <NoticeStack :messages="notices" />
    <div ref="scrollContainer" class="conversation-scroll" tabindex="0" aria-label="交流历史" @scroll="update_scroll">
      <div v-if="hasEarlier" class="conversation-history-actions">
        <button class="conversation-link" :disabled="historyLoading || restoringHistory" @click="load_earlier">{{ historyLoading ? '正在读取…' : '更早记录' }}</button>
      </div>
      <p v-if="historyNotice" class="conversation-empty" role="status">{{ historyNotice }}</p>
      <p v-if="!timeline.length" class="conversation-empty">可以围绕分析结果继续提问，分析过程和回复将在这里显示。</p>
      <div class="conversation-flow" aria-live="polite" aria-relevant="additions text">
        <div v-for="group in timeline" :key="group.key" class="conversation-group" :class="`conversation-group--${group.role}`">
          <small class="conversation-role">{{ group.role === 'user' ? '用户' : 'LLM' }}</small>
          <template v-for="entry in group.entries" :key="entry.key">
            <div v-if="entry.type === 'message'" :data-entry-key="entry.key" class="conversation-message markdown-body" v-html="render_markdown(entry.content)" />
            <details v-else-if="entry.type === 'output'" class="conversation-output"
              :data-entry-key="entry.key"
              :open="expandedOutputs.has(entry.offset)" @toggle="toggle_output(entry.offset, $event.target.open)">
              <summary><span>{{ preview_output(entry) }}</span></summary>
              <div v-if="expandedOutputs.has(entry.offset)" class="markdown-body" v-html="render_markdown(entry.text)" />
            </details>
            <div v-else :data-entry-key="entry.key" class="conversation-tools">
              <div v-for="tool in entry.tools" :key="tool.key" :data-entry-key="tool.key" class="conversation-tool">
                <span :title="tool.source">{{ tool.source.replace(/^runtime__/, '') }}</span>
                <code class="conversation-tool-arguments" :title="tool.argument_preview">{{ tool.argument_preview }}</code>
                <small>{{ format_status(tool.status) }}</small>
                <button class="conversation-link" @click="open_process(tool)">查看过程</button>
              </div>
            </div>
          </template>
        </div>
      </div>
      <div v-if="waitingQuestion" class="conversation-tool conversation-question-wait">
        <span>等待你的回复</span>
        <button class="conversation-link" @click="show_question_process">查看过程</button>
      </div>
      <div v-for="failure in failedMessages" :key="failure.key" class="conversation-send-failure">
        <p>{{ failure.content }}</p>
        <NoticeStack :messages="failure.messages" />
        <button class="conversation-link" @click="send_message(failure.content, failure)">重新发送</button>
      </div>
    </div>
    <form class="conversation-composer" @submit.prevent="send_message()">
      <label for="conversation-input" class="sr-only">继续分析或回答问题</label>
      <textarea id="conversation-input" ref="messageInput" v-model="input" rows="1" :placeholder="waitingQuestion ? '回复上方问题…' : '输入后续分析要求…'" @keydown.ctrl.enter.prevent="send_message()" @keydown.meta.enter.prevent="send_message()" />
      <div class="conversation-composer-footer">
        <small class="conversation-input-hint">{{ sent ? '消息已发送' : 'Ctrl / ⌘ + Enter 发送' }}</small>
        <button v-if="timeline.length && !followLatest" class="conversation-link conversation-latest" type="button" @click="scroll_to_latest">回到最新</button>
        <button class="button button--primary" type="submit" :disabled="!input.trim()">发送</button>
      </div>
    </form>
  </section>
</template>
<style scoped>
.conversation {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
  min-width: 0;
  overflow: hidden;
  background: var(--surface);
}
.conversation-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex: none;
  gap: 0.7rem;
  width: 100%;
  padding: 0.8rem 0.9rem;
  border-bottom: 1px solid var(--border);
  background: rgb(2 6 23 / .3);
  cursor: grab;
  touch-action: none;
  user-select: none;
}
.conversation-heading:active {
  cursor: grabbing;
}
.conversation-heading-copy {
  display: grid;
  gap: 0.2rem;
  min-width: 0;
}
.conversation-heading h3 {
  margin: 0;
  font-size: 0.86rem;
  font-weight: 550;
}
.conversation-heading small {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0.35rem;
  color: var(--muted);
  font-size: var(--font-size-small);
}
.conversation-heading small code {
  font-size: inherit;
  overflow-wrap: anywhere;
  line-height: 1.6;
}
.conversation-scroll {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  scrollbar-gutter: stable;
  padding: 0.8rem 0.9rem;
}
.conversation-history-actions,
.conversation-flow,
.conversation-empty,
.conversation-send-failure {
  width: 100%;
  margin-inline: auto;
}
.conversation-history-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.65rem;
  margin-top: 0.2rem;
}
.conversation-link {
  padding: 0.1rem 0;
  border: 0;
  background: transparent;
  color: #a5b4fc;
  font-size: var(--font-size-small);
  text-decoration: underline;
  text-underline-offset: 0.2rem;
}
.conversation-flow {
  display: flex;
  flex-direction: column;
  gap: 1.2rem;
  margin-block: 0.9rem 0.4rem;
}
.conversation-group {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  align-self: flex-start;
  gap: 0.25rem;
  max-width: 94%;
  min-width: 0;
}
.conversation-group--assistant {
  align-self: flex-end;
  width: 94%;
}
.conversation-role {
  margin-bottom: 0.15rem;
  color: var(--muted);
  font-size: var(--font-size-small);
}
.conversation-message {
  max-width: 100%;
  padding: 0.5rem 0.75rem;
  border-radius: 9px;
  background: #312e8145;
  font-size: 0.78rem;
  line-height: 1.75;
  overflow-wrap: anywhere;
}
.conversation-group--assistant .conversation-message {
  padding: 0.25rem 0;
  border-radius: 0;
  background: transparent;
}
.conversation :deep(.markdown-body :is(h1, h2, h3, h4, h5, h6)) {
  font-size: 1em;
}
.conversation :deep(.markdown-body code) {
  font-size: 0.9em;
}
.conversation :deep(.markdown-body pre code) {
  font-size: inherit;
}
.conversation-message :deep(> :first-child),
.conversation-output :deep(.markdown-body > :first-child) {
  margin-top: 0;
}
.conversation-message :deep(> :last-child),
.conversation-output :deep(.markdown-body > :last-child) {
  margin-bottom: 0;
}
.conversation-output {
  width: 100%;
  max-width: 100%;
  color: #aab8cc;
  font-size: 0.77rem;
  line-height: 1.75;
  overflow-wrap: anywhere;
}
.conversation-output .markdown-body {
  color: inherit;
  font-size: inherit;
}
.conversation-output > summary {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  width: 100%;
  min-width: 0;
  min-height: 1.7rem;
  padding: 0.2rem 0.35rem;
  border-radius: 5px;
  cursor: pointer;
  list-style: none;
}
.conversation-output > summary:hover {
  color: var(--text);
  background: #1e293b80;
}
.conversation-output > summary::-webkit-details-marker {
  display: none;
}
.conversation-output > summary::before {
  content: "▸";
  flex-shrink: 0;
  color: var(--muted);
}
.conversation-output[open] > summary::before {
  content: "▾";
}
.conversation-output > summary > span {
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.conversation-output[open] > .markdown-body {
  margin-top: 0.45rem;
  padding-inline: 0.35rem;
}
.conversation-tools {
  display: flex;
  flex-wrap: nowrap;
  gap: 0.65rem;
  width: 100%;
  min-width: 0;
  overflow-x: auto;
  padding-bottom: 0.2rem;
}
.conversation-tools > .conversation-tool {
  flex: 0 0 auto;
  width: auto;
  white-space: nowrap;
}
.conversation-tool {
  display: flex;
  align-items: center;
  flex-wrap: nowrap;
  justify-content: flex-start;
  gap: 0.45rem;
  width: 100%;
  min-height: 1.5rem;
  color: var(--muted);
  font-size: var(--font-size-small);
}
.conversation-tool > span {
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.conversation-tool-arguments {
  min-width: 0;
  max-width: 20ch;
  overflow: hidden;
  font-size: inherit;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.conversation-tool > small,
.conversation-tool > .conversation-link {
  flex-shrink: 0;
}
.conversation-tool > small,
.conversation-input-hint {
  color: var(--muted);
  font-size: var(--font-size-small);
}
.conversation-tool > .conversation-link {
  color: var(--muted);
  text-decoration: none;
}
.conversation-tool > .conversation-link:hover {
  color: var(--text);
  text-decoration: underline;
}
.conversation-question-wait {
  width: 94%;
  margin: 0.65rem 0 0.65rem auto;
}
.conversation-empty {
  margin-block: 1rem;
  color: var(--muted);
  font-size: 0.78rem;
}
.conversation-composer {
  flex-shrink: 0;
  width: calc(100% - 1.8rem);
  margin: 0.45rem 0.9rem 0.9rem;
  padding: 0.55rem 0.65rem 0.45rem;
  border: 1px solid var(--border-strong);
  border-radius: 10px;
  background: #1e293b66;
}
.conversation-composer:focus-within {
  border-color: #818cf8;
}
.conversation-composer textarea {
  display: block;
  min-height: 1.6rem;
  max-height: 6rem;
  padding: 0.15rem 0;
  border: 0;
  border-radius: 0;
  background: transparent;
  font-size: 0.74rem;
  line-height: 1.6;
}
.conversation-composer textarea:focus-visible {
  outline: none;
}
.conversation-composer-footer {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.35rem 0.55rem;
  margin-top: 0.15rem;
}
.conversation-input-hint {
  margin-right: auto;
}
.conversation-composer-footer > .button {
  flex-shrink: 0;
  min-height: 1.8rem;
  margin-left: auto;
  padding: 0.25rem 0.7rem;
  font-size: 0.73rem;
}
.conversation-latest {
  flex-shrink: 0;
}
.conversation-send-failure {
  margin-bottom: 1rem;
  color: var(--risk);
  white-space: pre-wrap;
}
.conversation-composer .sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
.conversation :deep(.notice) {
  flex: none;
  margin: 0.6rem 0.9rem 0;
}
</style>
