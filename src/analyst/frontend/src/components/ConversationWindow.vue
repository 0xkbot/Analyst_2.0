<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { PhArrowsOutCardinal, PhArrowsOutSimple, PhChatCircleDots, PhMinus, PhX } from "@phosphor-icons/vue";
import AnalysisConversation from "./AnalysisConversation.vue";

defineProps({ analysis_id: String });
const emit = defineEmits(["show-process", "refresh-stable"]);
const state = ref("closed"), waiting = ref(false), conversation = ref(null), launcher = ref(null), restoreButton = ref(null);
const open = computed(() => state.value === "expanded");
const stateLabel = computed(() => ({ expanded: "已展开", minimized: "已最小化", closed: "已关闭" })[state.value]);
const bounds = reactive({ width: 900, height: 600, x: window.innerWidth - 916, y: window.innerHeight - 616 });
const windowStyle = computed(() => ({ left: `${bounds.x}px`, top: `${bounds.y}px`, width: `${bounds.width}px`, height: `${bounds.height}px` }));
let finishGesture;

function fit_window() {
  bounds.width = Math.min(window.innerWidth - 32, Math.max(340, bounds.width));
  bounds.height = Math.min(window.innerHeight - 88, Math.max(320, bounds.height));
  bounds.x = Math.max(16, Math.min(window.innerWidth - bounds.width - 16, bounds.x));
  bounds.y = Math.max(72, Math.min(window.innerHeight - bounds.height - 16, bounds.y));
}
async function toggle_window() {
  if (state.value !== "closed") return close_window();
  return open_window();
}
async function open_window() {
  fit_window();
  state.value = "expanded";
  await nextTick();
  conversation.value.focus_input();
}
async function close_window() {
  finishGesture?.();
  state.value = "closed";
  await nextTick();
  launcher.value.focus({ preventScroll: true });
}
async function minimize_window() {
  finishGesture?.();
  state.value = "minimized";
  await nextTick();
  restoreButton.value.focus({ preventScroll: true });
}
function start_gesture(event, mode) {
  if (event.button !== 0) return;
  event.preventDefault();
  const target = event.currentTarget;
  const start = { pointer_x: event.clientX, pointer_y: event.clientY, ...bounds };
  target.setPointerCapture(event.pointerId);
  function move(pointer) {
    const dx = pointer.clientX - start.pointer_x, dy = pointer.clientY - start.pointer_y;
    if (mode === "move") {
      bounds.x = start.x + dx;
      bounds.y = start.y + dy;
    } else {
      bounds.width = Math.min(window.innerWidth - bounds.x - 16, start.width + dx);
      bounds.height = Math.min(window.innerHeight - bounds.y - 16, start.height + dy);
    }
    fit_window();
  }
  function finish() {
    target.removeEventListener("pointermove", move);
    target.removeEventListener("pointerup", finish);
    target.removeEventListener("pointercancel", finish);
    target.releasePointerCapture(event.pointerId);
    finishGesture = null;
  }
  finishGesture = finish;
  target.addEventListener("pointermove", move);
  target.addEventListener("pointerup", finish);
  target.addEventListener("pointercancel", finish);
}
function adjust_keyboard(event, mode) {
  const changes = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
  const change = changes[event.key];
  if (!change) return;
  event.preventDefault();
  const step = event.shiftKey ? 32 : 12;
  if (mode === "move") {
    bounds.x += change[0] * step;
    bounds.y += change[1] * step;
  } else {
    bounds.width = Math.min(window.innerWidth - bounds.x - 16, bounds.width + change[0] * step);
    bounds.height = Math.min(window.innerHeight - bounds.y - 16, bounds.height + change[1] * step);
  }
  fit_window();
}
onMounted(() => {
  fit_window();
  window.addEventListener("resize", fit_window);
});
onBeforeUnmount(() => {
  finishGesture?.();
  window.removeEventListener("resize", fit_window);
});
</script>
<template>
  <div class="conversation-window-control">
    <button ref="launcher" class="button conversation-window-launcher" :aria-expanded="open" aria-controls="analysis-conversation-window" @click="toggle_window">
      <PhChatCircleDots :size="17" aria-hidden="true" />交流与分析
      <span v-if="waiting" class="conversation-window-waiting">待回复</span><span v-else>{{ stateLabel }}</span>
    </button>
    <button v-if="state === 'minimized'" ref="restoreButton" class="button conversation-window-restore" aria-label="恢复交流与分析窗口" aria-controls="analysis-conversation-window" @click="open_window"><PhChatCircleDots :size="19" aria-hidden="true" />交流与分析<span v-if="waiting" class="conversation-window-waiting">待回复</span><span v-else>恢复窗口</span></button>
    <section id="analysis-conversation-window" class="conversation-window" :class="{ 'conversation-window--hidden': !open }" :style="windowStyle" :inert="!open" :aria-hidden="!open" role="dialog" aria-modal="false" aria-labelledby="conversation-title" @keydown.esc.stop="close_window">
      <AnalysisConversation ref="conversation" :analysis_id="analysis_id" :visible="open" @waiting-change="waiting = $event" @drag-start="start_gesture($event, 'move')" @show-process="emit('show-process', $event)" @refresh-stable="emit('refresh-stable')">
        <template #window-controls>
          <div class="conversation-window-actions" @pointerdown.stop>
            <button class="conversation-window-move" type="button" aria-label="移动交流窗口，使用方向键调整位置" title="拖动或用方向键移动" @pointerdown.stop="start_gesture($event, 'move')" @keydown="adjust_keyboard($event, 'move')"><PhArrowsOutCardinal :size="16" aria-hidden="true" /></button>
            <button type="button" aria-label="最小化交流窗口" title="最小化" @click="minimize_window"><PhMinus :size="17" aria-hidden="true" /></button>
            <button class="conversation-window-close" type="button" aria-label="关闭交流窗口" title="关闭" @click="close_window"><PhX :size="17" aria-hidden="true" /></button>
          </div>
        </template>
      </AnalysisConversation>
      <button class="conversation-window-resize" type="button" aria-label="调整交流窗口大小，使用方向键" title="拖动或用方向键调整大小" @pointerdown="start_gesture($event, 'resize')" @keydown="adjust_keyboard($event, 'resize')"><PhArrowsOutSimple :size="13" aria-hidden="true" /></button>
    </section>
  </div>
</template>
<style scoped>
.conversation-window-control { flex: none; }
.conversation-window-launcher { display: flex; align-items: center; gap: .5rem; min-height: 2rem; padding: .4rem .7rem; font-size: .73rem; }
.conversation-window-launcher[aria-expanded="true"] { border-color: #818cf8; background: rgb(99 102 241 / .12); }
.conversation-window-launcher > span { font-size: var(--font-size-small); color: var(--muted); }
.conversation-window-launcher > .conversation-window-waiting { color: var(--warn); }
.conversation-window-restore { position: fixed; right: 20px; bottom: 20px; z-index: 59; display: flex; align-items: center; gap: .55rem; padding: .7rem .9rem; border-color: #6366f1; background: var(--surface); box-shadow: 0 8px 30px rgb(0 0 0 / .3); font-size: .76rem; }
.conversation-window-restore > span { color: var(--muted); font-size: var(--font-size-small); }
.conversation-window-restore > .conversation-window-waiting { color: var(--warn); }
.conversation-window { position: fixed; z-index: 60; min-width: 0; overflow: hidden; border: 1px solid var(--border-strong); border-radius: 12px; background: var(--surface); box-shadow: 0 18px 60px rgb(0 0 0 / .45); }
.conversation-window--hidden { visibility: hidden; pointer-events: none; }
.conversation-window-actions { display: flex; align-items: center; flex: none; gap: .25rem; }
.conversation-window-actions button { display: grid; place-items: center; height: 1.8rem; width: 1.8rem; border: 1px solid transparent; border-radius: 5px; padding: 0; color: var(--muted); background: none; }
.conversation-window-actions button:hover { background: rgb(148 163 184 / .12); color: var(--text); }
.conversation-window-actions .conversation-window-move { cursor: move; touch-action: none; border-color: var(--border-strong); }
.conversation-window-actions .conversation-window-close:hover { color: #fda4af; background: rgb(244 63 94 / .12); }
.conversation-window-resize { position: absolute; right: 0; bottom: 0; display: grid; place-items: center; width: 26px; height: 26px; padding: 0; border: 0; border-top: 1px solid var(--border-strong); border-left: 1px solid var(--border-strong); border-radius: 5px 0 0 0; background: var(--surface); color: var(--muted); cursor: nwse-resize; touch-action: none; }
.conversation-window-resize:hover { background: #1e293b; color: var(--text); }
</style>
