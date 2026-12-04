<script setup>
import { computed, reactive } from "vue";
import StructuredValue from "./StructuredValue.vue";
import ToolCallView from "./ToolCallView.vue";
import StatusPill from "./StatusPill.vue";
const props = defineProps({ messages: { type: Array, required: true } });
// 历史推理可能很长：默认折叠，收起即卸载正文。
const openReasoning = reactive(new Set());
function toggle_reasoning(event, index) {
  if (event.target.open) openReasoning.add(index);
  else openReasoning.delete(index);
}
const roles = {
  system: "系统输入",
  user: "用户输入",
  assistant: "模型回复",
  tool: "未配对工具回执",
  history: "首轮与历史累计总结",
};
const entries = computed(() => {
  const groups = [];
  let round = null;
  props.messages.forEach((message, index) => {
    if (message.role === "assistant") {
      round = { index, message, following: [] };
      groups.push(round);
    } else if (round) {
      round.following.push({ index, message });
    } else {
      groups.push({ index, message, following: [] });
    }
  });
  return groups.map((group) => {
    if (group.message.role !== "assistant")
      return { ...group, calls: [], others: [] };
    const proposals = [
      ...group.message.tool_calls.map((call) => ({ call, malformed: false })),
      ...group.message.malformed_tool_calls.map((call) => ({
        call,
        malformed: true,
      })),
    ];
    const used = new Set();
    const calls = proposals.map((proposal) => {
      const id = proposal.call.provider_call_id;
      const matching = group.following.filter(
        (item) =>
          item.message.role === "tool" && item.message.provider_call_id === id,
      );
      const unique =
        proposals.filter((item) => item.call.provider_call_id === id).length ===
        1;
      if (unique && matching.length === 1) {
        used.add(matching[0].index);
        return { ...proposal, receipt: matching[0].message, receiptNote: "" };
      }
      return {
        ...proposal,
        receipt: null,
        receiptNote:
          !unique || matching.length > 1
            ? "同一历史交换中存在重复的 provider_call_id，无法唯一配对回执。"
            : "当前请求快照的这次历史交换中未找到配对回执。",
      };
    });
    return {
      ...group,
      calls,
      others: group.following.filter((item) => !used.has(item.index)),
    };
  });
});
</script>
<template>
  <div class="transcript-view">
    <section
      v-for="entry in entries"
      :key="entry.index"
      class="transcript-entry"
    >
      <header>
        <strong>{{ roles[entry.message.role] }}</strong>
        <StatusPill
          v-if="entry.message.role === 'tool'"
          :value="entry.message.status"
        />
      </header>
      <template v-if="entry.message.role === 'history'">
        <StructuredValue :value="entry.message.cumulative_summary" />
      </template>
      <template v-else-if="entry.message.role === 'tool'">
        <p class="wire-empty">当前分区中没有唯一对应的模型调用，保留原回执。</p>
        <StructuredValue
          :value="entry.message"
          :field-formats="{ content: 'markdown' }"
          :expand-items="true"
        />
      </template>
      <template v-else>
        <details
          v-if="'reasoning' in entry.message"
          class="tool-call-section"
          @toggle="toggle_reasoning($event, entry.index)"
        >
          <summary>模型推理</summary>
          <StructuredValue
            v-if="openReasoning.has(entry.index)"
            :value="entry.message.reasoning"
          />
        </details>
        <StructuredValue
          :value="entry.message.content"
          text-format="markdown"
        />
        <ToolCallView
          v-for="(proposal, index) in entry.calls"
          :key="index"
          :call="proposal.call"
          :malformed="proposal.malformed"
          :receipt="proposal.receipt"
          :receipt-note="proposal.receiptNote"
        />
        <TranscriptView
          v-if="entry.others.length"
          :messages="entry.others.map((item) => item.message)"
        />
      </template>
    </section>
  </div>
</template>
