<script setup>
import { ref } from "vue";
import { PhCaretRight } from "@phosphor-icons/vue";
import NodeChildren from "./NodeChildren.vue";
const props = defineProps({
  summary: Object,
  depth: Number,
  selection: String,
  analysis_id: String,
  snapshot: Object,
  select_node: Function,
});
const open = ref(props.depth === 0);
</script>
<template>
  <div class="node-tree-row">
    <div
      class="node-tree-item"
      :class="{ active: selection === summary.node_id }"
    >
      <button
        v-if="summary.child_count"
        class="node-tree-toggle"
        :aria-expanded="open"
        :aria-label="`${open ? '收起' : '展开'} ${summary.node_id} 的成员`"
        @click="open = !open"
      >
        <PhCaretRight :size="12" class="node-tree-caret" :class="{ 'node-tree-caret--open': open }" aria-hidden="true" />
      </button>
      <span v-else class="node-tree-toggle" />
      <button
        class="node-tree-select"
        :aria-pressed="selection === summary.node_id"
        :title="summary.current_stage.relative_path"
        @click="select_node(summary.node_id)"
      >
        <small
          >L{{ depth }} · {{ summary.node_id }} ·
          {{ summary.current_stage.family }}</small
        ><strong>{{
          summary.current_stage.relative_path.split("/").at(-1)
        }}</strong
        ><small
          >{{ summary.branch_edge?.producer ?? "初始样本"
          }}{{
            summary.child_count ? ` · ${summary.child_count} 个成员` : ""
          }}</small
        >
      </button>
    </div>
    <NodeChildren
      v-if="open"
      v-slot="{ items }"
      class="node-tree-children"
      :analysis_id="analysis_id"
      :snapshot="snapshot"
      :node_id="summary.node_id"
    >
      <NodeTree
        v-for="child in items"
        :key="child.node_id"
        :summary="child"
        :depth="depth + 1"
        :selection="selection"
        :analysis_id="analysis_id"
        :snapshot="snapshot"
        :select_node="select_node"
      />
    </NodeChildren>
  </div>
</template>
