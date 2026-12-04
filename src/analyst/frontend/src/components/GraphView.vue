<script setup>
import { computed } from "vue";
import { useRoute, useRouter } from "vue-router";
import NodeDetails from "./NodeDetails.vue";
import NodeTree from "./NodeTree.vue";
import { get_root_summary } from "../delivery.js";
const props = defineProps({
  result: Object,
  analysis_id: String,
});
const route = useRoute(),
  router = useRouter();
const root = computed(() => get_root_summary(props.result));
const selection = computed(() =>
  typeof route.query.node_id === "string"
    ? route.query.node_id
    : root.value.node_id,
);
function select_node(node_id) {
  router.replace({ query: { node_id } });
}
</script>
<template>
  <section class="delivery-graph">
    <header class="graph-workspace-heading">
      <div><h2>文件关系</h2><p>浏览文件派生关系与各节点的形态演进。</p></div>
      <span>{{ result.node_count }} 个节点</span>
    </header>
    <div class="graph-workspace-columns">
    <div class="node-tree" tabindex="0" aria-label="文件结构树">
      <NodeTree
        :summary="root"
        :depth="0"
        :selection="selection"
        :analysis_id="analysis_id"
        :snapshot="result"
        :select_node="select_node"
      />
    </div>
    <NodeDetails
      :key="selection"
      :analysis_id="analysis_id"
      :snapshot="result"
      :node_id="selection"
      :stage_id="
        typeof route.query.stage_id === 'string' ? route.query.stage_id : ''
      "
      :tasks="result.tasks"
    />
    </div>
  </section>
</template>
