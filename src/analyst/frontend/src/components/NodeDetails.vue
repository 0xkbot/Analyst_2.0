<script setup>
import { computed, inject, ref, watch } from "vue";
import {
  use_requests,
  build_analysis_path,
  build_query_path,
  load_node_result,
  open_download,
  describe_error,
} from "../api.js";
import {
  format_bytes,
  format_status,
  get_edge_endpoints,
  get_id_number,
} from "../format.js";
import { render_markdown } from "../markdown.js";
import StatusPill from "./StatusPill.vue";
import StructuredValue from "./StructuredValue.vue";
import NoticeStack from "./NoticeStack.vue";
// 节点结果必带一窗直接成员；详情只用其 total，成员在图谱树中逐层展开。
const MEMBER_WINDOW_ITEMS = 1;
const offline = inject("offline", false);
const props = defineProps({
  analysis_id: String,
  node_id: String,
  stage_id: { type: String, default: "" },
  tasks: Array,
  snapshot: Object,
});
const requests = use_requests(),
  detail = ref(null),
  selected_stage_id = ref(""),
  read_failed = ref(false),
  errors = ref([]),
  pending = ref(false);
const stages = computed(
  () => new Map(detail.value.stages.map((item) => [item.stage_id, item])),
);
const stage = computed(() =>
  detail.value
    ? (stages.value.get(selected_stage_id.value) ?? detail.value.stages.at(-1))
    : null,
);
const advances = computed(() =>
  detail.value.advance_edges.map((edge) => {
    const [source, target] = get_edge_endpoints(edge.edge_id, "stage_id");
    return {
      edge,
      source: stages.value.get(source),
      target: stages.value.get(target),
    };
  }),
);
const conclusions = computed(() =>
  props.tasks
    .filter(
      (task) =>
        task.status === "completed" && stages.value.has(task.stage_id),
    )
    .sort((a, b) => get_id_number(a.task_id) - get_id_number(b.task_id)),
);
const signature_axes = [
  ["integrity", "内容完整性"],
  ["trust", "证书信任"],
  ["timestamp", "时间戳"],
  ["revocation", "吊销检查"],
];
const signature_labels = {
  valid: "有效",
  invalid: "无效",
  unsigned: "无签名",
  not_present: "不存在",
  unknown: "未评估",
  trusted: "受信任",
  untrusted: "不受信任",
  good: "未被吊销",
  revoked: "已吊销",
  unreachable: "检查服务不可达",
  not_checked: "未检查",
};
function format_signature(value) {
  return signature_labels[value] || value;
}
let active_read;
async function load_node(preserve_selection) {
  const read = {};
  active_read = read;
  if (!preserve_selection) {
    requests.cancel_requests();
    detail.value = null;
    selected_stage_id.value = props.stage_id;
  }
  read_failed.value = false;
  errors.value = [];
  try {
    const response = await requests.run_request("node", (signal) =>
      load_node_result(
        props.analysis_id,
        props.node_id,
        0,
        MEMBER_WINDOW_ITEMS,
        signal,
      ),
    );
    if (active_read !== read) return;
    detail.value = response;
  } catch (error) {
    if (active_read === read && error.name !== "AbortError") {
      read_failed.value = true;
      errors.value = describe_error(error);
    }
    return;
  }
  // 快照刷新期间仍可切换历史形态；完成时保留用户最后一次选择。
  const requested_stage = selected_stage_id.value;
  selected_stage_id.value = stages.value.has(requested_stage) ? requested_stage : "";
  if (requested_stage && !selected_stage_id.value)
    errors.value = ["所选 Stage 不属于该节点，已显示当前形态。"];
}
async function download_node() {
  pending.value = true;
  try {
    await requests.run_request("download", (signal) =>
      open_download(
        build_query_path(
          build_analysis_path(props.analysis_id, "/files/download"),
          { path: `content/${stage.value.relative_path}` },
        ),
        stage.value.relative_path.split("/").at(-1),
        signal,
      ),
    );
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    pending.value = false;
  }
}
watch(
  () => [props.analysis_id, props.node_id, props.stage_id, props.snapshot],
  (current, previous) => load_node(
    previous && current.slice(0, 3).every((value, index) => value === previous[index]),
  ),
  { immediate: true },
);
</script>
<template>
  <div class="graph-node-detail">
    <NoticeStack :messages="errors" />
    <button v-if="read_failed" class="button button--small" @click="load_node(true)">
      重新读取节点事实
    </button>
    <p v-if="!stage" class="empty-state">
      {{ errors.length ? "节点事实未取得。" : "正在读取节点事实…" }}
    </p>
    <template v-else
      ><header class="graph-node-detail__heading">
        <div class="graph-node-detail__identity">
          <small>{{ node_id }} · {{ stage.stage_id }}</small>
          <strong :title="stage.relative_path.split('/').at(-1)">{{
            stage.relative_path.split("/").at(-1)
          }}</strong>
        </div>
        <div class="graph-node-detail__actions">
          <select v-model="selected_stage_id" :title="stage.relative_path" aria-label="文件形态">
            <option value="">当前形态</option>
            <option
              v-for="item in detail.stages"
              :key="item.stage_id"
              :value="item.stage_id"
              :title="item.relative_path"
            >
              {{ item.stage_id }} · {{ item.family }} · {{ format_bytes(item.size) }}
            </option></select
          ><button
            v-if="!offline"
            class="button button--small"
            :disabled="pending"
            @click="download_node"
          >
            下载文件节点
          </button>
        </div>
        <div class="graph-node-detail__location">
          <code>{{ stage.relative_path }}</code>
          <nav
            v-if="detail.ancestors.length"
            class="graph-node-detail__ancestors"
            aria-label="结构祖先"
          >
            <RouterLink
              v-for="ancestor in detail.ancestors"
              :key="ancestor.node_id"
              :to="{
                path: `/analyses/${encodeURIComponent(analysis_id)}/graph`,
                query: { node_id: ancestor.node_id },
              }"
              >{{
                ancestor.current_stage.relative_path.split("/").at(-1)
              }}</RouterLink
            >
          </nav>
        </div>
      </header>
      <div class="graph-node-detail__body">
        <section class="node-section">
          <h4>样本基本信息</h4>
          <dl class="node-facts">
            <div>
              <dt>文件类型</dt>
              <dd>{{ stage.family }}</dd>
            </div>
            <div>
              <dt>大小</dt>
              <dd>{{ format_bytes(stage.size) }}</dd>
            </div>
            <div>
              <dt>MD5</dt>
              <dd>
                <code>{{ stage.md5 }}</code>
              </dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd>
                <code>{{ stage.sha256 }}</code>
              </dd>
            </div>
            <div>
              <dt>入口 Stage</dt>
              <dd>
                <code>{{ detail.node.origin_stage_id }}</code>
              </dd>
            </div>
            <div>
              <dt>直接成员</dt>
              <dd>{{ detail.children.total }} 个</dd>
            </div>
          </dl>
          <p v-if="!detail.branch_edge" class="muted">初始样本</p>
          <details v-else>
            <summary>
              来源 {{ detail.ancestors.at(-1).node_id }} · branch ·
              {{ detail.branch_edge.producer }}
            </summary>
            <StructuredValue :value="detail.branch_edge" />
          </details>
          <details v-for="link in detail.links" :key="link.edge.edge_id">
            <summary>
              link · {{ link.node_id }} / {{ link.stage.stage_id }} ·
              {{ link.stage.relative_path }} · {{ link.edge.producer }}
            </summary>
            <StructuredValue :value="link.edge" />
          </details>
          <details v-if="Object.hasOwn(stage, 'diec_report')">
            <summary>DIEC 原始识别报告</summary>
            <pre class="raw-json" tabindex="0">{{
              JSON.stringify(stage.diec_report, null, 2)
            }}</pre>
          </details>
          <section class="node-signature">
            <h4>Authenticode 验签</h4>
            <template
              v-if="Object.hasOwn(stage.file_view, 'authenticode_status')"
            >
              <dl class="node-facts">
                <div>
                  <dt>验签结论</dt>
                  <dd>
                    {{ format_signature(stage.file_view.authenticode_status) }}
                  </dd>
                </div>
                <div v-for="[key, label] in signature_axes" :key="key">
                  <dt>{{ label }}</dt>
                  <dd>
                    {{
                      format_signature(stage.file_view[`authenticode_${key}`])
                    }}
                  </dd>
                </div>
                <div>
                  <dt>签名者名称</dt>
                  <dd>
                    {{
                      stage.file_view.authenticode_publisher.common_name ||
                      "证书未提供名称"
                    }}
                  </dd>
                </div>
                <div>
                  <dt>签名者组织</dt>
                  <dd>
                    {{
                      stage.file_view.authenticode_publisher.organization ||
                      "证书未提供组织"
                    }}
                  </dd>
                </div>
              </dl>
              <p>{{ stage.file_view.authenticode_detail }}</p>
              <details
                v-for="signature in stage.file_view.authenticode_signatures"
                :key="signature.index"
              >
                <summary>
                  签名 {{ signature.index + 1 }} ·
                  {{ signature.primary ? "主签名" : "附加签名" }} ·
                  {{ signature.verified ? "验过" : "未验过" }}
                </summary>
                <dl class="node-facts">
                  <div v-for="[key, label] in signature_axes" :key="key">
                    <dt>{{ label }}</dt>
                    <dd>{{ format_signature(signature[key]) }}</dd>
                  </div>
                  <div>
                    <dt>签名者名称</dt>
                    <dd>
                      {{ signature.publisher.common_name || "证书未提供名称" }}
                    </dd>
                  </div>
                  <div>
                    <dt>签名者组织</dt>
                    <dd>
                      {{ signature.publisher.organization || "证书未提供组织" }}
                    </dd>
                  </div>
                </dl>
                <p>{{ signature.detail }}</p>
              </details>
            </template>
            <p v-else class="muted">尚未取得验签结果，或此形态不适用验签。</p>
          </section>
          <details v-if="Object.keys(stage.file_view).length">
            <summary>
              基础解析、验签与领域事实 ·
              {{ Object.keys(stage.file_view).length }} 个字段
            </summary>
            <div class="wire-structured" tabindex="0">
              <StructuredValue :value="stage.file_view" />
            </div>
          </details>
          <p v-else class="muted">该形态尚未取得静态信息。</p>
        </section>
        <section v-if="advances.length" class="node-section">
          <h4>Stage 推进</h4>
          <article v-for="relation in advances" :key="relation.edge.edge_id">
            <p>
              <code>{{ relation.source.stage_id }}</code>
              {{ relation.source.relative_path }} →
              <code>{{ relation.target.stage_id }}</code>
              {{ relation.target.relative_path }}
            </p>
            <details>
              <summary>{{ relation.edge.producer }} · 生产事实</summary>
              <StructuredValue :value="relation.edge" />
            </details>
          </article>
        </section>
        <section class="node-section">
          <h4>专项结论</h4>
          <p v-if="!conclusions.length" class="muted">
            该节点没有形成独立分析结论。
          </p>
          <article
            v-for="task in conclusions"
            :key="task.task_id"
            class="node-verdict"
          >
            <header>
              <StatusPill :value="task.verdict.label" /><code
                >{{ task.task_id }} · {{ task.task_view.analysis_stage_id }} ·
                {{ task.task_view.analysis_unit_id }}</code
              ><span>{{ format_status(task.verdict.confidence) }}</span>
            </header>
            <article
              class="markdown-body inline-markdown"
              v-html="render_markdown(task.verdict.report)"
            />
          </article>
        </section></div
    ></template>
  </div>
</template>
