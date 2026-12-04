<script setup>
import StructuredValue from "./StructuredValue.vue";
import ToolArguments from "./ToolArguments.vue";
import StatusPill from "./StatusPill.vue";
defineProps({
  call: { type: Object, required: true },
  malformed: { type: Boolean, default: false },
  receipt: { type: Object, default: null },
  receiptNote: { type: String, default: "" },
});
</script>
<template>
  <section class="tool-call-view">
    <header>
      <strong>{{ call.tool_name }}</strong>
      <StatusPill v-if="receipt" :value="receipt.status" />
      <span v-if="malformed" class="tool-call-warning">参数无效 · 未执行</span>
    </header>
    <dl class="tool-call-identity">
      <dt>provider_call_id</dt>
      <dd>
        <code>{{ call.provider_call_id }}</code>
      </dd>
      <template v-if="receipt && Object.hasOwn(receipt, 'call_id')">
        <dt>call_id</dt>
        <dd>
          <code>{{ receipt.call_id }}</code>
        </dd>
      </template>
    </dl>
    <div class="tool-call-section">
      <h6>{{ malformed ? "参数原文" : "调用参数" }}</h6>
      <StructuredValue v-if="malformed" :value="call.arguments" />
      <ToolArguments
        v-else
        :tool-name="call.tool_name"
        :arguments="call.raw_input"
      />
    </div>
    <div v-if="malformed" class="tool-call-section">
      <h6>参数拒绝原因</h6>
      <StructuredValue :value="call.reason" />
    </div>
    <div v-if="receipt" class="tool-call-section tool-call-receipt">
      <h6>
        历史回执
      </h6>
      <StructuredValue :value="receipt.content" text-format="markdown" />
    </div>
    <p v-else-if="receiptNote" class="wire-empty tool-call-warning">
      {{ receiptNote }}
    </p>
  </section>
</template>
