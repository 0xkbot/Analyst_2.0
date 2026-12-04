<script setup>
import { ref } from "vue";
import { render_markdown } from "../markdown.js";
import { format_preview } from "../format.js";
defineProps({
  value: { required: true },
  textFormat: { type: String, default: "plain" },
  fieldFormats: { type: Object, default: () => ({}) },
  expandItems: { type: Boolean, default: false },
});
const opened = ref({});
function summarize_value(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return `数组 · ${value.length} 项`;
  if (typeof value !== "object") return format_preview(String(value), 100);
  const entries = Object.entries(value);
  const preview = entries
    .filter(([, child]) => child === null || typeof child !== "object")
    .slice(0, 3)
    .map(([key, child]) => `${key}: ${format_preview(String(child), 48)}`)
    .join(" · ");
  return preview || `对象 · ${entries.length} 字段`;
}
</script>
<template>
  <span v-if="value === null" class="structured-null">null</span>
  <template v-else-if="Array.isArray(value)">
    <span v-if="!value.length" class="structured-empty">空数组（0 项）</span>
    <StructuredValue
      v-else-if="value.length === 1"
      :value="value[0]"
      :text-format="textFormat"
      :field-formats="fieldFormats"
      :expand-items="expandItems"
    />
    <ol v-else class="structured-array">
      <li v-for="(item, index) in value" :key="index">
        <details
          :open="opened[index] ?? expandItems"
          @toggle.self="opened[index] = $event.target.open"
        >
          <summary>
            <code>[{{ index }}]</code><span>{{ summarize_value(item) }}</span>
          </summary>
          <div
            v-if="opened[index] ?? expandItems"
            class="structured-array-body"
          >
            <StructuredValue
              :value="item"
              :text-format="textFormat"
              :field-formats="fieldFormats"
              :expand-items="expandItems"
            />
          </div>
        </details>
      </li>
    </ol>
  </template>
  <template v-else-if="typeof value === 'object'">
    <span v-if="!Object.keys(value).length" class="structured-empty">
      空对象（0 字段）
    </span>
    <dl v-else class="structured-object">
      <div
        v-for="(child, key) in value"
        :key="key"
        class="structured-field"
        :class="{
          'structured-field--nested':
            child !== null && typeof child === 'object',
          'structured-field--block':
            typeof child === 'string' &&
            (fieldFormats[key] || textFormat) !== 'plain',
        }"
      >
        <dt>{{ key }}</dt>
        <dd>
          <StructuredValue
            :value="child"
            :text-format="fieldFormats[key] || textFormat"
            :expand-items="expandItems"
          />
        </dd>
      </div>
    </dl>
  </template>
  <template v-else-if="typeof value === 'string'">
    <span v-if="value === ''" class="structured-empty">空字符串</span>
    <article
      v-else-if="textFormat === 'markdown'"
      class="structured-markdown markdown-body"
      v-html="render_markdown(value)"
    />
    <pre
      v-else-if="textFormat === 'code'"
      class="structured-code"
    ><code>{{ value }}</code></pre>
    <pre v-else class="structured-text">{{ value }}</pre>
  </template>
  <span v-else-if="typeof value === 'boolean'" class="structured-boolean">{{
    value
  }}</span>
  <span v-else class="structured-number">{{ value }}</span>
</template>
