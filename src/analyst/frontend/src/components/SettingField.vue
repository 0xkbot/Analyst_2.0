<script setup>
import { computed } from "vue";
import { PhKey } from "@phosphor-icons/vue";
import { setting_copy, setting_options } from "../settings.js";

const props = defineProps({
  item: Object,
  busy: Boolean,
  dirty: Boolean,
  overridden: Boolean,
  restoring: Boolean,
  secretSaved: Boolean,
  llm: Boolean,
});
const value = defineModel();
const emit = defineEmits(["edit", "restore"]);
const options = computed(() => setting_options[props.item.key]);
const secretStatus = computed(() =>
  props.restoring
    ? "待清除"
    : props.dirty
      ? props.secretSaved ? "待替换" : "待保存"
      : props.secretSaved ? "已配置" : "未配置",
);
const descriptionId = computed(() => `${props.item.key}-description`);
const describedBy = computed(() =>
  props.item.secret ? `${descriptionId.value} ${props.item.key}-status` : descriptionId.value,
);
const unit = computed(() => {
  const key = props.item.key;
  if (key.startsWith("price_")) return "千分之一元 / 百万 token";
  if (key.startsWith("cost_")) return "千分之一元";
  if (key.endsWith("_s")) return "秒";
  if (key.endsWith("_percent")) return "%";
  if (key.endsWith("_tokens")) return "token";
  return "";
});
</script>

<template>
  <div
    :class="[
      llm ? 'llm-form-field' : 'setting-field',
      {
        'is-dirty': dirty,
        'setting-field--wide': !llm && item.key === 'initial_command',
        'llm-form-field--wide': llm && ['base_url', 'api_key'].includes(item.key),
      },
    ]"
  >
    <div class="setting-field-heading">
      <label :for="item.key" :class="{ 'llm-field-identity': llm }">
        <strong>{{ setting_copy[item.key][0] }}</strong>
      </label>
      <span v-if="unit" class="setting-field-unit">{{ unit }}</span>
      <span v-if="item.secret" :id="`${item.key}-status`" class="setting-secret-status" :class="{ 'is-pending': dirty }">{{ secretStatus }}</span>
      <span v-else-if="dirty" class="setting-dirty-label">待保存</span>
      <button
        v-if="overridden || dirty"
        class="setting-inline-action setting-inline-action--secondary setting-field-reset"
        type="button"
        :disabled="busy"
        @click="emit('restore')"
      >
        {{ Object.hasOwn(item, "default") ? "恢复默认" : "清除配置" }}
      </button>
    </div>
    <p :id="descriptionId" class="setting-field-description">{{ setting_copy[item.key][1] }}</p>
    <select
      v-if="item.value_kind === 'bool'"
      :id="item.key"
      :aria-describedby="describedBy"
      v-model="value"
      :disabled="busy"
      @change="emit('edit')"
    >
      <option :value="false">{{ item.key === "stream" ? "关闭（非流式）" : "关闭" }}</option>
      <option :value="true">{{ item.key === "stream" ? "开启（流式）" : "开启" }}</option>
    </select>
    <select
      v-else-if="options"
      :id="item.key"
      :aria-describedby="describedBy"
      v-model="value"
      :disabled="busy"
      @change="emit('edit')"
    >
      <option v-for="option in options" :key="option" :value="option">{{ option }}</option>
    </select>
    <span v-else-if="item.secret" class="secret-field">
      <PhKey :size="17" aria-hidden="true" />
      <input
        :id="item.key"
        :aria-describedby="describedBy"
        v-model="value"
        type="password"
        autocomplete="new-password"
        :disabled="busy"
        :placeholder="restoring ? '保存本组后清除密钥配置' : secretSaved ? '留空保留已保存密钥' : '输入 API 密钥，多个密钥以英文逗号分隔'"
        @input="emit('edit')"
      />
    </span>
    <textarea
      v-else-if="item.key === 'initial_command'"
      :id="item.key"
      :aria-describedby="describedBy"
      v-model="value"
      :disabled="busy"
      rows="4"
      @input="emit('edit')"
    />
    <input
      v-else
      :id="item.key"
      :aria-describedby="describedBy"
      v-model="value"
      :disabled="busy"
      :type="item.value_kind === 'int' ? 'number' : 'text'"
      @input="emit('edit')"
    />
  </div>
</template>
