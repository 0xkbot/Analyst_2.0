<script setup>
import { computed } from "vue";
import StructuredValue from "./StructuredValue.vue";
const props = defineProps({
  toolName: { type: String, required: true },
  arguments: { type: Object, required: true },
});
const fieldFormats = computed(() => {
  if (props.toolName === "runtime__run_script") return { source: "code" };
  if (props.toolName === "runtime__terminal_analysis")
    return { report: "markdown" };
  return {};
});
</script>
<template>
  <StructuredValue
    :value="arguments"
    :field-formats="fieldFormats"
    :expand-items="true"
  />
</template>
