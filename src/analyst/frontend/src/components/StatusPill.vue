<script setup>
import { computed } from "vue";
import { format_status } from "../format.js";
const props = defineProps({ value: { type: String, required: true } });
const tone = computed(
  () =>
    ({
      completed: "good",
      ok: "good",
      limited: "warn",
      benign: "good",
      running: "live",
      malicious: "risk",
      failed: "risk",
      suspicious: "warn",
    })[props.value] || "muted",
);
</script>
<template>
  <span class="status-pill" :class="`status-pill--${tone}`">{{
    format_status(value)
  }}</span>
</template>
