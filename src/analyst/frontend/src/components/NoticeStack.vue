<script setup>
defineProps({
  messages: { type: Array, default: () => [] },
  tone: { type: String, default: "error" },
});
</script>

<template>
  <div
    v-if="messages.length"
    class="notice-stack"
    :class="`notice-stack--${tone}`"
    role="alert"
  >
    <p v-for="message in messages" :key="message">{{ message }}</p>
  </div>
</template>
