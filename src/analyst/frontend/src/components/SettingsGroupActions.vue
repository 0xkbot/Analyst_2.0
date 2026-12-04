<script setup>
defineProps({
  status: String,
  success: Boolean,
  disabled: Boolean,
  saving: Boolean,
  saveLabel: String,
});
const emit = defineEmits(["reset"]);
</script>

<template>
  <footer class="settings-group-actions">
    <p class="settings-group-feedback" :class="{ 'is-success': success }" role="status" aria-atomic="true">{{ status }}</p>
    <div class="settings-group-buttons">
      <button
        class="button"
        type="button"
        :disabled="disabled"
        @click="emit('reset')"
      >撤销本组修改</button>
      <button class="button button--primary" type="submit" :disabled="disabled" :aria-busy="saving">
        {{ saving ? "正在保存…" : saveLabel }}
      </button>
    </div>
  </footer>
</template>
