<script setup>
import { onMounted, ref, watch } from "vue";
const props = defineProps({
  open: Boolean,
  title: String,
  description: String,
  confirmLabel: { type: String, default: "确认" },
});
const emit = defineEmits(["confirm", "cancel"]);
const dialog = ref(null);
onMounted(() => {
  if (props.open) dialog.value?.showModal();
});
watch(
  () => props.open,
  (open) => {
    if (open && !dialog.value?.open) dialog.value?.showModal();
    if (!open && dialog.value?.open) dialog.value.close();
  },
);
</script>

<template>
  <dialog ref="dialog" class="confirm-dialog" @cancel.prevent="emit('cancel')">
    <form method="dialog" class="confirm-surface" @submit.prevent>
      <header>
        <h2>{{ title }}</h2>
      </header>
      <p>{{ description }}</p>
      <div class="confirm-actions">
        <button class="button" type="button" @click="emit('cancel')">
          取消
        </button>
        <button
          class="button button--danger"
          type="button"
          @click="emit('confirm')"
        >
          {{ confirmLabel }}
        </button>
      </div>
    </form>
  </dialog>
</template>
