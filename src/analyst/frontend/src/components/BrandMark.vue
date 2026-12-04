<script setup>
import { PhShieldCheck } from "@phosphor-icons/vue";
defineProps({ compact: Boolean });
</script>

<template>
  <RouterLink class="product-mark" to="/" aria-label="Analyst 首页">
    <span class="product-symbol"
      ><PhShieldCheck :size="17" weight="regular"
    /></span>
    <strong v-if="!compact">Analyst</strong>
  </RouterLink>
</template>
