<script setup>
import TopBar from "../components/TopBar.vue";
</script>

<template>
  <TopBar />
  <main id="main-content" class="page-shell">
    <section class="panel not-found">
      <p class="eyebrow">404</p>
      <h1>页面不存在</h1>
      <p>请求的页面不在当前工作区中。</p>
      <RouterLink class="button button--primary" to="/">返回样本库</RouterLink>
    </section>
  </main>
</template>
