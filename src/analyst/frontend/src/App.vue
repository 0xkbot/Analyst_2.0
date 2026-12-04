<script setup>
import { ref, onErrorCaptured, onBeforeUnmount } from "vue";
import { useRouter } from "vue-router";
import { describe_error } from "./api.js";
const error = ref([]);
const router = useRouter();
const stopListening = router.onError((exception) => {
  error.value = describe_error(exception);
});
onBeforeUnmount(stopListening);
onErrorCaptured((exception) => {
  error.value = describe_error(exception);
  return false;
});
</script>
<template>
  <a href="#main-content" class="skip-link">跳到主内容</a>
  <main v-if="error.length" id="main-content" class="page-shell">
    <p v-for="message in error" :key="message" role="alert">
      页面读取失败：{{ message }}
    </p>
    <a href="/" class="button">重新打开样本目录</a>
  </main>
  <RouterView
    v-else
    :key="
      $route.name === 'analysis'
        ? $route.params.analysis_id
        : $route.name === 'sample'
          ? $route.params.root_sha256
          : $route.name
    "
  />
</template>
