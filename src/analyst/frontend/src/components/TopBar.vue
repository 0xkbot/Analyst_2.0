<script setup>
import { ref } from "vue";
import { PhArrowLeft, PhSignOut } from "@phosphor-icons/vue";
import { useRoute, useRouter } from "vue-router";
import BrandMark from "./BrandMark.vue";
import NoticeStack from "./NoticeStack.vue";
import { request_json, use_requests, describe_error } from "../api.js";
import { clear_session, session } from "../session.js";
import { build_sample_location } from "../format.js";
defineProps({
  analysis_id: { type: String, default: "" },
  root_sha256: { type: String, default: "" },
});
const route = useRoute(),
  router = useRouter(),
  requests = use_requests();
const errors = ref([]),
  pending = ref(false);
async function logout_session() {
  pending.value = true;
  try {
    await requests.run_request("logout", (signal) =>
      request_json("POST", "/api/auth/logout", { signal }),
    );
    clear_session();
    router.replace("/login");
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    pending.value = false;
  }
}
</script>
<template>
  <header class="app-header">
    <div class="topbar">
      <div class="topbar-leading">
        <template v-if="analysis_id"
          ><RouterLink
            class="back-link"
            :to="root_sha256 ? build_sample_location(root_sha256) : '/'"
            ><PhArrowLeft :size="17" />{{
              root_sha256 ? "返回样本分析" : "返回样本库"
            }}</RouterLink
          ><span class="breadcrumb-separator">/</span></template
        ><BrandMark /><template v-if="analysis_id"
          ><span class="breadcrumb-separator">/</span
          ><code class="breadcrumb-current" :title="analysis_id">{{ analysis_id }}</code></template
        >
        <nav v-else class="topbar-nav" aria-label="主导航">
          <RouterLink
            v-for="[path, label] in [
              ['/', '样本'],
              ['/account', '账户'],
              ['/settings', '设置'],
            ]"
            :key="path"
            :to="path"
            :aria-current="
              route.path === path || (path === '/' && route.name === 'sample')
                ? 'page'
                : undefined
            "
            >{{ label }}</RouterLink
          >
        </nav>
      </div>
      <div class="topbar-actions">
        <span class="topbar-role">本地环境</span
        ><span class="topbar-username">{{ session.user?.username }}</span
        ><button
          class="topbar-logout"
          :disabled="pending"
          title="退出登录"
          aria-label="退出登录"
          @click="logout_session"
        >
          <PhSignOut :size="17" />
        </button>
      </div>
    </div>
    <NoticeStack :messages="errors" />
  </header>
</template>
