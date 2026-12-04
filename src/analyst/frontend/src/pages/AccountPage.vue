<script setup>
import { reactive, ref } from "vue";
import { PhLockKey, PhUser } from "@phosphor-icons/vue";
import TopBar from "../components/TopBar.vue";
import NoticeStack from "../components/NoticeStack.vue";
import { describe_error, request_json, use_requests } from "../api.js";
import { format_date } from "../format.js";
import { session } from "../session.js";

const form = reactive({ current: "", next: "", confirm: "" });
const errors = ref([]);
const success = ref("");
const pending = ref(false);
const requests = use_requests();

async function change_password() {
  errors.value = [];
  success.value = "";
  if (form.next !== form.confirm) {
    errors.value = ["两次输入的新密码不一致。"];
    return;
  }
  pending.value = true;
  try {
    await requests.run_request("password", (signal) =>
      request_json("POST", "/api/auth/change-password", {
        body: { current_password: form.current, new_password: form.next },
        signal,
      }),
    );
    form.current = "";
    form.next = "";
    form.confirm = "";
    success.value = "密码已更新。";
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    pending.value = false;
  }
}
</script>

<template>
  <TopBar />
  <main id="main-content" class="page-shell account-page">
    <header class="management-page-heading">
      <span class="eyebrow">账户管理</span>
      <h1>账号中心</h1>
      <p>管理个人凭据与当前账号信息。</p>
    </header>
    <NoticeStack :messages="errors" />
    <NoticeStack v-if="success" :messages="[success]" tone="success" />
    <section class="account-profile" aria-labelledby="account-profile-heading">
      <header class="management-section-heading">
        <h2 id="account-profile-heading"><PhUser :size="21" />我的资料</h2>
      </header>
      <dl class="account-facts">
        <div><dt>用户名</dt><dd>{{ session.user?.username }}</dd></div>
        <div><dt>账号 ID</dt><dd><code>{{ session.user?.user_id }}</code></dd></div>
        <div><dt>创建时间</dt><dd><time :datetime="session.user?.created_at">{{ format_date(session.user?.created_at, true) }}</time></dd></div>
      </dl>
    </section>
    <section class="account-security" aria-labelledby="account-password-heading">
      <header class="management-section-heading">
        <div><h2 id="account-password-heading"><PhLockKey :size="21" />修改密码</h2><p id="account-password-description">使用当前密码设置新的登录密码。</p></div>
      </header>
      <form class="password-form" aria-describedby="account-password-description" :aria-busy="pending" @submit.prevent="change_password">
        <label
          ><span>当前密码</span
          ><input
            v-model="form.current"
            type="password"
            autocomplete="current-password"
            required
        /></label>
        <label
          ><span>新密码</span
          ><input
            v-model="form.next"
            type="password"
            autocomplete="new-password"
            required
        /></label>
        <label
          ><span>确认新密码</span
          ><input
            v-model="form.confirm"
            type="password"
            autocomplete="new-password"
            required
        /></label>
        <footer class="password-form-actions">
          <button class="button button--primary" type="submit" :disabled="pending" :aria-busy="pending">{{ pending ? "正在修改密码…" : "修改密码" }}</button>
        </footer>
      </form>
    </section>
  </main>
</template>
