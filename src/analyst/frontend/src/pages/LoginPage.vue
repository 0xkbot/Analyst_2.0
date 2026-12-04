<script setup>
import { reactive, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { PhEye, PhEyeSlash } from "@phosphor-icons/vue";
import BrandMark from "../components/BrandMark.vue";
import { describe_error, request_json, use_requests } from "../api.js";
import { session } from "../session.js";

const router = useRouter();
const route = useRoute();
const form = reactive({ username: "", password: "" });
const visible = ref(false);
const pending = ref(false);
const requests = use_requests();
const errors = ref([]);

async function login_session() {
  pending.value = true;
  errors.value = [];
  try {
    const response = await requests.run_request("login", (signal) =>
      request_json("POST", "/api/auth/login", { body: form, signal }),
    );
    session.user = response.user;
    session.checked = true;
    const next =
      typeof route.query.next === "string" &&
      route.query.next.startsWith("/") &&
      !route.query.next.startsWith("//") &&
      !route.query.next.includes("\\") &&
      !route.query.next.startsWith("/login")
        ? route.query.next
        : "/";
    await router.replace(next);
  } catch (error) {
    errors.value = describe_error(error);
  } finally {
    pending.value = false;
  }
}
</script>

<template>
  <main id="main-content" class="auth-page">
    <section class="auth-card" aria-labelledby="login-title">
      <BrandMark />
      <div class="auth-copy">
        <h1 id="login-title">登录</h1>
        <p>请输入用户名和密码进入系统。</p>
      </div>
      <form class="auth-form" @submit.prevent="login_session">
        <label
          ><span>用户名</span
          ><input
            v-model="form.username"
            autocomplete="username"
            placeholder="输入用户名"
            required
            autofocus
        /></label>
        <label
          ><span>密码</span
          ><span class="password-field"
            ><input
              v-model="form.password"
              :type="visible ? 'text' : 'password'"
              autocomplete="current-password"
              required /><button
              type="button"
              :aria-label="visible ? '隐藏密码' : '显示密码'"
              @click="visible = !visible"
            >
              <PhEyeSlash v-if="visible" :size="18" /><PhEye
                v-else
                :size="18"
              /></button></span
        ></label>
        <p
          v-for="message in errors"
          :key="message"
          class="auth-error"
          role="alert"
        >
          登录失败：{{ message }}
        </p>
        <button
          class="button button--primary auth-submit"
          type="submit"
          :disabled="pending"
        >
          {{ pending ? "正在登录…" : "登录" }}
        </button>
      </form>
    </section>
  </main>
</template>
