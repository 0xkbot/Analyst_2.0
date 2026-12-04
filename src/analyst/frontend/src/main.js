import { createApp } from "vue";
import { createRouter, createWebHistory } from "vue-router";
import App from "./App.vue";
import LoginPage from "./pages/LoginPage.vue";
import CatalogPage from "./pages/CatalogPage.vue";
import SamplePage from "./pages/SamplePage.vue";
import AccountPage from "./pages/AccountPage.vue";
import SettingsPage from "./pages/SettingsPage.vue";
import AnalysisPage from "./pages/AnalysisPage.vue";
import NotFoundPage from "./pages/NotFoundPage.vue";
import { refresh_session, clear_session, session } from "./session.js";
import "./styles.css";
const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: "/login",
      name: "login",
      component: LoginPage,
      meta: { public: true },
    },
    { path: "/", name: "catalog", component: CatalogPage },
    {
      path: "/samples/:root_sha256([0-9a-f]{64})",
      name: "sample",
      component: SamplePage,
    },
    { path: "/account", name: "account", component: AccountPage },
    { path: "/settings", name: "settings", component: SettingsPage },
    {
      path: "/analyses/:analysis_id/:view(result|process|graph)?",
      name: "analysis",
      component: AnalysisPage,
    },
    { path: "/:pathMatch(.*)*", name: "not-found", component: NotFoundPage },
  ],
  scrollBehavior(to, from) {
    return to.path === from.path ? false : { top: 0 };
  },
});
router.beforeEach(async (to) => {
  if (!session.checked) await refresh_session();
  if (!to.meta.public && !session.user)
    return { name: "login", query: { next: to.fullPath } };
  if (to.name === "login" && session.user) return { name: "catalog" };
  return true;
});
window.addEventListener("session-expired", () => {
  clear_session();
  if (router.currentRoute.value.name !== "login")
    router.replace({
      name: "login",
      query: { next: router.currentRoute.value.fullPath },
    });
});
createApp(App).use(router).mount("#app");
