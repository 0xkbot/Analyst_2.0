import { createApp } from "vue";
import { createRouter, createWebHashHistory } from "vue-router";
import App from "./App.vue";
import AnalysisPage from "./pages/AnalysisPage.vue";
import { load_snapshot } from "./api.js";
import "./styles.css";
// 批量导出包的报告页：快照由外壳页先行内嵌，file:// 下只能用 hash 路由。
const snapshot = window.ANALYSIS_SNAPSHOT;
load_snapshot(snapshot);
const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    {
      path: "/analyses/:analysis_id/:view(result|graph)?",
      name: "analysis",
      component: AnalysisPage,
    },
    {
      path: "/:pathMatch(.*)*",
      redirect: `/analyses/${encodeURIComponent(snapshot.analysis.analysis_id)}/result`,
    },
  ],
  scrollBehavior(to, from) {
    return to.path === from.path ? false : { top: 0 };
  },
});
createApp(App).use(router).provide("offline", true).mount("#app");
