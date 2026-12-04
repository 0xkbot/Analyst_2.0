import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// 离线工作区在 file:// 下打开：浏览器不加载 ES module，产物须是普通脚本。
export default defineConfig({
  plugins: [vue()],
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  build: {
    outDir: "dist-offline",
    emptyOutDir: true,
    lib: {
      entry: "src/offline.js",
      formats: ["iife"],
      name: "AnalystOffline",
      fileName: () => "offline.js",
      cssFileName: "offline",
    },
  },
});
