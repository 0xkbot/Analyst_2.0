<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import { PhCaretDown, PhKey, PhMagnifyingGlass } from "@phosphor-icons/vue";
import TopBar from "../components/TopBar.vue";
import NoticeStack from "../components/NoticeStack.vue";
import SettingField from "../components/SettingField.vue";
import SettingsGroupActions from "../components/SettingsGroupActions.vue";
import { describe_error, request_json, use_requests } from "../api.js";
import {
  cast_setting,
  validate_settings,
  setting_copy,
} from "../settings.js";

const view = ref(null),
  drafts = reactive({}),
  restoring = reactive({}),
  query = ref(""),
  errors = ref([]),
  groupErrors = reactive({}),
  savedGroups = reactive({}),
  savingGroup = ref("");
const busy = computed(() => savingGroup.value !== "");
const page = ref(null), activeGroup = ref("");
const requests = use_requests();
const GROUPS = {
  llm: { title: "LLM 接入配置", short: "LLM" },
  analysis: { title: "分析行为", short: "分析行为" },
  input: { title: "分析输入", short: "输入" },
  unit: { title: "单元限制", short: "单元" },
  prompt: { title: "上下文与提示", short: "上下文" },
};
const grouped = computed(() => {
  const groups = new Map();
  const needle = query.value.trim().toLowerCase();
  for (const item of view.value?.setting_entries || []) {
    if (
      needle &&
      !`${item.key} ${setting_copy[item.key].join(" ")}`
        .toLowerCase()
        .includes(needle)
    )
      continue;
    if (!groups.has(item.category)) groups.set(item.category, []);
    groups.get(item.category).push(item);
  }
  return [...groups.entries()];
});
const llmSpecs = computed(
  () => grouped.value.find(([name]) => name === "llm")?.[1] || [],
);
const llmAccessKeys = ["base_url", "model_name", "dialect", "api_key"];
const llmAccessSpecs = computed(() =>
  llmAccessKeys
    .map((key) => llmSpecs.value.find((item) => item.key === key))
    .filter(Boolean),
);
const llmModelSpecs = computed(() =>
  llmSpecs.value.filter((item) => !llmAccessKeys.includes(item.key)),
);
const runtimeGroups = computed(() =>
  grouped.value.filter(([name]) => name !== "llm"),
);
const warnings = computed(() =>
  view.value ? validate_settings(view.value, view.value.settings, true) : [],
);
const groupChanges = computed(() => {
  const changes = {};
  for (const item of view.value?.setting_entries || []) {
    if (!changes[item.category]) changes[item.category] = [];
    if (is_dirty(item)) changes[item.category].push(item);
  }
  return changes;
});

function group_title(name) {
  return GROUPS[name]?.title || name;
}
function pending_count(name) {
  return groupChanges.value[name]?.length || 0;
}
function is_dirty(item) {
  if (restoring[item.key]) return true;
  if (item.secret) return drafts[item.key] !== "";
  return (
    cast_setting(item, drafts[item.key]) !==
    (view.value.settings[item.key] ?? "")
  );
}
function reset_draft(item) {
  drafts[item.key] = item.secret ? "" : (view.value.settings[item.key] ?? "");
  delete restoring[item.key];
}
function edit_setting(item) {
  delete restoring[item.key];
  delete savedGroups[item.category];
  groupErrors[item.category] = [];
}
function restore_setting(item) {
  drafts[item.key] = Object.hasOwn(item, "default") ? item.default : "";
  if (Object.hasOwn(view.value.overrides, item.key)) restoring[item.key] = true;
  else delete restoring[item.key];
  delete savedGroups[item.category];
  groupErrors[item.category] = [];
}
function reset_group(name) {
  for (const item of view.value.setting_entries)
    if (item.category === name) reset_draft(item);
  groupErrors[name] = [];
  delete savedGroups[name];
}
function group_status(name) {
  if (savingGroup.value === name) return "正在保存本组修改…";
  const count = pending_count(name);
  if (count) return `本组有 ${count} 项修改，保存后用于新分析。`;
  if (savedGroups[name]) return `${group_title(name)}已保存，用于之后启动的新分析。`;
  return "本组暂无修改。";
}
async function load_settings() {
  errors.value = [];
  try {
    view.value = await requests.run_request("load", (signal) =>
      request_json("GET", "/api/settings", { signal }),
    );
    for (const item of view.value.setting_entries) reset_draft(item);
  } catch (error) {
    if (error.name !== "AbortError") errors.value = describe_error(error);
  }
}
async function save_group(name) {
  savingGroup.value = name;
  groupErrors[name] = [];
  delete savedGroups[name];
  const changes = groupChanges.value[name].map((item) => ({
    item,
    restoring: Boolean(restoring[item.key]),
    value: cast_setting(item, drafts[item.key]),
  }));
  let completed = 0;
  try {
    const target = { ...view.value.settings };
    for (const change of changes) {
      if (!change.restoring) target[change.item.key] = change.value;
      else if (Object.hasOwn(change.item, "default"))
        target[change.item.key] = change.item.default;
      else delete target[change.item.key];
    }
    const violations = validate_settings(view.value, target, false);
    if (violations.length) {
      groupErrors[name] = violations;
      return;
    }
    await requests.run_request("write", async (signal) => {
      for (const change of changes) {
        view.value = await request_json(
          change.restoring ? "DELETE" : "PUT",
          `/api/settings/${encodeURIComponent(change.item.key)}`,
          change.restoring ? { signal } : { signal, body: { value: change.value } },
        );
        reset_draft(change.item);
        completed++;
      }
      savedGroups[name] = true;
    });
  } catch (error) {
    if (error.name !== "AbortError") {
      groupErrors[name] = [
        ...(completed ? [`已保存 ${completed} 项，剩余 ${pending_count(name)} 项修改尚未保存。`] : []),
        ...describe_error(error),
      ];
    }
  } finally {
    savingGroup.value = "";
  }
}
function scroll_to_group(name) {
  activeGroup.value = name;
  document
    .getElementById(`settings-${name}`)
    ?.scrollIntoView({ behavior: "smooth", block: "start" });
}
function update_active_group() {
  const sections = [...page.value.querySelectorAll("[data-setting-group]")];
  activeGroup.value = sections[0]?.dataset.settingGroup || "";
  for (const section of sections) {
    const anchor = parseFloat(getComputedStyle(section).scrollMarginTop);
    if (section.getBoundingClientRect().top <= anchor)
      activeGroup.value = section.dataset.settingGroup;
  }
}
watch(grouped, update_active_group, { flush: "post" });
onMounted(() => {
  window.addEventListener("scroll", update_active_group, { passive: true });
  window.addEventListener("resize", update_active_group);
  load_settings();
});
onUnmounted(() => {
  window.removeEventListener("scroll", update_active_group);
  window.removeEventListener("resize", update_active_group);
});
</script>

<template>
  <TopBar />
  <main id="main-content" ref="page" class="settings-page">
    <header class="management-page-heading">
      <h1>运行设置</h1>
      <p>按分类编辑并保存运行参数。</p>
    </header>
    <div class="settings-nav-dock">
      <nav class="settings-jump-nav" aria-label="设置分类">
        <button
          v-for="[name] in grouped"
          :key="name"
          type="button"
          :aria-current="activeGroup === name ? 'location' : undefined"
          :aria-controls="`settings-${name}`"
          @click="scroll_to_group(name)"
        >{{ GROUPS[name]?.short || name }}<span v-if="pending_count(name)" class="settings-nav-pending" :aria-label="`${pending_count(name)} 项待保存`">{{ pending_count(name) }}</span></button>
        <label><PhMagnifyingGlass :size="17" /><input v-model="query" type="search" aria-label="搜索设置" placeholder="搜索设置键 / 说明…" /></label>
      </nav>
    </div>
    <NoticeStack :messages="errors" />
    <div v-if="!view" class="empty-state">
      {{ errors.length ? "设置读取失败。" : "正在读取运行设置…" }}
      <button v-if="errors.length" class="button" @click="load_settings">重新读取设置</button>
    </div>
    <NoticeStack v-if="warnings.length" :messages="warnings" tone="warning" />

    <section v-for="[name, specs] in runtimeGroups" :id="`settings-${name}`" :key="name" :data-setting-group="name" class="settings-group" :aria-labelledby="`settings-heading-${name}`">
      <header class="management-section-heading">
        <div class="settings-group-title"><h2 :id="`settings-heading-${name}`">{{ group_title(name) }}</h2><span v-if="pending_count(name)" class="setting-dirty-label">{{ pending_count(name) }} 项待保存</span></div>
        <span class="management-section-count">{{ specs.length }} 项</span>
      </header>
      <form class="settings-group-form" :aria-busy="savingGroup === name" @submit.prevent="save_group(name)">
        <div class="settings-fields-grid">
          <SettingField
            v-for="item in specs"
            :key="item.key"
            v-model="drafts[item.key]"
            :item="item"
            :busy="busy"
            :dirty="is_dirty(item)"
            :overridden="Object.hasOwn(view.overrides, item.key)"
            :restoring="restoring[item.key]"
            :secret-saved="view.settings[item.key]?.has_secret"
            @edit="edit_setting(item)"
            @restore="restore_setting(item)"
          />
        </div>
        <NoticeStack :messages="groupErrors[name] || []" />
        <SettingsGroupActions
          :status="group_status(name)"
          :success="savedGroups[name] && !pending_count(name)"
          :disabled="busy || !pending_count(name)"
          :saving="savingGroup === name"
          :save-label="`保存${group_title(name)}`"
          @reset="reset_group(name)"
        />
      </form>
    </section>

    <section v-if="view && llmSpecs.length" id="settings-llm" data-setting-group="llm" class="settings-section llm-section" aria-labelledby="settings-llm-heading">
      <header class="management-section-heading">
        <div class="settings-group-title"><h2 id="settings-llm-heading"><PhKey :size="21" />{{ GROUPS.llm.title }}</h2><span v-if="pending_count('llm')" class="setting-dirty-label">{{ pending_count('llm') }} 项待保存</span></div>
        <span class="management-section-count">{{ llmSpecs.length }} 项</span>
      </header>
      <p class="setting-field-description">配置服务地址、模型和密钥；已保存的密钥不会回显。</p>
      <form class="llm-settings-form" :aria-busy="savingGroup === 'llm'" @submit.prevent="save_group('llm')">
        <section v-if="llmAccessSpecs.length" class="llm-setting-group">
          <header><h3>接入与模型</h3><p>填写模型服务的接入信息。</p></header>
          <div class="llm-setting-grid llm-access-grid">
            <SettingField
              v-for="item in llmAccessSpecs"
              :key="item.key"
              v-model="drafts[item.key]"
              llm
              :item="item"
              :busy="busy"
              :dirty="is_dirty(item)"
              :overridden="Object.hasOwn(view.overrides, item.key)"
              :restoring="restoring[item.key]"
              :secret-saved="view.settings[item.key]?.has_secret"
              @edit="edit_setting(item)"
              @restore="restore_setting(item)"
            />
          </div>
        </section>
        <details v-if="llmModelSpecs.length" class="llm-model-details" :open="Boolean(query.trim())">
          <summary><span><strong>模型能力与计费</strong><small>推理强度、流式请求和 token 单价</small></span><PhCaretDown :size="16" /></summary>
          <div class="llm-setting-grid">
            <SettingField
              v-for="item in llmModelSpecs"
              :key="item.key"
              v-model="drafts[item.key]"
              llm
              :item="item"
              :busy="busy"
              :dirty="is_dirty(item)"
              :overridden="Object.hasOwn(view.overrides, item.key)"
              :restoring="restoring[item.key]"
              :secret-saved="view.settings[item.key]?.has_secret"
              @edit="edit_setting(item)"
              @restore="restore_setting(item)"
            />
          </div>
        </details>
        <NoticeStack :messages="groupErrors.llm || []" />
        <SettingsGroupActions
          :status="group_status('llm')"
          :success="savedGroups.llm && !pending_count('llm')"
          :disabled="busy || !pending_count('llm')"
          :saving="savingGroup === 'llm'"
          save-label="保存 LLM 配置"
          @reset="reset_group('llm')"
        />
      </form>
    </section>
    <div v-if="view && !grouped.length" class="settings-empty">没有匹配“{{ query }}”的设置项。</div>
  </main>
</template>
