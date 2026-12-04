import { computed, reactive, ref } from "vue";
import {
  build_analysis_path,
  build_query_path,
  describe_error,
  request_json,
  use_requests,
} from "./api.js";
import { Conversation } from "./conversation.js";

const ROOT_TASK = "task_id:0";
const POLL_INTERVAL = 5000;

function merge_chunk(previous, chunk) {
  const first = chunk.items[0];
  return {
    first: Math.min(previous?.first ?? Number.MAX_SAFE_INTEGER, first?.offset ?? Number.MAX_SAFE_INTEGER),
    first_occurred_at: previous && previous.first < (first?.offset ?? Number.MAX_SAFE_INTEGER)
      ? previous.first_occurred_at : first?.line.occurred_at,
    next_cursor: Math.max(previous?.next_cursor ?? 0, chunk.next_cursor),
  };
}

export function use_conversation(analysisId) {
  const requests = use_requests();
  const model = ref(null);
  const roundStart = ref(null);
  const ranges = reactive({ llm: null, tools: null });
  const errors = reactive({ start: [], llm: [], tools: [] });
  const active = ref(false);
  const observing = ref(false);
  const historyLoading = ref(false);
  const historyNotice = ref("");
  let interactionCursor = 0, afterCallNumber = 0, observation = null, timer;

  const notices = computed(() => Object.values(errors).flat());
  const view = computed(() => model.value?.view(roundStart.value)
    ?? { orderedEntries: [], messages: [], timeline: [], waitingQuestion: null });
  const hasEarlier = computed(() => roundStart.value && roundStart.value.offset > model.value.start.offset);
  const paths = {
    llm: `/tasks/${encodeURIComponent(ROOT_TASK)}/llm-records`,
    tools: "/tool-records",
  };

  async function locate_start() {
    try {
      const result = await requests.run_request("start", (signal) => request_json("GET",
        build_query_path(build_analysis_path(analysisId, "/interaction-start"), {
          cursor: interactionCursor, after_llm_call_number: afterCallNumber,
        }), { signal }));
      interactionCursor = result.next_cursor;
      afterCallNumber = result.after_llm_call_number;
      if (result.start) model.value = new Conversation(result.start);
      errors.start = [];
    } catch (error) {
      if (error.name !== "AbortError") errors.start = error.http_status === 404 ? [] : describe_error(error);
    }
  }

  async function load_stream(source, earlier = false) {
    const range = ranges[source];
    const position = earlier ? { before: range.first }
      : range ? { cursor: range.next_cursor } : { before: Number.MAX_SAFE_INTEGER };
    try {
      const chunk = await requests.run_request(source, (signal) => request_json("GET",
        build_query_path(build_analysis_path(analysisId, paths[source]), {
          ...position, limit: 40, view: "conversation",
        }), { signal }));
      if (source === "llm") model.value.ingestLlm(chunk);
      else model.value.ingestTools(chunk);
      ranges[source] = merge_chunk(range, chunk);
      errors[source] = [];
      return chunk.items.length ? "loaded" : "end";
    } catch (error) {
      if (error.name === "AbortError") return "aborted";
      if (error.http_status === 404 && !earlier) {
        errors[source] = [];
        return "end";
      }
      errors[source] = describe_error(error);
      return "failed";
    }
  }

  async function load_round(before = Number.MAX_SAFE_INTEGER) {
    let start = model.value.roundBefore(before);
    while (active.value && !start && ranges.llm && ranges.llm.first > model.value.start.offset
      && ranges.llm.first !== Number.MAX_SAFE_INTEGER) {
      if (await load_stream("llm", true) !== "loaded") return false;
      start = model.value.roundBefore(before);
    }
    if (!start) return false;
    while (active.value && ranges.tools && ranges.tools.first > 0
      && ranges.tools.first !== Number.MAX_SAFE_INTEGER
      && ranges.tools.first_occurred_at >= start.occurred_at) {
      const result = await load_stream("tools", true);
      if (result === "failed" || result === "aborted") return false;
      if (result === "end") break;
    }
    if (!active.value || notices.value.length) return false;
    roundStart.value = start;
    return true;
  }

  function schedule() {
    if (active.value && !historyLoading.value) timer = setTimeout(observe, POLL_INTERVAL);
  }

  async function observe() {
    if (!active.value || historyLoading.value) return;
    if (observation) return observation;
    observing.value = true;
    clearTimeout(timer);
    observation = (async () => {
      if (!model.value) await locate_start();
      if (model.value) {
        await Promise.all([load_stream("llm"), load_stream("tools")]);
        if (!roundStart.value && !notices.value.length) await load_round();
      }
    })();
    try {
      await observation;
    } finally {
      observation = null;
      observing.value = false;
      schedule();
    }
  }

  async function loadEarlier() {
    historyLoading.value = true;
    historyNotice.value = "";
    clearTimeout(timer);
    try {
      await observation;
      const loaded = await load_round(roundStart.value.offset);
      if (!loaded && active.value && !notices.value.length) historyNotice.value = "没有更早的对话。";
      return loaded;
    } finally {
      historyLoading.value = false;
      schedule();
    }
  }

  function activate() {
    active.value = true;
    return observe();
  }

  function deactivate() {
    active.value = false;
    clearTimeout(timer);
    for (const key of ["start", "llm", "tools"]) requests.cancel_request(key);
  }

  return {
    active, observing, historyLoading, historyNotice, notices, hasEarlier,
    timeline: computed(() => view.value.timeline),
    messages: computed(() => view.value.messages),
    waitingQuestion: computed(() => view.value.waitingQuestion),
    observe, loadEarlier, activate, deactivate,
    questionCall: (question) => model.value.questionCall(question),
  };
}
