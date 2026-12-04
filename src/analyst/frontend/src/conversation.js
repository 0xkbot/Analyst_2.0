const ROOT_TASK = "task_id:0";
const PROCESS_REQUESTS_PER_ROUND = 5;

function call_number(entry) {
  return entry.llm_call_number ?? entry.number;
}

function compare_events(a, b) {
  const time = a.entry.occurred_at.localeCompare(b.entry.occurred_at);
  if (time) return time;
  if (a.log !== b.log) return a.log === "llm" ? -1 : 1;
  return a.entry.offset - b.entry.offset || (a.entry.index ?? 0) - (b.entry.index ?? 0);
}

function owning_round(event, batches) {
  // 根日志按批次位置归轮；独立工具日志按结果发生时间归轮，请求号只关联交换。
  for (let index = batches.length - 1; index >= 0; index--) {
    const batch = batches[index];
    if (event.log === "llm" ? batch.offset <= event.entry.offset
      : batch.occurred_at <= event.entry.occurred_at) return batch;
  }
}

function empty_view() {
  return { orderedEntries: [], messages: [], timeline: [], waitingQuestion: null };
}

export class Conversation {
  constructor(start) {
    this.start = start;
    this.events = new Map();
    this.batches = new Map();
  }

  ingestLlm(chunk) {
    for (const { offset, line } of chunk.items) {
      if (offset < this.start.offset) continue;
      const common = { offset, occurred_at: line.occurred_at };
      if (line.kind === "user_messages") {
        this.batches.set(offset, common);
        line.detail.messages.forEach((message, index) => {
          const key = `user:${offset}:${index}`;
          this.events.set(key, { log: "llm", entry: {
            ...common, key, index, type: "message", role: "user", content: message.content,
          } });
        });
      } else if (line.kind === "user_question") {
        const key = `question:${offset}`;
        this.events.set(key, { log: "llm", entry: {
          ...common, key, type: "message", role: "assistant", content: line.detail.content,
          call_id: line.detail.call_id, source: "runtime__ask_user",
        } });
      } else if (line.kind === "llm_request") {
        const key = `request:${offset}`;
        this.events.set(key, { log: "llm", entry: {
          ...common, key, type: "request", role: "assistant", number: line.detail.llm_call_number,
        } });
      } else if (line.kind === "llm_response") {
        const key = `output:${offset}`;
        this.events.set(key, { log: "llm", entry: {
          ...common, key, type: "output", role: "assistant", number: line.detail.llm_call_number,
          text: line.detail.response.text, tool_calls: line.detail.response.tool_calls,
        } });
      }
    }
  }

  ingestTools(chunk) {
    for (const { offset, line } of chunk.items) {
      if (line.task_id !== ROOT_TASK || line.llm_call_number <= this.start.after_llm_call_number) continue;
      const reply = line.source === "runtime__submit_reply" && line.status === "ok";
      const key = `tool:${line.call_id}`;
      this.events.set(key, { log: "tools", entry: {
        key, offset, role: "assistant", occurred_at: line.occurred_at,
        task_id: line.task_id, call_id: line.call_id, llm_call_number: line.llm_call_number,
        source: line.source, status: line.status,
        type: line.source === "runtime__ask_user" ? "answer" : reply ? "message" : "tool",
        ...(reply ? { content: line.content } : { argument_preview: line.argument_preview }),
      } });
    }
  }

  roundBefore(before = Number.MAX_SAFE_INTEGER) {
    return [...this.batches.values()].filter((batch) => batch.offset < before)
      .sort((a, b) => b.offset - a.offset)[0];
  }

  view(roundStart) {
    if (!roundStart) return empty_view();
    const batches = [...this.batches.values()].sort((a, b) => a.offset - b.offset);
    const rounds = new Map(batches.filter((batch) => batch.offset >= roundStart.offset)
      .map((batch) => [batch.offset, { entries: [], calls: new Map() }]));
    const events = [...this.events.values()].sort(compare_events);
    const exchanges = new Map();
    const answered = new Set();
    for (const { entry } of events) {
      const number = call_number(entry);
      if (number === undefined) continue;
      if (!exchanges.has(number)) exchanges.set(number, { tools: [] });
      const exchange = exchanges.get(number);
      if (entry.type === "request") exchange.request = entry;
      else if (entry.type === "output") exchange.response = entry;
      else exchange.tools.push(entry);
      if (entry.type === "answer") answered.add(entry.call_id);
    }
    const orderedEntries = [];
    for (const event of events) {
      const { entry } = event;
      if (entry.type === "answer") continue;
      const number = call_number(entry);
      if (entry.type === "output" && !exchanges.get(number).request) continue;
      const owner = owning_round(event, batches);
      const round = rounds.get(owner?.offset);
      if (!round) continue;
      round.entries.push(entry);
      if (number !== undefined) round.calls.set(number, exchanges.get(number));
      orderedEntries.push(entry);
    }

    const timeline = [];
    const append = (entry) => {
      const previous = timeline.at(-1);
      if (previous?.role === entry.role) previous.entries.push(entry);
      else timeline.push({ key: entry.key, role: entry.role, entries: [entry] });
    };
    for (const [offset, round] of rounds) {
      const visibleCalls = new Set([...round.calls.keys()].sort((a, b) => b - a)
        .slice(0, PROCESS_REQUESTS_PER_ROUND));
      const tools = new Map();
      for (const entry of round.entries) {
        if (entry.type === "message") {
          append(entry);
        } else if (visibleCalls.has(call_number(entry))) {
          if (entry.type === "output" && entry.text) append(entry);
          else if (entry.type === "tool") {
            const number = entry.llm_call_number;
            if (!tools.has(number)) {
              const group = { key: `tools:${offset}:${number}`, type: "tools", role: "assistant", number, tools: [] };
              tools.set(number, group);
              append(group);
            }
            tools.get(number).tools.push(entry);
          }
        }
      }
    }
    const messages = orderedEntries.filter((entry) => entry.type === "message");
    const last = messages.at(-1);
    const waitingQuestion = last?.source === "runtime__ask_user" && !answered.has(last.call_id) ? last : null;
    return { orderedEntries, messages, timeline, waitingQuestion };
  }

  questionCall(question) {
    return [...this.events.values()].filter(({ log, entry }) => log === "llm" && entry.type === "output"
      && entry.offset < question.offset && entry.tool_calls.some((tool) => tool.tool_name === "runtime__ask_user"))
      .sort((a, b) => b.entry.offset - a.entry.offset)[0]?.entry.number;
  }
}
