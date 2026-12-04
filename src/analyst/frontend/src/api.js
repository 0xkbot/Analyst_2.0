import { onScopeDispose } from "vue";

function _build_http_error(status, envelope) {
  const error = Object.assign(new Error(envelope.error.messages.join("\n")), {
    http_status: status,
    envelope,
  });
  if (status === 403) window.dispatchEvent(new Event("session-expired"));
  return error;
}

async function _fetch_response(path, options) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
  });
  if (!response.ok) {
    const envelope = await response.json();
    throw _build_http_error(response.status, envelope);
  }
  return response;
}

// 离线工作区装入的分析快照；装入后 JSON 读取由它应答，不发网络请求。
let snapshot = null;
export function load_snapshot(value) {
  snapshot = value;
}
function _slice_page(items, parameters) {
  const offset = Number(parameters.get("offset"));
  return items.slice(offset, offset + Number(parameters.get("limit")));
}
function _answer_from_snapshot(path) {
  const url = new URL(path, "http://snapshot");
  const segments = url.pathname.split("/").map(decodeURIComponent);
  const [, api, analyses, analysis_id, ...rest] = segments;
  if (api === "api" && analyses === "analyses" && analysis_id === snapshot.analysis.analysis_id) {
    const suffix = rest.join("/");
    if (suffix === "") return { analysis: snapshot.analysis };
    if (suffix === "result") return snapshot.result;
    if (suffix === "issues")
      return {
        items: _slice_page(snapshot.issues, url.searchParams),
        total: snapshot.issues.length,
      };
    if (rest.length === 3 && rest[0] === "result" && rest[1] === "nodes") {
      const node = snapshot.nodes[rest[2]];
      if (node)
        return {
          ...node,
          children: {
            items: _slice_page(node.children.items, url.searchParams),
            total: node.children.total,
          },
        };
    }
  }
  throw _build_http_error(404, {
    error: { code: "not_found", messages: [`离线快照不含 ${path}。`] },
  });
}

export async function request_json(method, path, options = {}) {
  if (snapshot) return _answer_from_snapshot(path);
  const request = {
    method,
    signal: options.signal,
    headers: { Accept: "application/json" },
  };
  if (Object.hasOwn(options, "body")) {
    request.headers["Content-Type"] = "application/json";
    request.body = JSON.stringify(options.body);
  }
  const response = await _fetch_response(path, request);
  const value = await response.json();
  options.signal?.throwIfAborted();
  return value;
}

export async function submit_analysis(file, signal, on_progress) {
  signal.throwIfAborted();
  const body = new FormData();
  body.append("file", file, file.name);
  const request = new XMLHttpRequest();
  const abort_request = () => request.abort();
  signal.addEventListener("abort", abort_request, { once: true });
  try {
    const value = await new Promise((resolve, reject) => {
      request.upload.onprogress = (event) =>
        on_progress(
          event.lengthComputable ? (event.loaded / event.total) * 100 : null,
        );
      request.upload.onload = () => on_progress(100);
      request.onload = () => {
        try {
          const response = JSON.parse(request.responseText);
          if (request.status >= 200 && request.status < 300) resolve(response);
          else reject(_build_http_error(request.status, response));
        } catch (error) {
          reject(error);
        }
      };
      request.onerror = () =>
        reject(new Error("上传失败，请检查网络连接后重试。"));
      request.onabort = () => reject(signal.reason);
      request.open("POST", "/api/analyses");
      request.setRequestHeader("Accept", "application/json");
      request.send(body);
    });
    signal.throwIfAborted();
    return value;
  } finally {
    signal.removeEventListener("abort", abort_request);
  }
}

export async function open_download(path, fallback, signal) {
  const response = await _fetch_response(path, { signal });
  const blob = await response.blob();
  signal.throwIfAborted();
  const disposition = response.headers.get("Content-Disposition") || "";
  const encoded = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  const name = encoded
    ? decodeURIComponent(encoded[1])
    : disposition.match(/filename="([^"]+)"/i)?.[1] || fallback;
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name.replace(/[\\/\x00-\x1f\x7f]/g, "_");
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

// 每个请求键属于当前组件；替换选择或销毁组件会释放它的在途读取。
export function use_requests() {
  const controllers = new Map();
  function cancel_request(key) {
    controllers.get(key)?.abort();
    controllers.delete(key);
  }
  function cancel_requests() {
    for (const controller of controllers.values()) controller.abort();
    controllers.clear();
  }
  async function run_request(key, operation) {
    cancel_request(key);
    const controller = new AbortController();
    controllers.set(key, controller);
    try {
      const value = await operation(controller.signal);
      controller.signal.throwIfAborted();
      return value;
    } finally {
      if (controllers.get(key) === controller) controllers.delete(key);
    }
  }
  onScopeDispose(cancel_requests);
  return { run_request, cancel_request, cancel_requests };
}

export function describe_error(error) {
  if (error?.name === "AbortError") return [];
  if (error.envelope)
    return [
      `HTTP ${error.http_status} · ${error.envelope.error.code}`,
      ...error.envelope.error.messages,
    ];
  return [error.message];
}
export function build_query_path(path, parameters) {
  return `${path}?${new URLSearchParams(parameters)}`;
}
export function build_analysis_path(analysis_id, suffix = "") {
  return `/api/analyses/${encodeURIComponent(analysis_id)}${suffix}`;
}
export function load_node_result(analysis_id, node_id, offset, limit, signal) {
  return request_json(
    "GET",
    build_query_path(
      build_analysis_path(
        analysis_id,
        `/result/nodes/${encodeURIComponent(node_id)}`,
      ),
      { offset, limit },
    ),
    { signal },
  );
}
