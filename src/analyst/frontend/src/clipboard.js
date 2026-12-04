export async function copy_text(text) {
  if (navigator.clipboard) {
    await navigator.clipboard.writeText(text);
    return { status: "ok" };
  }

  // 普通 HTTP 页面没有 Clipboard API，复制仍需在点击的用户动作中完成。
  const input = document.createElement("textarea");
  const previousFocus = document.activeElement;
  input.value = text;
  input.readOnly = true;
  input.style.position = "fixed";
  input.style.opacity = "0";
  document.body.append(input);
  try {
    input.select();
    return { status: document.execCommand("copy") ? "ok" : "failed" };
  } finally {
    input.remove();
    previousFocus.focus({ preventScroll: true });
  }
}
