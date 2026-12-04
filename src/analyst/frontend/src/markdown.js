import { Marked } from "marked";
import DOMPurify from "dompurify";
const _escape_html = (text) =>
  text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
// 模型可见文字按行组织，段落内的单个换行要原样保留。
const parser = new Marked({
  breaks: true,
  renderer: {
    html({ text }) {
      return _escape_html(text);
    },
    link({ href, tokens }) {
      const label = this.parser.parseInline(tokens);
      if (!/^(https?:|mailto:)/i.test(href)) return label;
      return `<a href="${_escape_html(href)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
    },
    image({ text }) {
      return _escape_html(text);
    },
  },
});
export function render_markdown(text) {
  return DOMPurify.sanitize(parser.parse(text), {
    USE_PROFILES: { html: true },
    FORBID_TAGS: ["img", "form", "input", "style", "iframe"],
    FORBID_ATTR: ["style"],
  });
}
