import html
import io
import json
import re
import sys
import unicodedata
import zipfile
from collections.abc import Callable
from pathlib import Path

from analyst.core.contract import (
    ROOT_NODE_ID,
    ROOT_TASK_ID,
    STAGE_ID_PREFIX,
    AnalysisId,
    NodeId,
    build_edge_sort_key,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.attck import ATTCK_VERSION, get_technique_metadata
from analyst.core.graph.contract import EDGE_KIND_ADVANCE, EDGE_KIND_LINK, TASK_STATUS_COMPLETED, VERDICT_UNJUDGED
from analyst.core.graph.file_graph import FileGraph
from analyst.core.store.content import build_analysis_data_path, build_analysis_dir
from analyst.web.contract import SERVICE_STATUS_OK, build_not_found_result
from analyst.web.services.analysis import page_analysis_issues

# 只转义会在行内形成结构的字符；句点、括号等在标题与列表项正文里没有结构含义。
_MARKDOWN_INLINE_SPECIAL = re.compile(r"([\\`*_\[\]<>|~])")


def _load_finished_graph(data_root: Path, analysis_id: AnalysisId) -> dict[str, object]:  # Result
    analysis_dir = build_analysis_dir(data_root, analysis_id)
    try:
        with build_analysis_data_path(analysis_dir).open("rb") as handle:
            analysis_data = json.load(handle)
    except FileNotFoundError:
        return build_not_found_result([f"分析 {analysis_id} 没有结束数据。"])
    file_graph = FileGraph(analysis_dir, analysis_data["nodes"], analysis_data["stages"], analysis_data["file_edges"])
    return {"status": SERVICE_STATUS_OK, "analysis_data": analysis_data, "file_graph": file_graph}


def _derive_intelligence(analysis_data: dict) -> dict:
    technique_ids: list[str] = []
    iocs: list[dict] = []
    for task in analysis_data["tasks"]:
        if task["status"] != TASK_STATUS_COMPLETED:
            continue
        verdict = task["verdict"]
        technique_ids.extend(value for value in verdict["technique_ids"] if value not in technique_ids)
        iocs.extend(ioc for ioc in verdict["iocs"] if ioc["value"] not in {item["value"] for item in iocs})
    return {"techniques": [{"technique_id": technique_id, **get_technique_metadata(technique_id)}
                           for technique_id in technique_ids],
            "attack_version": ATTCK_VERSION, "iocs": iocs}


def _summarize_stage(stage: dict) -> dict:  # StageSummary
    return {key: value for key, value in stage.items() if key not in ("file_view", "diec_report")}


def _get_node_of_endpoint(file_graph: FileGraph, stage_number: int) -> dict:  # Node
    return file_graph.get_node_of_stage(build_id(STAGE_ID_PREFIX, stage_number))


def _get_parent_node_id(file_graph: FileGraph, node_id: NodeId) -> NodeId:
    source_number = split_edge_id(file_graph.get_branch_edge_of_node(node_id)["edge_id"])["source_number"]
    return _get_node_of_endpoint(file_graph, source_number)["node_id"]


def _list_ancestor_ids(file_graph: FileGraph, node_id: NodeId) -> list[NodeId]:  # 根在前，不含自身
    ancestor_ids = []
    while node_id != ROOT_NODE_ID:
        node_id = _get_parent_node_id(file_graph, node_id)
        ancestor_ids.append(node_id)
    return ancestor_ids[::-1]


def _summarize_node(file_graph: FileGraph, node_id: NodeId) -> dict:  # NodeSummary
    summary = {"node_id": node_id, "current_stage": _summarize_stage(file_graph.get_current_stage(node_id)),
               "child_count": len(file_graph.list_branch_edges_of_node(node_id))}
    if node_id != ROOT_NODE_ID:
        summary["branch_edge"] = file_graph.get_branch_edge_of_node(node_id)
    return summary


def get_analysis_result(data_root: Path, analysis_id: AnalysisId) -> dict[str, object]:  # Result
    loaded = _load_finished_graph(data_root, analysis_id)
    if loaded["status"] != SERVICE_STATUS_OK:
        return loaded
    return {"status": SERVICE_STATUS_OK, **_build_analysis_result(loaded["analysis_data"], loaded["file_graph"])}


def _build_analysis_result(analysis_data: dict, file_graph: FileGraph) -> dict[str, object]:  # AnalysisResult
    task_ids_by_node_id: dict[NodeId, list[str]] = {ROOT_NODE_ID: []}
    for task in analysis_data["tasks"]:
        node_id = file_graph.get_node_of_stage(task["stage_id"])["node_id"]
        task_ids_by_node_id.setdefault(node_id, []).append(task["task_id"])
        for ancestor_id in _list_ancestor_ids(file_graph, node_id):
            task_ids_by_node_id.setdefault(ancestor_id, [])
    result_nodes = []
    for node_id in sorted(task_ids_by_node_id, key=lambda value: read_id_number(value)):
        result_node = {**_summarize_node(file_graph, node_id), "task_ids": task_ids_by_node_id[node_id]}
        if node_id != ROOT_NODE_ID:
            result_node["parent_node_id"] = _get_parent_node_id(file_graph, node_id)
        result_nodes.append(result_node)
    return {"node_count": len(analysis_data["nodes"]), "tasks": analysis_data["tasks"],
            "task_edges": analysis_data["task_edges"], "nodes": result_nodes,
            **_derive_intelligence(analysis_data)}


def get_node_result(data_root: Path, analysis_id: AnalysisId, node_id: NodeId,
                    offset: int, limit: int) -> dict[str, object]:  # Result
    loaded = _load_finished_graph(data_root, analysis_id)
    if loaded["status"] != SERVICE_STATUS_OK:
        return loaded
    file_graph = loaded["file_graph"]
    node = file_graph.get_node(node_id)
    if node is None:
        return build_not_found_result([f"分析 {analysis_id} 的图里没有 {node_id}。"])
    return {"status": SERVICE_STATUS_OK,
            **_build_node_result(file_graph, _index_edges_by_stage(file_graph), node, offset, limit)}


def _index_edges_by_stage(file_graph: FileGraph) -> dict[int, list[dict]]:
    """Stage 编号 → 以它为起点的 advance 边与一端在它的 link 边；整图只扫一遍边。"""
    edges_by_stage: dict[int, list[dict]] = {}
    for edge in file_graph.list_edges():
        edge_numbers = split_edge_id(edge["edge_id"])
        source_number, target_number = edge_numbers["source_number"], edge_numbers["target_number"]
        if edge["kind"] == EDGE_KIND_ADVANCE:
            edges_by_stage.setdefault(source_number, []).append(edge)
        elif edge["kind"] == EDGE_KIND_LINK:
            for number in {source_number, target_number}:
                edges_by_stage.setdefault(number, []).append(edge)
    return edges_by_stage


def _build_node_result(file_graph: FileGraph, edges_by_stage: dict[int, list[dict]], node: dict,
                       offset: int, limit: int) -> dict[str, object]:  # NodeResult
    node_id = node["node_id"]
    stages = file_graph.list_stages_of_node(node_id)
    stage_numbers = {read_id_number(stage["stage_id"]) for stage in stages}
    # 两端都在本 Node 的 link 会从两个 Stage 各取到一次。
    edges = {edge["edge_id"]: edge for number in stage_numbers for edge in edges_by_stage.get(number, [])}
    advance_edges, links = [], []
    for edge_id in sorted(edges, key=build_edge_sort_key):
        edge = edges[edge_id]
        edge_numbers = split_edge_id(edge_id)
        source_number, target_number = edge_numbers["source_number"], edge_numbers["target_number"]
        if edge["kind"] == EDGE_KIND_ADVANCE:
            advance_edges.append(edge)
        else:
            other_number = target_number if source_number in stage_numbers else source_number
            links.append({"edge": edge, "node_id": _get_node_of_endpoint(file_graph, other_number)["node_id"],
                          "stage": _summarize_stage(file_graph.get_stage(build_id(STAGE_ID_PREFIX, other_number)))})
    branch_edges = file_graph.list_branch_edges_of_node(node_id)
    result = {
        "node": node, "stages": stages, "advance_edges": advance_edges, "links": links,
        "ancestors": [_summarize_node(file_graph, ancestor_id) for ancestor_id in _list_ancestor_ids(file_graph, node_id)],
        "children": {"items": [_summarize_node(file_graph,
                                               _get_node_of_endpoint(file_graph, split_edge_id(edge["edge_id"])["target_number"])["node_id"])
                               for edge in branch_edges[offset:offset + limit]],
                     "total": len(branch_edges)},
    }
    if node_id != ROOT_NODE_ID:
        result["branch_edge"] = file_graph.get_branch_edge_of_node(node_id)
    return result


def _escape_inline(text: str) -> str:
    # 折叠全部 C* 类（含换行与双向控制）及行 / 段分隔符，样本名不能在标题里断行或反向显示。
    folded = "".join(" " if unicodedata.category(character)[0] == "C" or unicodedata.category(character) in ("Zl", "Zp")
                     else character for character in text)
    return _MARKDOWN_INLINE_SPECIAL.sub(r"\\\1", folded)


def _render_table(columns: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    if not rows:
        return ["无", ""]
    lines = ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    lines.extend("| " + " | ".join(_escape_inline(cell) for cell in row) + " |" for row in rows)
    return [*lines, ""]


def _build_source_paths(analysis_data: dict, file_graph: FileGraph,
                        read_values: Callable[[dict], list[str]]) -> dict[str, str]:
    """每个指标或技术 ID 对应提交它的 Task 所属文件，顺序沿用 Task 号。"""
    sources: dict[str, list[str]] = {}
    for task in analysis_data["tasks"]:
        if task["status"] != TASK_STATUS_COMPLETED:
            continue
        file_path = file_graph.get_current_stage(file_graph.get_node_of_stage(task["stage_id"])["node_id"])["relative_path"]
        for value in read_values(task["verdict"]):
            paths = sources.setdefault(value, [])
            if file_path not in paths:
                paths.append(file_path)
    return {value: "；".join(paths) for value, paths in sources.items()}


def build_analysis_export(data_root: Path, analysis: dict) -> dict[str, object]:  # Result
    analysis_id = analysis["analysis_id"]
    loaded = _load_finished_graph(data_root, analysis_id)
    if loaded["status"] != SERVICE_STATUS_OK:
        return loaded
    analysis_data, file_graph = loaded["analysis_data"], loaded["file_graph"]
    result = _derive_intelligence(analysis_data)
    report = next((task["verdict"]["report"] for task in analysis_data["tasks"]
                   if task["task_id"] == ROOT_TASK_ID and task["status"] == TASK_STATUS_COMPLETED), None)
    sample_file_name = _escape_inline(analysis["sample_file_name"])
    ioc_sources = _build_source_paths(analysis_data, file_graph, lambda verdict: [ioc["value"] for ioc in verdict["iocs"]])
    technique_sources = _build_source_paths(analysis_data, file_graph, lambda verdict: verdict["technique_ids"])
    verdicts_by_node: dict[str, list[str]] = {}
    for task in analysis_data["tasks"]:
        if task["status"] == TASK_STATUS_COMPLETED:
            verdict = task["verdict"]
            node_id = file_graph.get_node_of_stage(task["stage_id"])["node_id"]
            verdicts_by_node.setdefault(node_id, []).append(
                f"{verdict['label']} · {verdict['confidence']}")
    archive_rows = []
    for node in file_graph.list_nodes():
        stage = file_graph.get_current_stage(node["node_id"])
        archive_rows.append((stage["relative_path"], stage["family"], str(stage["size"]), stage["sha256"], stage["md5"],
                             "；".join(verdicts_by_node.get(node["node_id"], ["未独立分析"]))))
    lines = [
        f"# 分析报告：{sample_file_name} · {analysis['root_sha256']}", "",
        "## 结论", "",
        f"- 样本名：{sample_file_name}",
        f"- 大小：{analysis['root_size']} 字节",
        f"- SHA-256：{analysis['root_sha256']}",
        f"- MD5：{analysis['root_md5']}",
        f"- 根分类：{file_graph.get_current_stage(ROOT_NODE_ID)['family']}",
        f"- 主 Task 判定：{analysis['verdict_label'] if 'verdict_label' in analysis else VERDICT_UNJUDGED}",
        f"- IOC 数：{len(result['iocs'])}",
        f"- 节点数：{len(analysis_data['nodes'])}", "",
        "## 对象档案", "",
        *_render_table(("文件", "类型", "大小", "SHA-256", "MD5", "判定"), archive_rows),
        "## 分析", "",
        "未形成分析正文" if report is None else report.replace("\r\n", "\n").replace("\r", "\n").strip("\n"), "",
        "## IOC", "",
        *_render_table(("类型", "指标", "描述", "所属文件"),
                       [(ioc["type"], ioc["value"], ioc["description"], ioc_sources[ioc["value"]]) for ioc in result["iocs"]]),
        f"## ATT&CK（{result['attack_version']}）", "",
        *_render_table(("战术", "技术", "名称", "所属文件"),
                       [(", ".join(technique["tactics"]), technique["technique_id"], technique["name"],
                         technique_sources[technique["technique_id"]]) for technique in result["techniques"]]),
    ]
    markdown = "\n".join(lines).rstrip("\n") + "\n"
    return {"status": SERVICE_STATUS_OK, "content": markdown.encode("utf-8"),
            "file_name": f"analysis-{read_id_number(analysis_id):x}-report.md"}


# 首页列表只投影这些 Analysis 键；缺席键保持缺席，由页面按出现条件显示。
_OFFLINE_DIST_DIR = Path(__file__).resolve().parents[2] / "frontend" / "dist-offline"
_EXPORT_INDEX_KEYS = ("analysis_id", "sample_file_name", "root_sha256", "root_md5", "root_size", "root_type", "status",
                      "verdict_label", "created_at", "finished_at")

# 离线工作区外壳：快照先于离线构建脚本装入，脚本据此应答全部读取。
_EXPORT_REPORT_PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>__TITLE__</title>
<link rel="stylesheet" href="../assets/offline.css">
</head>
<body>
<div id="app"></div>
<script>window.ANALYSIS_SNAPSHOT = __SNAPSHOT__;</script>
<script src="../assets/offline.js"></script>
</body>
</html>
"""

_EXPORT_INDEX_PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>__TITLE__</title>
<style>
:root { color-scheme: dark; font-family: Inter, "Noto Sans SC", "Microsoft YaHei", "PingFang SC", system-ui, sans-serif; font-size: 16px;
  --bg: #020617; --surface: #0f172a; --border: #1e293b; --border-strong: #334155; --text: #e2e8f0; --muted: #94a3b8; --subtle: #64748b;
  --brand: #4f46e5; }
* { box-sizing: border-box; }
html, body { height: 100%; margin: 0; }
body { padding: 0.8rem; background: var(--bg); color: var(--text); font-size: 0.8rem; line-height: 1.5; }
.view { height: 100%; display: none; }
body.show-table #table-view, body.show-detail #detail-view { display: flex; }
.panel { min-width: 0; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); overflow: hidden; }
header.head { padding: 0.8rem 0.9rem; border-bottom: 1px solid var(--border); }
.title-line { display: flex; align-items: center; gap: 0.6rem; margin-bottom: 0.6rem; }
h1 { margin: 0; font-size: 0.95rem; }
.count { color: var(--muted); font-size: 0.72rem; }
.actions { margin-left: auto; display: flex; gap: 0.4rem; align-items: center; }
.message { color: #6ee7b7; font-size: 0.72rem; }
.button { display: inline-flex; align-items: center; min-height: 1.7rem; padding: 0.22rem 0.6rem; border: 1px solid var(--border-strong);
  border-radius: 6px; background: transparent; color: var(--text); font: inherit; font-size: 0.72rem; cursor: pointer; white-space: nowrap; }
.button:hover { background: #1e293b; }
.filters { display: flex; flex-wrap: wrap; gap: 0.4rem; }
input[type=search] { flex: 1 1 18rem; min-height: 2.1rem; padding: 0.4rem 0.6rem; border: 1px solid var(--border-strong); border-radius: 6px;
  background: var(--bg); color: var(--text); font: inherit; font-size: 0.76rem; }
input::placeholder { color: var(--subtle); }
input[type=checkbox] { accent-color: var(--brand); }
:focus-visible { outline: 2px solid #818cf8; outline-offset: 3px; }
details.multi { position: relative; }
details.multi summary { list-style: none; cursor: pointer; min-height: 2.1rem; padding: 0.4rem 0.65rem; border: 1px solid var(--border-strong);
  border-radius: 6px; font-size: 0.72rem; white-space: nowrap; }
details.multi summary:hover, details.multi[open] summary { background: #1e293b; }
details.multi summary::-webkit-details-marker { display: none; }
details.multi summary::after { content: " \\25BE"; color: var(--subtle); }
details.multi .menu { position: absolute; z-index: 10; top: calc(100% + 4px); left: 0; min-width: 11rem; padding: 0.35rem 0;
  border: 1px solid var(--border-strong); border-radius: 8px; background: var(--surface); box-shadow: 0 12px 30px rgb(2 6 23 / 0.6); }
details.multi label { display: flex; gap: 0.45rem; align-items: center; padding: 0.25rem 0.75rem; cursor: pointer; white-space: nowrap; font-size: 0.74rem; }
details.multi label:hover { background: rgb(51 65 85 / 0.25); }
details.multi .menu-actions { display: flex; gap: 0.8rem; padding: 0.35rem 0.75rem 0.1rem; margin-top: 0.25rem; border-top: 1px solid var(--border); }
details.multi .menu-actions button { border: 0; background: none; padding: 0; color: #a5b4fc; cursor: pointer; font: inherit; font-size: 0.72rem; }
details.multi .menu-actions button:hover { color: white; }
#table-view > .panel { flex: 1; display: flex; flex-direction: column; }
.table-scroll { flex: 1; overflow: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; font-size: 0.74rem; }
th { position: sticky; top: 0; padding: 0.6rem 0.75rem; color: var(--muted); background: #0b1222; font-weight: 550; white-space: nowrap; }
td { padding: 0.55rem 0.75rem; border-top: 1px solid var(--border); vertical-align: middle; white-space: nowrap; }
td.name { white-space: normal; min-width: 14rem; overflow-wrap: anywhere; font-weight: 600; }
tbody tr.openable { cursor: pointer; }
tbody tr.openable:hover td { background: rgb(51 65 85 / 0.18); }
tbody tr:not(.openable) td { color: var(--muted); }
aside.panel { width: 460px; min-width: 300px; max-width: 70vw; flex: none; display: flex; flex-direction: column; }
ol { list-style: none; margin: 0; padding: 0; overflow-y: auto; flex: 1; }
li { border-bottom: 1px solid var(--border); }
li > a, li > div { display: block; padding: 0.65rem 0.9rem; color: inherit; text-decoration: none; }
li > a:hover { background: rgb(51 65 85 / 0.12); }
li.selected > a { background: rgb(79 70 229 / 0.16); box-shadow: inset 3px 0 0 var(--brand); }
li > div { color: var(--muted); }
.line { display: flex; gap: 0.4rem; align-items: center; flex-wrap: wrap; }
.mono { font-family: ui-monospace, "JetBrains Mono", Consolas, monospace; font-size: 0.7rem; overflow-wrap: anywhere; }
li .name { margin-top: 0.2rem; font-weight: 600; overflow-wrap: anywhere; color: var(--text); }
.hash { color: var(--muted); }
.facts { color: var(--subtle); font-size: 0.7rem; }
.status-pill { display: inline-flex; padding: 0.05rem 0.4rem; border: 1px solid var(--border-strong); border-radius: 5px; font-size: 0.66rem;
  line-height: 1.6; color: var(--muted); white-space: nowrap; }
.status-pill--good { color: #6ee7b7; background: rgb(16 185 129 / 0.08); border-color: rgb(52 211 153 / 0.3); }
.status-pill--live { color: #7dd3fc; background: rgb(14 165 233 / 0.08); border-color: rgb(56 189 248 / 0.3); }
.status-pill--risk { color: #fda4af; background: rgb(244 63 94 / 0.08); border-color: rgb(251 113 133 / 0.3); }
.status-pill--warn { color: #fde68a; background: rgb(245 158 11 / 0.08); border-color: rgb(251 191 36 / 0.3); }
.none { padding: 1.5rem 0.9rem; color: var(--subtle); text-align: center; white-space: normal; }
#detail-view main.panel { flex: 1; display: flex; }
.splitter { flex: none; width: 0.8rem; cursor: col-resize; display: flex; justify-content: center; }
.splitter::before { content: ""; width: 2px; height: 100%; border-radius: 1px; background: transparent; }
.splitter:hover::before, body.resizing .splitter::before { background: var(--brand); }
body.resizing { cursor: col-resize; user-select: none; }
body.resizing iframe { pointer-events: none; }
iframe { flex: 1; border: 0; background: var(--surface); }
</style>
</head>
<body class="show-table">
<div class="view" id="table-view">
<section class="panel">
<header class="head">
<div class="title-line"><h1>__TITLE__</h1><span class="count"></span>
<div class="actions"><span class="message" id="tsv-message"></span>
<button class="button" type="button" id="copy-tsv">复制 TSV</button><button class="button" type="button" id="download-tsv">下载 TSV</button></div></div>
<div class="filters"></div>
</header>
<div class="table-scroll" tabindex="0"><table>
<thead><tr id="table-head"></tr></thead><tbody id="table-body"></tbody>
</table></div>
</section>
</div>
<div class="view" id="detail-view">
<aside class="panel">
<header class="head">
<div class="title-line"><button class="button" type="button" id="back">← 返回表格</button><span class="count"></span></div>
<div class="filters"></div>
</header>
<ol id="list"></ol>
</aside>
<div class="splitter" id="splitter" role="separator" aria-orientation="vertical" aria-label="拖拽调整列表宽度"></div>
<main class="panel"><iframe name="report" id="report" title="分析报告"></iframe></main>
</div>
<script type="application/json" id="analyses">__ANALYSES__</script>
<script>
const analyses = JSON.parse(document.getElementById("analyses").textContent);
// 色阶与主前端 StatusPill 一致。
const TONES = { completed: "good", benign: "good", running: "live", malicious: "risk", failed: "risk", suspicious: "warn" };
const tone_of = (value) => TONES[value] ?? "muted";
const verdict_of = (analysis) => analysis.verdict_label ?? "unjudged";
// 表格与 TSV 共用列：TSV 取原始值，表格取展示值。
const COLUMNS = [
  ["analysis_id", (analysis) => analysis.analysis_id],
  ["MD5", (analysis) => analysis.root_md5],
  ["SHA-256", (analysis) => analysis.root_sha256],
  ["文件名", (analysis) => analysis.sample_file_name],
  ["大小", (analysis) => String(analysis.root_size)],
  ["根类型", (analysis) => analysis.root_type ?? ""],
  ["状态", (analysis) => analysis.status],
  ["判定", verdict_of],
  ["创建时间", (analysis) => analysis.created_at],
  ["结束时间", (analysis) => analysis.finished_at ?? ""],
];
const report = document.getElementById("report");
const state = { query: "", items: [], selected_path: null };

function build_element(tag, class_name, text) {
  const element = document.createElement(tag);
  if (class_name) element.className = class_name;
  if (text !== undefined) element.textContent = text;
  return element;
}
function format_size(size) {
  const units = ["B", "KiB", "MiB", "GiB"];
  let value = size, index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index++; }
  return index ? `${value.toFixed(1)} ${units[index]}` : `${size} B`;
}
const format_time = (value) => value.slice(0, 19).replace("T", " ");
const build_pill = (value) => build_element("span", `status-pill status-pill--${tone_of(value)}`, value);

// 两个视图各挂一套控件，操作同一份选择；refresh 把选择同步回全部控件。
function build_choice(label, read_value) {
  const values = [...new Set(analyses.map(read_value))];
  return { label, read_value, values, selected: new Set(values), controls: [] };
}
const choices = [build_choice("判定", verdict_of), build_choice("状态", (analysis) => analysis.status)];
const search_inputs = [];

function mount_filters(container) {
  const search = build_element("input");
  search.type = "search";
  search.placeholder = "文件名 / MD5 / SHA-256";
  search.setAttribute("aria-label", "搜索");
  search.addEventListener("input", () => { state.query = search.value; refresh(); });
  search_inputs.push(search);
  container.append(search);
  for (const choice of choices) {
    const details = build_element("details", "multi");
    const summary = build_element("summary");
    const menu = build_element("div", "menu");
    const boxes = choice.values.map((value) => {
      const row = build_element("label");
      const box = build_element("input");
      box.type = "checkbox";
      box.addEventListener("change", () => {
        if (box.checked) choice.selected.add(value); else choice.selected.delete(value);
        refresh();
      });
      row.append(box, build_element("span", "", value));
      menu.append(row);
      return box;
    });
    const actions = build_element("div", "menu-actions");
    for (const [text, checked] of [["全选", true], ["清空", false]]) {
      const button = build_element("button", "", text);
      button.type = "button";
      button.addEventListener("click", () => {
        for (const value of choice.values) { if (checked) choice.selected.add(value); else choice.selected.delete(value); }
        refresh();
      });
      actions.append(button);
    }
    menu.append(actions);
    details.append(summary, menu);
    container.append(details);
    choice.controls.push({ summary, boxes });
  }
}

function describe_choice(choice) {
  const { label, values, selected } = choice;
  if (selected.size === values.length) return `${label}：全部`;
  if (!selected.size) return `${label}：无`;
  if (selected.size > 2) return `${label}：已选 ${selected.size} 项`;
  return `${label}：${values.filter((value) => selected.has(value)).join(", ")}`;
}

function render_table() {
  const body = document.getElementById("table-body");
  body.replaceChildren(...state.items.map((analysis) => {
    const row = build_element("tr");
    if (analysis.report_path) {
      row.className = "openable";
      row.addEventListener("click", () => open_detail(analysis.report_path));
    }
    row.append(
      build_element("td", "mono", analysis.analysis_id), build_element("td", "mono", analysis.root_md5),
      build_element("td", "mono", analysis.root_sha256), build_element("td", "name", analysis.sample_file_name),
      build_element("td", "", format_size(analysis.root_size)), build_element("td", "mono", analysis.root_type ?? "未取得"));
    for (const value of [analysis.status, verdict_of(analysis)]) {
      const cell = build_element("td");
      cell.append(build_pill(value));
      row.append(cell);
    }
    row.append(build_element("td", "", format_time(analysis.created_at)),
               build_element("td", "", analysis.finished_at ? format_time(analysis.finished_at) : ""));
    return row;
  }));
  if (!state.items.length) {
    const cell = build_element("td", "none", analyses.length ? "当前筛选下没有分析" : "该范围内没有分析");
    cell.colSpan = COLUMNS.length;
    const row = build_element("tr");
    row.append(cell);
    body.append(row);
  }
}

function render_list() {
  const list = document.getElementById("list");
  list.replaceChildren(...state.items.map((analysis) => {
    const item = build_element("li");
    const body = build_element(analysis.report_path ? "a" : "div");
    if (analysis.report_path) {
      body.href = analysis.report_path;
      body.target = "report";
      body.addEventListener("click", () => select_report(analysis.report_path));
      if (analysis.report_path === state.selected_path) item.className = "selected";
    }
    const head = build_element("div", "line");
    head.append(build_element("span", "mono", analysis.analysis_id), build_pill(analysis.status), build_pill(verdict_of(analysis)));
    const facts = [
      `大小 ${format_size(analysis.root_size)}`,
      `类型 ${analysis.root_type ?? "未取得"}`,
      `创建 ${format_time(analysis.created_at)}`,
      ...(analysis.finished_at ? [`结束 ${format_time(analysis.finished_at)}`] : []),
    ];
    body.append(head, build_element("div", "name", analysis.sample_file_name),
                build_element("div", "mono hash", `MD5 ${analysis.root_md5}`), build_element("div", "facts", facts.join(" · ")));
    item.append(body);
    return item;
  }));
  if (!state.items.length) list.append(build_element("li", "none", analyses.length ? "当前筛选下没有分析" : "该范围内没有分析"));
}

function refresh() {
  const query = state.query.trim().toLowerCase();
  state.items = analyses.filter((analysis) =>
    (!query || [analysis.sample_file_name, analysis.root_md5, analysis.root_sha256]
      .some((value) => value.toLowerCase().includes(query)))
    && choices.every((choice) => choice.selected.has(choice.read_value(analysis))));
  for (const input of search_inputs) { if (input.value !== state.query) input.value = state.query; }
  for (const choice of choices) {
    for (const { summary, boxes } of choice.controls) {
      summary.textContent = describe_choice(choice);
      boxes.forEach((box, index) => { box.checked = choice.selected.has(choice.values[index]); });
    }
  }
  for (const count of document.querySelectorAll(".count")) count.textContent = `显示 ${state.items.length} / 共 ${analyses.length} 项`;
  render_table();
  render_list();
}

function select_report(path) {
  state.selected_path = path;
  for (const item of document.querySelectorAll("#list li")) {
    item.classList.toggle("selected", item.firstChild.getAttribute?.("href") === path);
  }
}
function open_detail(path) {
  select_report(path);
  report.src = path;
  document.body.className = "show-detail";
}
document.getElementById("back").addEventListener("click", () => { document.body.className = "show-table"; });

function build_tsv() {
  // 字段内的制表符与换行会打乱行列，折成空格。
  const clean = (value) => value.replace(/[\\t\\r\\n]+/g, " ");
  return [COLUMNS.map(([label]) => label), ...state.items.map((analysis) => COLUMNS.map(([, read]) => clean(read(analysis))))]
    .map((cells) => cells.join("\\t")).join("\\n") + "\\n";
}
function show_message(text) {
  const message = document.getElementById("tsv-message");
  message.textContent = text;
  setTimeout(() => { if (message.textContent === text) message.textContent = ""; }, 2500);
}
document.getElementById("copy-tsv").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(build_tsv());
    show_message(`已复制 ${state.items.length} 行`);
  } catch (error) {
    show_message(`复制失败：${error.message}`);
  }
});
document.getElementById("download-tsv").addEventListener("click", () => {
  // BOM 让表格软件按 UTF-8 识别中文。
  const url = URL.createObjectURL(new Blob(["\\ufeff" + build_tsv()], { type: "text/tab-separated-values;charset=utf-8" }));
  const anchor = build_element("a");
  anchor.href = url;
  anchor.download = `${document.title}.tsv`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
});

// 拖拽分隔条调整左栏宽度；拖动期间 iframe 不接收指针，否则移入报告区就丢失事件。
document.getElementById("splitter").addEventListener("pointerdown", (event) => {
  const aside = document.querySelector("aside");
  const start_x = event.clientX, start_width = aside.getBoundingClientRect().width;
  event.preventDefault();
  document.body.classList.add("resizing");
  const resize = (move) => { aside.style.width = `${start_width + move.clientX - start_x}px`; };
  const finish = () => {
    document.body.classList.remove("resizing");
    window.removeEventListener("pointermove", resize);
    window.removeEventListener("pointerup", finish);
    window.removeEventListener("pointercancel", finish);
  };
  window.addEventListener("pointermove", resize);
  window.addEventListener("pointerup", finish);
  window.addEventListener("pointercancel", finish);
});
// 同一时间只展开一个下拉；点击下拉外或按 Esc 收起。点进报告 iframe 的事件不到本文档，只表现为窗口失焦。
function close_filters(keep) {
  for (const details of document.querySelectorAll("details.multi")) {
    if (details !== keep) details.open = false;
  }
}
document.addEventListener("click", (event) => close_filters(event.target.closest("details.multi")));
document.addEventListener("keydown", (event) => { if (event.key === "Escape") close_filters(null); });
window.addEventListener("blur", () => close_filters(null));

const head = document.getElementById("table-head");
head.append(...COLUMNS.map(([label]) => build_element("th", "", label)));
for (const container of document.querySelectorAll(".filters")) mount_filters(container);
refresh();
</script>
</body>
</html>
"""


def _build_analysis_snapshot(data_root: Path, analysis: dict, loaded: dict) -> dict[str, object]:  # AnalysisSnapshot
    analysis_data, file_graph = loaded["analysis_data"], loaded["file_graph"]
    edges_by_stage = _index_edges_by_stage(file_graph)
    return {
        "analysis": analysis,
        "result": _build_analysis_result(analysis_data, file_graph),
        "nodes": {node["node_id"]: _build_node_result(file_graph, edges_by_stage, node, 0, sys.maxsize)
                  for node in file_graph.list_nodes()},
        "issues": page_analysis_issues(data_root, analysis["analysis_id"], 0, sys.maxsize)["items"],
    }


def _embed_json(value: object) -> str:
    # 内嵌在 script 元素里的 JSON 遇到 "</" 会提前闭合元素。
    return json.dumps(value, ensure_ascii=False).replace("</", "<\\/")


def build_analyses_export(data_root: Path, start_id: AnalysisId, stop_id: AnalysisId, analyses: list[dict],
                          stable_analysis_ids: frozenset[AnalysisId]) -> bytes:
    items = []
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for asset_name in ("offline.js", "offline.css"):
            archive.write(_OFFLINE_DIST_DIR / asset_name, f"assets/{asset_name}")
        for analysis in analyses:
            item = {key: analysis[key] for key in _EXPORT_INDEX_KEYS if key in analysis}
            if analysis["analysis_id"] in stable_analysis_ids:
                loaded = _load_finished_graph(data_root, analysis["analysis_id"])
                if loaded["status"] == SERVICE_STATUS_OK:
                    report_path = f"reports/analysis-{read_id_number(analysis['analysis_id']):x}.html"
                    archive.writestr(report_path, _EXPORT_REPORT_PAGE
                                     .replace("__TITLE__", html.escape(analysis["sample_file_name"]))
                                     .replace("__SNAPSHOT__", _embed_json(_build_analysis_snapshot(data_root, analysis, loaded))))
                    item["report_path"] = report_path
            items.append(item)
        title = f"分析 {read_id_number(start_id):x}–{read_id_number(stop_id):x}"
        archive.writestr("index.html", _EXPORT_INDEX_PAGE.replace("__TITLE__", title).replace("__ANALYSES__", _embed_json(items)))
    return buffer.getvalue()
