import analyst.core.runtime.state as state
from analyst.core.llm.prompt import measure_text_line, render_tsv_rows
from analyst.core.runtime.react_unit import ReactAnalysisUnit
from analyst.core.runtime.read_view import READ_VIEW_UTF8
from analyst.core.runtime.render import render_file_tree
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information
from analyst.core.runtime.windows import split_item_windows

_MIME_REACT_TYPE = "mime"

_HEADER_COLUMNS = ["header", "raw_value"]
_LEAF_COLUMNS = ("name", "content_type", "part_number", "decoded_size", "family", "file_path", "Content-ID", "note")
_LEAF_FIELDS = {"part_number": "part_number", "size": "decoded_size", "content_id": "Content-ID", "detail": "note"}
_HEADERS_KEY = "Top-level headers"
_PARTS_KEY = "MIME parts"
_OMISSION_SUFFIX = " (display omission)"
_HEADERS_MAX_BYTES = 32 * 1024
_PARTS_MAX_BYTES = 48 * 1024
_LIMITATIONS_KEY = "Not obtained"


def _project_part(index: int, part: dict) -> dict:
    """容器文件树的叶子：Content-Location 拆成目录与名称，没有 Content-Location 的部件挂在树根；部件按原顺序排。"""
    directories: list[str] = []
    name = ""
    if "content_location" in part:
        scheme, separator, rest = part["content_location"].partition("://")
        *directories, name = rest.split("/") if separator else part["content_location"].split("/")
        if separator and directories:
            directories[0] = f"{scheme}://{directories[0]}"
    row = {"name": name or f"part {part['part_number']}", "content_type": part["content_type"],
           **{label: part[key] for key, label in _LEAF_FIELDS.items() if key in part}}
    if "file_path" in part:
        row["file_path"] = part["file_path"]
        row["family"] = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(part["file_path"]))["family"]
    elif "family" in part:
        row["family"] = part["family"]
    return {"directories": tuple(directories), "row": row, "key": (index,), "notes": [], "shared_note": None, "pinned": False}


def _render_parts(parts: list[dict], limitations_key: str) -> str:
    head = ["# Parts with an empty file_path are not registered",
            f"# The reason is in the note column; when the note is empty, it is in {limitations_key}",
            "# Directories and names come from Content-Location; they are resource identifiers inside the MIME, not file system paths or IOCs"]

    def build_tail(hidden: int) -> str:
        return (f"# {hidden} more parts not shown; view registered part files with runtime__list_files; "
                "unregistered parts can only be re-parsed from the message bytes with runtime__run_script")

    reserved = len("\n".join([*head, build_tail(len(parts))]).encode("utf-8")) + 2
    file_tree = render_file_tree(parts, _LEAF_COLUMNS, {}, _PARTS_MAX_BYTES - reserved)
    lines = file_tree["lines"]
    hidden = file_tree["hidden"]
    return "\n".join([*head, *lines, *([build_tail(hidden)] if hidden else [])])


def _project_mime_stage(stage: dict) -> dict:  # {facts, headers, parts, limitations}
    """对象身份、头记录、部件投影与整体限制；文本由调用方按自己的预算渲染。"""
    file_view = stage["file_view"]
    facts = build_file_information(stage, [])
    headers = [{"header": header["name"], "raw_value": header["value"]} for header in file_view.get("headers", [])]
    parts = [_project_part(index, part) for index, part in enumerate(file_view.get("mime_parts", []))]
    if "mime_parts" not in file_view:
        limitations = ["MIME structure not obtained; headers and part directory are absent"]
    elif "extraction_observations" not in file_view:
        limitations = ["Part decoding did not complete; part file paths and handling notes are absent"]
    else:
        limitations = list(file_view["extraction_observations"])
    if "parse_observations" in file_view:
        limitations += [f"MIME structure not fully obtained: {warning}" for warning in file_view["parse_observations"]]
    return {"facts": facts, "headers": headers, "parts": parts, "limitations": limitations}


class MimeInvestigateUnit(ReactAnalysisUnit):
    unit_id = "mime.investigate"
    react_type = _MIME_REACT_TYPE
    # 中文译文：你分析 MIME 消息（由 Office 保存的单文件网页 MHTML，或多部分电子邮件）。
    domain_role = "You analyze a MIME message (a single-file web page MHTML saved by Office, or a multipart email)."
    tools = ()

    @staticmethod
    async def preview_member(file_path: str) -> dict:  # {facts, diagnostics}
        projection = _project_mime_stage(
            state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path)))
        facts = projection["facts"]
        if projection["headers"]:
            facts[_HEADERS_KEY] = {"columns": _HEADER_COLUMNS, "rows": projection["headers"]}
        if projection["parts"]:
            facts[_PARTS_KEY] = _render_parts(projection["parts"], PREVIEW_DETAILS_KEY)
        if projection["limitations"]:
            facts[PREVIEW_DETAILS_KEY] = "\n".join(projection["limitations"])
        return {"facts": facts, "diagnostics": []}

    async def build_first_turn(self) -> dict:
        stage = state.g_file_graph.get_stage(state.g_task_graph.get_task(self.task_id)["task_view"]["analysis_stage_id"])
        projection = _project_mime_stage(stage)
        facts = projection["facts"]
        headers = projection["headers"]
        # 部件树与头各在自己的上限内；余下由模型回读。
        if projection["parts"]:
            facts[_PARTS_KEY] = _render_parts(projection["parts"], _LIMITATIONS_KEY)
        if headers:
            # 按完整记录取前缀：每行计自身字节加换行，表头从上限中先扣除。
            shown = split_item_windows(headers, [measure_text_line(row) for row in render_tsv_rows(headers, _HEADER_COLUMNS)], len(headers),
                                       _HEADERS_MAX_BYTES - len("\t".join(_HEADER_COLUMNS).encode("utf-8")))[0]
            facts[_HEADERS_KEY] = {"columns": _HEADER_COLUMNS, "rows": shown}
            if len(shown) < len(headers):
                facts[_HEADERS_KEY + _OMISSION_SUFFIX] = (
                    f"only the beginning is shown; read the full raw text of {stage['relative_path']} with runtime__read_bytes view={READ_VIEW_UTF8} "
                    f'ranges=[{{"file_offset": "0x0", "length": "{stage["size"]:#x}"}}]')
        if projection["limitations"]:
            facts[_LIMITATIONS_KEY] = "\n".join(projection["limitations"])
        return facts
