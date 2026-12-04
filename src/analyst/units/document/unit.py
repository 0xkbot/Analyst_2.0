import asyncio
import json
import sys
import zipfile
from pathlib import Path

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import (
    ASSET_FAMILIES,
    IDENTIFICATION_KIND_CONTENT,
    IDENTIFICATION_KIND_DECLARED,
    MEDIA_FAMILIES,
    SCRIPT_FAMILIES,
)
from analyst.core.classify.identification import (
    FAMILY_HWP_DOCUMENT,
    FAMILY_OLE_DOCUMENT,
    FAMILY_OOXML_DOCUMENT,
    FAMILY_PDF,
    FAMILY_PLAINTEXT,
    FAMILY_RTF,
    FAMILY_UNKNOWN,
)
from analyst.core.classify.identify import identify_files
from analyst.core.contract import STAGE_ID_PREFIX, TOOL_STATUS_FAILED, StageId, TaskId, build_id, read_id_number, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_ADVANCE, EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT, STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.llm.prompt import escape_line_value
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import SEVENZIP_PATH, SOURCE_ROOT_PATH, ensure_preparation_workspace_dir

_DOCUMENT_CRYPTO_WALL_S = 60.0  # 默认口令解密函数 worker 调用的墙钟；与默认 format_parse_wall_s 同量级，不新增设置键

_UNIT_ID = "document.extract"
_ENCRYPTION_MODULE = "analyst.units.document.encryption"
_EXTRACTOR_PACKAGE = "analyst.units.document.extractors"
_CHILD_CPU_S = 300.0
_CHILD_MEMORY_BYTES = 4 * 1024 ** 3
_CHILD_FILE_SIZE_BYTES = 1024 ** 3

_EXTRACTORS_BY_FAMILY = {
    FAMILY_OLE_DOCUMENT: ("olevba", "ole", "text_ole"),
    FAMILY_OOXML_DOCUMENT: ("olevba", "ole", "text_ooxml"),
    FAMILY_RTF: ("ole", "text_rtf"),
    FAMILY_HWP_DOCUMENT: ("hwp", "text_hwp"),
    FAMILY_PDF: ("pdf", "text_pdf"),
}
_EXTRACTOR_SURFACES = {
    "olevba": "VBA/XLM code, UserForm strings, stomping comparison and DDE links",
    "ole": "OLE embedded objects",
    "pdf": "PDF JavaScript bodies and embedded files",
    "hwp": "HWP embedded objects",
    "text_ole": "document text", "text_ooxml": "document text", "text_rtf": "document text",
    "text_hwp": "document text", "text_pdf": "document text",
}
# 各抽取器读取的源 Stage 声明键（写进 declarations.json）；ole 按实际格式只用其中适用的键。
_DECLARATION_KEYS = {
    "olevba": (),
    "ole": ("embedded_storages", "presentation_storages", "embedded_parts", "relationships", "objects"),
    "pdf": ("code_declarations", "embedded_objects"),
    "hwp": ("bin_data",),
    "text_ole": (), "text_rtf": (), "text_pdf": (),
    "text_ooxml": ("relationships", "content_types"),
    "text_hwp": ("compressed", "encrypted", "distribution_document"),
}
# 承载附件处理结局的声明键；PDF embedded_objects 的结局在其 streams 项上。
_ATTACHMENT_DECLARATION_KEYS = ("embedded_storages", "presentation_storages", "embedded_parts", "objects", "bin_data",
                                "embedded_objects", "trailing_bytes")
# 抽取所依赖、缺席时该面不抽取的基础声明。
_REQUIRED_DECLARATIONS = {
    FAMILY_OLE_DOCUMENT: {"embedded_storages": "Embedded object declarations"},
    FAMILY_OOXML_DOCUMENT: {"embedded_parts": "Embedded part declarations"},
    FAMILY_RTF: {"objects": "Object group declarations"},
    FAMILY_HWP_DOCUMENT: {"bin_data": "BinData declarations"},
    FAMILY_PDF: {"code_declarations": "JavaScript declarations", "embedded_objects": "Embedded file declarations"},
}
_STRUCTURE_FACT_KEYS = ("vba_stomping", "dde_fields")
_NO_RESULT_DETAIL = "No extraction result was returned for this object"
# 图片、字体、普通媒体、纯文本与 unknown 不因可抽取就制造节点。
_UNPUBLISHED_ATTACHMENT_FAMILIES = MEDIA_FAMILIES | ASSET_FAMILIES | {FAMILY_PLAINTEXT, FAMILY_UNKNOWN}


def _is_zip_readable(content_path: Path) -> bool:
    # 与抽取器内 stdlib zipfile 的判据一致：打得开且列得出部件。
    try:
        with zipfile.ZipFile(content_path) as archive:
            return bool(archive.namelist())
    except Exception:
        # zipfile 对畸形中央目录抛出的异常种类不定，都是不可读的已知结局。
        return False


def _locate_declaration(key: str, declaration: dict, outcome: dict, directory_names: dict[int, str]) -> str:
    """附件来源边 description 中的业务位置；只用于人读，不作关联键。"""
    if key == "embedded_storages":
        return f"object storage {directory_names[declaration['directory_id']]!r}"
    if key == "presentation_storages":
        return f"PowerPoint Document storage record at offset 0x{declaration['record_stream_offset']:x}"
    if key == "embedded_parts":
        return declaration["member_name"]
    if key == "objects":
        return f"RTF object group at file offset 0x{declaration['file_offset']:x}"
    if key == "bin_data":
        return f"BinData {declaration['bin_data_id']:04X}.{declaration['extension']}"
    stream = declaration["streams"][outcome["stream_index"]]
    return (f"EF {stream['source']} of the file specification at object {declaration['location']['object_number']} "
            f"{declaration['location']['generation']}")


def _build_request(source_task_id: TaskId | None, source_file_path: str, content_path: Path, file_path: str,
                   edge_kind: str, edge_attributes: dict) -> dict:  # MaterializeRequest
    return {"content_path": content_path, "file_path": file_path, "producer": _UNIT_ID,
            "source_file_path": source_file_path, "source_task_id": source_task_id, "edge_kind": edge_kind,
            "edge_attributes": edge_attributes, "identification": {"kind": IDENTIFICATION_KIND_CONTENT}}


def _read_published_path(stage_result: dict) -> str | None:
    # branch 写入要么新建、要么内容复用为 link；两者的目标 Stage 都是规范正文。
    if stage_result["disposition"] != STAGE_WRITE_DISPOSITION_EDGE:
        return None
    target_stage_id = build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"])
    return state.g_file_graph.get_stage(target_stage_id)["relative_path"]


async def _run_child(source_task_id: TaskId | None, file_path: str, argv: list[str], cwd: Path,
                     env: dict[str, str]) -> dict[str, object]:  # Result
    execution = await state.g_process_pool.run_child({
        "argv": argv, "cwd": str(cwd), "env": env,
        "limits": {"wall_s": float(state.g_settings["format_parse_wall_s"]), "cpu_s": _CHILD_CPU_S,
                   "memory_bytes": _CHILD_MEMORY_BYTES, "file_size_bytes": _CHILD_FILE_SIZE_BYTES,
                   "fence": FENCE_DENY_NETWORK}})
    state.add_diagnostic_lines(source_task_id, execution["diagnostics"], file_path)
    return execution


async def _rebuild_container(source_task_id: TaskId | None, file_path: str, content_path: Path,
                             stage_dir: Path) -> Path | None:
    parts_dir = stage_dir / "parts"
    rebuilt_path = stage_dir / "rebuilt.zip"
    environment = {"LANG": "C.UTF-8"}
    # 7zz 对坏容器本就以非零码退出：能否继续只看按 local header 恢复出了什么。
    extraction = await _run_child(source_task_id, file_path, [
        SEVENZIP_PATH, "x", "-y", "-bso0", "-bsp0", f"-o{parts_dir}", "--", str(content_path)], stage_dir, environment)
    if not extraction["status"]:
        driver.record_problem(source_task_id, file_path, "OOXML part recovery subprocess did not run to completion", "Canonical container not rebuilt; extraction continues on the source bytes")
    if not parts_dir.is_dir() or not any(path.is_file() for path in parts_dir.rglob("*")):
        return None
    # -snl 把符号链接按链接本身打包，不跟随到工作区之外。
    repack = await _run_child(source_task_id, file_path, [
        SEVENZIP_PATH, "a", "-tzip", "-snl", "-bso0", "-bsp0", "--", str(rebuilt_path), "."], parts_dir, environment)
    if not repack["status"]:
        driver.record_problem(source_task_id, file_path, "OOXML container repack subprocess did not run to completion", "Canonical container not rebuilt; extraction continues on the source bytes")
    return rebuilt_path if _is_zip_readable(rebuilt_path) else None


async def _advance_stage(source_task_id: TaskId | None, file_path: str, content_path: Path,
                         target_file_path: str, action: str, description: str) -> None:
    materialized = await driver.materialize_outputs((_build_request(
        source_task_id, file_path, content_path, target_file_path, EDGE_KIND_ADVANCE,
        {"restart_route": True, "action": action, "description": description}),))
    stage_result = materialized["stage_results"][0]
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
        driver.record_problem(source_task_id, file_path, "Publish path conflict for the advanced document stage; not advanced", stage_result["detail"])


async def _run_extractor(source_task_id: TaskId | None, file_path: str, extractor: str, content_path: Path,
                         exchange_dir: Path, file_view: dict) -> dict[str, object]:  # Result
    exchange_dir.mkdir()
    # 声明文件在抽取器发布附件之前读完；附件同名也只是在它读过之后覆盖。
    declarations_path = exchange_dir / "declarations.json"
    declarations_path.write_text(json.dumps({key: file_view[key] for key in _DECLARATION_KEYS[extractor] if key in file_view},
                                            ensure_ascii=False), "utf-8")
    # cwd 取 / 而非交换目录：python -m 会把 cwd 放进 sys.path，交换目录里是样本决定名字的文件。
    execution = await _run_child(source_task_id, file_path, [
        sys.executable, "-m", f"{_EXTRACTOR_PACKAGE}.{extractor}", str(content_path), str(exchange_dir),
        str(declarations_path)], Path("/"), {"PYTHONPATH": SOURCE_ROOT_PATH})
    # 抽取 worker 按契约写出 stdout，是合法 JSON 即直接使用。
    if "stdout" not in execution:
        reading = {"status": False, "detail": "Complete stdout not read"}
    else:
        try:
            reading = {"status": True, "output": json.loads(execution["stdout"])}
        except ValueError as exception:
            reading = {"status": False, "detail": f"stdout is not JSON: {exception}"}
    if not reading["status"] or execution.get("stderr"):
        detail = reading.get("detail", "抽取结果已采纳，stderr 保留解析库现场")
        state.add_diagnostic_lines(source_task_id, ({
            "source": "units.document.extract", "message": f"{extractor} 抽取子进程的现场",
            "detail": f"{detail}\nexit_code: {execution.get('exit_code')}\n"
                      f"stderr: {execution.get('stderr', b'').decode('utf-8', 'replace')}"},), file_path)
    if not reading["status"]:
        driver.record_problem(source_task_id, file_path, f"{extractor} extraction subprocess returned no valid result",
                              f"{reading['detail']}; {_EXTRACTOR_SURFACES[extractor]} not obtained, results of other extractors are kept")
    return reading


def _select_attachment(source_task_id: TaskId | None, file_path: str, candidate: dict,
                       identification: dict) -> dict:  # {request: MaterializeRequest} | {row_fields}
    """按实际分类选择独立附件；未选中时交回附件行要补的分类与未发布说明。"""
    if identification["status"] == TOOL_STATUS_FAILED:
        driver.record_problem(source_task_id, file_path, f"Type of embedded object {candidate['locator']} could not be identified", identification["detail"])
        return {"row_fields": {"detail": "File type not identified; not registered as a separate file"}}
    family = identification["family"]
    # 独立脚本须有附件名或结构声明作依据，内容像脚本本身不够。
    if "declared_family" not in candidate and (family in _UNPUBLISHED_ATTACHMENT_FAMILIES
                                               or family in SCRIPT_FAMILIES and not candidate["has_name"]):
        return {"row_fields": {"family": family, "detail": f"{family}; not registered as a separate file"}}
    request = _build_request(source_task_id, file_path, candidate["content_path"], candidate["file_path"],
                             EDGE_KIND_BRANCH,
                             candidate["edge_attributes"] | {"request_analysis": True})
    request["file_identification"] = identification
    if "declared_family" in candidate:
        request["identification"] = {"kind": IDENTIFICATION_KIND_DECLARED, "family": candidate["declared_family"]}
    return {"request": request}


class DocumentExtractUnit(DeterministicUnit):
    """文档的确定性抽取：加密与损坏容器先作 advance 推进出一份能读的字节，能直接读的按 family 跑抽取子进程。"""
    unit_id = _UNIT_ID

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        """完整负责当前文档 stage 的可读化与确定性抽取。

        若加密或损坏容器能够恢复，只产生一个 advance 后继，本 stage 不再同时抽取；无法恢复时保留缺口并抽取能直接读的部分。
        可直接读取时：抽取器按源 Stage 已发布的结构声明定位正文；独立嵌入字节各作 branch 子节点；代码单元正文逐份发布到 content/（branch，request_analysis=false）；代码元数据、补上处理结局的声明列表、extraction_observations 和两类结构事实同次替换写入源 Stage.file_view。摘要只在读时临时投影。
        已知抽取限制写入 file_view.extraction_observations；外部执行问题与 diagnostics 的归属遵守 routing.md 的「结果与执行问题」，source_task_id=None 时写系统日志。
        """
        stage = state.g_file_graph.get_stage(stage_id)
        file_path = stage["relative_path"]
        content_path = (state.g_content_dir / file_path).absolute()
        node_id = state.g_file_graph.get_node_of_stage(stage_id)["node_id"]
        stage_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, node_id) / f"document-{read_id_number(stage_id):x}"
        stage_dir.mkdir()
        observations: list[str] = []
        # 内容加密取基础解析的格式声明：OLE 与 PDF 的 encrypted 即需要口令才能读内容；
        # OOXML 的 encrypted 只是外层 ZIP 属性；加密 HWP 不解密，基础解析不交付 bin_data，缺口随声明缺失说明。
        if stage["family"] in (FAMILY_OLE_DOCUMENT, FAMILY_PDF) and stage["file_view"].get("encrypted"):
            decrypted_path = stage_dir / "decrypted"
            decryption = await state.g_process_pool.run_function(
                f"{_ENCRYPTION_MODULE}:decrypt_with_default_passwords",
                [str(content_path), stage["family"], str(decrypted_path)], _DOCUMENT_CRYPTO_WALL_S)
            state.add_diagnostic_lines(source_task_id, decryption["diagnostics"], file_path)
            # 入口只在明文完整写好后才替换出目标，目标存在即明文完整；调用未交回时同样按此接收。
            if decrypted_path.is_file():
                await _advance_stage(source_task_id, file_path, decrypted_path, f"{file_path}.decrypted",
                                     "default_password_decryption",
                                     "Plaintext of the content-encrypted document decrypted with the default password list")
                return
            if decryption["status"] and decryption["value"]["status"]:
                observations.append("Document content is encrypted; all default passwords tried, plaintext not obtained; only directly readable parts extracted")
            elif decryption["status"]:
                observations.append("Document content is encrypted; document structure could not be parsed during default-password decryption, "
                                    "plaintext not obtained; only directly readable parts extracted")
            else:
                driver.record_problem(source_task_id, file_path, "Default-password decryption did not run to completion", "Plaintext not obtained; trying direct extraction")
                observations.append("Document content is encrypted; plaintext not obtained; only directly readable parts extracted")
        elif stage["family"] == FAMILY_OOXML_DOCUMENT and not _is_zip_readable(content_path):
            rebuilt_path = await _rebuild_container(source_task_id, file_path, content_path, stage_dir)
            if rebuilt_path is not None:
                await _advance_stage(source_task_id, file_path, rebuilt_path, f"{file_path}.rebuilt",
                                     "ooxml_container_rebuild",
                                     "Canonical OOXML container rebuilt from parts recovered from local file headers")
                return
            observations.append("OOXML container central directory unreadable; rebuilding from local file headers did not yield a canonical container, extraction covers only directly readable parts")

        file_view = stage["file_view"]
        for key, surface in _REQUIRED_DECLARATIONS[stage["family"]].items():
            if key not in file_view:
                observations.append(f"{surface} of basic parsing were not obtained; that surface was not extracted")
        extractors = _EXTRACTORS_BY_FAMILY[stage["family"]]
        readings = await asyncio.gather(*(_run_extractor(
            source_task_id, file_path, extractor, content_path, stage_dir / extractor, file_view) for extractor in extractors))
        # 声明副本是本次批次的写入目标：结局逐项补在副本上，最后整键替换基础解析发布的同名键。
        declarations = {key: [dict(item, **({"streams": [dict(stream) for stream in item["streams"]]} if "streams" in item else {}))
                              for item in file_view[key]]
                        for key in (*_ATTACHMENT_DECLARATION_KEYS, "code_declarations") if key in file_view}
        directory_names = {entry["directory_id"]: entry["name"] for entry in file_view.get("directory", [])}
        code_units: list[dict] = []
        candidates: list[dict] = []
        candidates_by_content: dict[Path, dict] = {}
        facts: dict[str, list] = {}
        text_output = None
        for extractor, reading in zip(extractors, readings, strict=True):
            if not reading["status"]:
                observations.append(f"{_EXTRACTOR_SURFACES[extractor]} not obtained")
                continue
            output = reading["output"]
            observations += output["observations"]
            code_units += output["code_units"]
            if "text_sections" in output:
                text_output = output
            facts |= {key: output[key] for key in _STRUCTURE_FACT_KEYS if key in output}
            for key in declarations:
                for outcome in output.get(key, []):
                    row = declarations[key][outcome["declaration_index"]]
                    if "stream_index" in outcome:
                        row = row["streams"][outcome["stream_index"]]
                    row |= {field: outcome[field] for field in ("detail", "name", "control", "code_unit_ref") if field in outcome}
                    if "relative_path" not in outcome:
                        continue
                    content_path_of_outcome = stage_dir / extractor / outcome["relative_path"]
                    # 同一附件被多条声明引用时只发布一次，各声明记录同一结局。
                    if content_path_of_outcome in candidates_by_content:
                        candidates_by_content[content_path_of_outcome]["rows"].append(row)
                        continue
                    declaration = declarations[key][outcome["declaration_index"]]
                    locator = _locate_declaration(key, declaration, outcome, directory_names)
                    candidate = {
                        "rows": [row], "locator": locator,
                        "has_name": "name" in outcome or not {"name", "unicode_name", "member_name"}.isdisjoint(declaration),
                        "content_path": content_path_of_outcome,
                        "file_path": f"{file_path}.extracted/{outcome['relative_path']}",
                        "edge_attributes": {"request_analysis": True,
                                            "action": f"{extractor}_embedded_extraction",
                                            "description": f"embedded object extracted by the {extractor} extractor from {locator}"}}
                    if "declared_family" in outcome:
                        candidate["declared_family"] = outcome["declared_family"]
                    candidates.append(candidate)
                    candidates_by_content[content_path_of_outcome] = candidate
        if stage["family"] == FAMILY_RTF and "trailing_bytes" in declarations:
            with content_path.open("rb") as content_file:
                for row in declarations["trailing_bytes"]:
                    content_file.seek(row["file_offset"])
                    candidate_name = f"trailing_{row['file_offset']:x}.bin"
                    candidate_path = stage_dir / candidate_name
                    candidate_path.write_bytes(content_file.read(row["size"]))
                    description = (f"bytes appended after the end of the RTF root group, "
                                   f"file offset 0x{row['file_offset']:x}, {row['size']} bytes")
                    candidates.append({
                        "rows": [row], "locator": description, "has_name": False, "content_path": candidate_path,
                        "file_path": f"{file_path}.extracted/{candidate_name}",
                        "edge_attributes": {"request_analysis": True, "action": "rtf_appended_bytes_extraction",
                                            "description": description, "file_offset": row["file_offset"], "size": row["size"]}})
        requests = []
        for index, code_unit in enumerate(code_units):
            code_unit_path = stage_dir / f"code-{index}.txt"
            code_unit_path.write_bytes(code_unit["content"].encode("utf-8"))
            requests.append(_build_request(source_task_id, file_path, code_unit_path,
                                           f"{file_path}.code_units/code-{index}.txt", EDGE_KIND_BRANCH,
                                           {"request_analysis": False, "code_unit_ref": code_unit["code_unit_ref"]}))
        selected = []
        identifications = await identify_files([str(candidate["content_path"]) for candidate in candidates],
                                               state.g_settings["format_parse_wall_s"], state.g_process_pool)
        for candidate, identification in zip(candidates, identifications, strict=True):
            state.add_diagnostic_lines(source_task_id, identification["diagnostics"], file_path)
            selection = _select_attachment(source_task_id, file_path, candidate, identification)
            if "request" in selection:
                requests.append(selection["request"])
                selected.append(candidate)
            else:
                for row in candidate["rows"]:
                    row |= selection["row_fields"]
        # 正文按节写成一份 UTF-8 文件；每节以标题行开头，导航记录给出各节正文在文件里的偏移与字节数，供按节回读。
        text_sections = []
        if text_output is not None and text_output["text_sections"]:
            text_path = stage_dir / "document_text.txt"
            with text_path.open("wb") as text_file:
                for section in text_output["text_sections"]:
                    text_file.write(f"# {escape_line_value(section['title'])}\n".encode("utf-8"))
                    content = section["content"].encode("utf-8")
                    text_sections.append({"title": section["title"], "file_offset": text_file.tell(), "byte_size": len(content)})
                    text_file.write(content + b"\n\n")
            # 正文请求排在代码单元与附件之后，结果按同一位置取回。
            requests.append(_build_request(source_task_id, file_path, text_path, f"{file_path}.text.txt", EDGE_KIND_BRANCH,
                                           {"request_analysis": False, "description": "visible text extracted from the document"}))
        materialized = await driver.materialize_outputs(tuple(requests))
        stage_results = materialized["stage_results"]
        for stage_result in stage_results:
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                driver.record_problem(source_task_id, file_path, f"Publish path conflict for extraction output {stage_result['relative_path']}; "
                                      "output not registered, further deterministic steps stop", stage_result["detail"])
        registered_code_units = []
        for code_unit, stage_result in zip(code_units, stage_results[:len(code_units)], strict=True):
            published_path = _read_published_path(stage_result)
            if published_path is not None:
                registered_code_units.append({**{key: code_unit[key] for key in (
                    "code_unit_ref", "name", "locator", "description", "triggers") if key in code_unit}, "file_path": published_path})
        for candidate, stage_result in zip(selected, stage_results[len(code_units):len(code_units) + len(selected)], strict=True):
            published_path = _read_published_path(stage_result)
            for row in candidate["rows"]:
                if published_path is None:
                    row.setdefault("detail", "Attachment path conflict; body not registered")
                else:
                    row["file_path"] = published_path
        # 只保留指向本批已登记正文的引用。
        registered_refs = {code_unit["code_unit_ref"] for code_unit in registered_code_units}
        for declaration in declarations.get("code_declarations", []):
            if declaration.get("code_unit_ref") not in registered_refs:
                declaration.pop("code_unit_ref", None)
        # 读方据此区分“已处理”与“没有结局”：附件声明都带 file_path 或 detail。
        for key in _ATTACHMENT_DECLARATION_KEYS:
            for declaration in declarations.get(key, []):
                for row in declaration.get("streams", []) if key == "embedded_objects" else [declaration]:
                    if "file_path" not in row and "detail" not in row:
                        row["detail"] = _NO_RESULT_DETAIL
        fields = {"code_units": registered_code_units, "extraction_observations": observations, **facts, **declarations}
        if text_output is not None:
            document_text = {"sections": text_sections}
            details = []
            if text_sections:
                published_path = _read_published_path(stage_results[len(code_units) + len(selected)])
                if published_path is None:
                    details.append("text file path conflict; text not registered")
                else:
                    document_text["file_path"] = published_path
            if "text_detail" in text_output:
                details.append(text_output["text_detail"])
            if details:
                document_text["detail"] = "; ".join(details)
            fields["document_text"] = document_text
        await state.g_file_graph.replace_stage_file_view(stage_id, tuple(fields), fields)
