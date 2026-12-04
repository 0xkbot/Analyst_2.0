import re
import zipfile
from pathlib import Path

from oletools import msodde, olevba, ooxml

from analyst.units.contract import VBA_STOMPING_CONSISTENT, VBA_STOMPING_MISMATCH
from analyst.units.document.extractors.ole import run_extractor, scan_surface

_CODE_UNIT_REF_PREFIX = "vba-"
_VBA_SOURCE_DESCRIPTION = "VBA source"
_PCODE_DESCRIPTION = "VBA p-code disassembly"
_FORM_STRINGS_DESCRIPTION = "UserForm strings"
_XLM_DESCRIPTION = "XLM macro formulas"
_XLM_LOCATOR = "XLM macro sheet"
_PCODE_INSTRUCTION_PATTERN = re.compile(r"^\t[A-Za-z][A-Za-z0-9_]*(?:[ \t].*)?$", re.MULTILINE)
_PROCEDURE_DECLARATION_PATTERN = re.compile(
    r"^[ \t]*(?:(?:Public|Private|Friend)[ \t]+)?(?:Static[ \t]+)?(?:Sub|Function)[ \t]+(\w+)", re.IGNORECASE | re.MULTILINE)
_CONTROL_ATTRIBUTE_PATTERN = re.compile(r'^Attribute[ \t]+VB_Control[ \t]*=[ \t]*"(\w+)', re.IGNORECASE | re.MULTILINE)
# 事件词表取 olevba 自己的两张表：文档级事件按过程全名认，控件事件还要求前缀是本模块声明的控件，
# 或文档模块自身对象（Word 的 Document、Excel 的 Workbook / Worksheet）。
_HOST_OBJECT_NAMES = frozenset({"document", "workbook", "worksheet"})
_DOCUMENT_EVENT_NAMES = frozenset(keyword.lower() for keywords in olevba.AUTOEXEC_KEYWORDS.values() for keyword in keywords)
_CONTROL_EVENT_PATTERNS = tuple(re.compile(keyword, re.IGNORECASE)
                                for keywords in olevba.AUTOEXEC_KEYWORDS_REGEX.values() for keyword in keywords)


def _add_code_unit(output: dict, name: str, locator: str, description: str, content: str) -> None:
    output["code_units"].append({"code_unit_ref": f"{_CODE_UNIT_REF_PREFIX}{len(output['code_units'])}", "name": name,
                                 "locator": locator, "description": description, "content": content})


def _add_vba_sources(parser: olevba.VBA_Parser, content_path: str, output: dict) -> dict:  # {}
    # 模块随生成器逐个取得即登记，中途失败时已取得的源码保留；不另交字段。
    for container, stream_path, vba_filename, vba_code in parser.extract_all_macros():
        # OOXML 的工程在 vbaProject.bin 子文件里，容器名进 locator；顶层 OLE 的容器就是输入本身。
        locator = stream_path if container == content_path else f"{container}:{stream_path}"
        _add_code_unit(output, vba_filename, locator, _VBA_SOURCE_DESCRIPTION, vba_code)
    return {}


def _compare_vba_stomping(parser: olevba.VBA_Parser, code_units: list[dict]) -> dict:
    """{vba_stomping?, stomped_pcode?}：未取得有效 p-code 反汇编时 vba_stomping 缺席；判定 mismatch 时带 p-code 正文。"""
    source_locators = [code_unit["locator"] for code_unit in code_units
                       if code_unit["description"] == _VBA_SOURCE_DESCRIPTION]
    if not source_locators:
        return {"vba_stomping": []}
    pcode = parser.extract_pcode()
    # olevba 将 pcodedmp 的错误混入正文；部分指令或非空模块头不能证明反汇编成功。
    if not _PCODE_INSTRUCTION_PATTERN.search(pcode) or any(
            line.startswith(("Error:", "Unrecognized opcode ")) for line in pcode.splitlines()):
        return {}
    # olevba 的比较是整个文件全部工程的 p-code 关键字集合对全部模块源码，locator 列出参与比较的工程存储。
    project_locator = ", ".join(sorted({locator.rsplit("/", 1)[0] for locator in source_locators}))
    is_stomped = parser.detect_vba_stomping()
    comparison = {"vba_stomping": [{"locator": project_locator,
                                    "comparison": VBA_STOMPING_MISMATCH if is_stomped else VBA_STOMPING_CONSISTENT}]}
    return {**comparison, "stomped_pcode": pcode} if is_stomped else comparison


def _read_form_strings(parser: olevba.VBA_Parser) -> dict:  # {forms: [{form_path, content}]}
    lines_by_form: dict[str, list[str]] = {}
    for _container, form_path, variable in parser.extract_form_strings_extended():
        if variable is None or variable["value"] is None:
            continue
        # oleform 交回控件名与值的原始字节；控件可以没有名字。
        name = b"" if variable["name"] is None else variable["name"]
        lines_by_form.setdefault(form_path, []).append(
            f"{name.decode('utf-8', 'replace')}={variable['value'].decode('utf-8', 'replace')}")
    return {"forms": [{"form_path": form_path, "content": "\n".join(lines)} for form_path, lines in lines_by_form.items()]}


def _read_xlm_macros(parser: olevba.VBA_Parser) -> dict:  # {formulas?}
    if parser.detect_xlm_macros() and parser.xlm_macros:
        return {"formulas": "\n".join(parser.xlm_macros)}
    return {}


def _list_vba_triggers(source: str) -> list[str]:
    """VBA 自动执行的是事件过程：从过程声明出发判定，注释、字符串与调用处不算触发。"""
    event_sources = _HOST_OBJECT_NAMES | {name.lower() for name in _CONTROL_ATTRIBUTE_PATTERN.findall(source)}
    triggers = []
    for name in _PROCEDURE_DECLARATION_PATTERN.findall(source):
        is_document_event = name.lower() in _DOCUMENT_EVENT_NAMES
        is_control_event = (name.rpartition("_")[0].lower() in event_sources
                            and any(pattern.fullmatch(name) for pattern in _CONTROL_EVENT_PATTERNS))
        if (is_document_event or is_control_event) and name not in triggers:
            triggers.append(name)
    return triggers


def _scan_vba_project(content_path: str, output: dict) -> dict:  # {vba_stomping?}
    """代码单元按取得顺序登记进 output（子扫描失败时已登记的保留）；比较结局作为字段交回。"""
    parser = olevba.VBA_Parser(content_path)
    fields = {}
    try:
        is_sources_read = scan_surface(output, "VBA module source could not be fully extracted; stomping comparison not obtained",
                                       lambda: _add_vba_sources(parser, content_path, output))["status"]
        form_scan = scan_surface(output, "UserForm strings could not be fully extracted", lambda: _read_form_strings(parser))
        if form_scan["status"]:
            for form in form_scan["forms"]:
                _add_code_unit(output, form["form_path"].rsplit("/", 1)[-1], form["form_path"], _FORM_STRINGS_DESCRIPTION,
                               form["content"])
        xlm_scan = scan_surface(output, "XLM macro formulas could not be extracted", lambda: _read_xlm_macros(parser))
        if xlm_scan["status"] and "formulas" in xlm_scan:
            _add_code_unit(output, "XLM macro sheet", _XLM_LOCATOR, _XLM_DESCRIPTION, xlm_scan["formulas"])
        if is_sources_read:
            comparison = scan_surface(output, "VBA source vs p-code comparison could not be completed",
                                      lambda: _compare_vba_stomping(parser, output["code_units"]))
            if comparison["status"] and "vba_stomping" not in comparison:
                output["observations"].append("No valid, error-free VBA p-code disassembly obtained; stomping comparison not completed")
            elif comparison["status"]:
                fields["vba_stomping"] = comparison["vba_stomping"]
                if "stomped_pcode" in comparison:
                    _add_code_unit(output, "VBA p-code", comparison["vba_stomping"][0]["locator"], _PCODE_DESCRIPTION,
                                   comparison["stomped_pcode"])
        # 判定只读本单元正文，VBA 源码与 XLM 单元总带 triggers；其余正文不适用，不带这个键。
        for code_unit in output["code_units"]:
            if code_unit["description"] == _VBA_SOURCE_DESCRIPTION:
                code_unit["triggers"] = _list_vba_triggers(code_unit["content"])
            elif code_unit["description"] == _XLM_DESCRIPTION:
                # XLM 公式没有过程声明，自动执行仍按 olevba 的关键字命中取得。
                code_unit["triggers"] = list(dict.fromkeys(keyword for keyword, _description in olevba.detect_autoexec(code_unit["content"])))
    finally:
        parser.close()
    return fields


def build_output(content_path: str, exchange_dir: Path, declarations: dict) -> dict:
    output = {"code_units": [], "observations": []}
    vba_scan = scan_surface(output, "VBA project could not be opened; VBA/XLM code, UserForm strings and stomping comparison not obtained",
                            lambda: _scan_vba_project(content_path, output))
    if vba_scan["status"] and "vba_stomping" in vba_scan:
        output["vba_stomping"] = vba_scan["vba_stomping"]
    # Word 与 BIFF8 的字段指令、SupBook 链接由基础解析的 declared_fields 交付；只有 SpreadsheetML 的 externalLink ddeLink
    # 不在基础声明内，由 msodde 读取。msodde 一行一条、不给文档内坐标：locator 用清单序位。
    if zipfile.is_zipfile(content_path):
        dde_scan = scan_surface(output, "DDE links could not be scanned", lambda: {"dde_fields": [
            {"locator": f"DDE link #{index}", "instruction": instruction}
            for index, instruction in enumerate((line for line in msodde.process_xlsx(content_path).splitlines() if line.strip()),
                                                start=1)]} if ooxml.get_type(content_path) == ooxml.DOCTYPE_EXCEL else {})
        if dde_scan["status"] and "dde_fields" in dde_scan:
            output["dde_fields"] = dde_scan["dde_fields"]
    return output


if __name__ == "__main__":
    run_extractor(build_output)
