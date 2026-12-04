from pathlib import Path

import pikepdf

from analyst.units.document.extractors.ole import (
    build_natural_name,
    publish_exchange_file,
    run_extractor,
    scan_surface,
)

# 动作、JS 值与文件规格的位置由基础解析声明；本抽取器只按 PDFLocation 取值读正文，不遍历对象图。
_CODE_UNIT_REF_PREFIX = "pdf-"
_JAVASCRIPT_DESCRIPTION = "PDF JavaScript"


def _identify(location: dict) -> tuple:
    return location["object_number"], location["generation"], tuple(location["path"])


def _format_location(location: dict) -> str:
    return f"{location['object_number']} {location['generation']} R" + "".join(
        f"/{part}" if type(part) is str else f"[{part}]" for part in location["path"])


def _resolve(pdf: pikepdf.Pdf, location: dict) -> pikepdf.Object:
    """PDFLocation → 对象：间接对象身份加直接嵌套路径；路径中的名称是逐字节映射的原始字节。"""
    value = pdf.get_object((location["object_number"], location["generation"]))
    for step in location["path"]:
        value = value[step] if type(step) is int else value["/" + step.encode("latin-1").decode("utf-8", "surrogateescape")]
    return value


def _read_script(script: pikepdf.Object) -> str:
    if isinstance(script, pikepdf.String):
        return str(script)
    raw = script.read_bytes()
    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _collect_pdf(content_path: str, exchange_dir: Path, declarations: dict, output: dict) -> dict:  # {}
    # 结局逐项登记进 output；单个正文或附件读取失败只缺这一项。
    output["code_declarations"], output["embedded_objects"] = [], []
    with pikepdf.open(content_path) as pdf:
        refs_by_identity: dict[tuple, str] = {}
        for index, declaration in enumerate(declarations.get("code_declarations", [])):
            identity = _identify(declaration["location"])
            if identity not in refs_by_identity:
                try:
                    content = _read_script(_resolve(pdf, declaration["location"]))
                except Exception:
                    # pikepdf 对损坏对象或不支持的流过滤器抛出的异常种类不定，都是该库的已知失败面。
                    output["observations"].append(
                        f"Body of JavaScript value {_format_location(declaration['location'])} could not be read")
                    continue
                refs_by_identity[identity] = f"{_CODE_UNIT_REF_PREFIX}{len(output['code_units'])}"
                output["code_units"].append({"code_unit_ref": refs_by_identity[identity], "name": "JavaScript",
                                             "locator": _format_location(declaration["location"]),
                                             "description": _JAVASCRIPT_DESCRIPTION, "content": content})
            output["code_declarations"].append({"declaration_index": index, "code_unit_ref": refs_by_identity[identity]})
        paths_by_identity: dict[tuple, str] = {}
        for index, specification in enumerate(declarations.get("embedded_objects", [])):
            name = specification.get("unicode_name", specification.get("name"))
            for stream_index, stream in enumerate(specification.get("streams", [])):
                position = {"declaration_index": index, "stream_index": stream_index}
                identity = _identify(stream["location"])
                # F 与 UF 常指向同一流：只发布一次，各项记录同一路径。
                if identity not in paths_by_identity:
                    try:
                        content = _resolve(pdf, stream["location"]).read_bytes()
                    except Exception:
                        # pikepdf 对损坏或不支持的流过滤器抛出的异常种类不定，都是该库的已知失败面。
                        output["embedded_objects"].append(
                            {**position, "detail": "EF embedded stream could not be decoded; embedded object body not obtained"})
                        continue
                    natural_name = build_natural_name(name) if name else None
                    relative_path = f"{len(paths_by_identity)}-{natural_name}" if natural_name else f"{len(paths_by_identity)}.bin"
                    paths_by_identity[identity] = publish_exchange_file(exchange_dir, relative_path, content)
                output["embedded_objects"].append({**position, "relative_path": paths_by_identity[identity]})
    return {}


def build_output(content_path: str, exchange_dir: Path, declarations: dict) -> dict:
    output = {"code_units": [], "observations": []}
    if declarations:
        scan_surface(output, "PDF could not be opened; JavaScript bodies and embedded files not obtained",
                     lambda: _collect_pdf(content_path, exchange_dir, declarations, output))
    return output


if __name__ == "__main__":
    run_extractor(build_output)
