import io
import json
import os
import struct
import sys
import tempfile
import traceback
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from xml.etree import ElementTree

import olefile
from oletools import oleobj, rtfobj

# 本模块同时持有四个抽取子进程共用的交换协议 helper（run_extractor / scan_surface / collect_outcomes /
# publish_exchange_file / build_natural_name / read_compound_entry）；其余抽取器从这里导入，不另建模块。
# 结构由基础解析声明：本抽取器只按 declarations.json 中的身份定位并恢复对象，不遍历复合文件、包关系或 RTF 组。

_NATURAL_NAME_MAX_BYTES = 200
_PPT_RECORD_HEADER_BYTES = 8
_CONTROL_RELATIONSHIP_SUFFIX = "/control"
_RELATIONSHIP_ID_ATTRIBUTE = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
_ACTIVEX_NAMESPACE = "{http://schemas.microsoft.com/office/2006/activeX}"
_COMPOBJ_STREAM_NAME = "\x01CompObj"
_COMPOBJ_HEADER_BYTES = 28  # MS-OLEDS CompObjHeader：Reserved1、Version、Reserved2


def run_extractor(build_output: Callable[[str, Path, dict], dict]) -> None:
    # 解析库会往 stdout 打字：回执只经换走前的 stdout 在最后写一次，其余输出改道 stderr（进入调试现场）。
    receipt_stream = sys.stdout.buffer
    sys.stdout = sys.stderr
    declarations = json.loads(Path(sys.argv[3]).read_text("utf-8"))
    output = build_output(sys.argv[1], Path(sys.argv[2]), declarations)
    receipt_stream.write(json.dumps(output, ensure_ascii=False).encode("utf-8"))
    receipt_stream.flush()


def scan_surface(output: dict, observation: str, scan: Callable[[], dict]) -> dict:  # Result
    # 扫描异常只丢这一面：已登记的条目保留，观察说明缺失范围，完整现场经 stderr 交 host 归档；异常本身不证明样本损坏。
    # 扫描交回本面的业务字段，扫完时随 status=True 交给调用方合并；只有在可能失败的步骤前已逐条登记进 output 的扫描才写 output。
    try:
        fields = scan()
    except Exception:
        traceback.print_exc()
        output["observations"].append(observation)
        return {"status": False}
    return {"status": True, **fields}


def collect_outcomes(output: dict, key: str, declarations: list, recover: Callable[[int, dict], dict],
                     failure_detail: str) -> None:
    """逐条恢复声明并登记结局 {declaration_index, **结局字段}；解析库对单个对象字节的失败只缺这一项，写 failure_detail。"""
    output[key] = []
    for index, declaration in enumerate(declarations):
        try:
            fields = recover(index, declaration)
        except Exception:
            traceback.print_exc()
            fields = {"detail": failure_detail}
        output[key].append({"declaration_index": index, **fields})


def publish_exchange_file(exchange_dir: Path, relative_path: str, content: bytes) -> str:
    target = exchange_dir / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temporary_file:
        temporary_file.write(content)
    os.replace(temporary_file.name, target)
    return relative_path


def build_natural_name(name: str) -> str | None:
    """样本声明的文件名取末段；不能安全作为单层文件名时返回 None，由调用方用编号名。"""
    base_name = name.replace("\\", "/").rsplit("/", 1)[-1]
    if (base_name in ("", ".", "..") or any(ord(character) < 0x20 for character in base_name)
            or len(base_name.encode("utf-8", "replace")) > _NATURAL_NAME_MAX_BYTES):
        return None
    return base_name


def read_compound_entry(ole_file: olefile.OleFileIO, directory_id: int) -> bytes:
    """按基础解析交付的目录编号读流；olefile 没有按编号打开的公开接口。"""
    entry = ole_file.direntries[directory_id]
    return ole_file._open(entry.isectStart, entry.size).read()


def _publish_object(exchange_dir: Path, prefix: str, content: bytes, name: str | None) -> dict:
    natural_name = build_natural_name(name) if name else None
    return {"relative_path": publish_exchange_file(
        exchange_dir, f"{prefix}-{natural_name}" if natural_name else f"{prefix}.bin", content)}


def _collect_compound_file(content_path: str, exchange_dir: Path, declarations: dict, output: dict) -> dict:  # {}
    # 结局逐项登记进 output，单个对象失败只写该项 detail；不另交字段。
    with olefile.OleFileIO(content_path) as ole_file:
        def recover_storage(index: int, storage: dict) -> dict:
            children = {kid.name.casefold(): kid for kid in ole_file.direntries[storage["directory_id"]].kids}
            if "\x01ole10native" in children:
                native = oleobj.OleNativeStream(read_compound_entry(ole_file, children["\x01ole10native"].sid))
                # data 为 None 是 OLE1 链接对象，没有内嵌字节。
                if native.data is None:
                    return {"detail": "OLE1 native stream holds a link; no embedded bytes"}
                return _publish_object(exchange_dir, f"object-{index}", native.data, storage.get("name"))
            for stream_name in ("contents", "package"):
                if stream_name in children:
                    return _publish_object(exchange_dir, f"object-{index}",
                                           read_compound_entry(ole_file, children[stream_name].sid), None)
            if "link_target" in storage:
                return {"detail": "Linked object storage; the object is referenced by its link target, no embedded bytes"}
            return {"detail": "Storage holds no Ole10Native, CONTENTS or Package stream; object body not extracted as a separate file"}

        def recover_presentation_storage(index: int, storage: dict) -> dict:
            stream = read_compound_entry(ole_file, storage["stream_directory_id"])
            offset = storage["record_stream_offset"]
            size = struct.unpack_from("<I", stream, offset + 4)[0]
            data = stream[offset + _PPT_RECORD_HEADER_BYTES:offset + _PPT_RECORD_HEADER_BYTES + size]
            # 压缩形态先是 4 字节解压后大小，再是 zlib 数据。
            content = zlib.decompress(data[4:]) if storage["compressed"] else data
            if content[:len(olefile.MAGIC)] != olefile.MAGIC:
                return {"detail": "Storage record does not hold a compound file; not registered as a separate file"}
            return _publish_object(exchange_dir, f"presentation-storage-{index}", content, None)

        collect_outcomes(output, "embedded_storages", declarations.get("embedded_storages", []), recover_storage,
                         "Object storage could not be read; object body not obtained")
        collect_outcomes(output, "presentation_storages", declarations.get("presentation_storages", []),
                         recover_presentation_storage, "Storage record could not be read or decompressed; storage not obtained")
    return {}


def _parse_part_xml(archive: zipfile.ZipFile, part_name: str) -> ElementTree.Element | None:
    try:
        return ElementTree.fromstring(archive.read(part_name))
    except Exception:
        # 样本部件的 XML 畸形种类不定；读不到只缺这一部件的控件事实。
        return None


def _read_compobj_user_type(content: bytes) -> str | None:
    """持久化存储的 CompObj 流：28 字节头后是带长度前缀（含结尾 NUL）的 AnsiUserType。"""
    if content[:len(olefile.MAGIC)] != olefile.MAGIC:
        return None
    try:
        with olefile.OleFileIO(io.BytesIO(content)) as ole_file:
            if not ole_file.exists(_COMPOBJ_STREAM_NAME):
                return None
            stream = ole_file.openstream(_COMPOBJ_STREAM_NAME).read()
    except Exception:
        # 控件持久化存储是样本字节；结构畸形时只缺控件类型名，控件类与控件名照常交付。
        return None
    if len(stream) < _COMPOBJ_HEADER_BYTES + 4:
        return None
    length = struct.unpack_from("<I", stream, _COMPOBJ_HEADER_BYTES)[0]
    user_type = stream[_COMPOBJ_HEADER_BYTES + 4:_COMPOBJ_HEADER_BYTES + 4 + length].split(b"\x00", 1)[0]
    return user_type.decode("cp1252", "replace") or None


def _collect_ooxml(content_path: str, exchange_dir: Path, declarations: dict, output: dict) -> dict:  # {}
    # 部件按基础解析的 embedded_parts 读取；控件属性只读控件声明部件、其宿主部件与持久化部件三处。
    relationship_files = {relationship_file["member_name"]: relationship_file
                          for relationship_file in declarations.get("relationships", [])}
    with zipfile.ZipFile(content_path) as archive:
        host_roots: dict[str, ElementTree.Element | None] = {}

        def publish_part(index: int, member_name: str) -> dict:
            relative_path = member_name if all(build_natural_name(segment) == segment
                                               for segment in member_name.split("/")) else f"part-{index}.bin"
            return {"relative_path": publish_exchange_file(exchange_dir, relative_path, archive.read(member_name))}

        def recover_part(index: int, part: dict) -> dict:
            relationship_file = relationship_files[part["relationships_member_name"]]
            relationship = next(entry for entry in relationship_file["entries"] if entry["id"] == part["relationship_id"])
            if not relationship["type"].endswith(_CONTROL_RELATIONSHIP_SUFFIX):
                return publish_part(index, part["member_name"])
            # 控件声明部件是包骨架：给出控件类；控件的字节是持久化部件，发布它并把控件属性记在同一条声明上。
            control = {}
            root = _parse_part_xml(archive, part["member_name"])
            if root is not None and f"{_ACTIVEX_NAMESPACE}classid" in root.attrib:
                control["class_id"] = root.attrib[f"{_ACTIVEX_NAMESPACE}classid"]
            host = relationship_file.get("source_member_name")
            if host is not None:
                if host not in host_roots:
                    host_roots[host] = _parse_part_xml(archive, host)
                # 宿主里带该关系 r:id 的元素的 name 属性即控件名；Word / Excel / PowerPoint 都用 name。
                element = None if host_roots[host] is None else next(
                    (element for element in host_roots[host].iter()
                     if element.get(_RELATIONSHIP_ID_ATTRIBUTE) == part["relationship_id"]), None)
                element_name = None if element is None else next(
                    (value for key, value in element.attrib.items() if key.rpartition("}")[2] == "name"), None)
                if element_name:
                    control["name"] = element_name
            if "binary_member_name" not in part:
                return {"control": control, "detail": "Control properties are persisted in its declaration part; no binary part"}
            user_type = _read_compobj_user_type(archive.read(part["binary_member_name"]))
            if user_type is not None:
                control["type_name"] = user_type
            return {"control": control, **publish_part(index, part["binary_member_name"])}

        collect_outcomes(output, "embedded_parts", declarations.get("embedded_parts", []), recover_part,
                         "Part could not be read; part not obtained")
    return {}


def _collect_rtf(content_path: str, exchange_dir: Path, declarations: dict, output: dict) -> dict:  # {}
    # 每个 object 组按基础解析交付的字节范围单独解码 objdata，不重新扫描全文。
    data = Path(content_path).read_bytes()

    def recover_object(index: int, rtf_object: dict) -> dict:
        parser = rtfobj.RtfObjParser(data[rtf_object["file_offset"]:rtf_object["file_offset"] + rtf_object["size"]])
        parser.parse()
        if not parser.objects:
            return {"detail": "Object group has no decodable objdata; object body not obtained"}
        parsed = parser.objects[0]
        if parsed.is_package:
            return _publish_object(exchange_dir, f"object-{index}", parsed.olepkgdata, parsed.filename)
        content = parsed.oledata if parsed.is_ole else parsed.rawdata
        if not content:
            return {"detail": "Object group objdata is empty; object body not obtained"}
        return _publish_object(exchange_dir, f"object-{index}", content, None)

    collect_outcomes(output, "objects", declarations.get("objects", []), recover_object,
                     "Object group objdata could not be decoded; object body not obtained")
    return {}


def build_output(content_path: str, exchange_dir: Path, declarations: dict) -> dict:
    output = {"code_units": [], "observations": []}
    if olefile.isOleFile(content_path):
        collect = _collect_compound_file
    elif zipfile.is_zipfile(content_path):
        collect = _collect_ooxml
    else:
        collect = _collect_rtf
    scan_surface(output, "Embedded objects could not be fully extracted; objects already extracted are registered",
                 lambda: collect(content_path, exchange_dir, declarations, output))
    return output


if __name__ == "__main__":
    run_extractor(build_output)
