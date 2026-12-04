"""JVM 领域的函数 worker 入口：class / DEX / JAR / APK 纯格式解析与包成员正文取出。只依赖标准库与 asn1crypto。"""
import re
import struct
import zlib
from pathlib import Path

from asn1crypto import cms
from cryptography.x509 import load_der_x509_certificate

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.units.package.directory import read_zip_directory

_ZIP_FLAG_ENCRYPTED = 0x1
_ZIP_FLAG_DIRECTORY_ENCRYPTED = 0x2000
_JAR_MANIFEST_NAME = "META-INF/MANIFEST.MF"
_APK_MANIFEST_NAME = "AndroidManifest.xml"
_SIGNATURE_BLOCK_PATTERN = re.compile(r"META-INF/[^/]+\.(?:RSA|DSA|EC)", re.IGNORECASE)

_MODIFIED_UTF8_FORBIDDEN = re.compile(rb"[\x00\xf0-\xff]")
_CLASS_MAGIC = b"\xca\xfe\xba\xbe"
_CONSTANT_UTF8 = 1
_CONSTANT_CLASS = 7
_CONSTANT_SIZES = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
_DEX_MAGIC = re.compile(rb"dex\n\d{3}\x00")
_DEX_HEADER_BYTES = 0x70
_NO_INDEX = 0xFFFFFFFF

_AXML_DOCUMENT = 0x0003
_AXML_STRING_POOL = 0x0001
_AXML_RESOURCE_MAP = 0x0180
_AXML_START_ELEMENT = 0x0102
_AXML_END_ELEMENT = 0x0103
# _read_axml_elements 产出记录的 kind。
_AXML_ELEMENT_START = "start"
_AXML_ELEMENT_END = "end"
_AXML_STRING_POOL_UTF8 = 0x100
_ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"
_VALUE_REFERENCE = 0x01
_VALUE_STRING = 0x03
_VALUE_INTEGERS = frozenset({0x10, 0x11})
_VALUE_BOOLEAN = 0x12
# Android 按 android: 属性的资源 ID 读取清单，属性名字符串可被改写；只收录 public.xml 中值稳定的 ID。
_ANDROID_ATTRIBUTE_BY_RESOURCE_ID = {
    0x01010001: "label", 0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x0101000E: "enabled", 0x0101000F: "debuggable", 0x01010010: "exported",
    0x01010011: "process", 0x01010018: "authorities", 0x01010026: "mimeType", 0x01010027: "scheme",
    0x01010028: "host", 0x01010029: "port", 0x0101002A: "path", 0x0101002B: "pathPrefix", 0x0101002C: "pathPattern",
    0x01010202: "targetActivity", 0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion",
}
_PERMISSION_SOURCES = frozenset({"uses-permission", "uses-permission-sdk-23"})
_COMPONENT_SOURCES = frozenset({"activity", "service", "receiver", "provider", "activity-alias"})
_INTENT_DATA_ATTRIBUTES = ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "pathAdvancedPattern", "mimeType")



# ═══════════════════ worker entries ═══════════════════

def parse_jvm_class_infos(content_path: str) -> dict[str, object]:  # Result
    parsed = _parse_class(Path(content_path).read_bytes())
    return _build_result(parsed.get("infos", {}), [parsed["detail"]] if "detail" in parsed else [])


def parse_dex_infos(content_path: str) -> dict[str, object]:  # Result
    parsed = _parse_dex(Path(content_path).read_bytes())
    return _build_result(parsed.get("infos", {}), [parsed["detail"]] if "detail" in parsed else [])


def parse_jar_infos(content_path: str) -> dict[str, object]:  # Result
    data = Path(content_path).read_bytes()
    directory = read_zip_directory(data)
    if not directory["status"]:
        return {"status": TOOL_STATUS_FAILED, "detail": directory["detail"]}
    infos = _read_directory_infos(directory)
    # PackageSignatures 的 signed / subjects / detail；格式解析不写 valid。
    signers = []
    is_complete = True
    for entry in directory["entries"]:
        if entry["member"]["kind"] != "file" or not _SIGNATURE_BLOCK_PATTERN.fullmatch(entry["member"]["name"]):
            continue
        member = _read_member(data, directory["archive_start"], entry)
        block_signers = _read_pkcs7_subjects(member["content"]) if member["status"] else None
        if block_signers is None:
            is_complete = False
        else:
            signers += block_signers
    signatures = {}
    if signers:
        signatures["signed"] = True
    elif is_complete:
        signatures["signed"] = False
    if is_complete or signers:
        signatures["subjects"] = [subject for subject in signers if subject is not None]
    if not is_complete:
        signatures["detail"] = "signature blocks could not be fully parsed; signature presence and subjects cover only the parsed part"
    elif None in signers:
        signatures["detail"] = "some signers could not be linked to a certificate; signer subjects cover only the linked part"
    if signatures:
        infos["signatures"] = signatures
    code_members = _read_code_members(data, directory, ".class", _parse_class)
    infos["class_files"] = code_members["members"]
    manifest_member = _read_named_member(data, directory, _JAR_MANIFEST_NAME, _parse_jar_manifest)
    if "member" in manifest_member:
        infos["manifest"] = manifest_member["member"]
    return _build_result(infos, [*directory["observations"], *([signatures["detail"]] if "detail" in signatures else []),
                                 *code_members["details"], *manifest_member["details"]])


def parse_apk_infos(content_path: str) -> dict[str, object]:  # Result
    data = Path(content_path).read_bytes()
    directory = read_zip_directory(data)
    if not directory["status"]:
        return {"status": TOOL_STATUS_FAILED, "detail": directory["detail"]}
    # APK 的签名事实（v1–v3 的存在、主体与有效性）只由 jvm.decompile 运行 apksigner 取得。
    infos = _read_directory_infos(directory)
    code_members = _read_code_members(data, directory, ".dex", _parse_dex)
    infos["dex_files"] = code_members["members"]
    manifest_member = _read_named_member(data, directory, _APK_MANIFEST_NAME, _parse_android_manifest)
    if "member" in manifest_member:
        infos["manifest"] = manifest_member["member"]
    return _build_result(infos, [*directory["observations"], *code_members["details"], *manifest_member["details"]])


def extract_package_members(content_path: str, output_dir: str) -> dict[str, object]:  # Result
    """取出除 .class 与根目录程序 dex 之外的普通文件成员到 output_dir，供单元分类候选。
    True → {archive_start, members: [{member_name, path} | {member_name, detail}]}；False → {detail}。"""
    data = Path(content_path).read_bytes()
    directory = read_zip_directory(data)
    if not directory["status"]:
        return {"status": False, "detail": directory["detail"]}
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    members = []
    for entry in directory["entries"]:
        name = entry["member"]["name"]
        if entry["member"]["kind"] != "file" or name.endswith(".class") or ("/" not in name and name.endswith(".dex")):
            continue
        member = _read_member(data, directory["archive_start"], entry)
        if not member["status"]:
            members.append({"member_name": name, "detail": member["detail"]})
            continue
        member_path = Path(output_dir) / str(len(members))
        try:
            member_path.write_bytes(member["content"])
        except OSError as error:
            # RLIMIT_FSIZE 下超大成员在这里以 EFBIG 结束，不中断其它成员。
            members.append({"member_name": name, "detail": f"member content could not be written to the workspace: {error}"})
            continue
        members.append({"member_name": name, "path": str(member_path)})
    return {"status": True, "archive_start": directory["archive_start"], "members": members}


def _build_result(infos: dict, details: list[str]) -> dict[str, object]:  # Result
    if not infos:
        return {"status": TOOL_STATUS_FAILED, "detail": "; ".join(details)}
    if details:
        return {"status": TOOL_STATUS_LIMITED, "infos": infos, "detail": "; ".join(details)}
    return {"status": TOOL_STATUS_OK, "infos": infos}


# ═══════════════════ ZIP ═══════════════════

def _read_member(data: bytes, archive_start: int, entry: dict) -> dict:
    """True → {content}；False → {detail}。加密位不改变读取方式：Android 同样忽略它，真加密的正文会在解压或长度校验处暴露。"""
    offset = archive_start + entry["local_offset"]
    if data[offset:offset + 4] != b"PK\x03\x04" or offset + 30 > len(data):
        return {"status": False, "detail": "local file header missing; member content not read"}
    name_length, extra_length = struct.unpack_from("<HH", data, offset + 26)
    start = offset + 30 + name_length + extra_length
    raw = data[start:start + entry["compressed_size"]]
    size = entry["member"]["size"]
    if len(raw) != entry["compressed_size"]:
        return {"status": False, "detail": "member compressed data truncated; content not read"}
    if entry["method"] == 0:
        content = raw
    elif entry["method"] == 8:
        try:
            # max_length 为 0 表示不限，零长成员也取 1 以按声明长度封顶。
            content = zlib.decompressobj(-15).decompress(raw, max(size, 1))
        except zlib.error:
            return {"status": False, "detail": "member compressed data is corrupt; content not read"}
    else:
        return {"status": False, "detail": f"compression method {entry['method']} not supported; content not read"}
    if len(content) != size:
        return {"status": False, "detail": f"decompressed length {len(content)} does not match the directory declaration {size}; content not read"}
    return {"status": True, "content": content}


def _read_directory_infos(directory: dict) -> dict:
    entries = directory["entries"]
    return {"directory_entries": [entry["member"] for entry in entries],
            "encrypted": any(entry["flags"] & (_ZIP_FLAG_ENCRYPTED | _ZIP_FLAG_DIRECTORY_ENCRYPTED) for entry in entries)}


def _read_code_members(data: bytes, directory: dict, suffix: str, parse_code) -> dict:  # {members, details}
    records = []
    details = []
    unparsed_names = []
    for entry in directory["entries"]:
        name = entry["member"]["name"]
        if entry["member"]["kind"] != "file" or not name.endswith(suffix):
            continue
        member = _read_member(data, directory["archive_start"], entry)
        if suffix == ".dex" and member["status"] and not _DEX_MAGIC.match(member["content"]):
            details.append(f"{name} is not a DEX structure; not counted as a DEX member")
            continue
        parsed = parse_code(member["content"]) if member["status"] else {"detail": member["detail"]}
        record = {"member_name": name}
        if "infos" in parsed:
            record["infos"] = parsed["infos"]
        if "detail" in parsed:
            unparsed_names.append(f"{name} ({parsed['detail']})")
        records.append(record)
    if unparsed_names:
        details.append(f"declarations of {len(unparsed_names)} {suffix} members were not fully obtained: {'; '.join(unparsed_names[:20])}")
    return {"members": records, "details": details}


def _read_named_member(data: bytes, directory: dict, member_name: str, parse_member) -> dict:  # {member?, details}
    entry = next((entry for entry in directory["entries"] if entry["member"]["name"] == member_name), None)
    if entry is None:
        return {"details": []}
    record = {"member_name": member_name}
    member = _read_member(data, directory["archive_start"], entry)
    if not member["status"]:
        return {"member": record, "details": [f"{member_name}: {member['detail']}"]}
    parsed = parse_member(member["content"])
    return {"member": {**record, **parsed["fields"]}, "details": parsed["details"]}


# ═══════════════════ class / DEX ═══════════════════

def _decode_modified_utf8(raw: bytes) -> str | None:
    if _MODIFIED_UTF8_FORBIDDEN.search(raw):
        return None
    try:
        # NUL 以 C0 80 编码、补充平面字符以两段 surrogate 编码；经 UTF-16 往返合并合法对，孤立 surrogate 在此失败。
        text = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass")
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeError:
        return None


def _parse_class(data: bytes) -> dict:
    """{infos?: JvmClassInfos, detail?}。"""
    if data[:4] != _CLASS_MAGIC:
        return {"detail": "class file magic missing"}
    try:
        constant_count = struct.unpack_from(">H", data, 8)[0]
        texts = {}
        class_names = {}
        position = 10
        constant_index = 1
        while constant_index < constant_count:
            tag = data[position]
            if tag == _CONSTANT_UTF8:
                length = struct.unpack_from(">H", data, position + 1)[0]
                # 截断时 position 越过文件尾，随后读取 this_class 即以 struct.error 失败。
                texts[constant_index] = _decode_modified_utf8(data[position + 3:position + 3 + length])
                position += 3 + length
            else:
                if tag == _CONSTANT_CLASS:
                    class_names[constant_index] = struct.unpack_from(">H", data, position + 1)[0]
                position += 1 + _CONSTANT_SIZES[tag]
            constant_index += 2 if tag in (5, 6) else 1
        name = texts[class_names[struct.unpack_from(">H", data, position + 2)[0]]]
    except Exception as error:
        return {"detail": f"constant pool or this_class could not be parsed ({type(error).__name__}: {error}); class name not obtained"}
    if name is None:
        return {"detail": "class name is not valid modified UTF-8"}
    jvm_class = {"name": name}
    try:
        position += 6
        interface_count = struct.unpack_from(">H", data, position)[0]
        position += 2 + 2 * interface_count
        methods = []
        skipped_count = 0
        for is_method_table in (False, True):
            member_count = struct.unpack_from(">H", data, position)[0]
            position += 2
            for method_index in range(member_count):
                _, name_index, descriptor_index, attribute_count = struct.unpack_from(">HHHH", data, position)
                position += 8
                for _ in range(attribute_count):
                    position += 6 + struct.unpack_from(">I", data, position + 2)[0]
                if not is_method_table:
                    continue
                method_name, descriptor = texts[name_index], texts[descriptor_index]
                if method_name is None or descriptor is None:
                    skipped_count += 1
                    continue
                methods.append({"method_index": method_index, "name": method_name, "descriptor": descriptor})
        jvm_class["methods"] = methods
    except Exception as error:
        return {"infos": {"classes": [jvm_class]},
                "detail": f"method table could not be fully parsed ({type(error).__name__}: {error}); only the class name is kept"}
    if skipped_count:
        return {"infos": {"classes": [jvm_class]}, "detail": f"names or descriptors of {skipped_count} methods cannot be decoded; not obtained"}
    return {"infos": {"classes": [jvm_class]}}


def _read_uleb128(data: bytes, position: int) -> dict:  # {value, position}
    value = 0
    shift = 0
    while True:
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return {"value": value, "position": position}
        shift += 7


def _read_dex_string(data: bytes, string_offset: int, index: int) -> str | None:
    start = _read_uleb128(data, struct.unpack_from("<I", data, string_offset + 4 * index)[0])["position"]
    return _decode_modified_utf8(data[start:data.index(b"\x00", start)])


def _parse_dex(data: bytes) -> dict:
    """{infos?: DexInfos, detail?}；DEX 身份由魔数与完整文件头确认。"""
    if not _DEX_MAGIC.match(data) or len(data) < _DEX_HEADER_BYTES:
        return {"detail": "DEX magic or complete file header missing"}
    (_, string_offset, _, type_offset, _, proto_offset, _, _, _, method_offset, class_count,
     class_offset) = struct.unpack_from("<12I", data, 56)
    classes = []
    unnamed_count = 0
    partial_count = 0
    try:
        for class_index in range(class_count):
            class_type, _, _, _, _, _, class_data_offset, _ = struct.unpack_from("<8I", data, class_offset + 32 * class_index)
            name = _read_dex_type(data, string_offset, type_offset, class_type)
            if name is None:
                unnamed_count += 1
                continue
            dex_class = {"class_index": class_index, "name": name}
            classes.append(dex_class)
            try:
                dex_class["methods"] = _read_dex_methods(data, class_data_offset, string_offset, type_offset,
                                                         proto_offset, method_offset)
            except Exception:
                partial_count += 1
    except Exception as error:
        return _build_dex_parse({"classes": classes},
                                f"class_defs could not be parsed after entry {len(classes)} ({type(error).__name__}: {error})")
    details = []
    if unnamed_count:
        details.append(f"descriptors of {unnamed_count} classes cannot be decoded; not obtained")
    if partial_count:
        details.append(f"method declarations of {partial_count} classes not obtained")
    return _build_dex_parse({"classes": classes}, "; ".join(details))


def _build_dex_parse(infos: dict, detail: str) -> dict:
    return {"infos": infos, "detail": detail} if detail else {"infos": infos}


def _read_dex_type(data: bytes, string_offset: int, type_offset: int, type_index: int) -> str | None:
    return _read_dex_string(data, string_offset, struct.unpack_from("<I", data, type_offset + 4 * type_index)[0])


def _read_dex_methods(data: bytes, class_data_offset: int, string_offset: int, type_offset: int, proto_offset: int,
                      method_offset: int) -> list[dict]:
    if not class_data_offset:
        return []
    counts = []
    position = class_data_offset
    for _ in range(4):
        count = _read_uleb128(data, position)
        counts.append(count["value"])
        position = count["position"]
    for _ in range(2 * (counts[0] + counts[1])):
        position = _read_uleb128(data, position)["position"]
    methods = []
    for method_count in counts[2:]:
        method_index = 0
        for _ in range(method_count):
            index_difference = _read_uleb128(data, position)
            position = index_difference["position"]
            # access_flags 与 code_off 不读。
            for _ in range(2):
                position = _read_uleb128(data, position)["position"]
            method_index += index_difference["value"]
            _, proto_index, name_index = struct.unpack_from("<HHI", data, method_offset + 8 * method_index)
            _, return_type, parameters_offset = struct.unpack_from("<III", data, proto_offset + 12 * proto_index)
            parameter_types = ()
            if parameters_offset:
                parameter_count = struct.unpack_from("<I", data, parameters_offset)[0]
                parameter_types = struct.unpack_from(f"<{parameter_count}H", data, parameters_offset + 4)
            name = _read_dex_string(data, string_offset, name_index)
            types = [_read_dex_type(data, string_offset, type_offset, type_index)
                     for type_index in (*parameter_types, return_type)]
            if name is None or None in types:
                continue
            methods.append({"method_index": method_index, "name": name,
                            "descriptor": f"({''.join(types[:-1])}){types[-1]}"})
    return methods


# ═══════════════════ manifests ═══════════════════

def _parse_jar_manifest(content: bytes) -> dict:  # {fields, details}
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return {"fields": {}, "details": ["MANIFEST.MF is not valid UTF-8; manifest attributes not obtained"]}
    sections = [[]]
    details = []
    for line in re.split(r"\r\n|\r|\n", text):
        if not line:
            if sections[-1]:
                sections.append([])
        elif line.startswith(" ") and sections[-1]:
            sections[-1][-1]["value"] += line[1:]
        elif ":" in line:
            name, _, value = line.partition(":")
            sections[-1].append({"name": name, "value": value[1:] if value.startswith(" ") else value})
        else:
            details.append(f"a line in MANIFEST.MF is not an attribute declaration; not obtained: {line[:80]!r}")
    named_sections = []
    for section in sections[1:]:
        if not section:
            continue
        if section[0]["name"] != "Name":
            details.append("a named section in MANIFEST.MF lacks a leading Name attribute; that section not obtained")
            continue
        named_sections.append({"name": section[0]["value"], "attributes": section[1:]})
    return {"fields": {"main": sections[0], "sections": named_sections}, "details": details}


def _parse_android_manifest(content: bytes) -> dict:  # {fields, details}
    if content[:2] != _AXML_DOCUMENT.to_bytes(2, "little"):
        return {"fields": {}, "details": ["AndroidManifest.xml is not Android binary XML; manifest declarations not obtained"]}
    manifest = {}
    details = []
    open_tags = []
    component = None
    intent_filter = None
    element_index = -1
    try:
        for element in _read_axml_elements(content):
            if element["kind"] == _AXML_ELEMENT_END:
                open_tags.pop()
                continue
            tag = element["tag"]
            attributes = element["attributes"]
            element_index += 1
            open_tags.append(tag)
            path = tuple(open_tags)
            label = f"{tag} element #{element_index}"
            if path == ("manifest",):
                manifest["permissions"] = []
                package_attributes = _read_attributes(attributes, (("package", "package", _read_text),), label)
                manifest.update(package_attributes["values"])
                details.extend(package_attributes["details"])
                version_attributes = _read_attributes(attributes, (
                    ("versionName", "name", _read_text_or_reference), ("versionCode", "code", _read_integer),
                    ("versionCodeMajor", "code_major", _read_integer)), label)
                details.extend(version_attributes["details"])
                if version_attributes["values"]:
                    manifest["version"] = version_attributes["values"]
            elif path == ("manifest", "uses-sdk") and "sdk" not in manifest:
                sdk_attributes = _read_attributes(attributes, (
                    ("minSdkVersion", "min", _read_integer), ("targetSdkVersion", "target", _read_integer),
                    ("maxSdkVersion", "max", _read_integer)), label)
                details.extend(sdk_attributes["details"])
                if sdk_attributes["values"]:
                    manifest["sdk"] = sdk_attributes["values"]
            elif len(path) == 2 and path[0] == "manifest" and tag in _PERMISSION_SOURCES:
                permission_attributes = _read_attributes(attributes, (("name", "name", _read_text),), label)
                details.extend(permission_attributes["details"])
                permission = {"element_index": element_index, "source": tag, **permission_attributes["values"]}
                unnamed = _describe_unnamed(permission, label)
                if unnamed is None:
                    manifest["permissions"].append(permission)
                else:
                    details.append(unnamed)
            elif path == ("manifest", "application") and "application" not in manifest:
                application_attributes = _read_attributes(attributes, (
                    ("name", "name", _read_text), ("label", "label", _read_text_or_reference),
                    ("enabled", "enabled", _read_flag), ("process", "process", _read_text),
                    ("permission", "permission", _read_text), ("debuggable", "debuggable", _read_flag),
                    ("directBootAware", "direct_boot_aware", _read_flag)), label)
                details.extend(application_attributes["details"])
                manifest["application"] = {"element_index": element_index, **application_attributes["values"]}
                manifest["components"] = []
            elif len(path) == 3 and path[:2] == ("manifest", "application") and tag in _COMPONENT_SOURCES:
                component_attributes = _read_attributes(attributes, (
                    ("name", "name", _read_text), ("enabled", "enabled", _read_flag), ("exported", "exported", _read_flag),
                    ("permission", "permission", _read_text), ("process", "process", _read_text),
                    ("directBootAware", "direct_boot_aware", _read_flag), ("authorities", "authorities", _read_text),
                    ("readPermission", "read_permission", _read_text), ("writePermission", "write_permission", _read_text),
                    ("targetActivity", "target_activity", _read_text)), label)
                details.extend(component_attributes["details"])
                component = {"element_index": element_index, "source": tag, **component_attributes["values"], "intent_filters": []}
                unnamed = _describe_unnamed(component, label)
                if unnamed is None:
                    manifest["components"].append(component)
                else:
                    details.append(unnamed)
                    component = None
            elif len(path) == 4 and tag == "intent-filter" and path[2] in _COMPONENT_SOURCES and component is not None:
                intent_filter = {"element_index": element_index, "actions": [], "categories": [], "data": []}
                component["intent_filters"].append(intent_filter)
            elif len(path) == 5 and path[2] in _COMPONENT_SOURCES and path[3] == "intent-filter" and component is not None:
                if tag in ("action", "category"):
                    name_attributes = _read_attributes(attributes, (("name", "name", _read_text),), label)
                    details.extend(name_attributes["details"])
                    if "name" in name_attributes["values"]:
                        intent_filter["actions" if tag == "action" else "categories"].append(name_attributes["values"]["name"])
                elif tag == "data":
                    data_attributes = _read_attributes(attributes, tuple(
                        (name, name, _read_text) for name in _INTENT_DATA_ATTRIBUTES), label)
                    details.extend(data_attributes["details"])
                    intent_filter["data"].append({"element_index": element_index, **data_attributes["values"]})
    except Exception as error:
        details.append(f"binary XML truncated or structurally invalid after element #{element_index} ({type(error).__name__}: {error}); "
                       "the manifest declarations after it were not obtained")
    else:
        if open_tags:
            details.append("binary XML is not fully closed; later manifest declarations may not have been obtained")
    return {"fields": manifest, "details": details}


def _read_axml_elements(content: bytes):
    """逐个产出 {kind: start, tag, attributes} 开始元素与 {kind: end} 结束元素；attributes 以 android 属性名（根元素 package 无命名空间）为键。"""
    texts: list[str | None] = []
    resource_ids: tuple[int, ...] = ()
    document_end = min(len(content), struct.unpack_from("<I", content, 4)[0])
    position = struct.unpack_from("<H", content, 2)[0]
    while position < document_end:
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", content, position)
        if chunk_size < 8:
            return
        if chunk_type == _AXML_STRING_POOL:
            texts = _read_string_pool(content, position, header_size)
        elif chunk_type == _AXML_RESOURCE_MAP:
            resource_ids = struct.unpack_from(f"<{(chunk_size - header_size) // 4}I", content, position + header_size)
        elif chunk_type == _AXML_START_ELEMENT:
            _, name_index, attribute_start, attribute_size, attribute_count = struct.unpack_from(
                "<IIHHH", content, position + 16)
            attributes = {}
            for attribute_number in range(attribute_count):
                namespace_index, attribute_index, raw_index, _, _, value_type, value = struct.unpack_from(
                    "<IIIHBBI", content, position + 16 + attribute_start + attribute_number * attribute_size)
                attribute_name = (_ANDROID_ATTRIBUTE_BY_RESOURCE_ID.get(resource_ids[attribute_index])
                                  if attribute_index < len(resource_ids) else None)
                if attribute_name is None and namespace_index != _NO_INDEX and texts[namespace_index] == _ANDROID_NAMESPACE:
                    attribute_name = texts[attribute_index]
                if attribute_name is None and namespace_index == _NO_INDEX and texts[attribute_index] == "package":
                    attribute_name = "package"
                if attribute_name is not None:
                    text_index = value if raw_index == _NO_INDEX and value_type == _VALUE_STRING else raw_index
                    attribute = {"value_type": value_type, "data": value}
                    if text_index != _NO_INDEX and texts[text_index] is not None:
                        attribute["text"] = texts[text_index]
                    attributes[attribute_name] = attribute
            yield {"kind": _AXML_ELEMENT_START, "tag": texts[name_index], "attributes": attributes}
        elif chunk_type == _AXML_END_ELEMENT:
            yield {"kind": _AXML_ELEMENT_END}
        position += chunk_size


def _read_string_pool(content: bytes, position: int, header_size: int) -> list[str | None]:
    string_count, _, flags, strings_start, _ = struct.unpack_from("<5I", content, position + 8)
    offsets = struct.unpack_from(f"<{string_count}I", content, position + header_size)
    base = position + strings_start
    texts = []
    for offset in offsets:
        start = base + offset
        if flags & _AXML_STRING_POOL_UTF8:
            # UTF-8 池先记 UTF-16 字符数，再记字节数；只用字节数。
            byte_length = _read_pool_length(content, _read_pool_length(content, start, 1)["position"], 1)
            start = byte_length["position"]
            raw, encoding = content[start:start + byte_length["value"]], "utf-8"
        else:
            character_count = _read_pool_length(content, start, 2)
            start = character_count["position"]
            raw, encoding = content[start:start + 2 * character_count["value"]], "utf-16-le"
        try:
            texts.append(raw.decode(encoding))
        except UnicodeDecodeError:
            texts.append(None)
    return texts


def _read_pool_length(content: bytes, position: int, unit_bytes: int) -> dict:  # {value, position}
    unit_format = "<B" if unit_bytes == 1 else "<H"
    high_bit = 0x80 if unit_bytes == 1 else 0x8000
    first = struct.unpack_from(unit_format, content, position)[0]
    if first & high_bit:
        second = struct.unpack_from(unit_format, content, position + unit_bytes)[0]
        return {"value": ((first & (high_bit - 1)) << (8 * unit_bytes)) | second, "position": position + 2 * unit_bytes}
    return {"value": first, "position": position + unit_bytes}


def _read_attributes(attributes: dict, fields: tuple, label: str) -> dict:  # {values: 按 fields 顺序取得的 {键: 值}, details}
    values = {}
    details = []
    for attribute_name, key, read_value in fields:
        if attribute_name not in attributes:
            continue
        value = read_value(attributes[attribute_name])
        if value is None:
            details.append(f"{attribute_name} of {label} has a mismatched value type or cannot be decoded; not obtained")
            continue
        values[key] = value
    return {"values": values, "details": details}


def _describe_unnamed(record: dict, label: str) -> str | None:
    return None if "name" in record else f"{label} has no obtainable name; that declaration not obtained"


def _read_text(attribute: dict) -> str | None:
    if "text" in attribute:
        return attribute["text"]
    return str(attribute["data"]) if attribute["value_type"] in _VALUE_INTEGERS else None


def _read_text_or_reference(attribute: dict) -> dict | None:  # ApkDeclaredValue
    if attribute["value_type"] == _VALUE_REFERENCE:
        return {"resource_id": attribute["data"]}
    text = _read_text(attribute)
    return None if text is None else {"value": text}


def _read_flag(attribute: dict) -> dict | None:  # ApkDeclaredValue
    if attribute["value_type"] == _VALUE_BOOLEAN:
        return {"value": attribute["data"] != 0}
    return {"resource_id": attribute["data"]} if attribute["value_type"] == _VALUE_REFERENCE else None


def _read_integer(attribute: dict) -> int | None:
    return attribute["data"] if attribute["value_type"] in _VALUE_INTEGERS else None


# ═══════════════════ signatures ═══════════════════

def _read_pkcs7_subjects(content: bytes) -> list[str | None] | None:
    try:
        content_info = cms.ContentInfo.load(content)
        if content_info["content_type"].native != "signed_data":
            return None
        signed_data = content_info["content"]
        # 可选的 certificates 缺席时是 Void，迭代为空。
        certificates = [choice.chosen for choice in signed_data["certificates"] if choice.name == "certificate"]
        subjects = []
        for signer_info in signed_data["signer_infos"]:
            sid = signer_info["sid"]
            if sid.name == "issuer_and_serial_number":
                certificate = next((certificate for certificate in certificates
                                    if certificate.issuer == sid.chosen["issuer"]
                                    and certificate.serial_number == sid.chosen["serial_number"].native), None)
            else:
                certificate = next((certificate for certificate in certificates
                                    if certificate.key_identifier == sid.chosen.native), None)
            subjects.append(None if certificate is None else load_der_x509_certificate(certificate.dump()).subject.rfc4514_string())
        return subjects
    except Exception:
        return None
