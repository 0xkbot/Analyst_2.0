"""PDF 基础解析函数 worker 入口：沿当前有效对象图采集动作挂载、JavaScript 定位与嵌入文件规格。"""
from collections import deque

import pikepdf

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK

PDF_ACTION_OWNER_KIND_CATALOG = "catalog"
PDF_ACTION_OWNER_KIND_PAGE = "page"
PDF_ACTION_OWNER_KIND_ANNOTATION = "annotation"
PDF_ACTION_OWNER_KIND_FIELD = "field"
PDF_ACTION_OWNER_KIND_OUTLINE = "outline"
PDF_ACTION_OWNER_KIND_ACTION = "action"

_FILE_SPECIFICATION_KEYS = ("F", "UF", "DOS", "Mac", "Unix")
# 已解释动作的参数名 → 取值方式；表外动作没有 target。
_TARGET_PARAMETERS = {
    "URI": {"URI": "text"},
    "Named": {"N": "name"},
    "Launch": {"F": "file", "D": "text", "O": "text", "P": "text"},
    "SubmitForm": {"F": "file", "Flags": "integer"},
    "GoToR": {"F": "file", "D": "literal"},
    "ImportData": {"F": "file"},
    "Hide": {"T": "literal", "H": "boolean"},
    "Rendition": {"R": "literal", "AN": "literal", "OP": "integer"},
}


def parse_pdf_infos(content_path: str) -> dict[str, object]:
    try:
        pdf = pikepdf.open(content_path)
    except pikepdf.PasswordError:
        return {"status": TOOL_STATUS_LIMITED, "infos": {
            "encrypted": True, "parse_observations": ["document requires a user password: content was not decrypted"]}}
    except Exception as error:
        # pikepdf / qpdf 对畸形文件抛出的异常种类不定，都是该库的已知失败面。
        return {"status": TOOL_STATUS_FAILED, "detail": f"PDF object graph unreadable: {type(error).__name__}: {error}"}
    # 空口令能打开即内容可读：只设所有者口令的权限限制由 qpdf 透明解密，不算内容加密。
    with pdf:
        collector = _ActionCollector()
        try:
            collector.collect_document(pdf)
            complete = True
        # 对象惰性解析散在遍历的每次取值上，畸形对象只能在整段遍历处接住。
        except Exception as error:
            collector.gaps.append(f"object graph traversal stopped ({type(error).__name__}: {error}); "
                                  "actions, JavaScript and embedded files after it not collected")
            complete = False
        gaps = collector.gaps + [f"qpdf: {warning}" for warning in pdf.get_warnings()]
    infos = {"encrypted": False}
    for key, items in (("code_declarations", collector.code_declarations),
                       ("embedded_objects", list(collector.embedded_objects.values())),
                       ("actions", list(collector.actions.values()))):
        if complete or items:
            infos[key] = items
    return {"status": TOOL_STATUS_LIMITED if gaps else TOOL_STATUS_OK, "infos": {**infos, "parse_observations": gaps}}


def _locate_object(value: pikepdf.Object) -> dict:
    return {"object_number": value.objgen[0], "generation": value.objgen[1], "path": []}


def _locate_slot(container_location: dict, key: str | int) -> dict:
    return {**container_location, "path": [*container_location["path"], key]}


def _locate_value(slot_location: dict, value: pikepdf.Object) -> dict:
    """间接引用取被引对象身份，直接对象沿用声明槽路径。"""
    return _locate_object(value) if value.is_indirect else slot_location


def _describe(location: dict) -> str:
    return f"{location['object_number']} {location['generation']} R /{'/'.join(map(str, location['path']))}"


def _key_of(location: dict) -> tuple:
    return location["object_number"], location["generation"], tuple(location["path"])


def _decode_name(name: str) -> str:
    """pikepdf 名称是解转义后原始字节的 UTF-8 surrogateescape 文本；逐字节映射且不含语法斜杠。"""
    return name.encode("utf-8", "surrogateescape")[1:].decode("latin-1")


def _decode_text(raw: bytes) -> str | None:
    try:
        if raw.startswith(b"\xfe\xff"):
            return raw[2:].decode("utf-16-be")
        if raw.startswith(b"\xef\xbb\xbf"):
            return raw[3:].decode("utf-8")
        return raw.decode("pdfdoc")
    except UnicodeDecodeError:
        return None


def _read_parameter(value: pikepdf.Object, reading: str) -> object | None:
    """按参数取值方式读出 target 值；类型不符或文字不能严格解码时 None。"""
    if reading == "file" and isinstance(value, pikepdf.Dictionary):
        specification = {}
        for key in _FILE_SPECIFICATION_KEYS:
            if isinstance(value.get(f"/{key}"), pikepdf.String):
                text = _decode_text(bytes(value[f"/{key}"]))
                if text is not None:
                    specification[key] = text
        return specification or None
    if reading in ("text", "file"):
        return _decode_text(bytes(value)) if isinstance(value, pikepdf.String) else None
    if reading == "name":
        return _decode_name(str(value)) if isinstance(value, pikepdf.Name) else None
    if reading == "integer":
        return int(value) if isinstance(value, int) and not isinstance(value, bool) else None
    if reading == "boolean":
        return bool(value) if isinstance(value, bool) else None
    # 名称、数组或对象引用按 PDF 字面形式保留；逐字节映射，不丢原值。
    return bytes(value.unparse()).decode("latin-1")


class _ActionCollector:
    """一次文档遍历的累积状态：同一动作或文件规格按位置只交付一次，挂载关系逐条保留。"""

    def __init__(self) -> None:
        self.actions: dict[tuple, dict] = {}
        self.embedded_objects: dict[tuple, dict] = {}
        self.code_declarations: list[dict] = []
        self.gaps: list[str] = []
        self.binding_keys: set[tuple] = set()
        self.pending: deque[tuple[pikepdf.Object, dict, dict]] = deque()

    def collect_document(self, pdf: pikepdf.Pdf) -> None:
        root = pdf.Root
        catalog_location = _locate_object(root)
        self._bind_slot(root, catalog_location, "/OpenAction", PDF_ACTION_OWNER_KIND_CATALOG)
        self._bind_additional_actions(root, catalog_location, PDF_ACTION_OWNER_KIND_CATALOG)
        names = root.get("/Names")
        if isinstance(names, pikepdf.Dictionary):
            names_location = _locate_value(_locate_slot(catalog_location, "Names"), names)
            for key, kind in (("/JavaScript", "JavaScript"), ("/EmbeddedFiles", None)):
                if key in names:
                    self._walk_name_tree(names[key], _locate_slot(names_location, key[1:]), catalog_location, kind)
        acroform = root.get("/AcroForm")
        if isinstance(acroform, pikepdf.Dictionary) and isinstance(acroform.get("/Fields"), pikepdf.Array):
            acroform_location = _locate_value(_locate_slot(catalog_location, "AcroForm"), acroform)
            self._walk_tree(acroform.Fields, _locate_slot(acroform_location, "Fields"), "/Kids",
                            PDF_ACTION_OWNER_KIND_FIELD)
        for page in pdf.pages:
            page_location = _locate_object(page.obj)
            self._bind_additional_actions(page.obj, page_location, PDF_ACTION_OWNER_KIND_PAGE)
            annotations = page.obj.get("/Annots")
            if isinstance(annotations, pikepdf.Array):
                self._walk_tree(annotations, _locate_slot(page_location, "Annots"), None,
                                PDF_ACTION_OWNER_KIND_ANNOTATION)
        outlines = root.get("/Outlines")
        if isinstance(outlines, pikepdf.Dictionary) and isinstance(outlines.get("/First"), pikepdf.Dictionary):
            outlines_location = _locate_value(_locate_slot(catalog_location, "Outlines"), outlines)
            visited, stack = set(), [(outlines.First, _locate_slot(outlines_location, "First"))]
            while stack:
                item, slot = stack.pop()
                item_location = _locate_value(slot, item)
                if not isinstance(item, pikepdf.Dictionary) or _key_of(item_location) in visited:
                    continue
                visited.add(_key_of(item_location))
                self._bind_slot(item, item_location, "/A", PDF_ACTION_OWNER_KIND_OUTLINE)
                for item_key in ("/Next", "/First"):
                    if item_key in item:
                        stack.append((item[item_key], _locate_slot(item_location, item_key[1:])))
        while self.pending:
            self._collect_action(*self.pending.popleft())

    def _walk_tree(self, array: pikepdf.Array, array_slot: dict, kids_key: str | None, owner_kind: str) -> None:
        """表单字段树（kids_key=/Kids）或页面注释数组；每个节点挂载 /A 与 /AA。"""
        visited, stack = set(), [(array, array_slot)]
        while stack:
            nodes, slot = stack.pop()
            nodes_location = _locate_value(slot, nodes)
            for index, node in enumerate(nodes):
                location = _locate_value(_locate_slot(nodes_location, index), node)
                if not isinstance(node, pikepdf.Dictionary) or _key_of(location) in visited:
                    continue
                visited.add(_key_of(location))
                self._bind_slot(node, location, "/A", owner_kind)
                self._bind_additional_actions(node, location, owner_kind)
                if node.get("/Subtype") == pikepdf.Name.FileAttachment and "/FS" in node:
                    self._add_file_specification(node.FS, _locate_value(_locate_slot(location, "FS"), node.FS))
                if kids_key is not None and isinstance(node.get(kids_key), pikepdf.Array):
                    stack.append((node[kids_key], _locate_slot(location, kids_key[1:])))

    def _walk_name_tree(self, node: pikepdf.Object, node_slot: dict, catalog_location: dict,
                        source: str | None) -> None:
        """source 为 "JavaScript" 时值是挂到 Catalog 的动作；None 时值是 EmbeddedFiles 文件规格。"""
        visited, stack = set(), [(node, node_slot)]
        while stack:
            node, slot = stack.pop()
            location = _locate_value(slot, node)
            if not isinstance(node, pikepdf.Dictionary) or _key_of(location) in visited:
                continue
            visited.add(_key_of(location))
            if isinstance(node.get("/Kids"), pikepdf.Array):
                kids_location = _locate_value(_locate_slot(location, "Kids"), node.Kids)
                stack.extend((kid, _locate_slot(kids_location, index)) for index, kid in enumerate(node.Kids))
            names = node.get("/Names")
            if not isinstance(names, pikepdf.Array):
                continue
            names_location = _locate_value(_locate_slot(location, "Names"), names)
            for index in range(0, len(names) - 1, 2):
                value_slot = _locate_slot(names_location, index + 1)
                value = names[index + 1]
                if source is None:
                    self._add_file_specification(value, _locate_value(value_slot, value))
                    continue
                binding = {"owner_location": catalog_location, "owner_kind": PDF_ACTION_OWNER_KIND_CATALOG,
                           "declaration_location": value_slot, "source": source}
                if isinstance(names[index], pikepdf.String):
                    binding["name_hex"] = bytes(names[index]).hex()
                    name = _decode_text(bytes(names[index]))
                    if name is None:
                        self.gaps.append(f"JavaScript name tree key at {_describe(value_slot)} is not a decodable text string")
                    else:
                        binding["name"] = name
                else:
                    self.gaps.append(f"JavaScript name tree key at {_describe(value_slot)} is not a string")
                self._enqueue(value, value_slot, binding)

    def _bind_slot(self, owner: pikepdf.Dictionary, owner_location: dict, key: str, owner_kind: str) -> None:
        if key in owner:
            slot = _locate_slot(owner_location, key[1:])
            self._enqueue(owner[key], slot, {"owner_location": owner_location, "owner_kind": owner_kind,
                                             "declaration_location": slot, "source": key[1:]})

    def _bind_additional_actions(self, owner: pikepdf.Dictionary, owner_location: dict, owner_kind: str) -> None:
        additional = owner.get("/AA")
        if not isinstance(additional, pikepdf.Dictionary):
            return
        additional_location = _locate_value(_locate_slot(owner_location, "AA"), additional)
        for event, action in additional.items():
            slot = _locate_slot(additional_location, _decode_name(event))
            self._enqueue(action, slot, {"owner_location": owner_location, "owner_kind": owner_kind,
                                         "declaration_location": slot, "source": "AA", "event": _decode_name(event)})

    def _enqueue(self, action: pikepdf.Object, slot: dict, binding: dict) -> None:
        # 只有带 /S 的字典是动作；OpenAction 目的地数组等不造 PDFAction。
        if isinstance(action, pikepdf.Dictionary) and "/S" in action:
            self.pending.append((action, _locate_value(slot, action), binding))

    def _collect_action(self, action: pikepdf.Dictionary, location: dict, binding: dict) -> None:
        key = _key_of(location)
        binding_key = (key, _key_of(binding["owner_location"]), _key_of(binding["declaration_location"]))
        if key in self.actions:
            if binding_key not in self.binding_keys:
                self.binding_keys.add(binding_key)
                self.actions[key]["bindings"].append(binding)
            return
        if not isinstance(action.S, pikepdf.Name):
            self.gaps.append(f"action at {_describe(location)} has a non-name /S")
            return
        self.binding_keys.add(binding_key)
        record = {"location": location, "action_type": _decode_name(str(action.S)), "bindings": [binding]}
        self.actions[key] = record
        # 文件规格字典带 EF 时同时登记嵌入文件。
        if isinstance(action.get("/F"), pikepdf.Dictionary) and "/EF" in action.F:
            self._add_file_specification(action.F, _locate_value(_locate_slot(location, "F"), action.F))
        if record["action_type"] in _TARGET_PARAMETERS:
            # Windows 专属参数写在 /Win 子字典里；Launch 顶层未声明文件时以它为实际参数来源。
            source = action.Win if (record["action_type"] == "Launch" and "/F" not in action
                                    and isinstance(action.get("/Win"), pikepdf.Dictionary)) else action
            target = {}
            for parameter, reading in _TARGET_PARAMETERS[record["action_type"]].items():
                if f"/{parameter}" not in source:
                    continue
                value = _read_parameter(source[f"/{parameter}"], reading)
                if value is None:
                    self.gaps.append(f"parameter {parameter} of action at {_describe(location)} is declared but could not be parsed")
                else:
                    target[parameter] = value
            if target:
                record["target"] = target
        if "/JS" in action:
            script = action.JS
            object_type = "stream" if isinstance(script, pikepdf.Stream) else "string" if isinstance(
                script, pikepdf.String) else None
            if object_type is None:
                self.gaps.append(f"action at {_describe(location)} has /JS that is neither a string nor a stream")
            else:
                self.code_declarations.append({"location": _locate_value(_locate_slot(location, "JS"), script),
                                               "action_location": location, "object_type": object_type})
        if "/Next" in action:
            next_slot = _locate_slot(location, "Next")
            successors = action.Next
            next_binding = {"owner_location": location, "owner_kind": PDF_ACTION_OWNER_KIND_ACTION, "source": "Next"}
            if isinstance(successors, pikepdf.Array):
                successors_location = _locate_value(next_slot, successors)
                for index, successor in enumerate(successors):
                    slot = _locate_slot(successors_location, index)
                    self._enqueue(successor, slot, {**next_binding, "declaration_location": slot})
            else:
                self._enqueue(successors, next_slot, {**next_binding, "declaration_location": next_slot})

    def _add_file_specification(self, specification: pikepdf.Object, location: dict) -> None:
        if not isinstance(specification, pikepdf.Dictionary) or _key_of(location) in self.embedded_objects:
            return
        record = {"location": location}
        self.embedded_objects[_key_of(location)] = record
        for key, field in (("/F", "name"), ("/UF", "unicode_name")):
            if isinstance(specification.get(key), pikepdf.String):
                text = _decode_text(bytes(specification[key]))
                if text is None:
                    self.gaps.append(f"file specification at {_describe(location)} has an undecodable {key[1:]}")
                else:
                    record[field] = text
        embedded = specification.get("/EF")
        if not isinstance(embedded, pikepdf.Dictionary):
            return
        embedded_location = _locate_value(_locate_slot(location, "EF"), embedded)
        record["streams"] = []
        for key, stream in embedded.items():
            if isinstance(stream, pikepdf.Stream):
                record["streams"].append({"source": _decode_name(key), "location": _locate_value(
                    _locate_slot(embedded_location, _decode_name(key)), stream)})
            else:
                self.gaps.append(f"file specification at {_describe(location)} EF entry {_decode_name(key)} is not a stream")
