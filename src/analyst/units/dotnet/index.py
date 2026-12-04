import json
import re
import struct
from pathlib import Path

import dnfile
import pefile
from dncil.cil.body import CilMethodBody
from dncil.cil.body.reader import CilMethodBodyReaderBase
from dncil.cil.enums import OperandType
from dncil.clr.token import Token

from analyst.units.dotnet.cli_format import (
    METADATA_TABLE_FIELD,
    METADATA_TABLE_MEMBERREF,
    METADATA_TABLE_METHODDEF,
    METADATA_TABLE_METHODSPEC,
    METADATA_TABLE_TYPEDEF,
    METADATA_TABLE_TYPEREF,
    METADATA_TABLE_TYPESPEC,
    compute_row_offset,
    locate_embedded_resource,
    open_assembly,
    read_blob,
    read_heap_text,
)
from analyst.units.dotnet.signature import (
    decode_method_signature,
    decode_type_signature,
    list_attribute_string_constants,
    read_generic_type_token,
    render_member_signature,
    render_method_signature,
)

DOTNET_STRING_SOURCE_USER = "user"
DOTNET_STRING_SOURCE_IDENTIFIER = "identifier"
DOTNET_STRING_SOURCE_RESOURCE_NAME = "resource_name"
DOTNET_STRING_SOURCE_ATTRIBUTE_VALUE = "attribute_value"
DOTNET_INDEX_TARGET_TYPE = "type"
DOTNET_INDEX_TARGET_METHOD = "method"
DOTNET_INDEX_TARGET_STRING = "string"
DOTNET_INDEX_TARGET_METADATA = "metadata"
DOTNET_INDEX_TARGET_RESOURCE = "resource"
DOTNET_INDEX_AREA_TYPES = "types"
DOTNET_INDEX_AREA_METHODS = "methods"
DOTNET_INDEX_AREA_REFERENCES = "references"
DOTNET_INDEX_AREA_STRINGS = "strings"
DOTNET_INDEX_AREA_METADATA = "metadata"
DOTNET_INDEX_AREA_RESOURCES = "resources"

DOTNET_XREF_TO = "to"
DOTNET_XREF_FROM = "from"
DOTNET_XREF_BOTH = "both"
DOTNET_XREF_DIRECTIONS = frozenset({DOTNET_XREF_TO, DOTNET_XREF_FROM, DOTNET_XREF_BOTH})
DOTNET_METHOD_VIEW_IL = "il"
DOTNET_METHOD_VIEW_SOURCE = "source"
DOTNET_METHOD_VIEWS = frozenset({DOTNET_METHOD_VIEW_IL, DOTNET_METHOD_VIEW_SOURCE})
DOTNET_EXCEPTION_CATCH = "catch"
DOTNET_EXCEPTION_FINALLY = "finally"
DOTNET_EXCEPTION_FAULT = "fault"
DOTNET_EXCEPTION_FILTER = "filter"
DOTNET_XREF_RELATION_CALL = "call"
DOTNET_XREF_RELATION_READ = "read"
DOTNET_XREF_RELATION_WRITE = "write"
DOTNET_METADATA_ASSEMBLY_REFERENCE = "assembly_reference"
DOTNET_METADATA_MEMBER_REFERENCE = "member_reference"
DOTNET_METADATA_FIELD = "field"
DOTNET_METADATA_PROPERTY = "property"
DOTNET_METADATA_EVENT = "event"
DOTNET_METADATA_PINVOKE = "pinvoke"
DOTNET_METADATA_CUSTOM_ATTRIBUTE = "custom_attribute"
DOTNET_METADATA_KINDS = frozenset({DOTNET_METADATA_ASSEMBLY_REFERENCE,
                                   DOTNET_METADATA_MEMBER_REFERENCE, DOTNET_METADATA_FIELD,
                                   DOTNET_METADATA_PROPERTY, DOTNET_METADATA_EVENT, DOTNET_METADATA_PINVOKE,
                                   DOTNET_METADATA_CUSTOM_ATTRIBUTE})

_INDEX_FILE_SUFFIX = ".dotnet-index.json"

_USER_STRING_TOKEN_TABLE = 0x70
# dncil 按操作数类型解码：这五种是元数据 Token，InlineString 是用户字符串 Token（表号 0x70）。
IL_TOKEN_OPERAND_TYPES = frozenset({OperandType.InlineField, OperandType.InlineMethod, OperandType.InlineSig,
                                    OperandType.InlineTok, OperandType.InlineType, OperandType.InlineString})

# 引用扫描上限：正常程序集远达不到；撞上即把未扫描的尾部记进 incomplete_coverage。
_MAX_INSTRUCTIONS = 5_000_000
_MAX_REFERENCES = 1_000_000
_MAX_NESTING_DEPTH = 64
_MAX_EXCEPTION_SECTION_BYTES = 256 * 1024
_METHOD_HEADER_FORMAT_MASK = 0x03
_METHOD_HEADER_TINY = 0x02
# 编译器生成的状态机 / 闭包命名（`<Source>d__12`、`<Source>b__3_0`）是接回源方法的唯一确定性线索。
_COMPILER_GENERATED_PATTERN = re.compile(r"^<([^>]+)>[a-z]+__")

def build_dotnet_index_path(work_dir: Path, md5: str) -> Path:
    return work_dir / f"{md5}{_INDEX_FILE_SUFFIX}"


def decode_method_body(data: bytes, il_file_offset: int) -> CilMethodBody | None:
    """按文件偏移解码方法体；指令 offset 直接是文件坐标。样本字节不成方法体时为 None。"""
    try:
        return CilMethodBody(_FileBodyReader(data, il_file_offset))
    except Exception:
        # dncil 对不成方法体的样本字节抛出的异常种类不定，都是该库的已知失败面。
        return None


def build_dotnet_index(content_path: str, staging_path: str, source_paths: dict[str, str]) -> dict[str, object]:  # Result
    try:
        parsed = open_assembly(content_path)
    except Exception as error:
        # dnfile / pefile 对畸形头与元数据抛出的异常种类不定，都是该库的已知失败面。
        return {"status": False, "detail": f"the assembly cannot be parsed, managed index not built: {type(error).__name__}: {error}"}
    try:
        if parsed.net is None or parsed.net.mdtables is None:
            return {"status": False, "detail": "the assembly has no parsable CLI metadata tables, managed index not built"}
        index_data = _IndexBuilder(parsed, source_paths).build_index_data()
    finally:
        parsed.close()
    with open(staging_path, "w", encoding="utf-8") as staging_file:
        json.dump(index_data, staging_file, ensure_ascii=False)
    return {"status": True}


def read_dotnet_index(work_dir: Path, md5: str) -> dict | None:
    index_path = build_dotnet_index_path(work_dir, md5)
    if not index_path.is_file():
        return None
    with index_path.open(encoding="utf-8") as index_file:
        return json.load(index_file)


def check_dotnet_index_file(staging_path: Path) -> bool:
    """构建回执未确认时的接收判据：构建器一次 json.dump 写出整个对象，完整解析即写者已写完。"""
    try:
        json.loads(staging_path.read_bytes())
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return True


# ═══════════════════ 元数据读取 ═══════════════════

def _read_rows(tables: object, table_name: str) -> list:
    table = getattr(tables, table_name, None)
    return table.rows if table is not None else []


def _read_referenced_row(reference: object) -> object | None:
    # dnfile 的 .row 对表外行号直接 IndexError：先按行数判，表外引用就是没有这一行。
    if reference is None or reference.table is None or not 1 <= reference.row_index <= reference.table.num_rows:
        return None
    return reference.row


def _build_member_owners(rows: list, list_attribute: str, read_owner) -> dict[int, int]:
    """成员 rid → 所属 TypeDef rid；TypeDef.MethodList / FieldList、PropertyMap / EventMap 的区间由 dnfile 展开。"""
    owners: dict[int, int] = {}
    for position, row in enumerate(rows, start=1):
        owner = read_owner(position, row)
        if owner is None:
            continue
        for member in getattr(row, list_attribute) or []:
            owners.setdefault(member.row_index, owner)
    return owners


class _FileBodyReader(CilMethodBodyReaderBase):
    """tell() 即绝对文件偏移。读取止于方法头声明的正文末尾再加异常节余量：dncil 不给 switch 目标数设界，
    敌意计数会让一条指令读到文件尾；越界读交回短块，dncil 据此判 MethodBodyFormatError。"""

    def __init__(self, data: bytes, file_offset: int) -> None:
        self.data = data
        self.position = file_offset
        header = data[file_offset:file_offset + 8]
        if header[:1] and header[0] & _METHOD_HEADER_FORMAT_MASK == _METHOD_HEADER_TINY:
            self.limit = file_offset + 1 + (header[0] >> 2)
        else:
            header_size = (header[1] >> 4) * 4 if len(header) == 8 else 0
            self.limit = file_offset + header_size + int.from_bytes(header[4:8], "little") + _MAX_EXCEPTION_SECTION_BYTES

    def read(self, count: int) -> bytes:
        chunk = self.data[self.position:min(self.position + count, self.limit)]
        self.position += count
        return chunk

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int) -> int:
        self.position = offset
        return self.position

    def read_inline_switch(self, instruction: object) -> tuple[list[int], bytes]:
        # dncil 原实现逐个目标拼接 bytes，目标数一大就是平方开销；语义不变，一次读完再解。
        count, count_bytes = self.read_uint32()
        raw = self.read(count * 4)
        after = instruction.offset + instruction.opcode.size + 4 + count * 4
        return [after + value for (value,) in struct.iter_unpack("<i", raw[:len(raw) - len(raw) % 4])], count_bytes + raw


# ═══════════════════ 构建 ═══════════════════

class _IndexBuilder:
    """一次构建的中间查表（rid ↔ file_offset、名字）只活在本次构建里；快照只存定位与关系事实。"""

    def __init__(self, parsed: dnfile.dnPE, source_paths: dict[str, str]) -> None:
        self.parsed = parsed
        self.data = parsed.__data__
        self.net = parsed.net
        self.tables = parsed.net.mdtables
        self.type_definitions = _read_rows(self.tables, "TypeDef")
        self.method_definitions = _read_rows(self.tables, "MethodDef")
        self.member_references = _read_rows(self.tables, "MemberRef")
        self.fields = _read_rows(self.tables, "Field")
        self.nesting = {row.NestedClass.row_index: row.EnclosingClass.row_index
                        for row in _read_rows(self.tables, "NestedClass")
                        if row.NestedClass is not None and row.EnclosingClass is not None}
        # 规范化 TypeDef / TypeRef / TypeSpec token → 类型全名；嵌套类型写成 `Outer/Inner`，名字解不全的类型缺席。
        type_references = _read_rows(self.tables, "TypeRef")
        self.type_names: dict[int, str] = {}
        for position in range(1, len(self.type_definitions) + 1):
            name = self._build_nested_name(position, self.type_definitions, self.nesting.get)
            if name is not None:
                self.type_names[(METADATA_TABLE_TYPEDEF << 24) | position] = name
        for position in range(1, len(type_references) + 1):
            name = self._build_nested_name(position, type_references, lambda row_index: _read_type_ref_outer(
                type_references[row_index - 1]))
            if name is not None:
                self.type_names[(METADATA_TABLE_TYPEREF << 24) | position] = name
        for position, row in enumerate(_read_rows(self.tables, "TypeSpec"), start=1):
            name = decode_type_signature(read_blob(row.Signature), self.type_names.get)
            if name is not None:
                self.type_names[(METADATA_TABLE_TYPESPEC << 24) | position] = name
        self.source_paths_by_key = {original_path.lower(): file_path for original_path, file_path in source_paths.items()}
        self.method_owners = _build_member_owners(self.type_definitions, "MethodList", lambda position, row: position)
        # TypeSpec rid → 泛型实例的泛型类型定义 token；IL 与 MemberRef 经它连回本程序集的 TypeDef 或外部 TypeRef。
        self.generic_type_tokens = {position: token for position, row in enumerate(_read_rows(self.tables, "TypeSpec"), start=1)
                                    for token in [read_generic_type_token(read_blob(row.Signature))] if token is not None}
        # 连回本程序集定义的 MemberRef 偏移 → 定义目标 {target_kind, target_file_offset}。
        self.member_definitions: dict[int, dict] = {}
        self.gaps: dict[tuple[str, str], int] = {}
        self.type_offsets: set[int] = set()
        self.method_owners_by_offset: dict[int, int] = {}
        self.metadata_offsets: set[int] = set()
        self.string_offsets_by_heap_index: dict[int, int] = {}
        self.string_values_by_offset: dict[int, str] = {}
        self.resource_offsets_by_name: dict[str, int] = {}

    def build_index_data(self) -> dict:
        # 各节按此顺序构建：后面的节读前面写入的 self 查表（方法归属、元数据偏移、字符串、MemberRef 定义），
        # 缺口也按出现顺序落盘。
        # ── 类型 ──
        types = []
        for position in range(1, len(self.type_definitions) + 1):
            type_name = self.type_names.get((METADATA_TABLE_TYPEDEF << 24) | position)
            if type_name is None:
                self._add_gap(DOTNET_INDEX_AREA_TYPES, "{count} TypeDef names could not be fully read as UTF-8, not indexed")
                continue
            type_record = {"file_offset": self._compute_offset("TypeDef", position), "type_name": type_name}
            # ilspycmd project 模式每个顶层类型写 `<命名空间>/<去掉泛型元数的类型名>.cs`，嵌套类型在外层类型的文件里；
            # 同名类型按大小写不敏感合并进同一文件。按该规则在本次实际发布的原输出路径中查找；
            # 外层行号与 _build_nested_name 同一判据，名字已取全说明链上无环。
            top_level = position
            while top_level in self.nesting and 1 <= self.nesting[top_level] <= len(self.type_definitions):
                top_level = self.nesting[top_level]
            top_level_row = self.type_definitions[top_level - 1]
            top_level_name = read_heap_text(top_level_row.TypeName).split("`")[0]
            namespace = read_heap_text(top_level_row.TypeNamespace)
            source_path = self.source_paths_by_key.get(
                (f"{namespace}/{top_level_name}.cs" if namespace else f"{top_level_name}.cs").lower())
            if source_path is not None:
                type_record["source_path"] = source_path
            self.type_offsets.add(type_record["file_offset"])
            types.append(type_record)

        # ── 方法 ──
        methods = []
        for position, row in enumerate(self.method_definitions, start=1):
            method_name = read_heap_text(row.Name)
            if (position not in self.method_owners or (METADATA_TABLE_TYPEDEF << 24) | self.method_owners[position] not in self.type_names
                    or method_name is None):
                self._add_gap(DOTNET_INDEX_AREA_METHODS, "the name or declaring type of {count} MethodDefs could not be obtained, not indexed")
                continue
            method_signature = decode_method_signature(read_blob(row.Signature), self.type_names.get)
            if not method_signature["status"]:
                self._add_gap(DOTNET_INDEX_AREA_METHODS, "the signature blobs of {count} MethodDefs could not be decoded, not indexed")
                continue
            owner = self.method_owners[position]
            method = {"file_offset": self._compute_offset("MethodDef", position), "method_name": method_name,
                      "signature": render_method_signature(method_signature, method_name),
                      "declaring_type_file_offset": self._compute_offset("TypeDef", owner)}
            if row.Rva and row.ImplFlags.miIL and not row.ImplFlags.miRuntime:
                try:
                    method["il_file_offset"] = self.parsed.get_offset_from_rva(row.Rva)
                except pefile.PEFormatError:
                    self._add_gap(DOTNET_INDEX_AREA_METHODS, "the method body RVAs of {count} MethodDefs fall outside the file, no IL body")
            self.method_owners_by_offset[method["file_offset"]] = owner
            methods.append(method)

        # ── metadata ──
        field_owners = _build_member_owners(self.type_definitions, "FieldList", lambda position, row: position)
        assembly_references = []
        for position, row in enumerate(_read_rows(self.tables, "AssemblyRef"), start=1):
            assembly_name = read_heap_text(row.Name)
            if assembly_name is None:
                self._add_gap(DOTNET_INDEX_AREA_METADATA, "the names of {count} AssemblyRefs could not be obtained, not indexed")
                continue
            assembly_references.append({"file_offset": self._compute_offset("AssemblyRef", position), "assembly_name": assembly_name,
                                        "version": f"{row.MajorVersion}.{row.MinorVersion}.{row.BuildNumber}.{row.RevisionNumber}"})
        member_references = []
        for position, row in enumerate(self.member_references, start=1):
            member_name = read_heap_text(row.Name)
            declaring_type_name = self._read_reference_name(row.Class)
            if member_name is None or declaring_type_name is None:
                self._add_gap(DOTNET_INDEX_AREA_METADATA, "the name or declaring type of {count} MemberRefs could not be obtained, not indexed")
                continue
            member_reference = {"file_offset": self._compute_offset("MemberRef", position), "member_name": member_name,
                                "declaring_type_name": declaring_type_name}
            blob = read_blob(row.Signature)
            if blob:
                member_signature = render_member_signature(blob, member_name, self.type_names.get)
                if member_signature is None:
                    self._add_gap(DOTNET_INDEX_AREA_METADATA, "the signature blobs of {count} MemberRefs could not be decoded, these entries have no signature")
                else:
                    member_reference["signature"] = member_signature
            member_references.append(member_reference)
        owned_fields = self._build_owned_members("Field", field_owners)
        owned_properties = self._build_owned_members("Property", _build_member_owners(
            _read_rows(self.tables, "PropertyMap"), "PropertyList", _read_map_parent))
        owned_events = self._build_owned_members("Event", _build_member_owners(
            _read_rows(self.tables, "EventMap"), "EventList", _read_map_parent))
        pinvokes = []
        for position, row in enumerate(_read_rows(self.tables, "ImplMap"), start=1):
            forwarded = row.MemberForwarded
            if _read_referenced_row(forwarded) is None or forwarded.table.number != METADATA_TABLE_METHODDEF:
                continue  # 只有托管方法能是 P/Invoke 声明；字段转发在托管代码里没有调用点
            method_file_offset = self._compute_offset("MethodDef", forwarded.row_index)
            module_row = _read_referenced_row(row.ImportScope)
            module_name = None if module_row is None else read_heap_text(module_row.Name)
            entry_point = read_heap_text(row.ImportName)
            if module_name is None or entry_point is None or method_file_offset not in self.method_owners_by_offset:
                self._add_gap(DOTNET_INDEX_AREA_METADATA, "the module, entry name or managed method of {count} ImplMaps could not be obtained, not indexed")
                continue
            pinvokes.append({"file_offset": self._compute_offset("ImplMap", position), "module_name": module_name,
                             "entry_point": entry_point, "method_file_offset": method_file_offset})
        custom_attributes = []
        for position, row in enumerate(_read_rows(self.tables, "CustomAttribute"), start=1):
            attribute_parent = row.Parent
            attribute_type = self._read_attribute_type(row.Type)
            attribute_owner_name = self._read_reference_name(attribute_parent)
            if attribute_type is None or attribute_owner_name is None:
                self._add_gap(DOTNET_INDEX_AREA_METADATA, "the attribute type or owner of {count} CustomAttributes could not be obtained, not indexed")
                continue
            custom_attributes.append({"file_offset": self._compute_offset("CustomAttribute", position),
                                      "attribute_type": attribute_type,
                                      "owner_file_offset": compute_row_offset(attribute_parent.table, attribute_parent.row_index),
                                      "owner_kind": attribute_parent.table.name, "name": attribute_owner_name})
        metadata = {
            DOTNET_METADATA_ASSEMBLY_REFERENCE: assembly_references,
            DOTNET_METADATA_MEMBER_REFERENCE: member_references,
            DOTNET_METADATA_FIELD: owned_fields,
            DOTNET_METADATA_PROPERTY: owned_properties,
            DOTNET_METADATA_EVENT: owned_events,
            DOTNET_METADATA_PINVOKE: pinvokes,
            DOTNET_METADATA_CUSTOM_ATTRIBUTE: custom_attributes,
        }
        self.metadata_offsets.update(record["file_offset"] for records in metadata.values() for record in records)

        # ── resources ──
        embedded = []
        linked = []
        for position, row in enumerate(_read_rows(self.tables, "ManifestResource"), start=1):
            resource_name = read_heap_text(row.Name)
            if row.Implementation is not None:
                implementation_row = _read_referenced_row(row.Implementation)
                linked_file = None if implementation_row is None else read_heap_text(implementation_row.Name)
                if resource_name is None or linked_file is None:
                    self._add_gap(DOTNET_INDEX_AREA_RESOURCES, "the name or target of {count} linked resources could not be obtained, not indexed")
                    continue
                linked.append({"file_offset": self._compute_offset("ManifestResource", position), "name": resource_name,
                               "linked_file": linked_file})
                self.resource_offsets_by_name.setdefault(resource_name, linked[-1]["file_offset"])
                continue
            location = locate_embedded_resource(self.parsed, row.Offset)
            if resource_name is None or not location["status"]:
                self._add_gap(DOTNET_INDEX_AREA_RESOURCES, "for {count} embedded resources the name could not be obtained or the length header and body fall outside the file, not indexed")
                continue
            embedded.append({"file_offset": location["file_offset"], "name": resource_name, "byte_size": location["byte_size"]})
            self.resource_offsets_by_name.setdefault(resource_name, location["file_offset"])
        resources = {"embedded": embedded, "linked": linked}

        # ── strings ──
        user_strings = []
        user_string_heap = self.net.user_strings
        if user_string_heap is not None:
            heap_index = 1  # 下标 0 恒是空串占位
            while heap_index < len(user_string_heap.__data__):
                if user_string_heap.__data__[heap_index] == 0:
                    heap_index += 1  # 空串与尾部对齐填充：长度前缀为 0，没有正文
                    continue
                item = user_string_heap.get(heap_index)
                if item is None:
                    self._add_gap(DOTNET_INDEX_AREA_STRINGS, "{count} length prefixes at the tail of the #US heap could not be decoded, the rest is not indexed")
                    break
                payload = item.value_bytes()
                value = self._decode_string(payload, "utf-16le") if payload else None
                if value is not None:
                    file_offset = user_string_heap.file_offset + heap_index + item.item_size.raw_size
                    self.string_offsets_by_heap_index[heap_index] = file_offset
                    user_strings.append({"file_offset": file_offset, "byte_size": len(payload), "value": value,
                                         "encoding": "utf-16le", "source": DOTNET_STRING_SOURCE_USER})
                heap_index += item.raw_size
        identifier_strings = []
        identifier_heap = self.net.strings
        if identifier_heap is not None:
            resource_name_offsets = {identifier_heap.get_file_offset(row.Name.rva)
                                     for row in _read_rows(self.tables, "ManifestResource") if row.Name is not None}
            heap_bytes = bytes(identifier_heap.__data__)
            start = 0
            while start < len(heap_bytes):
                end = heap_bytes.find(b"\x00", start)
                end = len(heap_bytes) if end < 0 else end
                value = self._decode_string(heap_bytes[start:end], "utf-8") if end > start else None
                if value is not None:
                    file_offset = identifier_heap.file_offset + start
                    identifier_strings.append({"file_offset": file_offset, "byte_size": end - start, "value": value, "encoding": "utf-8",
                                               "source": (DOTNET_STRING_SOURCE_RESOURCE_NAME if file_offset in resource_name_offsets
                                                          else DOTNET_STRING_SOURCE_IDENTIFIER)})
                start = end + 1
        attribute_strings = []
        blobs = self.net.blobs
        if blobs is not None:
            parameter_types_by_constructor: dict[tuple[int, int], list[str]] = {}
            seen_offsets: set[int] = set()
            for row in _read_rows(self.tables, "CustomAttribute"):
                constructor = row.Type
                constructor_row = _read_referenced_row(constructor)
                if constructor_row is None or row.Value is None:
                    continue
                constructor_key = (constructor.table.number, constructor.row_index)
                if constructor_key not in parameter_types_by_constructor:
                    constructor_signature = decode_method_signature(read_blob(constructor_row.Signature), self.type_names.get)
                    parameter_types_by_constructor[constructor_key] = (constructor_signature["parameter_types"]
                                                                       if constructor_signature["status"] else [])
                value_offset = blobs.get_file_offset(row.Value.rva) + row.Value.item_size.raw_size
                for constant in list_attribute_string_constants(read_blob(row.Value),
                                                                parameter_types_by_constructor[constructor_key]):
                    file_offset = value_offset + constant["start"]
                    # #Blob 堆按内容去重：多条特性共用同一份值 blob 时，同一坐标只记一条。
                    if file_offset in seen_offsets:
                        continue
                    seen_offsets.add(file_offset)
                    value = self._decode_string(constant["content"], "utf-8")
                    if value is not None:
                        attribute_strings.append({"file_offset": file_offset, "byte_size": len(constant["content"]), "value": value,
                                                  "encoding": "utf-8", "source": DOTNET_STRING_SOURCE_ATTRIBUTE_VALUE})
        strings = [*user_strings, *identifier_strings, *attribute_strings]
        self.string_values_by_offset = {record["file_offset"]: record["value"] for record in strings}

        # ── MemberRef → 定义 ──
        # 父为本程序集泛型类型实例（TypeSpec → TypeDef）的 MemberRef → 该 TypeDef 内名称与签名 blob 都相同的唯一
        # MethodDef / Field。泛型实例成员与定义共用 !n 形式的签名，按 §II.22.25 的解析规则逐字节比对；不唯一或找不到就不连。
        # 引用节经 _resolve_operand_targets 读 self.member_definitions，必须先于它。
        # 已索引的方法与字段都有所属类型：键是 (所属 TypeDef rid, 名称, 签名 blob)。
        owned: dict[tuple, list[dict]] = {}
        for position, row in enumerate(self.method_definitions, start=1):
            offset = self._compute_offset("MethodDef", position)
            if offset in self.method_owners_by_offset:
                owned.setdefault((self.method_owners_by_offset[offset], read_heap_text(row.Name), read_blob(row.Signature)),
                                 []).append({"target_kind": DOTNET_INDEX_TARGET_METHOD, "target_file_offset": offset})
        for position, row in enumerate(self.fields, start=1):
            offset = self._compute_offset("Field", position)
            if offset in self.metadata_offsets:
                owned.setdefault((field_owners[position], read_heap_text(row.Name), read_blob(row.Signature)),
                                 []).append({"target_kind": DOTNET_INDEX_TARGET_METADATA, "target_file_offset": offset})
        member_definitions = []
        for position, row in enumerate(self.member_references, start=1):
            parent = row.Class
            if parent is None or parent.table is None or parent.table.number != METADATA_TABLE_TYPESPEC:
                continue
            generic_token = self.generic_type_tokens.get(parent.row_index)
            member_offset = self._compute_offset("MemberRef", position)
            if generic_token is None or generic_token >> 24 != METADATA_TABLE_TYPEDEF or member_offset not in self.metadata_offsets:
                continue
            matches = owned.get((generic_token & 0xFFFFFF, read_heap_text(row.Name), read_blob(row.Signature)), [])
            if len(matches) == 1:
                self.member_definitions[member_offset] = matches[0]
                member_definitions.append({"member_reference_file_offset": member_offset,
                                           "definition_file_offset": matches[0]["target_file_offset"]})

        # ── 引用 ──
        references = []
        instruction_count = 0
        for method in methods:
            if "il_file_offset" not in method:
                continue
            if instruction_count >= _MAX_INSTRUCTIONS or len(references) >= _MAX_REFERENCES:
                self._add_gap(DOTNET_INDEX_AREA_REFERENCES,
                              f"decoded instructions or references reached the index limit ({_MAX_INSTRUCTIONS} instructions / {_MAX_REFERENCES} "
                              "references), the {count} method bodies after that were not scanned")
                continue
            body = decode_method_body(self.data, method["il_file_offset"])
            if body is None:
                self._add_gap(DOTNET_INDEX_AREA_REFERENCES, "the IL of {count} method bodies could not be decoded, their references are not indexed")
                continue
            instruction_count += len(body.instructions)
            for instruction in body.instructions:
                if instruction.opcode.operand_type not in IL_TOKEN_OPERAND_TYPES:
                    continue
                for target in self._resolve_operand_targets(instruction.operand):
                    references.append({"source_method_file_offset": method["file_offset"],
                                       "instruction_file_offset": instruction.offset, **target, "opcode": instruction.mnemonic})

        # ── 跨记录关系 ──
        # 外部 MemberRef → 声明它的 AssemblyRef：沿 TypeRef 的 ResolutionScope（含嵌套类型链）走到程序集；
        # 父为泛型实例（TypeSpec）时先取其泛型类型定义，定义是 TypeRef 才继续。
        type_references = _read_rows(self.tables, "TypeRef")
        member_scopes = []
        for position, row in enumerate(self.member_references, start=1):
            parent = row.Class
            if parent is None or parent.table is None:
                continue
            if parent.table.number == METADATA_TABLE_TYPESPEC:
                generic_token = self.generic_type_tokens.get(parent.row_index)
                if generic_token is None or generic_token >> 24 != METADATA_TABLE_TYPEREF:
                    continue
                row_index = generic_token & 0xFFFFFF
            elif parent.table.number == METADATA_TABLE_TYPEREF:
                row_index = parent.row_index
            else:
                continue
            for _ in range(_MAX_NESTING_DEPTH):
                scope = type_references[row_index - 1].ResolutionScope if 1 <= row_index <= len(type_references) else None
                if scope is None or scope.table is None or scope.table.number != METADATA_TABLE_TYPEREF:
                    break
                row_index = scope.row_index
            if scope is None or scope.table is None or scope.table.name != "AssemblyRef":
                continue
            member_offset = self._compute_offset("MemberRef", position)
            assembly_offset = compute_row_offset(scope.table, scope.row_index)
            if member_offset in self.metadata_offsets and assembly_offset in self.metadata_offsets:
                member_scopes.append({"member_reference_file_offset": member_offset,
                                      "assembly_reference_file_offset": assembly_offset})
        # 编译器生成方法 → 源方法。接不回去的不留条目：宁可没有这条关联，也不给猜出来的源方法。
        offsets_by_type: dict[int, dict[str, int]] = {}
        for method in methods:
            offsets_by_type.setdefault(self.method_owners_by_offset[method["file_offset"]], {}).setdefault(
                method["method_name"], method["file_offset"])
        source_links = []
        for method in methods:
            owner = self.method_owners_by_offset[method["file_offset"]]
            for candidate in (read_heap_text(self.type_definitions[owner - 1].TypeName), method["method_name"]):
                matched = _COMPILER_GENERATED_PATTERN.match(candidate)
                if matched is None:
                    continue
                source_offset = offsets_by_type.get(self.nesting.get(owner, owner), {}).get(matched.group(1))
                if source_offset is not None and source_offset != method["file_offset"]:
                    source_links.append({"generated_method_file_offset": method["file_offset"],
                                         "source_method_file_offset": source_offset})
                break
        return {
            "types": types,
            "methods": methods,
            "references": references,
            "strings": strings,
            "metadata": metadata,
            "resources": resources,
            "member_scopes": member_scopes,
            "member_definitions": member_definitions,
            "source_links": source_links,
            "incomplete_coverage": [{"area": area, "reason": reason.format(count=count)}
                                    for (area, reason), count in self.gaps.items()],
        }

    def _add_gap(self, area: str, reason: str) -> None:
        # 同一种缺口逐项计数、只出一条；reason 里的 {count} 在落盘时填成总数。
        self.gaps[(area, reason)] = self.gaps.get((area, reason), 0) + 1

    def _compute_offset(self, table_name: str, row_index: int) -> int:
        return compute_row_offset(getattr(self.tables, table_name), row_index)

    # ── 名字 ──

    @staticmethod
    def _build_nested_name(row_index: int, rows: list, read_outer_row_index) -> str | None:
        parts = []
        # 敌意 NestedClass 可以成环：深度越限即名字取不全；外层行号不在表内就当顶层类型。
        for _ in range(_MAX_NESTING_DEPTH):
            row = rows[row_index - 1]
            name = read_heap_text(row.TypeName)
            outer_row_index = read_outer_row_index(row_index)
            if name is None:
                return None
            if outer_row_index is None or not 1 <= outer_row_index <= len(rows):
                namespace = read_heap_text(row.TypeNamespace)
                if namespace is None:
                    return None
                parts.append(f"{namespace}.{name}" if namespace else name)
                return "/".join(reversed(parts))
            parts.append(name)
            row_index = outer_row_index
        return None

    def _read_reference_name(self, reference: object) -> str | None:
        """TypeDefOrRef / MemberRefParent / HasCustomAttribute 等编码索引所指行的显示名。"""
        if _read_referenced_row(reference) is None:
            return None
        table_number = reference.table.number
        if table_number in (METADATA_TABLE_TYPEDEF, METADATA_TABLE_TYPEREF, METADATA_TABLE_TYPESPEC):
            return self.type_names.get((table_number << 24) | reference.row_index)
        if table_number == METADATA_TABLE_METHODDEF:
            if reference.row_index not in self.method_owners:
                return None
            type_name = self.type_names.get((METADATA_TABLE_TYPEDEF << 24) | self.method_owners[reference.row_index])
            method_name = read_heap_text(reference.row.Name)
            return None if type_name is None or method_name is None else f"{type_name}::{method_name}"
        name_item = getattr(reference.row, "Name", None)
        # 没有 Name 列的行（DeclSecurity、MethodSpec 等）只能以表名与行号称呼。
        return read_heap_text(name_item) if name_item is not None else f"{reference.table.name}#{reference.row_index}"

    # ── metadata ──

    def _build_owned_members(self, table_name: str, owners: dict[int, int]) -> list[dict]:
        records = []
        for position, row in enumerate(_read_rows(self.tables, table_name), start=1):
            name = read_heap_text(row.Name)
            if position not in owners or (METADATA_TABLE_TYPEDEF << 24) | owners[position] not in self.type_names or name is None:
                self._add_gap(DOTNET_INDEX_AREA_METADATA, f"the name or declaring type of {{count}} {table_name} rows could not be obtained, not indexed")
                continue
            records.append({"file_offset": self._compute_offset(table_name, position), "name": name,
                            "declaring_type_file_offset": self._compute_offset("TypeDef", owners[position])})
        return records

    def _read_attribute_type(self, constructor: object) -> str | None:
        constructor_row = _read_referenced_row(constructor)
        if constructor_row is None:
            return None
        if constructor.table.number == METADATA_TABLE_METHODDEF:
            if constructor.row_index not in self.method_owners:
                return None
            return self.type_names.get((METADATA_TABLE_TYPEDEF << 24) | self.method_owners[constructor.row_index])
        return self._read_reference_name(constructor_row.Class)

    # ── strings ──

    def _decode_string(self, payload: bytes, encoding: str) -> str | None:
        try:
            return payload.decode(encoding)
        except UnicodeDecodeError:
            self._add_gap(DOTNET_INDEX_AREA_STRINGS, f"{{count}} strings could not be strictly decoded as {encoding}, not indexed")
            return None

    # ── references ──

    def _resolve_operand_targets(self, token: Token) -> list[dict]:  # [{target_kind, target_file_offset}]
        table_number = token.table
        row_index = token.rid
        if table_number == _USER_STRING_TOKEN_TABLE:
            string_offset = self.string_offsets_by_heap_index.get(row_index)
            if string_offset is None:
                return []
            targets = [{"target_kind": DOTNET_INDEX_TARGET_STRING, "target_file_offset": string_offset}]
            resource_offset = self.resource_offsets_by_name.get(self.string_values_by_offset[string_offset])
            if resource_offset is not None:
                # 资源只能按名字取用：ldstr 恰好是某条清单资源的名字，这一处同时是对该资源的引用。
                targets.append({"target_kind": DOTNET_INDEX_TARGET_RESOURCE, "target_file_offset": resource_offset})
            return targets
        if table_number == METADATA_TABLE_TYPESPEC:
            token = self.generic_type_tokens.get(row_index)
            if token is None or token >> 24 != METADATA_TABLE_TYPEDEF:
                return []
            table_number, row_index = METADATA_TABLE_TYPEDEF, token & 0xFFFFFF
        if table_number == METADATA_TABLE_METHODSPEC:
            method_specifications = _read_rows(self.tables, "MethodSpec")
            underlying = method_specifications[row_index - 1].Method if 1 <= row_index <= len(method_specifications) else None
            if underlying is None or underlying.table is None:
                return []
            table_number = underlying.table.number
            row_index = underlying.row_index
        target = {
            METADATA_TABLE_METHODDEF: ("MethodDef", DOTNET_INDEX_TARGET_METHOD, self.method_owners_by_offset),
            METADATA_TABLE_MEMBERREF: ("MemberRef", DOTNET_INDEX_TARGET_METADATA, self.metadata_offsets),
            METADATA_TABLE_FIELD: ("Field", DOTNET_INDEX_TARGET_METADATA, self.metadata_offsets),
            METADATA_TABLE_TYPEDEF: ("TypeDef", DOTNET_INDEX_TARGET_TYPE, self.type_offsets),
        }.get(table_number)
        if target is None or row_index < 1:
            return []
        target_file_offset = self._compute_offset(target[0], row_index)
        targets = [{"target_kind": target[1], "target_file_offset": target_file_offset}] if target_file_offset in target[2] else []
        definition = self.member_definitions.get(target_file_offset) if table_number == METADATA_TABLE_MEMBERREF else None
        return [*targets, definition] if definition is not None else targets


def _read_type_ref_outer(row: object) -> int | None:
    scope = row.ResolutionScope
    if scope is None or scope.table is None or scope.table.number != METADATA_TABLE_TYPEREF:
        return None
    return scope.row_index


def _read_map_parent(position: int, row: object) -> int | None:
    return None if row.Parent is None else row.Parent.row_index
