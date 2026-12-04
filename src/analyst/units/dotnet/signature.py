from collections.abc import Callable, Sequence

from analyst.units.dotnet.cli_format import METADATA_TABLE_TYPEDEF, METADATA_TABLE_TYPEREF, METADATA_TABLE_TYPESPEC

# blob 是样本字节：越界或不合规时读者只置 failed 并交 0 继续走完（循环都按上限有界），由入口一次判定这一项没解出来。
# 解出的类型名只是显示名，身份始终是元数据行的 file_offset。

_PRIMITIVE_TYPE_NAMES = {
    0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte", 0x06: "short", 0x07: "ushort",
    0x08: "int", 0x09: "uint", 0x0A: "long", 0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string",
    0x16: "typedref", 0x18: "IntPtr", 0x19: "UIntPtr", 0x1C: "object",
}
_ELEMENT_PTR = 0x0F
_ELEMENT_BYREF = 0x10
_ELEMENT_VALUETYPE = 0x11
_ELEMENT_CLASS = 0x12
_ELEMENT_VAR = 0x13
_ELEMENT_ARRAY = 0x14
_ELEMENT_GENERICINST = 0x15
_ELEMENT_FNPTR = 0x1B
_ELEMENT_SZARRAY = 0x1D
_ELEMENT_MVAR = 0x1E
_ELEMENT_CMOD_REQD = 0x1F
_ELEMENT_CMOD_OPT = 0x20
_ELEMENT_SENTINEL = 0x41
_ELEMENT_PINNED = 0x45

_FIELD_SIGNATURE_PROLOG = 0x06
_LOCAL_SIGNATURE_PROLOG = 0x07
_ATTRIBUTE_BLOB_PROLOG = b"\x01\x00"
_SERSTRING_NULL = 0xFF
_CALLING_CONVENTION_HAS_THIS = 0x20
_CALLING_CONVENTION_GENERIC = 0x10

# TypeDefOrRef 编码索引的 2 位 tag → metadata 表号（§II.24.2.6）。
_TYPE_DEF_OR_REF_TABLES = (METADATA_TABLE_TYPEDEF, METADATA_TABLE_TYPEREF, METADATA_TABLE_TYPESPEC)

# 敌意 blob 能造出病态嵌套深度与计数；越限即判这一项没解出来。
_MAX_TYPE_DEPTH = 32
_MAX_ITEM_COUNT = 1024

_FIXED_ARGUMENT_WIDTHS = {"bool": 1, "sbyte": 1, "byte": 1, "char": 2, "short": 2, "ushort": 2,
                          "int": 4, "uint": 4, "float": 4, "long": 8, "ulong": 8, "double": 8}

# 规范化 token（table << 24 | rid）→ 类型全名；token 不指向可命名的行时为 None，整份签名随之判为未解出。
_TypeNameResolver = Callable[[int], str | None]


class _BlobReader:
    def __init__(self, data: bytes, resolve_type_name: _TypeNameResolver) -> None:
        self.data = data
        self.resolve_type_name = resolve_type_name
        self.position = 0
        self.failed = False

    def read_byte(self) -> int:
        if self.position >= len(self.data):
            self.failed = True
            return 0
        self.position += 1
        return self.data[self.position - 1]

    def read_bytes(self, count: int) -> bytes:
        if self.position + count > len(self.data):
            self.failed = True
            self.position = len(self.data)
            return b""
        self.position += count
        return self.data[self.position - count:self.position]

    def read_compressed_uint(self) -> int:
        first = self.read_byte()
        if first & 0x80 == 0:
            return first
        if first & 0x40 == 0:
            return ((first & 0x3F) << 8) | self.read_byte()
        # 首字节 ≥ 0xE0 在标准里没有编码（混淆器改写过的 blob 常见），按 4 字节硬读只会顺着错位解出垃圾。
        if first & 0x20:
            self.failed = True
            return 0
        return ((first & 0x1F) << 24) | (self.read_byte() << 16) | (self.read_byte() << 8) | self.read_byte()

    def read_count(self) -> int:
        count = self.read_compressed_uint()
        if count > _MAX_ITEM_COUNT:
            self.failed = True
            return 0
        return count

    def read_type_def_or_ref_name(self) -> str:
        coded = self.read_compressed_uint()
        if coded & 0x03 >= len(_TYPE_DEF_OR_REF_TABLES) or coded >> 2 == 0:
            self.failed = True
            return ""
        type_name = self.resolve_type_name((_TYPE_DEF_OR_REF_TABLES[coded & 0x03] << 24) | (coded >> 2))
        if type_name is None:
            self.failed = True
            return ""
        return type_name

    def read_type_name(self, depth: int) -> str:
        element = self.read_byte()
        if self.failed or depth > _MAX_TYPE_DEPTH:
            self.failed = True
            return ""
        if element in _PRIMITIVE_TYPE_NAMES:
            return _PRIMITIVE_TYPE_NAMES[element]
        if element in (_ELEMENT_CLASS, _ELEMENT_VALUETYPE):
            return self.read_type_def_or_ref_name()
        if element == _ELEMENT_SZARRAY:
            return f"{self.read_type_name(depth + 1)}[]"
        if element == _ELEMENT_PTR:
            return f"{self.read_type_name(depth + 1)}*"
        if element == _ELEMENT_BYREF:
            return f"ref {self.read_type_name(depth + 1)}"
        if element == _ELEMENT_PINNED:
            return f"pinned {self.read_type_name(depth + 1)}"
        if element in (_ELEMENT_CMOD_REQD, _ELEMENT_CMOD_OPT):
            self.read_type_def_or_ref_name()  # 修饰符只影响 ABI，显示名不带它
            return self.read_type_name(depth + 1)
        if element == _ELEMENT_VAR:
            return f"!{self.read_compressed_uint()}"
        if element == _ELEMENT_MVAR:
            return f"!!{self.read_compressed_uint()}"
        if element == _ELEMENT_GENERICINST:
            base_name = self.read_type_name(depth + 1)
            arguments = [self.read_type_name(depth + 1) for _ in range(self.read_count())]
            return f"{base_name}<{', '.join(arguments)}>"
        if element == _ELEMENT_ARRAY:
            base_name = self.read_type_name(depth + 1)
            rank = self.read_compressed_uint()
            for _ in range(2):  # sizes 与 lower bounds 两段，各自带计数
                for _ in range(self.read_count()):
                    self.read_compressed_uint()
            return f"{base_name}[{',' * max(rank - 1, 0)}]"
        if element == _ELEMENT_FNPTR:
            self.read_method_signature(depth + 1)
            return "fnptr"
        if element == _ELEMENT_SENTINEL:
            return "..."
        self.failed = True
        return ""

    def read_method_signature(self, depth: int) -> dict:
        flags = self.read_byte()
        generic_parameter_count = self.read_compressed_uint() if flags & _CALLING_CONVENTION_GENERIC else 0
        parameter_count = self.read_count()
        return {"is_static": not flags & _CALLING_CONVENTION_HAS_THIS,
                "generic_parameter_count": generic_parameter_count,
                "return_type": self.read_type_name(depth),
                "parameter_types": [self.read_type_name(depth) for _ in range(parameter_count)]}


def decode_method_signature(blob: bytes, resolve_type_name: _TypeNameResolver) -> dict[str, object]:  # Result
    """MethodDefSig / MethodRefSig（§II.23.2.1-2）→ True {is_static, generic_parameter_count, return_type,
    parameter_types} / False {}。"""
    reader = _BlobReader(blob, resolve_type_name)
    signature = reader.read_method_signature(0)
    if reader.failed:
        return {"status": False}
    return {"status": True, **signature}


def render_method_signature(signature: dict, method_name: str) -> str:
    generics = f"<{signature['generic_parameter_count']}>" if signature["generic_parameter_count"] else ""
    prefix = "static " if signature["is_static"] else ""
    return f"{prefix}{signature['return_type']} {method_name}{generics}({', '.join(signature['parameter_types'])})"


def render_member_signature(blob: bytes, member_name: str, resolve_type_name: _TypeNameResolver) -> str | None:
    """MemberRef 签名：FieldSig 渲染为字段类型名，否则按方法签名渲染；未解出为 None。"""
    if blob[:1] != bytes([_FIELD_SIGNATURE_PROLOG]):
        decoded = decode_method_signature(blob, resolve_type_name)
        return render_method_signature(decoded, member_name) if decoded["status"] else None
    reader = _BlobReader(blob, resolve_type_name)
    reader.read_byte()
    type_name = reader.read_type_name(0)
    return None if reader.failed else type_name


def decode_type_signature(blob: bytes, resolve_type_name: _TypeNameResolver) -> str | None:
    """TypeSpec（一个裸 Type，§II.23.2.14）的显示名；未解出为 None。"""
    reader = _BlobReader(blob, resolve_type_name)
    type_name = reader.read_type_name(0)
    return None if reader.failed else type_name


def read_generic_type_token(blob: bytes) -> int | None:
    """TypeSpec 签名是 GENERICINST 时交回其泛型类型定义的规范化 token（table << 24 | rid），其余形态为 None。"""
    reader = _BlobReader(blob, lambda token: "")
    if reader.read_byte() != _ELEMENT_GENERICINST or reader.read_byte() not in (_ELEMENT_CLASS, _ELEMENT_VALUETYPE):
        return None
    coded = reader.read_compressed_uint()
    if reader.failed or coded & 0x03 >= len(_TYPE_DEF_OR_REF_TABLES) or coded >> 2 == 0:
        return None
    return (_TYPE_DEF_OR_REF_TABLES[coded & 0x03] << 24) | (coded >> 2)


def decode_local_signature(blob: bytes, resolve_type_name: _TypeNameResolver) -> list[str] | None:
    """LocalVarSig（§II.23.2.6）的逐个局部变量类型名；未解出为 None。"""
    reader = _BlobReader(blob, resolve_type_name)
    if reader.read_byte() != _LOCAL_SIGNATURE_PROLOG:
        return None
    local_types = [reader.read_type_name(0) for _ in range(reader.read_count())]
    return None if reader.failed else local_types


def list_attribute_string_constants(blob: bytes, parameter_types: Sequence[str]) -> list[dict]:
    """自定义属性值 blob（§II.23.3）固定实参里的字符串常量 → [{start: 正文在 blob 内的起点, content: UTF-8 正文字节}]。

    只解 ctor 形参全是定长基元或 string 的前缀：碰到 boxed object / 数组 / enum 这类要先解类型才能定宽的实参就停，
    按错误宽度往下滑读出的「字符串」是错位字节。
    """
    reader = _BlobReader(blob, lambda token: None)
    constants = []
    if reader.read_bytes(2) != _ATTRIBUTE_BLOB_PROLOG:
        return constants
    for parameter_type in parameter_types:
        if parameter_type != "string":
            if parameter_type not in _FIXED_ARGUMENT_WIDTHS:
                return constants
            reader.read_bytes(_FIXED_ARGUMENT_WIDTHS[parameter_type])
        elif blob[reader.position:reader.position + 1] == bytes([_SERSTRING_NULL]):
            reader.read_byte()
        else:
            length = reader.read_compressed_uint()
            start = reader.position
            content = reader.read_bytes(length)
            if content and not reader.failed:
                constants.append({"start": start, "content": content})
        if reader.failed:
            return constants
    return constants
