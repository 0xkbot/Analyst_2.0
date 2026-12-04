# 函数 worker 侧：Delphi VMT / typeinfo / 方法表采集（docs/modules/L4-units/native/formats/parse.md「原生文件类型符号规则」）。
import numpy

from analyst.units.native.formats.language.symbols import (
    FILE_SYMBOL_KIND_FUNCTION,
    FILE_SYMBOL_KIND_VARIABLE,
    ImageView,
    place_symbols,
)

# 每个 Delphi 程序都含 TObject 的 ShortString 类名；只用于跳过无关文件，身份由 VMT 结构确认。
_PREFILTER = b"\x07TObject"
# VMT 负偏移槽（以指针计）的起点：D2009+ 与 64 位为 12，更早版本为 9；其余槽相对它依次排列。
_LAYOUT_BASES = (12, 9)
_SLOT_INSTANCE_SIZE = 1
_SLOT_CLASS_NAME = 2
_SLOT_METHOD_TABLE = 4
_SLOT_TYPE_INFO = 6
_SLOT_SELF = 10
# 扩展方法表（ExCount 与 VmtMethodExEntry）随 D2010 的扩展 RTTI 出现，只跟在新布局的经典表之后；
# D2009 同为新布局但没有扩展表，读到的无效条目按方法表越界计数。
_EXTENDED_LAYOUT_BASE = 12
# System.TypInfo.TTypeKind 的序数，D7 至今未变。
_TYPEINFO_KIND_CLASS = 7
_TYPEINFO_KIND_INTERFACE = 15
_MAX_INSTANCE_SIZE = 16 * 1024 * 1024
_IDENTIFIER_BYTES = frozenset(range(0x21, 0x7f))


def collect_delphi_language(image: ImageView) -> dict | None:
    if _PREFILTER not in image.data:
        return None
    size = image.pointer_size
    layout_bases = {(base + _SLOT_SELF) * size: base for base in _LAYOUT_BASES}
    # 值等于自身地址加固定距离的指针槽：逐段把指针数组与槽地址向量比较，得到 (槽所指地址, 距离)。
    dtype = numpy.dtype(("<" if image.byte_order == "little" else ">") + ("u4" if size == 4 else "u8"))
    anchors = []
    for segment in image.segments:
        count = min(segment["file_size"], len(image.data) - segment["file_offset"]) // size
        if count <= 0:
            continue
        words = numpy.frombuffer(image.data, dtype=dtype, count=count, offset=segment["file_offset"]).astype(numpy.uint64)
        slots = numpy.uint64(segment["virtual_address"]) + numpy.arange(count, dtype=numpy.uint64) * numpy.uint64(size)
        delta = words - slots
        for distance in (*layout_bases, size):
            for index in numpy.flatnonzero(delta == numpy.uint64(distance)).tolist():
                anchors.append((segment["virtual_address"] + index * size + distance, distance))
    anchors.sort()
    classes = []
    for vmt_address, distance in anchors:
        found = _read_class(image, vmt_address, layout_bases[distance]) if distance in layout_bases else None
        if found is not None:
            classes.append(found)
    if not classes:
        return None
    placements = []
    unmapped = malformed = unitless = 0
    for found in classes:
        owner = {"module": ("unit", found["unit"]), "class": ("type", found["name"])} if "unit" in found else {}
        unitless += "unit" not in found
        method_scan = _read_methods(image, found["name"], found["method_table"], found["extended"])
        unmapped += method_scan["unmapped"]
        malformed += not method_scan["complete"]
        placements.append({**owner, "symbol": {
            "name": found["name"], "kind": FILE_SYMBOL_KIND_VARIABLE, "file_offset": image.va_to_offset(found["address"]),
            "declaration_file_offset": image.va_to_offset(found["name_address"])}})
        placements.extend({**owner, "symbol": symbol} for symbol in method_scan["methods"])
    # 类型引用 PPTypeInfo 是紧贴 typeinfo 之前、值为 typeinfo 地址的一格；接口只能这样发现，VMT 不引用它们。
    interfaces = [_read_interface(image, address) for address, distance in anchors if distance == size]
    placements.extend({"module": ("unit", interface["unit"]), "class": ("type", interface["name"])}
                      for interface in interfaces if interface is not None and "unit" in interface)
    unitless_interfaces = sum(1 for interface in interfaces if interface is not None and "unit" not in interface)
    placed = place_symbols(placements)
    details = []
    if unmapped:
        details.append(f"{unmapped} 个方法的代码指针未映射到可执行正文，未交付")
    if malformed:
        details.append(f"{malformed} 个类的方法表越界或记录长度无效，表内其余方法未取得")
    if unitless:
        details.append(f"{unitless} 个类没有可读的 typeinfo 单元名，未进入层级，其类引用与方法在未归属尾部")
    if unitless_interfaces:
        details.append(f"{unitless_interfaces} 个接口的 typeinfo 单元名不可读，未进入层级")
    return {**placed, "source_paths": None, "details": details}


def _read_short_string(image: ImageView, address: int) -> str | None:
    length = image.read(address, 1)
    if not length or length[0] == 0:
        return None
    raw = image.read(address + 1, length[0])
    if raw is None or any(byte not in _IDENTIFIER_BYTES for byte in raw):
        return None
    return raw.decode("latin-1")


def _read_class(image: ImageView, vmt_address: int, base: int) -> dict | None:
    def read_slot(slot: int) -> int | None:
        return image.read_pointer(vmt_address - (base + slot) * image.pointer_size)

    name_address = read_slot(_SLOT_CLASS_NAME)
    instance_size = read_slot(_SLOT_INSTANCE_SIZE)
    parent = read_slot(0)
    type_info = read_slot(_SLOT_TYPE_INFO)
    method_table = read_slot(_SLOT_METHOD_TABLE)
    if None in (name_address, instance_size, parent, type_info, method_table):
        return None
    if not image.pointer_size <= instance_size <= _MAX_INSTANCE_SIZE:
        return None
    if parent and image.read_pointer(parent) is None:
        return None
    name = _read_short_string(image, name_address)
    if name is None:
        return None
    found = {"address": vmt_address, "name": name, "name_address": name_address,
             "method_table": method_table, "extended": base == _EXTENDED_LAYOUT_BASE}
    if type_info:
        if image.read(type_info, 1) != bytes([_TYPEINFO_KIND_CLASS]):
            return None
        name_length = image.read(type_info + 1, 1)
        if name_length is not None:
            # TTypeData(tkClass)：ClassType、ParentInfo 两个指针与 PropCount(u16) 之后是 UnitName。
            unit_address = type_info + 2 + name_length[0] + 2 * image.pointer_size + 2
            unit = _read_short_string(image, unit_address)
            if unit is not None:
                found["unit"] = unit
    return found


def _read_interface(image: ImageView, type_info: int) -> dict | None:  # {name, unit?}
    """tkInterface typeinfo → 接口名与 IntfUnit；单元名不可读时 unit 缺席。"""
    if image.read(type_info, 1) != bytes([_TYPEINFO_KIND_INTERFACE]):
        return None
    name = _read_short_string(image, type_info + 1)
    if name is None:
        return None
    # TTypeData(tkInterface)：IntfParent 指针、IntfFlags(u8)、Guid(16 字节) 之后是 IntfUnit。
    unit_address = type_info + 2 + len(name) + image.pointer_size + 1 + 16
    unit = _read_short_string(image, unit_address)
    return {"name": name} if unit is None else {"name": name, "unit": unit}


def _read_method_entry(image: ImageView, address: int) -> dict | None:  # {size, name, code}
    """TVmtMethodEntry {u16 记录长度, 代码指针, ShortString 名, 版本相关的尾部} → 记录长度、名字与代码地址。"""
    entry_size = image.read_integer(address, 2)
    code = image.read_pointer(address + 2)
    name = _read_short_string(image, address + 2 + image.pointer_size)
    if entry_size is None or code is None or name is None or entry_size < 2 + image.pointer_size + 1 + len(name):
        return None
    return {"size": entry_size, "name": name, "code": code}


def _read_methods(image: ImageView, class_name: str, method_table: int, extended: bool) -> dict:
    """经典 published 方法表与其后的扩展方法表 → {methods: 以 类名.方法名 命名的方法符号, unmapped: 代码未映射数,
    complete: 表是否完整读完}。
    扩展表 {ExCount: u16, {Entry: PVmtMethodEntry, Flags: u16, VirtualIndex: i16}[]} 的 Entry 常指回经典表，
    同一代码地址只交付一次。"""
    if not method_table:
        return {"methods": [], "unmapped": 0, "complete": True}
    entries = []
    count = image.read_integer(method_table, 2)
    position = method_table + 2
    complete = count is not None
    for _ in range(count or 0):
        entry = _read_method_entry(image, position)
        if entry is None:
            complete = False
            break
        entries.append({"declaration": position, "name": entry["name"], "code": entry["code"]})
        position += entry["size"]
    extended_count = image.read_integer(position, 2) if complete and extended else 0
    complete = complete and extended_count is not None
    for index in range(extended_count or 0):
        address = image.read_pointer(position + 2 + index * (image.pointer_size + 4))
        entry = None if address is None else _read_method_entry(image, address)
        if entry is None:
            complete = False
            break
        entries.append({"declaration": address, "name": entry["name"], "code": entry["code"]})
    methods = []
    codes = set()
    unmapped = 0
    for entry in entries:
        if entry["code"] in codes:
            continue
        codes.add(entry["code"])
        file_offset = image.map_code_offset(entry["code"])
        if file_offset is None:
            unmapped += 1
            continue
        methods.append({"name": f"{class_name}.{entry['name']}", "kind": FILE_SYMBOL_KIND_FUNCTION, "file_offset": file_offset,
                        "declaration_file_offset": image.va_to_offset(entry["declaration"])})
    return {"methods": methods, "unmapped": unmapped, "complete": complete}
