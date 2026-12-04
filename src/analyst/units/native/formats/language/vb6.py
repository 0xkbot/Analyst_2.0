# 函数 worker 侧：VB5/VB6 header、ProjectInfo、ObjectTable 与对象过程表采集。
from analyst.units.native.formats.language.symbols import (
    FILE_SYMBOL_KIND_FUNCTION,
    ImageView,
    build_identity_only,
    place_symbols,
)

_HEADER_MAGIC = b"VB5!"
_HEADER_SIZE = 0x68
_HEADER_SUB_MAIN = 0x2C
_HEADER_PROJECT_INFO = 0x30
_PROJECT_INFO_SIZE = 0x24 + 528
_PROJECT_OBJECT_TABLE = 0x04
_PROJECT_NATIVE_CODE = 0x20
_PROJECT_PATH = 0x24
_OBJECT_TABLE_SIZE = 0x44
_OBJECT_DESCRIPTOR_SIZE = 0x30
_OBJECT_INFO_SIZE = 0x28
_MAX_NAME_BYTES = 260


def collect_vb6_language(image: ImageView) -> dict | None:
    if _HEADER_MAGIC not in image.data:
        return None
    # 优先按入口 `push VBHeader; call ThunRTMain` 定位，否则取首个可映射且 ProjectInfo 可读的 VB5! 位置。
    header_address = None
    for entry_address in image.entry_addresses:
        code = image.read(entry_address, 6)
        if code is not None and code[0] == 0x68 and code[5] == 0xE8:
            target = int.from_bytes(code[1:5], "little")
            candidate_header = image.read(target, _HEADER_SIZE)
            if candidate_header is not None and candidate_header.startswith(_HEADER_MAGIC):
                header_address = target
                break
    if header_address is None:
        offset = image.data.find(_HEADER_MAGIC)
        while offset >= 0:
            address = image.offset_to_va(offset)
            candidate_header = image.read(address, _HEADER_SIZE) if address is not None else None
            if candidate_header is not None and image.read(_read_u32(candidate_header, _HEADER_PROJECT_INFO), _PROJECT_INFO_SIZE) is not None:
                header_address = address
                break
            offset = image.data.find(_HEADER_MAGIC, offset + 1)
    if header_address is None:
        return None
    header = image.read(header_address, _HEADER_SIZE)
    project = image.read(_read_u32(header, _HEADER_PROJECT_INFO), _PROJECT_INFO_SIZE)
    if project is None:
        return build_identity_only("ProjectInfo 未解出，对象与过程未取得")
    # szPathInformation 为定长 UTF-16LE 缓冲；首个 NUL 宽字符之前的严格解码可打印文本才作为源码路径。
    path_buffer = project[_PROJECT_PATH:]
    path_end = next((position for position in range(0, len(path_buffer) - 1, 2)
                     if path_buffer[position:position + 2] == b"\x00\x00"), None)
    if path_end is None:
        source_paths = None
    elif path_end == 0:
        source_paths = []
    else:
        try:
            path_text = path_buffer[:path_end].decode("utf-16-le")
        except UnicodeDecodeError:
            source_paths = None
        else:
            source_paths = [path_text] if path_text.isprintable() else None
    object_table = image.read(_read_u32(project, _PROJECT_OBJECT_TABLE), _OBJECT_TABLE_SIZE)
    if object_table is None:
        return {**build_identity_only("ObjectTable 未解出，对象与过程未取得"), "source_paths": source_paths}
    native = _read_u32(project, _PROJECT_NATIVE_CODE) != 0
    project_name = image.read_c_string(_read_u32(object_table, 0x40), _MAX_NAME_BYTES)
    module_key = ("project", project_name.decode("latin-1")) if project_name else None
    total = int.from_bytes(object_table[0x2A:0x2C], "little")
    array = _read_u32(object_table, 0x30)
    placements = []
    details = [] if module_key else ["工程名未取得，对象未能归入工程，其过程放在未归属尾部"]
    unnamed_objects = mismatched = unmapped = unnamed_methods = 0
    pcode_objects = 0
    parsed = 0
    for index in range(total):
        descriptor = image.read(array + index * _OBJECT_DESCRIPTOR_SIZE, _OBJECT_DESCRIPTOR_SIZE)
        if descriptor is None:
            break
        parsed += 1
        object_name = image.read_c_string(_read_u32(descriptor, 0x18), _MAX_NAME_BYTES)
        if not object_name:
            unnamed_objects += 1
            continue
        class_key = ("object_module", object_name.decode("latin-1"))
        owner = {"module": module_key, "class": class_key} if module_key else {}
        placements.append(owner)
        name_count = _read_u32(descriptor, 0x1C)
        info = image.read(_read_u32(descriptor, 0x00), _OBJECT_INFO_SIZE)
        method_count = int.from_bytes(info[0x20:0x22], "little") if info is not None else 0
        if not native:
            pcode_objects += bool(name_count or method_count)
            continue
        if info is None or name_count != method_count:
            mismatched += bool(name_count or method_count or info is None)
            continue
        for method_index in range(method_count):
            name_pointer = image.read_integer(_read_u32(descriptor, 0x20) + 4 * method_index, 4)
            entry = image.read_integer(_read_u32(info, 0x24) + 4 * method_index, 4)
            name = image.read_c_string(name_pointer, _MAX_NAME_BYTES) if name_pointer else None
            if not name:
                unnamed_methods += 1
                continue
            file_offset = image.map_code_offset(entry) if entry else None
            if file_offset is None:
                unmapped += 1
                continue
            placements.append({**owner, "symbol": {"name": name.decode("latin-1"), "kind": FILE_SYMBOL_KIND_FUNCTION,
                                                   "file_offset": file_offset}})
    # lpSubMain 只给地址：启动对象是 Sub Main 时非零；模块过程名表通常不收它，按入口偏移去重后以 Main 交付。
    sub_main = _read_u32(header, _HEADER_SUB_MAIN)
    sub_main_offset = image.map_code_offset(sub_main) if native and sub_main else None
    if sub_main_offset is not None and all(placement["symbol"]["file_offset"] != sub_main_offset
                                           for placement in placements if "symbol" in placement):
        placements.append({**({"module": module_key} if module_key else {}),
                           "symbol": {"name": "Main", "kind": FILE_SYMBOL_KIND_FUNCTION, "file_offset": sub_main_offset}})
    if parsed < total:
        details.append(f"ObjectTable 声明 {total} 个对象，只解出 {parsed} 个")
    if unnamed_objects:
        details.append(f"{unnamed_objects} 个对象名未取得，对象及其过程未交付")
    if pcode_objects:
        details.append(f"{pcode_objects} 个对象为 p-code 编译，p-code 过程正文未定位，未交付函数")
    if mismatched:
        details.append(f"{mismatched} 个对象的过程名表与过程表长度不一致或过程表未取得，名字与入口未配对，未交付函数")
    if unnamed_methods:
        details.append(f"{unnamed_methods} 个过程名未取得，未交付函数")
    if unmapped:
        details.append(f"{unmapped} 个过程入口未映射到可执行正文，未交付")
    placed = place_symbols(placements)
    return {**placed, "source_paths": source_paths, "details": details}


def _read_u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little")
