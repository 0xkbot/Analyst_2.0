# 函数 worker 侧：Go pclntab / buildinfo 语言结构采集。
import re

from analyst.units.native.formats.language.symbols import FILE_SYMBOL_KIND_FUNCTION, ImageView, place_symbols

# pclntab magic → 头部布局代际；各代际的头字段、functab 行宽与名字基址不同。
_PCLNTAB_GENERATIONS = {0xfffffffb: "1.2", 0xfffffffa: "1.16", 0xfffffff0: "1.18", 0xfffffff1: "1.20"}
# 头部 magic 之后的 pad、minLC、指针宽；前瞻匹配，相邻候选不互相吞掉。
_PCLNTAB_HEADER_TAIL = re.compile(rb"(?=\x00\x00[\x01\x02\x04][\x04\x08])")
_BUILDINFO_MAGIC = b"\xff Go buildinf:"
_CLOSURE_NAME = re.compile(r"(?:func|gowrap|deferwrap)\d+|\d+")
# 链接器生成的伪包名空间，不是语言包。
_LINKER_PACKAGES = frozenset({"go", "type"})
_MAX_NAME_BYTES = 4096
# moduledata 以 pcHeader 指针开头，text 在 funcnametab…ftab 六个切片与 findfunctab / minpc / maxpc 之后。
_MODULEDATA_TEXT_INDEX = 1 + 6 * 3 + 3
# 以下两类函数的身份由 runtime 自身依赖的结构决定，名字被混淆器隐藏或改写时按结构命名。
# runtime.main 的 funcID 取值：(起始小版本, 结束小版本, 值)，逐版核对 runtime/symtab.go 与 internal/abi/symtab.go。
_RUNTIME_MAIN_FUNC_IDS = ((12, 16, 1), (17, 17, 18), (18, 21, 17), (22, 24, 18), (25, 27, 17))
# moduledata.inittasks 切片的字序号：1.26 在 gofunc 后加 epclntab，1.27 以 typedesclen / itaboffset / itabsize 取代 typelinks / itablinks。
_INITTASKS_WORD_INDEXES = ((21, 25, 58), (26, 26, 59), (27, 27, 56))
_INIT_NAME_PREFIX = "go_init_"
# 名字混淆判据：编译器入口三件套缺任一个，或几乎必定链接的核心库函数一个都没有（混淆器保留这些包路径、改写其类型与函数名）。
_ENTRY_FUNCTION_NAMES = frozenset({b"runtime.rt0_go", b"runtime.main", b"main.main"})
_CORE_LIBRARY_FUNCTION_NAMES = frozenset({b"errors.(*errorString).Error", b"os.(*File).Write", b"syscall.Errno.Error",
                                          b"syscall.(*LazyDLL).Load", b"internal/poll.(*FD).Write", b"sync.(*Once).doSlow"})
_USER_PACKAGE = "main"
_OBFUSCATED_EXAMPLE_LIMIT = 5
# 链接器生成的函数（相等比较、类型元数据等）不经混淆器改写，名字前缀是真名，混淆时照常交付。
_LINKER_NAME_PREFIXES = ("type:", "type..", "go:", "go.buildid")
# 没有位置信息的函数（garble 抹掉源码位置后的全部函数）在文件表里记作 "?"，与 runtime 栈回溯的写法一致，不是路径。
_UNKNOWN_FILE = "?"
_GO_MINOR_VERSION = re.compile(r"go1\.(\d+)")
# 编译器给包初始化函数的名字：变量初始化 <包>.init，用户 init 函数 <包>.init.<n>。
_INIT_FUNCTION_NAME = re.compile(rb"\.init(?:\.\d+)?\Z")


def collect_go_language(image: ImageView) -> dict | None:
    # 按结构定位 pclntab 头部：pad 为 0、minLC 与指针宽合法，再由 _read_header 校验 moduledata 回指与首个函数名。
    # 已知 magic 决定代际；混淆器会把 magic 换成随机值（garble 0.9 起，只支持 Go 1.20+），此时按 1.20 代际读，
    # 并先要求各表偏移从头部之后递增，免得逐个候选去找 moduledata。
    table = None
    for header_match in _PCLNTAB_HEADER_TAIL.finditer(image.data, 4):
        header_offset = header_match.start() - 4
        magic = int.from_bytes(image.data[header_offset:header_offset + 4], image.byte_order)
        pointer_size = image.data[header_offset + 7]
        generation = _PCLNTAB_GENERATIONS.get(magic)
        if generation is None and not _has_ordered_offsets(image, header_offset, pointer_size):
            continue
        table = _read_header(image, header_offset, generation or "1.20", pointer_size)
        if table is not None:
            break
    if table is None:
        return None
    details: list[str] = []
    # buildinfo 给出 Go 版本串与主模块、依赖模块路径；buildinfo 缺席时两者都没有。
    version = None
    build_modules: list[str] = []
    buildinfo_offset = image.data.find(_BUILDINFO_MAGIC)
    if buildinfo_offset >= 0 and buildinfo_offset + 32 <= len(image.data):
        buildinfo_pointer_size, flags = image.data[buildinfo_offset + 14], image.data[buildinfo_offset + 15]
        if flags & 2:
            cursor = buildinfo_offset + 32
            # 长度前缀或正文截断时该串及其后的串未取得。
            buildinfo_strings: list[bytes | None] = [None, None]
            for index in range(2):
                decoded = _read_uvarint(image.data, cursor)
                if not decoded["status"] or decoded["position"] + decoded["value"] > len(image.data):
                    break
                cursor = decoded["position"] + decoded["value"]
                buildinfo_strings[index] = image.data[decoded["position"]:cursor]
            raw_version, raw_modules = buildinfo_strings
        else:
            byte_order = "big" if flags & 1 else "little"
            raw_version, raw_modules = (
                _read_buildinfo_string(image, int.from_bytes(image.data[field:field + buildinfo_pointer_size], byte_order),
                                       buildinfo_pointer_size, byte_order)
                for field in (buildinfo_offset + 16, buildinfo_offset + 16 + buildinfo_pointer_size))
        version = None if raw_version is None else _decode(raw_version)
        # 模块信息前后各有 16 字节哨兵，正文以换行结束。
        if raw_modules is not None and len(raw_modules) >= 33 and raw_modules[-17:-16] == b"\n":
            raw_modules = raw_modules[16:-16]
        module_text = None if raw_modules is None else _decode(raw_modules)
        if module_text is None:
            details.append("buildinfo 模块信息无法取得，依赖模块未交付")
        else:
            for line in module_text.split("\n"):
                fields = line.split("\t")
                if fields[0] in ("mod", "dep") and len(fields) >= 2 and fields[1]:
                    build_modules.append(fields[1])
    placements: list[dict] = [{"module": ("module", path)} for path in build_modules]
    rows = list(_read_functions(image, table, details))
    # 结构名 {函数入口 VA: 结构名} 只在名字与结构身份不符时才有项：funcID 唯一标出 runtime.main；moduledata.inittasks
    # 按调度顺序列出各包初始化函数，名字不是编译器的 init 命名时记为 go_init_<序号>（包身份结构上不可得）。
    # 版本不在已核对范围时不按结构核对。
    minor_match = None if version is None else _GO_MINOR_VERSION.search(version)
    minor = -1 if minor_match is None else int(minor_match.group(1))
    runtime_main_id = next((value for low, high, value in _RUNTIME_MAIN_FUNC_IDS if low <= minor <= high), None)
    structural_names: dict[int, str] = {}
    if runtime_main_id is None:
        details.append(f"Go 版本 {version or '未取得'} 不在已核对的 funcID 范围内，runtime.main 与包初始化函数未按结构核对")
    else:
        raw_name_by_entry = {row["entry"]: row["raw_name"] for row in rows}
        candidates = [row["entry"] for row in rows if row["function_id"] == runtime_main_id]
        if len(candidates) != 1:
            details.append(f"funcID {runtime_main_id} 命中 {len(candidates)} 个函数，runtime.main 未按结构核对")
        elif raw_name_by_entry[candidates[0]] != b"runtime.main":
            structural_names[candidates[0]] = "runtime.main"
        word_index = next((index for low, high, index in _INITTASKS_WORD_INDEXES if low <= minor <= high), None)
        if word_index is not None:
            # inittasks 中各 initTask{state, nfns, fns[nfns]} 的函数入口按调度顺序排列；静态数据中 state 必为 0、函数必在代码正文，
            # 不符的一项及其后各项不交付。
            inittasks_offset = table["moduledata"] + word_index * image.pointer_size
            tasks_address = _read_word(image, inittasks_offset, image.pointer_size)
            task_count = _read_word(image, inittasks_offset + image.pointer_size, image.pointer_size)
            tasks_offset = None if tasks_address is None else image.va_to_offset(tasks_address)
            init_entries = []
            if tasks_offset is None or task_count is None:
                details.append("moduledata.inittasks 无法取得，包初始化函数名未恢复")
            else:
                for task_index in range(task_count):
                    task_address = _read_word(image, tasks_offset + task_index * image.pointer_size, image.pointer_size)
                    task = None if task_address is None else image.va_to_offset(task_address)
                    task_state = None if task is None else _read_word(image, task, 4)
                    task_function_count = None if task is None else _read_word(image, task + 4, 4)
                    task_functions = [_read_word(image, task + 8 + position * image.pointer_size, image.pointer_size)
                                      for position in range(task_function_count or 0)]
                    if task_state != 0 or task_function_count is None or any(
                            function is None or image.map_code_offset(function) is None for function in task_functions):
                        details.append(f"moduledata.inittasks 第 {task_index} 项不是有效的 initTask，"
                                       f"其后 {task_count - task_index} 项的包初始化函数名未恢复")
                        break
                    init_entries.extend(task_functions)
            for order, entry in enumerate(init_entries):
                if not _INIT_FUNCTION_NAME.search(raw_name_by_entry.get(entry, b"")):
                    structural_names.setdefault(entry, f"{_INIT_NAME_PREFIX}{order}")
    raw_names = {row["raw_name"] for row in rows}
    obfuscated = not _ENTRY_FUNCTION_NAMES <= raw_names or not _CORE_LIBRARY_FUNCTION_NAMES & raw_names
    if obfuscated:
        details.append("pclntab 函数名经过混淆（编译器入口或核心库函数名缺失），库函数名未交付，只交付 main 包、入口与链接器生成的函数名")
    unmapped = undecodable = 0
    hidden_names: list[dict] = []
    for row in rows:
        entry_address, raw_name = row["entry"], row["raw_name"]
        name = structural_names.get(entry_address) or _decode(raw_name)
        if name is None:
            undecodable += 1
            continue
        # 空名是名字被抹去，不是读取缺口；没有结构名时这个函数没有可交付的符号。
        if not name:
            continue
        file_offset = image.map_code_offset(entry_address)
        if file_offset is None:
            unmapped += 1
            continue
        owner = _split_function_name(name)
        # 混淆后的库函数名对读者等同自动名，留给函数签名按代码认回；main 包是用户代码，签名认不出，名字照常交付；
        # 入口三件套在场即是真名，首建据 runtime.main 登记用户入口。
        if (obfuscated and entry_address not in structural_names and owner.get("package") != _USER_PACKAGE
                and raw_name not in _ENTRY_FUNCTION_NAMES and not name.startswith(_LINKER_NAME_PREFIXES)):
            hidden_names.append({**owner, "name": name})
            continue
        placements.append({**({"module": ("package", owner["package"])} if "package" in owner else {}),
                           **({"class": ("receiver", owner["receiver"])} if "receiver" in owner else {}),
                           "symbol": {"name": name, "kind": FILE_SYMBOL_KIND_FUNCTION, "file_offset": file_offset}})
    if not any("symbol" in placement for placement in placements):
        return None
    if unmapped:
        details.append(f"{unmapped} 个 functab 入口未映射到可执行文件正文，未交付")
    if undecodable:
        details.append(f"{undecodable} 个函数名不是合法 UTF-8，未交付")
    placed = place_symbols(placements)
    source_paths: list[str] | None = []
    if "files" not in table:
        file_table_offset = _read_word(image, table["functab"] + table["count"] * table["row"] + table["pointer_size"], 4)
        file_count = None if file_table_offset is None else _read_word(image, table["base"] + file_table_offset, 4)
        if file_count is None or file_count > 1_000_000:
            details.append("pclntab 文件表无法定位，源码路径未交付")
            source_paths = None
        else:
            for file_index in range(1, file_count):
                path_offset = _read_word(image, table["base"] + file_table_offset + 4 * file_index, 4)
                path_start = None if path_offset is None else table["base"] + path_offset
                path_end = -1 if path_start is None else image.data.find(b"\x00", path_start, path_start + _MAX_NAME_BYTES)
                path = None if path_end < 0 else _decode(image.data[path_start:path_end])
                if path is None:
                    details.append(f"pclntab 文件表第 {file_index} 项无法取得，未交付")
                elif path and path != _UNKNOWN_FILE:
                    source_paths.append(path)
    else:
        files_start, files_end = table["files"]
        if not 0 <= files_start <= files_end <= len(image.data):
            details.append("pclntab 文件表越界，源码路径未交付")
            source_paths = None
        else:
            for raw_path in image.data[files_start:files_end].split(b"\x00"):
                path = _decode(raw_path)
                if path is None:
                    details.append("pclntab 文件表含非法 UTF-8 路径，该路径未交付")
                elif path and path != _UNKNOWN_FILE:
                    source_paths.append(path)
    # 函数名表（含内联函数名）与文件表是符号信息，不是字符串来源；1.2 代际名字散在函数记录里，不单独成表。
    draft = {**placed, "source_paths": source_paths,
             "details": details, "excluded_ranges": table.get("name_tables", [])}
    if obfuscated:
        # 未交付的库函数名中取至多 5 个示例，先每个包一个。
        # 包未确认的函数归为同一组。
        first_by_package: dict[str | None, str] = {}
        for hidden in hidden_names:
            first_by_package.setdefault(hidden.get("package"), hidden["name"])
        picked = list(first_by_package.values())[:_OBFUSCATED_EXAMPLE_LIMIT]
        rest = [hidden["name"] for hidden in hidden_names if hidden["name"] not in picked]
        draft["obfuscated_names"] = picked + rest[:_OBFUSCATED_EXAMPLE_LIMIT - len(picked)]
    return draft


def _decode(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _read_word(image: ImageView, offset: int, size: int) -> int | None:
    raw = image.data[offset:offset + size]
    return int.from_bytes(raw, image.byte_order) if len(raw) == size and offset >= 0 else None


def _has_ordered_offsets(image: ImageView, base: int, pointer_size: int) -> bool:
    """1.18+ 头部：nfunc 合理，funcnameOffset 紧随头部（实测在头部长度到其后 64 字节之间），其后各表偏移递增。"""
    words = [_read_word(image, base + 8 + index * pointer_size, pointer_size) for index in range(8)]
    if None in words or not 0 < words[0] < 10_000_000:
        return False
    header_size = 8 + 8 * pointer_size
    offsets = words[3:]
    return header_size <= offsets[0] <= header_size + 64 and offsets == sorted(offsets)


def _read_header(image: ImageView, base: int, generation: str, pointer_size: int) -> dict | None:
    words = [_read_word(image, base + 8 + index * pointer_size, pointer_size) for index in range(8)]
    if None in words[:7] or not 0 < words[0] < 10_000_000:
        return None
    table = {"base": base, "generation": generation, "pointer_size": pointer_size, "count": words[0]}
    if generation == "1.2":
        table.update(functab=base + 8 + pointer_size, names=base, row=2 * pointer_size)
    elif generation == "1.16":
        table.update(functab=base + words[6], names=base + words[2], files=(base + words[4], base + words[5]),
                     row=2 * pointer_size, name_tables=[(base + words[2], base + words[3]), (base + words[4], base + words[5])])
    else:
        # moduledata 的文件偏移：首字即 pcHeader 地址，且 text 字段落在代码正文内。1.18+ functab 入口相对 runtime.text；
        # pcHeader.textStart 在文件里可能未重定位（Windows 映像为 0），与 debug/gosym 一样不信它，改读运行时据以校验的 moduledata.text。
        moduledata = None
        header_address = image.offset_to_va(base)
        if header_address is not None:
            needle = header_address.to_bytes(pointer_size, image.byte_order)
            for segment in image.segments:
                if segment["executable"]:
                    continue
                segment_end = segment["file_offset"] + segment["file_size"]
                position = image.data.find(needle, segment["file_offset"], segment_end)
                while position >= 0:
                    text_address = _read_word(image, position + _MODULEDATA_TEXT_INDEX * pointer_size, pointer_size)
                    if text_address is not None and image.map_code_offset(text_address) is not None:
                        moduledata = position
                        break
                    position = image.data.find(needle, position + 1, segment_end)
                if moduledata is not None:
                    break
        if words[7] is None or moduledata is None:
            return None
        table.update(functab=base + words[7], names=base + words[3], files=(base + words[5], base + words[6]),
                     row=8, moduledata=moduledata,
                     text_start=_read_word(image, moduledata + _MODULEDATA_TEXT_INDEX * pointer_size, pointer_size),
                     name_tables=[(base + words[3], base + words[4]), (base + words[5], base + words[6])])
    first = next(iter(_read_functions(image, table, [])), None)
    return table if first is not None and first["raw_name"] else None


def _read_functions(image: ImageView, table: dict, details: list[str]):
    """逐行产出 {entry: 入口 VA, raw_name: 原始名字节, function_id: funcID}；functab 截断或名字无终止符时停在已读部分并写 detail。
    funcID 自 1.12 起在 _func 中，偏移随代际变化（1.16 加 cuOffset、1.18 入口改 uint32、1.20 加 startLine）。"""
    pointer_size, row = table["pointer_size"], table["row"]
    narrow = table["generation"] in ("1.18", "1.20")
    function_id_offset = {"1.2": pointer_size + 28, "1.16": pointer_size + 32, "1.18": 36, "1.20": 40}[table["generation"]]
    for index in range(table["count"]):
        position = table["functab"] + index * row
        entry = _read_word(image, position, 4 if narrow else pointer_size)
        function_offset = _read_word(image, position + (4 if narrow else pointer_size), 4 if narrow else pointer_size)
        if entry is None or function_offset is None:
            details.append(f"functab 在第 {index} 行截断，其后 {table['count'] - index} 个函数未交付")
            return
        function_base = (table["base"] if table["generation"] == "1.2" else table["functab"]) + function_offset
        name_offset = _read_word(image, function_base + (4 if narrow else pointer_size), 4)
        if name_offset is None:
            details.append(f"第 {index} 个函数记录越界，未交付")
            continue
        start = table["names"] + name_offset
        end = image.data.find(b"\x00", start, start + _MAX_NAME_BYTES)
        if end < 0:
            details.append(f"第 {index} 个函数名无法取得，未交付")
            continue
        function_id = _read_word(image, function_base + function_id_offset, 1)
        yield {"entry": table["text_start"] + entry if narrow else entry, "raw_name": image.data[start:end],
               "function_id": function_id}


def _read_buildinfo_string(image: ImageView, header_address: int, pointer_size: int, byte_order: str) -> bytes | None:
    """1.18 之前的 buildinfo 存两个 Go 字符串头的地址：头为 (数据指针, 长度)。"""
    header = image.read(header_address, 2 * pointer_size)
    return None if header is None else image.read(int.from_bytes(header[:pointer_size], byte_order),
                                                  int.from_bytes(header[pointer_size:], byte_order))


def _read_uvarint(data: bytes, position: int) -> dict:
    """bool Result：True → {value, position: 编码之后的位置}；数据在编码结束前截断为 False。"""
    value = shift = 0
    while position < len(data) and shift < 64:
        byte = data[position]
        position += 1
        value |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return {"status": True, "value": value, "position": position}
        shift += 7
    return {"status": False}


def _split_function_name(name: str) -> dict:
    """Go 符号名 → {package?: 包路径, receiver?: 接收者类型}；未确认的项缺席，接收者只在包确认时出现。"""
    identity_end = min([index for index in (name.find("["), name.find("(")) if index >= 0], default=len(name))
    last_slash = name.rfind("/", 0, identity_end)
    separator = name.find(".", last_slash + 1, identity_end + 1)
    package = name[:separator] if separator > last_slash + 1 else ""
    if not package or ":" in package or package in _LINKER_PACKAGES:
        return {}
    rest = name[separator + 1:]
    if rest.startswith("(*") and ")" in rest:
        receiver = rest[2:rest.index(")")].split("[", 1)[0]
        return {"package": package, "receiver": receiver} if receiver else {"package": package}
    parts, depth, part_start = [], 0, 0
    for index, character in enumerate(rest):
        depth += {"[": 1, "(": 1, "]": -1, ")": -1}.get(character, 0)
        if character == "." and depth == 0:
            parts.append(rest[part_start:index])
            part_start = index + 1
    parts.append(rest[part_start:])
    receiver = parts[0].split("[", 1)[0]
    if len(parts) >= 2 and parts[0] not in ("init", "glob") and parts[1] and not _CLOSURE_NAME.fullmatch(parts[1]) and receiver:
        return {"package": package, "receiver": receiver}
    return {"package": package}
