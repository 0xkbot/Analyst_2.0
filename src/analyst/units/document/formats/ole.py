"""CFB 基础解析函数 worker 入口；HWP 复用 parse_compound_file 与 CompoundFile。"""
import codecs
import struct
from collections.abc import Callable

import olefile
from oletools import oleobj
from oletools.olevba import decompress_stream

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK

_OFFCRYPTO_VERSIONS = frozenset({(2, 2), (3, 2), (4, 2), (3, 3), (4, 3), (4, 4)})
_WORD_IDENT = 0xA5EC
_WORD_NFIB_97 = 0x00C1
_WORD_FIELD_BEGIN, _WORD_FIELD_SEPARATOR, _WORD_FIELD_END = "\x13", "\x14", "\x15"
_BIFF_BOF, _BIFF_EOF, _BIFF_FILEPASS, _BIFF_BOUNDSHEET, _BIFF_SUPBOOK, _BIFF_OBJ = 0x0809, 0x000A, 0x002F, 0x0085, 0x01AE, 0x005D
_BIFF8_VERSION = 0x0600
# Obj 子记录：ftCmo 给对象类型，ftPioGrbit 给控件与自动加载位，ftPictFmla 的 lPosInCtlStm 给 MBD 存储编号。
_BIFF_FT_END, _BIFF_FT_CMO, _BIFF_FT_PIO_GRBIT, _BIFF_FT_PICT_FMLA = 0x00, 0x15, 0x08, 0x09
_BIFF_OBJECT_TYPE_PICTURE = 0x08
_BIFF_PIO_CONTROL_MASK = 0x0030  # fCtl | fPrstm：置位时 lPosInCtlStm 指控件流而非 MBD 存储
_BIFF_PIO_AUTOLOAD = 0x0200
_PPT_CURRENT_USER_ATOM = 0x0FF6
_PPT_STORAGE_RECORD = 0x1011  # ExOleObjStg / ExControlStg / VbaProjectStg 共用的记录类型
_PPT_TOKEN_PLAIN, _PPT_TOKEN_ENCRYPTED = 0xE391C05F, 0xF3D1C4DF
_OLE_STREAM_VERSION = b"\x01\x00\x00\x02"
_COMPOBJ_RESERVED = b"\x01\x00\xfe\xff"
_URL_MONIKER_CLSID = bytes.fromhex("e0c9ea79f9bace118c8200aa004ba90b")
_FILE_MONIKER_CLSID = bytes.fromhex("0303000000000000c000000000000046")


class CompoundFile:
    """已交付目录项与按目录项读流；find_child 只在已交付项中按 CFB 不区分大小写的名称唯一匹配。
    directory_gaps 是遍历目录时取不到的项。"""

    def __init__(self, ole_file: olefile.OleFileIO) -> None:
        self.ole_file = ole_file
        self.directory_gaps: list[str] = []
        self.records: dict[int, dict] = {}
        self.entries: dict[int, object] = {}
        reached = set()
        pending = [(ole_file.root, None)]
        while pending:
            entry, parent_id = pending.pop()
            reached.add(entry.sid)
            name = _decode_directory_name(entry)
            if name is None:
                self.directory_gaps.append(f"directory entry {entry.sid} has no valid UTF-16LE name; it and its children are omitted")
                continue
            record = {"directory_id": entry.sid, "name": name, "object_type": entry.entry_type}
            if parent_id is not None:
                record["parent_directory_id"] = parent_id
            if entry.entry_type in (olefile.STGTY_STREAM, olefile.STGTY_ROOT):
                record["size"] = entry.size
            self.records[entry.sid] = record
            self.entries[entry.sid] = entry
            pending.extend((kid, entry.sid) for kid in entry.kids)
        ole_file.directory_fp.seek(0)
        directory = ole_file.directory_fp.read()
        orphans = sum(1 for sid in range(len(directory) // 128) if sid not in reached
                      and directory[sid * 128 + 66] in (olefile.STGTY_STORAGE, olefile.STGTY_STREAM))
        if orphans:
            self.directory_gaps.append(f"{orphans} allocated directory entries are not reachable from the root storage")

    def find_child(self, storage_id: int, name: str) -> object | None:
        matches = [kid for kid in self.entries[storage_id].kids
                   if kid.sid in self.records and self.records[kid.sid]["name"].casefold() == name]
        return matches[0] if len(matches) == 1 else None

    def read_stream(self, entry: object) -> dict:  # {content?, gaps}
        """扇区链损坏等读不出时 content 缺席并带缺口，调用方按该面未取得处理。"""
        try:
            return {"content": self.ole_file._open(entry.isectStart, entry.size).read(), "gaps": []}
        except Exception:
            # olefile 对损坏扇区链抛出的异常种类不定，都是该库的已知失败面。
            return {"gaps": [f"compound file stream {entry.sid} unreadable (sector chain broken or out of range)"]}


def parse_ole_infos(content_path: str) -> dict[str, object]:
    return parse_compound_file(content_path, _collect_office_infos)


def parse_compound_file(content_path: str,
                        collect_host_infos: Callable[[CompoundFile], dict]) -> dict[str, object]:
    """collect_host_infos 返回 {infos: 宿主字段, gaps, office_host: 是否确认 Office 宿主, storage_owners?}；
    office_host 决定 VBA / OLEDS 集合是否适用为 []，storage_owners 是工作簿 MBD 存储名（casefold）→ {sheet_name, autoload}。"""
    if not olefile.isOleFile(content_path):
        return {"status": TOOL_STATUS_FAILED, "detail": "no compound file header"}
    try:
        ole_file = olefile.OleFileIO(content_path)
    except Exception as error:
        # olefile 对畸形目录与 FAT 抛出的异常种类不定，都是该库的已知失败面。
        return {"status": TOOL_STATUS_FAILED,
                "detail": f"compound file directory unreadable: {type(error).__name__}: {error}"}
    try:
        compound = CompoundFile(ole_file)
        gaps = [*compound.directory_gaps]
        if not compound.records:
            return {"status": TOOL_STATUS_FAILED, "detail": "; ".join(gaps)}
        infos = {"directory": sorted(compound.records.values(), key=lambda record: record["directory_id"])}
        root_id = compound.ole_file.root.sid
        encryption_info = compound.find_child(root_id, "encryptioninfo")
        is_encrypted_package = False
        if encryption_info is not None and compound.find_child(root_id, "encryptedpackage") is not None:
            encryption_read = compound.read_stream(encryption_info)
            gaps += encryption_read["gaps"]
            if "content" in encryption_read:
                encryption_version = encryption_read["content"][:4]
                if len(encryption_version) == 4 and struct.unpack("<HH", encryption_version) in _OFFCRYPTO_VERSIONS:
                    is_encrypted_package = True
                else:
                    gaps.append("EncryptionInfo version is not a supported MS-OFFCRYPTO layout")
        if is_encrypted_package:
            infos["encrypted"] = True
            gaps.append("MS-OFFCRYPTO encrypted package: VBA projects, embedded objects and fields were not inspected")
        else:
            host_collection = collect_host_infos(compound)
            infos |= host_collection["infos"]
            gaps += host_collection["gaps"]
            # MS-OLEDS 对象存储：非根 storage 含结构成立的 \x01Ole、\x01CompObj 或 \x01Ole10Native 流；
            # 根 storage 的 \x01CompObj 只是文档类别声明，根只在含结构成立的 \x01Ole 或 \x01Ole10Native 时是对象自身的复合文件。
            # storages_complete 记判定所需的流是否都已读出。
            storages, storages_complete = [], True
            storage_owners = host_collection.get("storage_owners", {})
            for storage_id, storage_entry in sorted(compound.entries.items()):
                if storage_entry.entry_type not in (olefile.STGTY_STORAGE, olefile.STGTY_ROOT):
                    continue
                children = {name: compound.find_child(storage_id, name) for name in ("\x01ole", "\x01compobj", "\x01ole10native")}
                streams = {}
                for name, child in children.items():
                    if child is not None:
                        stream_read = compound.read_stream(child)
                        gaps += stream_read["gaps"]
                        if "content" in stream_read:
                            streams[name] = stream_read["content"]
                        else:
                            storages_complete = False
                ole, compobj, native = (streams.get(name) or b"" for name in children)
                ole_valid = ole[:4] == _OLE_STREAM_VERSION
                native_valid = len(native) >= 4 and struct.unpack_from("<I", native)[0] <= len(native) - 4
                is_root = storage_entry.entry_type == olefile.STGTY_ROOT
                if not (ole_valid or native_valid or (not is_root and compobj[:4] == _COMPOBJ_RESERVED)):
                    continue
                storage = {"directory_id": storage_id}
                if native_valid:
                    try:
                        native_name = oleobj.OleNativeStream(native).filename
                    except Exception:
                        # oleobj 对畸形 OLE1 Package 头抛出的异常种类不定；只缺对象名。
                        native_name = None
                        gaps.append(f"Ole10Native stream in storage {storage_id} has a malformed package header; object name not read")
                    if native_name:
                        storage["name"] = native_name
                if ole_valid:
                    link = _read_object_link(ole, storage_id)
                    gaps += link["gaps"]
                    if "link_target" in link:
                        storage["link_target"] = link["link_target"]
                if not is_root:
                    storage |= storage_owners.get(compound.records[storage_id]["name"].casefold(), {})
                storages.append(storage)
            # 项目根存储含 VBA 存储及其 dir 流，dir 解压后以 PROJECTSYSKIND 起始才确认项目。
            modules, modules_complete, project_found = [], True, False
            for project_id, project_entry in sorted(compound.entries.items()):
                vba_entry = compound.find_child(project_id, "vba") if project_entry.entry_type != olefile.STGTY_STREAM else None
                dir_entry = None if vba_entry is None else compound.find_child(vba_entry.sid, "dir")
                if dir_entry is None or vba_entry.entry_type != olefile.STGTY_STORAGE:
                    continue
                dir_read = compound.read_stream(dir_entry)
                gaps += dir_read["gaps"]
                if "content" not in dir_read:
                    modules_complete = False
                    continue
                try:
                    records = bytes(decompress_stream(bytearray(dir_read["content"])))
                except Exception:
                    # oletools 对畸形压缩容器抛出的异常种类不定，都是该库的已知失败面。
                    gaps.append(f"VBA dir stream {dir_entry.sid} compressed container is malformed; module declarations not read")
                    modules_complete = False
                    continue
                vba_dir = _read_vba_dir_records(records)
                if "modules" not in vba_dir:
                    gaps.append(f"VBA dir stream {dir_entry.sid} does not start with PROJECTSYSKIND")
                    modules_complete = False
                    continue
                project_found = True
                if not vba_dir["complete"]:
                    gaps.append(f"VBA dir stream {dir_entry.sid} records are truncated")
                    modules_complete = False
                for module in vba_dir["modules"]:
                    module_name = _decode_vba_text(module, "name", vba_dir)
                    stream_name = _decode_vba_text(module, "stream_name", vba_dir)
                    stream_entry = None if stream_name is None else compound.find_child(vba_entry.sid, stream_name.casefold())
                    if module_name is None or stream_entry is None or "source_offset" not in module:
                        gaps.append(f"VBA module declaration in dir stream {dir_entry.sid} has no decodable name, "
                                    "resolvable module stream or MODULEOFFSET")
                        modules_complete = False
                        continue
                    modules.append({"project_directory_id": project_id, "stream_directory_id": stream_entry.sid,
                                    "name": module_name, "source_offset": module["source_offset"]})
            infos |= build_collection_entry("vba_modules", modules,
                                            modules_complete and (host_collection["office_host"] or project_found))
            # 对象存储按目录结构判定，任何复合文件都适用；判定所需的流都读出才算完整检查。
            infos |= build_collection_entry("embedded_storages", storages, storages_complete)
    finally:
        ole_file.close()
    return {"status": TOOL_STATUS_LIMITED if gaps else TOOL_STATUS_OK, "infos": {**infos, "parse_observations": gaps}}


def build_collection_entry(key: str, items: list, complete: bool) -> dict:
    """完整检查才交付 []；受限时只交付已取得的非空部分，什么都没取得时不交付该键。"""
    return {key: items} if complete or items else {}


def _decode_directory_name(entry: object) -> str | None:
    if not 2 <= entry.namelength <= 64 or entry.namelength % 2:
        return None
    raw = entry.name_raw[:entry.namelength]
    if raw.endswith(b"\0\0"):
        raw = raw[:-2]
    try:
        return raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None


def _collect_office_infos(compound: CompoundFile) -> dict:  # {infos, gaps, office_host, storage_owners}
    """宿主读取函数回 {host?, gaps}：身份链不成立时 host 缺席，否则为 {encrypted?, sheets?, presentation_storages?,
    storage_owners?, declared_fields, fields_complete}。"""
    host_infos, gaps, hosts = {}, [], []
    for read_host in (_read_word_host, _read_workbook_host, _read_presentation_host):
        host_read = read_host(compound)
        gaps += host_read["gaps"]
        if "host" in host_read:
            hosts.append(host_read["host"])
    encrypted_values = [host["encrypted"] for host in hosts if "encrypted" in host]
    if any(encrypted_values) or (hosts and len(encrypted_values) == len(hosts)):
        host_infos["encrypted"] = any(encrypted_values)
    storage_owners = {}
    for host in hosts:
        if "sheets" in host:
            host_infos |= build_collection_entry("sheets", host["sheets"], host["fields_complete"])
        if "presentation_storages" in host:
            host_infos["presentation_storages"] = host["presentation_storages"]
        storage_owners |= host.get("storage_owners", {})
    declarations = [field for host in hosts for field in host["declared_fields"]]
    host_infos |= build_collection_entry("declared_fields", declarations,
                                         bool(hosts) and all(host["fields_complete"] for host in hosts))
    return {"infos": host_infos, "gaps": gaps, "office_host": bool(hosts), "storage_owners": storage_owners}


def read_word_pieces(stream: bytes, table: bytes) -> dict:  # Result：True → {pieces}，False → {}
    """MS-DOC 片段表：FIB 的 fibRgFcLcb 给 Clx 在表流中的位置，Clx 的 PlcPcd 把 CP 区间映射到 WordDocument 流。
    pieces 按 CP 顺序为 {start, end, width, offset, data}：width 1 为压缩（8 位）片段、2 为 UTF-16LE，offset 是流内首字节位置，
    data 是该片段在流内实际存在的原始字节，片段越出流时短于 (end - start) * width，覆盖是否完整与解码口径归调用方。
    FIB 或 Clx 结构截断时 status 为 False。"""
    offset = 32
    if offset + 2 > len(stream):
        return {"status": False}
    offset += 2 + struct.unpack_from("<H", stream, offset)[0] * 2
    if offset + 2 > len(stream):
        return {"status": False}
    offset += 2 + struct.unpack_from("<H", stream, offset)[0] * 4
    if not (offset + 2 <= len(stream) and struct.unpack_from("<H", stream, offset)[0] > 33 and offset + 2 + 34 * 8 <= len(stream)):
        return {"status": False}
    fc_clx, lcb_clx = struct.unpack_from("<II", stream, offset + 2 + 33 * 8)
    clx = table[fc_clx:fc_clx + lcb_clx]
    position = 0
    # Prc：属性修改组，跳过。
    while position + 3 <= len(clx) and clx[position] == 0x01:
        position += 3 + struct.unpack_from("<h", clx, position + 1)[0]
    if not (position + 5 <= len(clx) and clx[position] == 0x02):
        return {"status": False}
    plc = clx[position + 5:position + 5 + struct.unpack_from("<I", clx, position + 1)[0]]
    count = (len(plc) - 4) // 12
    if count < 1:
        return {"status": False}
    character_positions = struct.unpack_from(f"<{count + 1}I", plc, 0)
    pieces = []
    for index in range(count):
        start, end = character_positions[index], character_positions[index + 1]
        fc_value = struct.unpack_from("<I", plc, 4 * (count + 1) + 8 * index + 2)[0]
        width = 1 if fc_value & 0x40000000 else 2
        piece_offset = (fc_value & 0x3FFFFFFF) // 2 if width == 1 else fc_value
        data = stream[piece_offset:piece_offset + (end - start) * width]
        pieces.append({"start": start, "end": end, "width": width, "offset": piece_offset, "data": data})
    return {"status": True, "pieces": pieces}


def _read_word_host(compound: CompoundFile) -> dict:  # {host?, gaps}
    """MS-DOC：FibBase wIdent 确认宿主；fEncrypted 与正文字段指令。"""
    root_id = compound.ole_file.root.sid
    word_entry = compound.find_child(root_id, "worddocument")
    if word_entry is None:
        return {"gaps": []}
    word_read = compound.read_stream(word_entry)
    gaps = word_read["gaps"]
    if ("content" not in word_read or len(word_read["content"]) < 32
            or struct.unpack_from("<H", word_read["content"], 0)[0] != _WORD_IDENT):
        return {"gaps": gaps}
    stream = word_read["content"]
    n_fib, flags = struct.unpack_from("<H", stream, 2)[0], struct.unpack_from("<H", stream, 10)[0]
    host = {"encrypted": bool(flags & 0x0100), "declared_fields": [], "fields_complete": False}
    table_entry = compound.find_child(root_id, "1table" if flags & 0x0200 else "0table")
    if host["encrypted"]:
        gaps.append("Word document is encrypted: field instructions were not read")
    elif n_fib < _WORD_NFIB_97:
        gaps.append(f"Word FIB nFib {n_fib:#x} predates the supported Word 97 layout: field instructions were not read")
    else:
        table_read = {"gaps": []} if table_entry is None else compound.read_stream(table_entry)
        gaps += table_read["gaps"]
        located = read_word_pieces(stream, table_read["content"]) if "content" in table_read else {"status": False}
        pieces = None
        # 字段指令按整篇文本定位：片段越出流时拼接处会错位，整面不读。
        if located["status"] and all(len(piece["data"]) >= (piece["end"] - piece["start"]) * piece["width"]
                                     for piece in located["pieces"]):
            # 未定义的 cp1252 字节以孤立 surrogate 保留，字段指令最终严格校验时被拒绝。
            pieces = [{"text": piece["data"].decode("cp1252", "surrogateescape") if piece["width"] == 1
                       else piece["data"].decode("utf-16-le", "surrogatepass"), "offset": piece["offset"], "width": piece["width"]}
                      for piece in located["pieces"]]
        if pieces is None:
            gaps.append("Word piece table unreadable or its pieces extend beyond the WordDocument stream: field instructions were not read")
        else:
            text = "".join(piece["text"] for piece in pieces)
            piece_starts, total = [], 0
            for piece in pieces:
                piece_starts.append(total)
                total += len(piece["text"])
            fields_complete = True
            begin = text.find(_WORD_FIELD_BEGIN)
            piece_index = 0
            while begin != -1:
                depth, end = 0, None
                for text_position in range(begin + 1, len(text)):
                    character = text[text_position]
                    if character == _WORD_FIELD_BEGIN:
                        depth += 1
                    elif character == _WORD_FIELD_END and depth:
                        depth -= 1
                    elif character in (_WORD_FIELD_SEPARATOR, _WORD_FIELD_END) and not depth:
                        end = text_position
                        break
                while piece_index + 1 < len(pieces) and piece_starts[piece_index + 1] <= begin:
                    piece_index += 1
                piece = pieces[piece_index]
                stream_offset = piece["offset"] + (begin - piece_starts[piece_index]) * piece["width"]
                try:
                    instruction = None if end is None else (
                        text[begin + 1:end].encode("utf-16-le", "surrogatepass").decode("utf-16-le"))
                except UnicodeDecodeError:
                    instruction = None
                if instruction is None:
                    gaps.append(f"Word field at stream offset {stream_offset} has no complete decodable instruction")
                    fields_complete = False
                else:
                    host["declared_fields"].append({"stream_directory_id": word_entry.sid, "stream_offset": stream_offset,
                                                    "source": "field", "value": instruction})
                begin = text.find(_WORD_FIELD_BEGIN, begin + 1)
            host["fields_complete"] = fields_complete
    return {"host": host, "gaps": gaps}


def _read_workbook_host(compound: CompoundFile) -> dict:  # {host?, gaps}
    """MS-XLS BIFF8：BOF 后紧随 FilePass 即加密；全局子流的 BoundSheet8 与 SupBook 外部工作簿；
    其后各表子流的 Obj 记录以 ftPictFmla 唯一指向的 MBD 存储给出所属表与自动加载位。"""
    root_id = compound.ole_file.root.sid
    workbook_entry = compound.find_child(root_id, "workbook")
    if workbook_entry is None:
        if compound.find_child(root_id, "book") is not None:
            return {"gaps": ["BIFF5 Book stream layout is not supported: workbook declarations were not read"]}
        return {"gaps": []}
    workbook_read = compound.read_stream(workbook_entry)
    gaps = workbook_read["gaps"]
    if ("content" not in workbook_read or len(workbook_read["content"]) < 6
            or struct.unpack_from("<HHH", workbook_read["content"], 0)[::2] != (_BIFF_BOF, _BIFF8_VERSION)):
        return {"gaps": gaps}
    stream = workbook_read["content"]
    host = {"sheets": [], "declared_fields": [], "fields_complete": False}
    offset, index = 0, 0
    while True:
        if offset + 4 > len(stream):
            gaps.append("Workbook globals substream is truncated before EOF")
            return {"host": host, "gaps": gaps}
        record_type, size = struct.unpack_from("<HH", stream, offset)
        data = stream[offset + 4:offset + 4 + size]
        if len(data) < size:
            gaps.append(f"Workbook record at offset {offset} is truncated")
            return {"host": host, "gaps": gaps}
        if index == 1:
            host["encrypted"] = record_type == _BIFF_FILEPASS
            if host["encrypted"]:
                gaps.append("Workbook is encrypted (FilePass): sheets, object storages and external workbooks were not read")
                return {"host": host, "gaps": gaps}
        offset += 4 + size
        index += 1
        if record_type == _BIFF_EOF:
            break
        # BoundSheet8：lbPlyPos(4)、hsState(1，低 2 位)、dt(1)、ShortXLUnicodeString 表名。
        if record_type == _BIFF_BOUNDSHEET and len(data) >= 8:
            name = _decode_biff_string(data, 7, data[6])
            if name is None:
                gaps.append(f"BoundSheet8 at offset {offset - 4 - size} has no complete name")
            else:
                host["sheets"].append({"stream_directory_id": workbook_entry.sid, "record_stream_offset": offset - 4 - size,
                                       "sheet_stream_offset": struct.unpack_from("<I", data, 0)[0], "name": name,
                                       "sheet_type": data[5], "hidden_state": data[4] & 0x03})
        elif record_type == _BIFF_SUPBOOK and len(data) >= 4 and 1 <= struct.unpack_from("<H", data, 2)[0] <= 0xFF:
            path = _decode_biff_string(data, 4, struct.unpack_from("<H", data, 2)[0])
            if path is None:
                gaps.append(f"SupBook at offset {offset - 4 - size} has no complete virtual path")
            else:
                host["declared_fields"].append({"stream_directory_id": workbook_entry.sid, "stream_offset": offset - 4 - size,
                                                "source": "SupBook", "value": path})
    host["fields_complete"] = True
    # 表子流依次紧随全局子流；Obj 归起点不晚于它的最后一张表。同一存储被多个 Obj 认领时不算唯一关联。
    sheet_starts = sorted((sheet["sheet_stream_offset"], sheet["name"]) for sheet in host["sheets"])
    owners, claimed = {}, set()
    while offset + 4 <= len(stream):
        record_type, size = struct.unpack_from("<HH", stream, offset)
        data = stream[offset + 4:offset + 4 + size]
        if len(data) < size:
            gaps.append(f"Workbook record at offset {offset} is truncated; object storage owners after it not read")
            break
        starts = [name for start, name in sheet_starts if start <= offset]
        if record_type == _BIFF_OBJ and starts:
            biff_object = _read_biff_object(data)
            if "storage" in biff_object:
                storage = biff_object.pop("storage")
                if storage in claimed:
                    owners.pop(storage, None)
                else:
                    claimed.add(storage)
                    owners[storage] = {"sheet_name": starts[-1], **biff_object}
        offset += 4 + size
    host["storage_owners"] = owners
    return {"host": host, "gaps": gaps}


def _read_biff_object(record_body: bytes) -> dict:  # {storage?, autoload?}
    """Obj 记录实际读到的 {storage: MBD 存储名 casefold, autoload}；只有图片类 OLE 对象且非控件时才认 MBD 存储。"""
    object_type = pio_flags = storage = None
    offset = 0
    while offset + 4 <= len(record_body):
        subrecord_id, subrecord_size = struct.unpack_from("<HH", record_body, offset)
        body = record_body[offset + 4:offset + 4 + subrecord_size]
        if subrecord_id == _BIFF_FT_END:
            break
        if subrecord_id == _BIFF_FT_CMO and len(body) >= 2:
            object_type = struct.unpack_from("<H", body, 0)[0]
        elif subrecord_id == _BIFF_FT_PIO_GRBIT and len(body) >= 2:
            pio_flags = struct.unpack_from("<H", body, 0)[0]
        elif subrecord_id == _BIFF_FT_PICT_FMLA and len(body) >= 2:
            # FtPictFmla：cbFmla(2)、fmla(cbFmla)、lPosInCtlStm(4)。
            position_offset = 2 + struct.unpack_from("<H", body, 0)[0]
            if position_offset + 4 <= len(body):
                storage = f"mbd{struct.unpack_from('<I', body, position_offset)[0]:08x}"
        offset += 4 + subrecord_size
    biff_object = {}
    if pio_flags is not None:
        biff_object["autoload"] = bool(pio_flags & _BIFF_PIO_AUTOLOAD)
    if (storage is not None and object_type == _BIFF_OBJECT_TYPE_PICTURE and pio_flags is not None
            and not pio_flags & _BIFF_PIO_CONTROL_MASK):
        biff_object["storage"] = storage
    return biff_object


def _decode_biff_string(data: bytes, flags_offset: int, count: int) -> str | None:
    """XLUnicodeString 字符区：fHighByte=1 为 UTF-16LE，否则每字节即 U+0000—U+00FF 的压缩字符。"""
    if flags_offset >= len(data):
        return None
    width = 2 if data[flags_offset] & 0x01 else 1
    chars = data[flags_offset + 1:flags_offset + 1 + count * width]
    if len(chars) < count * width:
        return None
    try:
        return chars.decode("utf-16-le" if width == 2 else "latin-1")
    except UnicodeDecodeError:
        return None


def _read_presentation_host(compound: CompoundFile) -> dict:  # {host?, gaps}
    """MS-PPT：CurrentUserAtom.headerToken 声明原生加密会话；未加密时 PowerPoint Document 流的顶层存储记录。"""
    root_id = compound.ole_file.root.sid
    user_entry = compound.find_child(root_id, "current user")
    document_entry = compound.find_child(root_id, "powerpoint document")
    if user_entry is None or document_entry is None:
        return {"gaps": []}
    atom_read = compound.read_stream(user_entry)
    if ("content" not in atom_read or len(atom_read["content"]) < 16
            or struct.unpack_from("<H", atom_read["content"], 2)[0] != _PPT_CURRENT_USER_ATOM):
        return {"gaps": atom_read["gaps"]}
    token = struct.unpack_from("<I", atom_read["content"], 12)[0]
    if token not in (_PPT_TOKEN_PLAIN, _PPT_TOKEN_ENCRYPTED):
        return {"gaps": [f"PowerPoint CurrentUserAtom headerToken {token:#x} is not a known value"]}
    host = {"encrypted": token == _PPT_TOKEN_ENCRYPTED, "declared_fields": [], "fields_complete": True}
    if host["encrypted"]:
        return {"host": host, "gaps": ["PowerPoint document is encrypted: storage records were not read"]}
    document_read = compound.read_stream(document_entry)
    if "content" not in document_read:
        return {"host": host, "gaps": document_read["gaps"]}
    # 记录头：recVer/recInstance(2)、recType(2)、recLen(4)；存储记录是持久对象，位于流的顶层。
    stream, offset, storages = document_read["content"], 0, []
    while offset + 8 <= len(stream):
        version_instance, record_type, size = struct.unpack_from("<HHI", stream, offset)
        if offset + 8 + size > len(stream):
            return {"host": host | build_collection_entry("presentation_storages", storages, False),
                    "gaps": [f"PowerPoint Document record at offset {offset} is truncated; storage records after it not read"]}
        if record_type == _PPT_STORAGE_RECORD:
            storages.append({"stream_directory_id": document_entry.sid, "record_stream_offset": offset,
                             "compressed": version_instance >> 4 == 1})
        offset += 8 + size
    return {"host": {**host, "presentation_storages": storages}, "gaps": []}


_VBA_MODULE_FIELDS = {0x0019: "name", 0x0047: "name_unicode", 0x001A: "stream_name", 0x0032: "stream_name_unicode"}


def _read_vba_dir_records(records: bytes) -> dict:  # {modules?, codepage?, complete}
    """MS-OVBA dir 记录：除 PROJECTVERSION 的 Reserved 尺寸外均为 Id/Size/Data；不以 PROJECTSYSKIND 起始时 modules 缺席。"""
    if records[:2] != b"\x01\x00":
        return {"complete": False}
    modules, offset = [], 0
    vba_dir = {"modules": modules}
    while offset + 6 <= len(records):
        record_id, size = struct.unpack_from("<HI", records, offset)
        data = records[offset + 6:offset + 6 + size]
        if len(data) < size:
            break
        offset += 6 + size + (2 if record_id == 0x0009 else 0)
        if record_id == 0x0010:
            return {**vba_dir, "complete": True}
        if record_id == 0x0003 and size == 2:
            vba_dir["codepage"] = struct.unpack("<H", data)[0]
        elif record_id == 0x0019:
            modules.append({"name": data})
        elif modules and record_id in _VBA_MODULE_FIELDS:
            modules[-1][_VBA_MODULE_FIELDS[record_id]] = data
        elif modules and record_id == 0x0031 and size == 4:
            modules[-1]["source_offset"] = struct.unpack("<I", data)[0]
    return {**vba_dir, "complete": False}


def _decode_vba_text(module: dict, key: str, vba_dir: dict) -> str | None:
    try:
        if f"{key}_unicode" in module:
            return module[f"{key}_unicode"].decode("utf-16-le")
        if key in module and "codepage" in vba_dir:
            return module[key].decode(codecs.lookup(f"cp{vba_dir['codepage']}").name)
    except (UnicodeDecodeError, LookupError):
        return None
    return None


def _read_object_link(data: bytes, storage_id: int) -> dict:  # {link_target?, gaps}
    """MS-OLEDS OLEStream：链接标志置位时的相对/绝对源 moniker；绝对 moniker 可还原时取它，否则取相对 moniker。
    ReservedMonikerStreamSize 含自身 4 字节；两个源 moniker 的大小只计 moniker 本身。仅 URL 与 File moniker 能还原链接文字。"""
    if len(data) < 20:
        return {"gaps": [f"OLEStream in storage {storage_id} is truncated"]}
    if not struct.unpack_from("<I", data, 4)[0] & 0x1:
        return {"gaps": []}
    reserved_size = struct.unpack_from("<I", data, 16)[0]
    offset = 20 + (reserved_size - 4 if reserved_size >= 4 else 0)
    targets, gaps = {}, []
    for source in ("RelativeSourceMoniker", "AbsoluteSourceMoniker"):
        if offset + 4 > len(data):
            gaps.append(f"OLEStream in storage {storage_id} link monikers are truncated")
            break
        size = struct.unpack_from("<I", data, offset)[0]
        moniker = data[offset + 4:offset + 4 + size]
        if size and len(moniker) < size:
            gaps.append(f"OLEStream in storage {storage_id} {source} is truncated")
            break
        if size:
            value = _decode_moniker(moniker)
            if value is None:
                gaps.append(f"OLEStream in storage {storage_id} {source} is not a decodable URL or file moniker")
            else:
                targets[source] = value
        offset += 4 + size
    link = {"gaps": gaps}
    for source in ("AbsoluteSourceMoniker", "RelativeSourceMoniker"):
        if source in targets:
            return {**link, "link_target": targets[source]}
    return link


def _decode_moniker(moniker: bytes) -> str | None:
    class_id, stream_data = moniker[:16], moniker[16:]
    try:
        if class_id == _URL_MONIKER_CLSID and len(stream_data) >= 4:
            url = stream_data[4:4 + struct.unpack_from("<I", stream_data, 0)[0]]
            terminator = next((index for index in range(0, len(url) - 1, 2) if url[index:index + 2] == b"\0\0"), None)
            return None if terminator is None else url[:terminator].decode("utf-16-le")
        if class_id == _FILE_MONIKER_CLSID and len(stream_data) >= 6:
            ansi_length = struct.unpack_from("<I", stream_data, 2)[0]
            ansi_path = stream_data[6:6 + ansi_length]
            tail = 6 + ansi_length + 2 + 2 + 16 + 4
            if len(ansi_path) < ansi_length or len(stream_data) < tail + 4:
                return None
            if struct.unpack_from("<I", stream_data, tail)[0] and len(stream_data) >= tail + 10:
                unicode_length = struct.unpack_from("<I", stream_data, tail + 4)[0]
                unicode_path = stream_data[tail + 10:tail + 10 + unicode_length]
                return unicode_path.decode("utf-16-le") if len(unicode_path) == unicode_length else None
            # ANSI 路径没有代码页声明，只接受 ASCII 子集。
            return ansi_path.rstrip(b"\0").decode("ascii")
    except UnicodeDecodeError:
        return None
    return None
