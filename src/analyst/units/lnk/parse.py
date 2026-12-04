import struct
import uuid
from pathlib import Path

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_OK

_HEADER_SIZE = 0x4C
_LINK_CLSID = bytes.fromhex("0114020000000000c000000000000046")

FLAG_HAS_LINK_TARGET_IDLIST = 0x00000001
FLAG_HAS_LINK_INFO = 0x00000002
FLAG_HAS_NAME = 0x00000004
FLAG_HAS_RELATIVE_PATH = 0x00000008
FLAG_HAS_WORKING_DIR = 0x00000010
FLAG_HAS_ARGUMENTS = 0x00000020
FLAG_HAS_ICON_LOCATION = 0x00000040
FLAG_IS_UNICODE = 0x00000080
FLAG_FORCE_NO_LINK_INFO = 0x00000100
FLAG_HAS_EXP_STRING = 0x00000200
FLAG_DISABLE_LINK_PATH_TRACKING = 0x00100000
FLAG_PREFER_ENVIRONMENT_PATH = 0x02000000

_LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH = 0x1
_LINK_INFO_COMMON_NETWORK_RELATIVE_LINK = 0x2

# StringData 固定顺序；NAME_STRING 只推进偏移。
_STRING_DATA_ITEMS = (
    (FLAG_HAS_NAME, "NAME_STRING", None),
    (FLAG_HAS_RELATIVE_PATH, "RELATIVE_PATH", "relative_path"),
    (FLAG_HAS_WORKING_DIR, "WORKING_DIR", "working_directory"),
    (FLAG_HAS_ARGUMENTS, "COMMAND_LINE_ARGUMENTS", "arguments"),
    (FLAG_HAS_ICON_LOCATION, "ICON_LOCATION", "icon_location"),
)

_ENVIRONMENT_BLOCK_SIGNATURE = 0xA0000001
_ICON_ENVIRONMENT_BLOCK_SIGNATURE = 0xA0000007
_TARGET_ANSI_SPAN = (8, 260)
_TARGET_UNICODE_SPAN = (268, 520)

# shell 项按 libfwsi「Windows Shell Item format」解释；下文偏移均相对类型字节（ItemID 偏移 2）。
_SHELL_ITEM_ROOT = 0x1F
_SHELL_ITEM_CATEGORY_MASK = 0x70
_SHELL_ITEM_VOLUME = 0x20
_SHELL_ITEM_VOLUME_CLSID = 0x2E
_SHELL_ITEM_FILE_ENTRY = 0x30
_SHELL_ITEM_NETWORK_LOCATION = 0x40
_SHELL_ITEM_URI = 0x61
_SHELL_ITEM_CONTROL_PANEL_ITEM = 0x71
_SHELL_ITEM_CONTROL_PANEL_CPL_FILE = 0x00
_SHELL_ITEM_SHORT_NAME_OFFSET = 12
_SHELL_ITEM_EXTENSION_SIGNATURE = b"\x04\x00\xef\xbe"
_CPL_FILE_SIGNATURES = frozenset({0x00000000, 0xFFFFEE79, 0xFFFFF444, 0xFFFFFF36, 0xFFFFFF37, 0xFFFFFF38, 0xFFFFFF9A,
                                  0xFFFFFF9C, 0xFFFFFFFF})
_SHELL_FOLDER_NAMES = {
    "20D04FE0-3AEA-1069-A2D8-08002B30309D": "My Computer",
    "21EC2020-3AEA-1069-A2DD-08002B30309D": "Control Panel",
    "26EE0668-A00A-44D7-9371-BEB064C98683": "Control Panel",
    "208D2C60-3AEA-1069-A2D7-08002B30309D": "My Network Places",
    "F02C1A0D-BE21-4350-88B0-7367FC96EF3C": "Network",
    "450D8FBA-AD25-11D0-98A8-0800361B1103": "My Documents",
    "59031A47-3F72-44A7-89C5-5595FE6B30EE": "Users Files",
    "645FF040-5081-101B-9F08-00AA002F954E": "Recycle Bin",
    "871C5380-42A0-1069-A2EA-08002B30309D": "Internet Explorer",
    "2227A280-3AEA-1069-A2DE-08002B30309D": "Printers",
    "031E4825-7B94-4DC3-B131-E946B44C8DD5": "Libraries",
    "4234D49B-0245-4DF3-B780-3893943456E1": "Applications",
}


def _read_terminated_text(data: bytes, start: int, limit: int, is_unicode: bool) -> str | None:
    """读 [start, limit) 内以 NUL 结束的字符串；没有终止符或 Unicode 解码失败时交 None，截断原文不交付。"""
    if is_unicode:
        end = start
        while end + 1 < limit and data[end:end + 2] != b"\x00\x00":
            end += 2
        if end + 1 >= limit:
            return None
        try:
            return data[start:end].decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    end = data.find(b"\x00", start, limit)
    return None if end < 0 else data[start:end].decode("latin-1")


def _combine_parts(parts: list[dict]) -> dict:  # {fields, target_sources, warnings}
    """按给定顺序合并各步结果的字段、目标来源与观察；后写的同名字段覆盖值、保留首次出现的位置。"""
    combined = {"fields": {}, "target_sources": [], "warnings": []}
    for part in parts:
        combined["fields"].update(part["fields"])
        combined["target_sources"].extend(part["target_sources"])
        combined["warnings"].extend(part["warnings"])
    return combined


def _read_source_text(content: bytes, source: str, start: int, limit: int, is_unicode: bool) -> dict:  # 本步结果 + value?
    value = _read_terminated_text(content, start, limit, is_unicode)
    if value is None:
        return {"fields": {}, "target_sources": [], "warnings": [
            f"{source} (file_offset {start:#x}) is not terminated or cannot be decoded in its encoding; raw value not obtained"]}
    return {"fields": {}, "target_sources": [{"source": source, "file_offset": start, "value": value}], "warnings": [],
            "value": value}


def _read_paired_text(content: bytes, structure_start: int, structure_end: int, ansi_offset: int,
                      unicode_offset: int | None, ansi_source: str, field_name: str) -> dict:  # 本步结果 + value?
    """ANSI 与 Unicode 原值分别保留；Unicode 有效时作为字段值，否则用 ANSI。"""
    parts = []
    ansi = None
    if ansi_offset:
        parts.append(_read_source_text(content, ansi_source, structure_start + ansi_offset, structure_end, False))
        ansi = parts[-1].get("value")
    unicode = None
    if unicode_offset:
        parts.append(_read_source_text(content, f"{ansi_source}Unicode", structure_start + unicode_offset, structure_end, True))
        unicode = parts[-1].get("value")
    # 两者都取得时以非空 Unicode 为准；Unicode 为空串而 ANSI 有值时用 ANSI。
    value = unicode if unicode or ansi is None else ansi
    if value is None:
        return _combine_parts(parts)
    return {**_combine_parts([*parts, {"fields": {field_name: value}, "target_sources": [], "warnings": []}]), "value": value}


def _read_idlist(content: bytes, start: int) -> dict:  # 本步结果 + end?
    if start + 2 > len(content):
        return {"fields": {}, "target_sources": [], "warnings": [
            "LinkTargetIDList IDListSize runs past end of file; the structures after it cannot be located"]}
    end = start + 2 + struct.unpack_from("<H", content, start)[0]
    if end > len(content):
        return {"fields": {}, "target_sources": [], "warnings": [
            "LinkTargetIDList declared length runs past end of file; the structures after it cannot be located"]}
    warnings = []
    path = ""
    unexplained = False
    offset = start + 2
    while offset + 2 <= end:
        item_size = struct.unpack_from("<H", content, offset)[0]
        if item_size == 0:
            break
        if item_size < 3 or offset + item_size > end:
            warnings.append(f"LinkTargetIDList ItemID at file_offset {offset:#x} has malformed length {item_size}; shell path not restored")
            return {"fields": {}, "target_sources": [], "warnings": warnings, "end": end}
        item = content[offset + 2:offset + item_size]
        segment = _read_shell_item_segment(item)
        if segment is None:
            unexplained = True
            warnings.append(f"LinkTargetIDList shell item type 0x{item[0]:02x} at file_offset {offset:#x} could not be interpreted by any known structure; "
                            f"marked as <uninterpreted 0x{item[0]:02x}> in the partially restored path")
            segment = {"text": f"<uninterpreted 0x{item[0]:02x}>", "is_location": False}
        text = segment["text"]
        # 卷、网络位置与 URI 是独立定位起点，替换其前的命名空间段。
        if segment["is_location"] or not path:
            path = text
        else:
            path = path + text if path.endswith("\\") else f"{path}\\{text}"
        offset += item_size
    if not path:
        warnings.append("LinkTargetIDList contains no shell items; no path to restore")
        return {"fields": {}, "target_sources": [], "warnings": warnings, "end": end}
    if unexplained:
        return {"fields": {}, "target_sources": [{"source": "LinkTargetIDList (partially restored)", "file_offset": start, "value": path}],
                "warnings": warnings, "end": end}
    return {"fields": {"target_idlist_path": path},
            "target_sources": [{"source": "LinkTargetIDList", "file_offset": start, "value": path}],
            "warnings": warnings, "end": end}


def _read_link_info(content: bytes, start: int, is_applicable: bool) -> dict:  # 本步结果 + end? + link_info_target?
    if start + 0x1C > len(content):
        return {"fields": {}, "target_sources": [], "warnings": [
            "LinkInfo header runs past end of file; the structures after it cannot be located"]}
    link_info_size, header_size, flags, _volume_offset, local_offset, network_offset, suffix_offset = (
        struct.unpack_from("<7I", content, start))
    end = start + link_info_size
    if link_info_size < 0x1C or end > len(content):
        return {"fields": {}, "target_sources": [], "warnings": [
            f"LinkInfo declared length {link_info_size} is malformed; the structures after it cannot be located"]}
    local_unicode_offset = suffix_unicode_offset = None
    if header_size >= 0x24:
        local_unicode_offset, suffix_unicode_offset = struct.unpack_from("<2I", content, start + 0x1C)
    parts = [_read_paired_text(content, start, end, suffix_offset, suffix_unicode_offset, "CommonPathSuffix",
                               "common_path_suffix")]
    suffix = parts[0].get("value")
    targets = []
    if flags & _LINK_INFO_VOLUME_ID_AND_LOCAL_BASE_PATH:
        parts.append(_read_paired_text(content, start, end, local_offset, local_unicode_offset, "LocalBasePath",
                                       "local_base_path"))
        base = parts[-1].get("value")
        if base is not None and suffix is not None:
            targets.append(base + suffix)
    if flags & _LINK_INFO_COMMON_NETWORK_RELATIVE_LINK:
        network_start = start + network_offset
        net_name = None
        if network_start + 0x14 > end:
            parts.append({"fields": {}, "target_sources": [], "warnings": [
                "CommonNetworkRelativeLink header runs outside LinkInfo; UNC share name not obtained"]})
        else:
            name_offset = struct.unpack_from("<I", content, network_start + 0x08)[0]
            name_unicode_offset = None
            if name_offset > 0x14 and network_start + 0x18 <= end:
                name_unicode_offset = struct.unpack_from("<I", content, network_start + 0x14)[0]
            parts.append(_read_paired_text(content, network_start, end, name_offset, name_unicode_offset, "NetName", "net_name"))
            net_name = parts[-1].get("value")
        if net_name is not None and suffix is not None:
            targets.append(f"{net_name}\\{suffix}" if suffix else net_name)
    link_info = {"end": end}
    if is_applicable:
        if targets:
            # 本地路径与网络路径同时声明时以本地路径为目标。
            link_info["link_info_target"] = targets[0]
        else:
            parts.append({"fields": {}, "target_sources": [], "warnings": [
                "LinkInfo is declared but a complete local or network target and CommonPathSuffix were not obtained"]})
    return {**_combine_parts(parts), **link_info}


def _read_string_data(content: bytes, offset: int, is_unicode: bool, link_flags: int) -> dict:  # 本步结果 + end?
    fields: dict[str, object] = {}
    target_sources = []
    warnings = []
    for flag, source, field_name in _STRING_DATA_ITEMS:
        if not link_flags & flag:
            continue
        if offset + 2 > len(content):
            warnings.append(f"StringData {source} length field runs past end of file; this item and the structures after it were not obtained")
            return {"fields": fields, "target_sources": target_sources, "warnings": warnings}
        byte_count = struct.unpack_from("<H", content, offset)[0] * (2 if is_unicode else 1)
        text_offset = offset + 2
        offset = text_offset + byte_count
        if offset > len(content):
            warnings.append(f"StringData {source} declares {byte_count} bytes, past end of file; this item and the structures after it were not obtained")
            return {"fields": fields, "target_sources": target_sources, "warnings": warnings}
        raw = content[text_offset:offset]
        try:
            text = raw.decode("utf-16-le") if is_unicode else raw.decode("latin-1")
        except UnicodeDecodeError:
            warnings.append(f"StringData {source} (file_offset {text_offset:#x}) is not valid UTF-16LE; raw value not obtained")
            continue
        if field_name is not None:
            fields[field_name] = text
        if field_name == "arguments":
            fields["arguments_file_offset"] = text_offset
            fields["arguments_size"] = byte_count
        if field_name == "relative_path":
            target_sources.append({"source": source, "file_offset": text_offset, "value": text})
    return {"fields": fields, "target_sources": target_sources, "warnings": warnings, "end": offset}


def _read_extra_data(content: bytes, offset: int, link_flags: int) -> dict:  # 本步结果 + end
    """end 是结构结束偏移；只有读到 TerminalBlock 才写 trailing_bytes。"""
    parts = []
    while offset + 4 <= len(content):
        block_size = struct.unpack_from("<I", content, offset)[0]
        if block_size < 4:
            end = offset + 4
            parts.append({"fields": {"trailing_bytes": [{"file_offset": end, "size": len(content) - end}] if end < len(content) else []},
                          "target_sources": [], "warnings": []})
            return {**_combine_parts(parts), "end": end}
        if block_size < 8 or offset + block_size > len(content):
            parts.append({"fields": {}, "target_sources": [], "warnings": [
                f"ExtraData block at file_offset {offset:#x} has malformed length {block_size}; "
                "the structures after it and the appended range were not confirmed"]})
            return {**_combine_parts(parts), "end": offset}
        signature = struct.unpack_from("<I", content, offset + 4)[0]
        if signature == _ENVIRONMENT_BLOCK_SIGNATURE:
            parts.append(_read_environment_block(content, offset, block_size, "Target", "environment_target"))
        elif signature == _ICON_ENVIRONMENT_BLOCK_SIGNATURE and not link_flags & FLAG_HAS_ICON_LOCATION:
            # 图标块只交 icon_location，不是启动目标来源。
            parts.append({**_read_environment_block(content, offset, block_size, "IconTarget", "icon_location"), "target_sources": []})
        offset += block_size
    parts.append({"fields": {}, "target_sources": [], "warnings": ["ExtraData: no TerminalBlock read; appended range not confirmed"]})
    return {**_combine_parts(parts), "end": min(offset, len(content))}


def _read_environment_block(content: bytes, offset: int, block_size: int, source_prefix: str, field_name: str) -> dict:  # 本步结果
    block_end = offset + block_size
    parts = []
    values = {}
    for label, (field_offset, field_size) in (("Ansi", _TARGET_ANSI_SPAN), ("Unicode", _TARGET_UNICODE_SPAN)):
        start = offset + field_offset
        if start + field_size > block_end:
            parts.append({"fields": {}, "target_sources": [], "warnings": [
                f"{source_prefix}{label} (file_offset {start:#x}) runs outside the data block; raw value not obtained"]})
            continue
        parts.append(_read_source_text(content, f"{source_prefix}{label}", start, start + field_size, label == "Unicode"))
        values[label] = parts[-1].get("value")
    unicode, ansi = values.get("Unicode"), values.get("Ansi")
    value = unicode if unicode or ansi is None else ansi
    if value is not None:
        parts.append({"fields": {field_name: value}, "target_sources": [], "warnings": []})
    return _combine_parts(parts)


def _reduce_target(fields: dict, link_info_target: str | None, link_flags: int) -> dict:  # 本步结果
    candidates: list[dict] = []
    missing: list[str] = []
    if link_flags & FLAG_HAS_LINK_TARGET_IDLIST:
        if "target_idlist_path" in fields:
            candidates.append({"source": "LinkTargetIDList", "value": fields["target_idlist_path"]})
        else:
            missing.append("LinkTargetIDList")
    if link_flags & FLAG_HAS_LINK_INFO and not link_flags & FLAG_FORCE_NO_LINK_INFO:
        if link_info_target is not None:
            candidates.append({"source": "LinkInfo", "value": link_info_target})
        else:
            missing.append("LinkInfo")
    environment_target = None
    if link_flags & FLAG_HAS_EXP_STRING and not link_flags & FLAG_DISABLE_LINK_PATH_TRACKING:
        environment_target = fields.get("environment_target")
        if environment_target is not None:
            candidates.append({"source": "EnvironmentVariableDataBlock", "value": environment_target})
        else:
            missing.append("EnvironmentVariableDataBlock")
    if link_flags & FLAG_PREFER_ENVIRONMENT_PATH and environment_target is not None:
        return {"fields": {"effective_target": environment_target}, "target_sources": [], "warnings": []}
    if missing:
        warning = f"Declared target sources {', '.join(missing)} were not fully obtained; launch target not uniquely reduced"
    elif not candidates:
        warning = ("No directly reducible target source; RELATIVE_PATH needs the shortcut's own location to interpret; launch target not uniquely reduced"
                   if "relative_path" in fields else "no target source at all; launch target not uniquely reduced")
    elif len({candidate["value"].replace("/", "\\").casefold() for candidate in candidates}) > 1:
        warning = ("Target sources disagree (" + "; ".join(f"{candidate['source']}: {candidate['value']}" for candidate in candidates)
                   + ") and the format has no precedence rule; launch target not uniquely reduced")
    else:
        return {"fields": {"effective_target": candidates[0]["value"]}, "target_sources": [], "warnings": []}
    return {"fields": {}, "target_sources": [], "warnings": [warning]}


def _render_shell_folder(guid_bytes: bytes) -> str:
    clsid = str(uuid.UUID(bytes_le=guid_bytes)).upper()
    name = _SHELL_FOLDER_NAMES.get(clsid)
    return f"::{{{clsid}}}" if name is None else f"::{{{clsid}}} ({name})"


def _read_shell_item_segment(item: bytes) -> dict | None:  # {text, is_location}
    """{路径段, 是否为独立定位起点}；item 从类型字节起。结构不足以解释该项时交 None。"""
    class_type = item[0]
    category = class_type & _SHELL_ITEM_CATEGORY_MASK
    if class_type == _SHELL_ITEM_ROOT or class_type == _SHELL_ITEM_VOLUME_CLSID:
        return {"text": _render_shell_folder(item[2:18]), "is_location": False} if len(item) >= 18 else None
    if class_type == _SHELL_ITEM_CONTROL_PANEL_ITEM:
        return {"text": _render_shell_folder(item[12:28]), "is_location": False} if len(item) >= 28 else None
    if category == _SHELL_ITEM_VOLUME:
        name = item[1:21].split(b"\x00", 1)[0].decode("latin-1")
        return {"text": name, "is_location": True} if name else None
    if category == _SHELL_ITEM_FILE_ENTRY:
        # 优先取 0xBEEF0004 扩展块里的 UTF-16 长名；厂商变体使偏移失准时退回 8.3 短名。
        long_name = None
        signature_at = item.find(_SHELL_ITEM_EXTENSION_SIGNATURE)
        if signature_at >= 4:
            block_at = signature_at - 4
            version = int.from_bytes(item[block_at + 2:block_at + 4], "little")
            if version >= 3:
                # 块头：大小 2、版本 2、签名 4、创建时间 4、访问时间 4、长名偏移 2；版本 7 起另有 18 字节；本地化名偏移 2；
                # 版本 9 起与版本 8 起各另有 4 字节。
                name_at = block_at + 20 + (18 if version >= 7 else 0) + (4 if version >= 8 else 0) + (4 if version >= 9 else 0)
                extension_name = _read_terminated_text(item, name_at, len(item), True)
                if extension_name and all(character >= " " for character in extension_name):
                    long_name = extension_name
        name = long_name or item[_SHELL_ITEM_SHORT_NAME_OFFSET:].split(b"\x00", 1)[0].decode("latin-1")
        return {"text": name, "is_location": False} if name else None
    if category == _SHELL_ITEM_NETWORK_LOCATION:
        location = _read_terminated_text(item, 3, len(item), False)
        return {"text": location, "is_location": True} if location else None
    if class_type == _SHELL_ITEM_URI and len(item) >= 4:
        uri = _read_terminated_text(item, 4 + struct.unpack_from("<H", item, 2)[0], len(item), bool(item[1] & 0x80))
        return {"text": uri, "is_location": True} if uri else None
    if (class_type == _SHELL_ITEM_CONTROL_PANEL_CPL_FILE and len(item) >= 22
            and struct.unpack_from("<I", item, 2)[0] in _CPL_FILE_SIGNATURES):
        cpl_path = _read_terminated_text(item, 22, len(item), True)
        return {"text": cpl_path, "is_location": False} if cpl_path else None
    return None


def parse_shell_link(content_path: str) -> dict[str, object]:  # Result
    """函数 worker 入口：解析一份 LNK；ok → {infos: LnkFields}，failed → {detail}。"""
    content = Path(content_path).read_bytes()
    if len(content) < _HEADER_SIZE or content[:4] != b"\x4c\x00\x00\x00" or content[4:20] != _LINK_CLSID:
        return {"status": TOOL_STATUS_FAILED, "detail": "ShellLinkHeader 的 HeaderSize 或 LinkCLSID 不符合 MS-SHLLINK，后续结构无法定位"}
    link_flags = struct.unpack_from("<I", content, 0x14)[0]
    parts = []
    offset: int | None = _HEADER_SIZE
    if link_flags & FLAG_HAS_LINK_TARGET_IDLIST:
        parts.append(_read_idlist(content, offset))
        offset = parts[-1].get("end")
    link_info_target = None
    if offset is not None and link_flags & FLAG_HAS_LINK_INFO:
        parts.append(_read_link_info(content, offset, not link_flags & FLAG_FORCE_NO_LINK_INFO))
        offset = parts[-1].get("end")
        link_info_target = parts[-1].get("link_info_target")
    structure_end_offset = len(content)
    if offset is not None:
        parts.append(_read_string_data(content, offset, bool(link_flags & FLAG_IS_UNICODE), link_flags))
        offset = parts[-1].get("end")
    if offset is not None:
        parts.append(_read_extra_data(content, offset, link_flags))
        structure_end_offset = parts[-1]["end"]
    else:
        parts.append({"fields": {}, "target_sources": [], "warnings": [
            "Structure parsing stopped before end of file; appended range not confirmed"]})
    if not link_flags & FLAG_HAS_ARGUMENTS:
        parts.append({"fields": {"arguments": ""}, "target_sources": [], "warnings": []})
    parsed = _combine_parts(parts)
    parsed = _combine_parts([parsed, _reduce_target(parsed["fields"], link_info_target, link_flags)])
    return {"status": TOOL_STATUS_OK, "infos": {
        **parsed["fields"],
        "link_flags": link_flags,
        "show_command": struct.unpack_from("<I", content, 0x3C)[0],
        "target_sources": parsed["target_sources"],
        "structure_end_offset": structure_end_offset,
        "parse_observations": parsed["warnings"],
    }}
