"""Advanced Installer EXE 自举程序：证书表（无证书则文件尾）之前的 ADVINSTSFX 尾部给出文件表，文件表逐项给出成员跨度。
尾部与文件表布局参照 KasparNagu 的 Advanced Installer 解包脚本（公有领域，源自 aluigi 的 advanced_installer.bms），
定位与交叉印证按 2009—2026 年的真实安装包核对。"""

import struct

import pefile

# 表尾、文件数、常量 100、表尾副本、文件表偏移、数据起点、GUID 十六进制、打包选项位、魔数；只读前六项里含义已确认的四项。
_FOOTER = struct.Struct("<6I32sI10s")
_FOOTER_MAGIC = b"ADVINSTSFX"
# 尾部与证书表之间的 NUL 补齐：样本里见到 0—9 字节，不止证书表的 8 字节对齐。
_PADDING_SCAN_BYTES = 64
# 前两项随成员角色变化、含义未确认，不读；其后是存储标志、大小、偏移，名字是其后 name_units 个 UTF-16LE 码元。
_ENTRY = struct.Struct("<6I")
# 6.3 的旧布局：前两项（角色与成员类型）不读，其后是大小、偏移和单字节名字的长度；没有存储标志，成员一律原样存放。
_LEGACY_ENTRY = struct.Struct("<5I")
_FLAG_PLAIN = 0
_FLAG_INVERTED = 2  # 成员前 0x200 字节逐字节取反存放
_INVERTED_PREFIX_BYTES = 0x200
_INVERT_TABLE = bytes(255 - value for value in range(256))
# 自举程序的配置是首节为 [GeneralOptions] 的 INI：现行布局是带 BOM 的 UTF-16LE，旧布局是单字节文本。
_CONFIGURATION_PREFIX = b"\xff\xfe" + "[GeneralOptions]".encode("utf-16-le")
_LEGACY_CONFIGURATION_PREFIX = b"[GeneralOptions]"


def extract_advanced_installer(data: bytes, limits: dict) -> dict:  # AdvancedInstallerExtraction
    members: list[dict] = []
    observations: list[str] = []
    extraction = {"members": members, "observations": observations}
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as error:
        observations.append(f"PE structure is corrupt ({type(error).__name__}: {error}); no members were obtained")
        return extraction
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    security_index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    certificate_offset = directories[security_index].VirtualAddress if len(directories) > security_index else 0
    end = certificate_offset if 0 < certificate_offset <= len(data) else len(data)
    padding = data[max(end - _PADDING_SCAN_BYTES, 0):end]
    footer_end = end - (len(padding) - len(padding.rstrip(b"\0")))
    footer_start = footer_end - _FOOTER.size
    if footer_start < 0 or data[footer_end - len(_FOOTER_MAGIC):footer_end] != _FOOTER_MAGIC:
        observations.append(f"no ADVINSTSFX footer before 0x{end:x}; no members were obtained")
        return extraction
    table_end, count, _, _, table_offset, data_base, _, _, _ = _FOOTER.unpack_from(data, footer_start)
    if not data_base <= table_offset <= table_end <= footer_start:
        observations.append(f"the footer at 0x{footer_start:x} declares payload 0x{data_base:x} and file table 0x{table_offset:x}..0x{table_end:x}, "
                            "which do not lie in order before it; no members were obtained")
        return extraction

    # 首个成员从数据起点开始：旧布局首项的偏移字段在 +12，现行布局在 +16。两者都不成立时按现行布局读，由下面的接续检查说明。
    legacy = _LEGACY_ENTRY.unpack_from(data, table_offset)[3] == data_base
    entry = _LEGACY_ENTRY if legacy else _ENTRY
    configuration_prefix = _LEGACY_CONFIGURATION_PREFIX if legacy else _CONFIGURATION_PREFIX
    position = table_offset
    next_offset = data_base
    total_bytes = 0
    for index in range(count):
        if index == limits["max_members"]:
            observations.append(f"the file table declares {count} members; members after the first {index} exceed max_members and were not recovered")
            break
        name_start = position + entry.size
        if name_start > table_end:
            observations.append(f"file table entry {index} runs past the table end 0x{table_end:x}; it and the {count - index - 1} entries after it were not obtained")
            break
        if legacy:
            _, _, size, offset, name_size = entry.unpack_from(data, position)
            flag = _FLAG_PLAIN
        else:
            _, _, flag, size, offset, name_units = entry.unpack_from(data, position)
            name_size = name_units * 2
        position = name_start + name_size
        if position > table_end:
            observations.append(f"the name of file table entry {index} runs past the table end 0x{table_end:x}; it and the {count - index - 1} entries after it were not obtained")
            break
        name_bytes = data[name_start:position]
        if legacy:
            # 单字节名字没有代码页声明：ASCII 直接交出，其余字节转义。
            name = name_bytes.decode("ascii", "backslashreplace")
            if not name_bytes.isascii():
                observations.append(f"{name}: the single-byte member name has no code page declaration; non-ASCII bytes are delivered with backslash escapes")
        else:
            try:
                name = name_bytes.decode("utf-16-le")
            except UnicodeDecodeError:
                name = name_bytes.decode("utf-16-le", "backslashreplace")
                observations.append(f"{name}: the member name is not valid UTF-16 and is delivered with backslash escapes")
        # 成员从数据起点首尾相接排到文件表之前；接不上说明这张表不能按本布局解释，其后各项都不可信。
        if offset != next_offset or offset + size > table_offset:
            observations.append(f"{name}: declared span 0x{offset:x}+{size} does not continue the payload at 0x{next_offset:x} before the file table; "
                                f"it and the {count - index - 1} members after it were not obtained")
            break
        next_offset = offset + size
        if flag not in (_FLAG_PLAIN, _FLAG_INVERTED):
            observations.append(f"{name}: storage flag {flag} is not a known encoding; not recovered")
            continue
        if size > limits["max_member_bytes"]:
            observations.append(f"{name}: declared size {size} exceeds max_member_bytes={limits['max_member_bytes']}; not recovered")
            continue
        if total_bytes + size > limits["max_total_bytes"]:
            observations.append(f"{name}: declared size {size} exceeds the remaining max_total_bytes quota {limits['max_total_bytes'] - total_bytes}; not recovered")
            continue
        content = data[offset:offset + size]
        if flag == _FLAG_INVERTED:
            content = content[:_INVERTED_PREFIX_BYTES].translate(_INVERT_TABLE) + content[_INVERTED_PREFIX_BYTES:]
        total_bytes += size
        members.append({"name": name, "data": content, "is_control": content.startswith(configuration_prefix)})
    else:
        if position != table_end or next_offset != table_offset:
            observations.append(f"the file table and member spans end at 0x{position:x} and 0x{next_offset:x} instead of the declared 0x{table_end:x} and 0x{table_offset:x}; "
                                "content outside the declared members was not obtained")
    return extraction
