import asyncio
import codecs
import io
import json
import re
import zipfile
from email.parser import BytesHeaderParser
from email.policy import compat32
from pathlib import Path

from analyst.core.classify.contract import MACH_O_FAT_LAYOUTS, MACH_O_THIN_LAYOUTS
from analyst.core.classify.identification import (
    DIEC_SUBTYPE_FAMILIES,
    FAMILY_APK,
    FAMILY_AR,
    FAMILY_BMP,
    FAMILY_BZIP2,
    FAMILY_CAB,
    FAMILY_CHM,
    FAMILY_CPIO,
    FAMILY_CRAMFS,
    FAMILY_DEX,
    FAMILY_ELF,
    FAMILY_EXT,
    FAMILY_FAT,
    FAMILY_FONT,
    FAMILY_GIF,
    FAMILY_GPT,
    FAMILY_GZIP,
    FAMILY_ICO,
    FAMILY_ISO,
    FAMILY_JAR,
    FAMILY_JPEG,
    FAMILY_JVM_CLASS,
    FAMILY_LNK,
    FAMILY_MACH_O,
    FAMILY_MBR,
    FAMILY_MIME,
    FAMILY_NTFS,
    FAMILY_OLE_DOCUMENT,
    FAMILY_OOXML_DOCUMENT,
    FAMILY_PDF,
    FAMILY_PE,
    FAMILY_PLAINTEXT,
    FAMILY_PNG,
    FAMILY_PYTHON_PYC,
    FAMILY_RAR,
    FAMILY_RTF,
    FAMILY_SEVENZIP,
    FAMILY_SQUASHFS,
    FAMILY_TAR,
    FAMILY_UNKNOWN,
    FAMILY_VHD,
    FAMILY_VHDX,
    FAMILY_WIM,
    FAMILY_XZ,
    FAMILY_ZIP,
    decide_family,
)
from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.sandbox.pool import ProcessPool
from analyst.core.store.content import DIEC_DATABASE_PATH, DIEC_EXTRA_DATABASE_PATH, DIEC_PATH

_STRUCTURE_REFERENCE = "analyst.core.classify.identify:identify_structure"
_BOM_ENCODINGS = ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))
_FORBIDDEN_CONTROL_PATTERN = re.compile("[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")
_TOKEN_SEPARATION_PATTERN = re.compile(r"\S\s+\S")
_DIEC_RESIDUE_PREFIX = "Last error:"

_ZIP_MAGICS = frozenset({b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"})
_SFNT_MAGICS = frozenset({b"\x00\x01\x00\x00", b"true", b"OTTO"})
_FONT_CONTAINER_MAGICS = frozenset({b"ttcf", b"wOFF", b"wOF2"})
_LNK_HEADER = b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_PYC_FLAG_WORDS = frozenset({b"\x00\x00\x00\x00", b"\x01\x00\x00\x00", b"\x03\x00\x00\x00"})
_SECTOR_SIZES = frozenset({512, 1024, 2048, 4096})
_CLUSTER_SECTOR_COUNTS = frozenset({1, 2, 4, 8, 16, 32, 64, 128})
_FAT_MEDIA_DESCRIPTORS = frozenset({0xF0, *range(0xF8, 0x100)})
_MIME_LEADING_WHITESPACE = b"\r\n\t "
_MIME_HEADER_LINE_PATTERN = re.compile(rb"[\x21-\x39\x3b-\x7e]+[ \t]*:")
# ZIP 子类型由格式规定的成员决定；清单上限与 DIE 的 XJAR / XAPK 相同。
_ZIP_MANIFEST_FAMILIES = (("AndroidManifest.xml", FAMILY_APK), ("META-INF/MANIFEST.MF", FAMILY_JAR))
_ZIP_MANIFEST_LIMIT = 16 * 1024 ** 2
_ZIP_ENCRYPTED_FLAG = 0x1
_OOXML_CONTENT_TYPES = "[Content_Types].xml"
_OOXML_MAIN_PARTS = ("word/document.xml", "xl/workbook.xml", "ppt/presentation.xml")


def identify_structure(content_path: str) -> str:
    """函数 worker 入口：结构大类，其次文本，否则 unknown。"""
    data = Path(content_path).read_bytes()
    # 按固定偏移的格式签名判定结构大类；完整结构先于裸签名。
    size = len(data)
    if data[:2] == b"MZ" and size >= 0x40:
        pe_offset = int.from_bytes(data[0x3c:0x40], "little")
        if data[pe_offset:pe_offset + 4] == b"PE\x00\x00":
            return FAMILY_PE
    if data[:4] == b"\x7fELF":
        return FAMILY_ELF
    if data[:4] in MACH_O_THIN_LAYOUTS:
        return FAMILY_MACH_O
    if data[:4] in MACH_O_FAT_LAYOUTS:
        if data[:4] != b"\xca\xfe\xba\xbe":
            return FAMILY_MACH_O
        if size >= 8:
            # Mach-O FAT 在这里放 nfat_arch，只有个位数；Java class 放 minor / major 版本，合起来至少是 45（JDK 1.1）。
            return FAMILY_JVM_CLASS if int.from_bytes(data[4:8], "big") >= 45 else FAMILY_MACH_O
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return FAMILY_OLE_DOCUMENT
    if data[:4] in _ZIP_MAGICS:
        return _identify_zip_family(data)
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return FAMILY_SEVENZIP
    if data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00":
        return FAMILY_RAR
    if data[:4] == b"MSCF":
        return FAMILY_CAB
    if data[257:262] == b"ustar":
        return FAMILY_TAR
    if data[:3] == b"\x1f\x8b\x08":
        return FAMILY_GZIP
    if data[:6] == b"\xfd7zXZ\x00":
        return FAMILY_XZ
    if data[0x8001:0x8006] == b"CD001":
        return FAMILY_ISO
    if data[:8] == b"vhdxfile":
        return FAMILY_VHDX
    if data[:8] == b"conectix" or (size >= 512 and data[size - 512:size - 504] == b"conectix"):
        return FAMILY_VHD
    if data[:4] == b"ITSF":
        return FAMILY_CHM
    if data[:1024].find(b"%PDF-") >= 0:
        return FAMILY_PDF
    if data[:5] == b"{\\rtf":
        return FAMILY_RTF
    if data[:20] == _LNK_HEADER:
        return FAMILY_LNK
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return FAMILY_PNG
    if data[:3] == b"\xff\xd8\xff":
        return FAMILY_JPEG
    if data[:2] == b"BM" and size >= 26 and data[6:10] == b"\x00\x00\x00\x00" and int.from_bytes(data[10:14], "little") < size:
        return FAMILY_BMP
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return FAMILY_GIF
    if data[:4] == b"\x00\x00\x01\x00":
        icon_count = int.from_bytes(data[4:6], "little")
        if icon_count and size >= 6 + 16 * icon_count:
            return FAMILY_ICO
    if data[:4] in _SFNT_MAGICS:
        table_count = int.from_bytes(data[4:6], "big")
        if 0 < table_count <= 512 and size >= 12 + 16 * table_count:
            return FAMILY_FONT
    if data[:4] in _FONT_CONTAINER_MAGICS:
        return FAMILY_FONT
    if data[:4] == b"dex\n" and data[7:8] == b"\x00":
        return FAMILY_DEX
    if data[2:4] == b"\r\n" and size >= 16:
        magic = int.from_bytes(data[:2], "little")
        if (3000 <= magic < 4000 and data[4:8] in _PYC_FLAG_WORDS) or 20121 <= magic <= 62211:
            return FAMILY_PYTHON_PYC
    if data[:4] == b"hsqs" and int.from_bytes(data[28:30], "little") == 4:
        return FAMILY_SQUASHFS
    if data[:4] == b"\x45\x3d\xcd\x28" and data[16:32] == b"Compressed ROMFS":
        return FAMILY_CRAMFS
    if re.fullmatch(rb"07070[12][0-9A-Fa-f]{104}", data[:110]):
        return FAMILY_CPIO
    if data[:8] == b"!<arch>\n" and data[66:68] == b"`\n":
        return FAMILY_AR
    if data[:3] == b"BZh" and b"1" <= data[3:4] <= b"9" and data[4:10] in (b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90"):
        return FAMILY_BZIP2
    if data[:8] == b"MSWIM\x00\x00\x00":
        return FAMILY_WIM
    # 文件系统与分区表只有 55AA 一类弱标记，排在首部魔数之后；整盘映像（ISO / VHD / VHDX）已在前面认领，
    # 文件系统引导扇区同样以 55AA 结尾，先于分区表判定。
    has_boot_signature = data[510:512] == b"\x55\xaa"
    bytes_per_sector = int.from_bytes(data[11:13], "little")
    if has_boot_signature and data[3:11] == b"NTFS    " and bytes_per_sector in _SECTOR_SIZES:
        return FAMILY_NTFS
    if (has_boot_signature and data[0] in (0xEB, 0xE9) and bytes_per_sector in _SECTOR_SIZES
            and data[13] in _CLUSTER_SECTOR_COUNTS and int.from_bytes(data[14:16], "little") > 0
            and data[16] in (1, 2) and data[21] in _FAT_MEDIA_DESCRIPTORS):
        return FAMILY_FAT
    if (data[1080:1082] == b"\x53\xef" and int.from_bytes(data[1024:1028], "little") > 0
            and int.from_bytes(data[1048:1052], "little") <= 6 and int.from_bytes(data[1100:1104], "little") <= 1):
        return FAMILY_EXT
    # 只认 512 字节扇区的 GPT：disk.partitions 按 512 字节扇区读 GPT 头与分区表。
    if (has_boot_signature and data[450] == 0xEE and data[512:520] == b"EFI PART"
            and int.from_bytes(data[524:528], "little") == 92):
        return FAMILY_GPT
    if has_boot_signature:
        entries = [data[446 + 16 * index:462 + 16 * index] for index in range(4)]
        used_entries = [entry for entry in entries if entry[4]]
        if used_entries and all(entry[0] in (0x00, 0x80) for entry in entries) and all(
                0 < int.from_bytes(entry[8:12], "little") < size // 512 and int.from_bytes(entry[12:16], "little") > 0
                for entry in used_entries):
            return FAMILY_MBR
    # MIME：头部段从文件首开始（Word 容许前导空白），顶层 Content-Type 是带 boundary 的 multipart，且正文出现该分隔行。
    message_bytes = data.lstrip(_MIME_LEADING_WHITESPACE)
    if _MIME_HEADER_LINE_PATTERN.match(message_bytes):
        try:
            headers = BytesHeaderParser(policy=compat32).parsebytes(message_bytes)
        except Exception:
            # email 解析器对畸形头部抛出的异常种类不定，都是不成立的已知结局。
            pass
        else:
            boundary = headers.get_boundary()
            if headers.get_content_maintype() == "multipart" and boundary:
                delimiter = re.escape(b"--" + boundary.encode("ascii", "surrogateescape"))
                if re.search(rb"^" + delimiter, message_bytes, re.MULTILINE) is not None:
                    return FAMILY_MIME
    bom, encoding = next(((bom, encoding) for bom, encoding in _BOM_ENCODINGS if data.startswith(bom)), (b"", "utf-8"))
    try:
        text = data[len(bom):].decode(encoding)
    except UnicodeDecodeError:
        return FAMILY_UNKNOWN
    if _FORBIDDEN_CONTROL_PATTERN.search(text):
        return FAMILY_UNKNOWN
    # A text body needs at least two whitespace-separated tokens and two distinct visible characters:
    # an unbroken printable run or a single repeated character (padding) does not claim the whole input.
    visible_characters = {character for character in set(text) if not character.isspace()}
    return FAMILY_PLAINTEXT if _TOKEN_SEPARATION_PATTERN.search(text) is not None and len(visible_characters) > 1 else FAMILY_UNKNOWN


def _identify_zip_family(data: bytes) -> str:
    """JAR 与 APK 的清单（META-INF/MANIFEST.MF、AndroidManifest.xml）须非空、未加密且能完整解压，两者都成立时是 APK；
    OOXML 是 [Content_Types].xml 加一个主文档部件。只读中央目录与清单，多种子类型同时成立时保留 zip。"""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = {info.filename: info for info in archive.infolist()}
    except Exception:
        # 中央目录读不出时只能确认 ZIP 签名，子类型不成立。
        return FAMILY_ZIP
    subtypes = set()
    for manifest_name, family in _ZIP_MANIFEST_FAMILIES:
        info = infos.get(manifest_name)
        if info is None or not 0 < info.file_size <= _ZIP_MANIFEST_LIMIT or info.flag_bits & _ZIP_ENCRYPTED_FLAG:
            continue
        try:
            manifest = archive.read(info)
        except Exception:
            # 压缩方法不支持、数据损坏或 CRC 不符：清单读不出完整内容，该子类型不成立。
            continue
        if len(manifest) == info.file_size:
            subtypes.add(family)
    if FAMILY_APK in subtypes:
        subtypes.discard(FAMILY_JAR)
    if _OOXML_CONTENT_TYPES in infos and any(part in infos for part in _OOXML_MAIN_PARTS):
        subtypes.add(FAMILY_OOXML_DOCUMENT)
    return subtypes.pop() if len(subtypes) == 1 else FAMILY_ZIP


async def identify_files(content_paths: list[str], wall_s: float, process_pool: ProcessPool) -> list[dict[str, object]]:  # Result，含 diagnostics
    """一批文件各自识别，结果与输入一一对应；并发在这里发起，并行度由 ProcessPool 的子进程名额约束。"""
    return list(await asyncio.gather(*(_identify_one_file(content_path, wall_s, process_pool) for content_path in content_paths)))



async def _identify_one_file(content_path: str, wall_s: float, process_pool: ProcessPool) -> dict[str, object]:
    detection = await process_pool.run_function(_STRUCTURE_REFERENCE, [content_path], wall_s)
    diagnostics = detection["diagnostics"]
    if not detection["status"]:
        return {"status": TOOL_STATUS_FAILED, "detail": "local structure and text detection delivered nothing; the file category is undetermined",
                "diagnostics": diagnostics}
    family = detection["value"]
    if family not in DIEC_SUBTYPE_FAMILIES:
        return {"status": TOOL_STATUS_OK, "family": family, "diagnostics": diagnostics}
    execution = await process_pool.run_child({
        "argv": [DIEC_PATH, "-j", "-b", "-D", DIEC_DATABASE_PATH, "-C", DIEC_EXTRA_DATABASE_PATH, content_path],
        "cwd": "/", "env": {},
        "limits": {"wall_s": 30.0, "cpu_s": 30.0, "memory_bytes": 8 * 1024 ** 3, "file_size_bytes": 1024 ** 3,
                   "fence": FENCE_DENY_NETWORK},
    })
    diagnostics = [*diagnostics, *execution["diagnostics"]]
    # A run the supervisor killed may still have written its whole report; complete JSON is the acceptance test.
    if "stdout" not in execution:
        failure_detail = "DIEC output was not captured; no report obtained"
    else:
        try:
            stdout_lines = execution["stdout"].decode("utf-8").split("\n")
        except UnicodeDecodeError:
            failure_detail = "DIEC stdout is not valid UTF-8; no report obtained"
        else:
            # DIE 4.0 appends blank lines and engine "Last error:" lines after the JSON document.
            while stdout_lines and (not stdout_lines[-1].strip() or stdout_lines[-1].startswith(_DIEC_RESIDUE_PREFIX)):
                stdout_lines.pop()
            try:
                diec_report = json.loads("\n".join(stdout_lines))
            except json.JSONDecodeError:
                failure_detail = "DIEC stdout is not complete JSON; no report obtained"
            else:
                decision = decide_family(family, diec_report)
                status = TOOL_STATUS_LIMITED if "detail" in decision else TOOL_STATUS_OK
                return {"status": status, **decision, "diec_report": diec_report, "diagnostics": diagnostics}
    if execution["status"]:
        # The supervisor reports no scene for a run it completed, so the unusable output is archived here.
        diagnostics.append({"source": "classify.diec", "message": failure_detail, "detail":
                            f"input: {content_path}\nexit_code: {execution['exit_code']}\n"
                            f"stdout: {execution['stdout']!r}\nstderr: {execution['stderr']!r}"})
    return {"status": TOOL_STATUS_LIMITED, "family": family,
            "detail": f"{failure_detail}; keeping the structural family {family}, subtype not obtained", "diagnostics": diagnostics}

