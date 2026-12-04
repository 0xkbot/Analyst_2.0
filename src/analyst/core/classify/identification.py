
FAMILY_PE = "pe"
FAMILY_DOTNET = "dotnet"
FAMILY_ELF = "elf"
FAMILY_MACH_O = "mach_o"
FAMILY_INNO = "inno"
FAMILY_NSIS = "nsis"
FAMILY_MSI = "msi"
FAMILY_SETUP_FACTORY = "setup_factory"
FAMILY_WISE = "wise"
FAMILY_BITROCK = "bitrock"
FAMILY_QT_INSTALLER = "qt_installer"
FAMILY_ADVANCED_INSTALLER = "advanced_installer"
FAMILY_INSTALLSHIELD = "installshield"
FAMILY_INSTALL4J = "install4j"
FAMILY_WINZIP_SFX = "winzip_sfx"
FAMILY_ZIP_SFX = "zip_sfx"
FAMILY_SEVENZIP_SFX = "sevenzip_sfx"
FAMILY_RAR_SFX = "rar_sfx"
FAMILY_PYINSTALLER = "pyinstaller"
FAMILY_AUTOIT = "autoit"
FAMILY_DOTNET_SINGLE_FILE = "dotnet_single_file"
FAMILY_NATIVEAOT = "nativeaot"
FAMILY_OLE_DOCUMENT = "ole_document"
FAMILY_OOXML_DOCUMENT = "ooxml_document"
FAMILY_HWP_DOCUMENT = "hwp_document"
FAMILY_PDF = "pdf"
FAMILY_RTF = "rtf"
FAMILY_MIME = "mime"
FAMILY_POWERSHELL_SCRIPT = "powershell_script"
FAMILY_BATCH_SCRIPT = "batch_script"
FAMILY_PLAINTEXT = "plaintext"
FAMILY_JAVA_SOURCE = "java_source"
FAMILY_PYTHON_PYC = "python_pyc"
FAMILY_JVM_CLASS = "jvm_class"
FAMILY_DEX = "dex"
FAMILY_JAR = "jar"
FAMILY_APK = "apk"
FAMILY_ZIP = "zip"
FAMILY_SEVENZIP = "sevenzip"
FAMILY_RAR = "rar"
FAMILY_CAB = "cab"
FAMILY_TAR = "tar"
FAMILY_CHM = "chm"
FAMILY_ISO = "iso"
FAMILY_VHD = "vhd"
FAMILY_VHDX = "vhdx"
FAMILY_GZIP = "gzip"
FAMILY_XZ = "xz"
FAMILY_FAT = "fat"
FAMILY_NTFS = "ntfs"
FAMILY_EXT = "ext"
FAMILY_MBR = "mbr"
FAMILY_GPT = "gpt"
FAMILY_SQUASHFS = "squashfs"
FAMILY_CRAMFS = "cramfs"
FAMILY_CPIO = "cpio"
FAMILY_AR = "ar"
FAMILY_BZIP2 = "bzip2"
FAMILY_WIM = "wim"
FAMILY_LNK = "lnk"
FAMILY_PNG = "png"
FAMILY_JPEG = "jpeg"
FAMILY_BMP = "bmp"
FAMILY_GIF = "gif"
FAMILY_ICO = "ico"
FAMILY_FONT = "font"
FAMILY_UNKNOWN = "unknown"
# 只有这些结构大类才启动 DIEC：它们的 Route 或领域读者需要 DIEC 的子类型、壳与工具链识别项。
DIEC_SUBTYPE_FAMILIES = frozenset({FAMILY_PE, FAMILY_ELF, FAMILY_MACH_O, FAMILY_OLE_DOCUMENT})
# DIEC 识别项里表示壳或保护器的 type 值；UPX 自检与原生基础解析读取同一轴。
DIEC_PACKER_VALUE_TYPES = frozenset({"packer", "protector"})
# DIEC 什么都没认出时交的占位值 type，不是识别项。
DIEC_UNKNOWN_VALUE_TYPE = "Unknown"

# Keys are (type, name, info) for exact-info rules and (type, name) for generic ones; the 3-tuple is looked up first.
_SUBTYPE_RULES = {
    FAMILY_PE: {
        ("language", "MSIL/C#"): FAMILY_DOTNET, ("library", ".NET Framework"): FAMILY_DOTNET,
        ("library", ".NET Core"): FAMILY_DOTNET, ("library", ".NET Core runtime"): FAMILY_DOTNET,
        ("installer", "Inno Setup Module"): FAMILY_INNO,
        ("installer", "Nullsoft Scriptable Install System"): FAMILY_NSIS,
        ("installer", "Setup Factory"): FAMILY_SETUP_FACTORY, ("installer", "Wise Installer"): FAMILY_WISE,
        ("installer", "BitRock Installer"): FAMILY_BITROCK, ("installer", "QT installer"): FAMILY_QT_INSTALLER,
        ("installer", "Advanced Installer"): FAMILY_ADVANCED_INSTALLER,
        # 只认 db_extra 按载荷结构报出的那一条；主库凭版本信息或 manifest 报的同名项不证明带载荷。
        ("installer", "InstallShield", "payload"): FAMILY_INSTALLSHIELD,
        ("installer", "Install4j Installer"): FAMILY_INSTALL4J,
        ("packer", "PyInstaller"): FAMILY_PYINSTALLER, ("format", "AutoIt"): FAMILY_AUTOIT,
        ("packer", ".NET Single-File Bundle"): FAMILY_DOTNET_SINGLE_FILE,
        ("library", ".NET Native"): FAMILY_NATIVEAOT, ("sfx", "WinZip"): FAMILY_WINZIP_SFX,
        ("sfx", "Zip SFX"): FAMILY_ZIP_SFX, ("sfx", "ZIP-SFX"): FAMILY_ZIP_SFX,
        ("sfx", "WinRAR", "ZIP"): FAMILY_ZIP_SFX,
        ("sfx", "RAR (custom)"): FAMILY_RAR_SFX, ("sfx", "WinRAR"): FAMILY_RAR_SFX,
        ("installer", "WinRAR Installer"): FAMILY_RAR_SFX,
        ("sfx", "7-Zip"): FAMILY_SEVENZIP_SFX, ("installer", "7-Zip"): FAMILY_SEVENZIP_SFX,
    },
    FAMILY_OLE_DOCUMENT: {("format", "HWP"): FAMILY_HWP_DOCUMENT, ("Installer", "Microsoft Installer"): FAMILY_MSI},
}
# A subtype that only holds while the paired one is absent: NativeAOT yields to managed .NET, MSI to HWP.
_YIELDING_SUBTYPES = {FAMILY_NATIVEAOT: FAMILY_DOTNET, FAMILY_MSI: FAMILY_HWP_DOCUMENT}
# 经 DIEC 判定的 family：大类本身及其全部子类型；File information 在报告缺席时据此说明未取得。
DIEC_IDENTIFIED_FAMILIES = DIEC_SUBTYPE_FAMILIES | frozenset(
    family for rules in _SUBTYPE_RULES.values() for family in rules.values())


def list_subject_detects(diec_report: dict) -> list[dict]:
    """当前输入自己的识别组：offset 为 0 且 parentfilepart 为 Header；成员、资源与尾部的识别不提升为主体。"""
    return [detect for detect in diec_report["detects"] if int(detect["offset"]) == 0 and detect["parentfilepart"] == "Header"]


def decide_family(base_family: str, diec_report: dict) -> dict[str, object]:
    """在流程已定的结构大类上套用 DIEC 子类型；子类型冲突时保留大类。"""
    rules = _SUBTYPE_RULES.get(base_family, {})
    subtypes = set()
    for group in list_subject_detects(diec_report):
        for value in group["values"]:
            subtype = rules.get((value["type"], value["name"], value["info"]), rules.get((value["type"], value["name"])))
            if subtype is not None:
                subtypes.add(subtype)
    subtypes = {subtype for subtype in subtypes if _YIELDING_SUBTYPES.get(subtype) not in subtypes}
    if len(subtypes) > 1:
        return {"family": base_family, "detail": f"DIEC subject detections establish several incompatible subtypes at once "
                f"({', '.join(sorted(subtypes))}); no unique decision is possible, keeping the structural family {base_family}"}
    return {"family": subtypes.pop() if subtypes else base_family}
