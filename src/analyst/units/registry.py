from collections.abc import Awaitable, Callable, Mapping
from types import MappingProxyType

from analyst.core.classify.contract import (
    ASSET_FAMILIES,
    DOCUMENT_FAMILIES,
    FAMILY_SHELLCODE,
    JVM_PACKAGE_FAMILIES,
    MEDIA_FAMILIES,
    PACKAGE_FAMILIES,
    PE_PACKAGE_FAMILIES,
    SCRIPT_FAMILIES,
    UNIX_CODE_FAMILIES,
)
from analyst.core.classify.identification import (
    FAMILY_APK,
    FAMILY_DEX,
    FAMILY_DOTNET,
    FAMILY_ELF,
    FAMILY_HWP_DOCUMENT,
    FAMILY_JAR,
    FAMILY_JVM_CLASS,
    FAMILY_LNK,
    FAMILY_MACH_O,
    FAMILY_MIME,
    FAMILY_MSI,
    FAMILY_NATIVEAOT,
    FAMILY_OLE_DOCUMENT,
    FAMILY_OOXML_DOCUMENT,
    FAMILY_PDF,
    FAMILY_PE,
    FAMILY_PYTHON_PYC,
    FAMILY_RTF,
    FAMILY_UNKNOWN,
)
from analyst.core.contract import Diagnostic, StageId, TaskId
from analyst.core.llm.tool import Tool, ToolExecution
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.runtime.react_unit import RUNTIME_TOOLS, ReactAnalysisUnit
from analyst.units.analysis.investigate import ANALYSIS_TOOLS
from analyst.units.analysis.investigate import AnalysisInvestigateUnit as AnalysisInvestigateUnit
from analyst.units.disk.unit import DiskPartitionsUnit
from analyst.units.document.investigate import DocumentInvestigateUnit
from analyst.units.document.tools import DOCUMENT_HOST_TOOL_HANDLERS
from analyst.units.document.unit import DocumentExtractUnit
from analyst.units.dotnet.investigate import DotnetInvestigateUnit
from analyst.units.dotnet.tools import DOTNET_HOST_TOOL_HANDLERS
from analyst.units.dotnet.unit import DotnetDecompileUnit, DotnetDeobfuscateUnit
from analyst.units.jvm.unit import JvmDecompileUnit
from analyst.units.lnk.investigate import LnkInvestigateUnit
from analyst.units.lnk.unit import LnkParseUnit
from analyst.units.media.unit import MediaExtractUnit
from analyst.units.mime.investigate import MimeInvestigateUnit
from analyst.units.mime.unit import MimeExtractUnit
from analyst.units.native.depad.unit import NativeDepadUnit
from analyst.units.native.header_check.unit import NativeHeaderCheckUnit
from analyst.units.native.ida.tools import IDA_HOST_TOOL_HANDLERS
from analyst.units.native.ida.unit import IdaInvestigateUnit, IdaNativeAotUnit, IdaRawCodeUnit
from analyst.units.native.memfix.unit import NativeMemfixUnit
from analyst.units.native.payloads.unit import NativePayloadsUnit
from analyst.units.native.qt.unit import QtResourcesUnit
from analyst.units.native.unpack.unit import UnpackUpxUnit
from analyst.units.package.unit import PackageInventoryUnit
from analyst.units.pyc.unit import PycDecompileUnit
from analyst.units.script.investigate import ScriptInvestigateUnit
from analyst.units.signature.unit import SignatureVerifyUnit

# 确定性单元无状态：同一单元可出现在多条 Route 中，只实例化一次。
_DETERMINISTIC_UNITS: tuple[DeterministicUnit, ...] = (
    SignatureVerifyUnit(), NativeMemfixUnit(), UnpackUpxUnit(), NativeHeaderCheckUnit(), NativePayloadsUnit(), NativeDepadUnit(), QtResourcesUnit(),
    DotnetDeobfuscateUnit(), DotnetDecompileUnit(), DiskPartitionsUnit(), PackageInventoryUnit(),
    PycDecompileUnit(), LnkParseUnit(), JvmDecompileUnit(), DocumentExtractUnit(), MediaExtractUnit(),
    MimeExtractUnit(),
)
DETERMINISTIC_UNITS_BY_ID: Mapping[str, DeterministicUnit] = MappingProxyType(
    {unit.unit_id: unit for unit in _DETERMINISTIC_UNITS})

_REACT_ANALYSIS_UNITS: tuple[type[ReactAnalysisUnit], ...] = (
    IdaInvestigateUnit, IdaNativeAotUnit, IdaRawCodeUnit, DotnetInvestigateUnit, ScriptInvestigateUnit, DocumentInvestigateUnit,
    MimeInvestigateUnit, LnkInvestigateUnit,
)
REACT_ANALYSIS_UNITS_BY_ID: Mapping[str, type[ReactAnalysisUnit]] = MappingProxyType(
    {unit_type.unit_id: unit_type for unit_type in _REACT_ANALYSIS_UNITS})

# 安装器、SFX 与其它包的载荷由 package.inventory 解出，只走头部检查；可执行代码另抽载荷（含内嵌 PE）并去填充。
_PE_CARRIER_PREFIX = (SignatureVerifyUnit.unit_id, NativeMemfixUnit.unit_id, UnpackUpxUnit.unit_id, NativeHeaderCheckUnit.unit_id)
_PE_CODE_PREFIX = (*_PE_CARRIER_PREFIX, NativePayloadsUnit.unit_id, NativeDepadUnit.unit_id)


# family → 完整有序 Unit 链（routing.md「路由表」）；unknown 为空 Route。
ROUTE_REGISTRY: Mapping[str, tuple[str, ...]] = MappingProxyType({family: route for families, route in {
    frozenset({FAMILY_PE}): (*_PE_CODE_PREFIX, QtResourcesUnit.unit_id, IdaInvestigateUnit.unit_id),
    frozenset({FAMILY_DOTNET}): (*_PE_CODE_PREFIX, DotnetDeobfuscateUnit.unit_id, DotnetDecompileUnit.unit_id,
                                 DotnetInvestigateUnit.unit_id),
    frozenset({FAMILY_NATIVEAOT}): (*_PE_CODE_PREFIX, IdaNativeAotUnit.unit_id),
    UNIX_CODE_FAMILIES: (UnpackUpxUnit.unit_id, QtResourcesUnit.unit_id, IdaInvestigateUnit.unit_id),
    PACKAGE_FAMILIES: (*_PE_CARRIER_PREFIX, DiskPartitionsUnit.unit_id, PackageInventoryUnit.unit_id),
    JVM_PACKAGE_FAMILIES | {FAMILY_JVM_CLASS, FAMILY_DEX}: (JvmDecompileUnit.unit_id,),
    frozenset({FAMILY_PYTHON_PYC}): (PycDecompileUnit.unit_id,),
    frozenset({FAMILY_LNK}): (LnkParseUnit.unit_id, LnkInvestigateUnit.unit_id),
    DOCUMENT_FAMILIES: (DocumentExtractUnit.unit_id, DocumentInvestigateUnit.unit_id),
    frozenset({FAMILY_MIME}): (MimeExtractUnit.unit_id, MimeInvestigateUnit.unit_id),
    SCRIPT_FAMILIES: (ScriptInvestigateUnit.unit_id,),
    frozenset({FAMILY_SHELLCODE}): (IdaRawCodeUnit.unit_id,),
    MEDIA_FAMILIES: (MediaExtractUnit.unit_id,),
    ASSET_FAMILIES: (),
    frozenset({FAMILY_UNKNOWN}): (),
}.items() for family in families})

# family → 基础信息解析静态方法（routing.md「基础解析静态表」）。
BASIC_INFO_PARSERS_BY_FAMILY: Mapping[str, Callable[[StageId], Awaitable[list[Diagnostic]]]] = (
    MappingProxyType({
        **dict.fromkeys(PE_PACKAGE_FAMILIES | {FAMILY_PE, FAMILY_NATIVEAOT}, IdaInvestigateUnit.parse_pe_file_info),
        FAMILY_DOTNET: DotnetInvestigateUnit.parse_dotnet_file_info,
        FAMILY_ELF: IdaInvestigateUnit.parse_elf_file_info,
        FAMILY_MACH_O: IdaInvestigateUnit.parse_mach_o_file_info,
        FAMILY_UNKNOWN: IdaRawCodeUnit.parse_binary_file_info,
        FAMILY_SHELLCODE: IdaRawCodeUnit.parse_binary_file_info,
        FAMILY_OLE_DOCUMENT: DocumentInvestigateUnit.parse_ole_file_info,
        FAMILY_MSI: DocumentInvestigateUnit.parse_ole_file_info,
        FAMILY_OOXML_DOCUMENT: DocumentInvestigateUnit.parse_ooxml_file_info,
        FAMILY_HWP_DOCUMENT: DocumentInvestigateUnit.parse_hwp_file_info,
        FAMILY_PDF: DocumentInvestigateUnit.parse_pdf_file_info,
        FAMILY_RTF: DocumentInvestigateUnit.parse_rtf_file_info,
        FAMILY_MIME: MimeExtractUnit.parse_mime_file_info,
        FAMILY_LNK: LnkParseUnit.parse_lnk_file_info,
        FAMILY_JVM_CLASS: JvmDecompileUnit.parse_jvm_class_file_info,
        FAMILY_DEX: JvmDecompileUnit.parse_dex_file_info,
        FAMILY_JAR: JvmDecompileUnit.parse_jar_file_info,
        FAMILY_APK: JvmDecompileUnit.parse_apk_file_info,
        **dict.fromkeys(SCRIPT_FAMILIES, ScriptInvestigateUnit.parse_text_file_info),
    }))

# family → 领域 preview_member 静态方法；unknown 与 python_pyc 由 runtime/tools/preview_member.py 自行投影，不在表中。
PREVIEW_MEMBERS_BY_FAMILY: Mapping[str, Callable[[str], Awaitable[dict]]] = (  # {facts, diagnostics}
    MappingProxyType({
        **dict.fromkeys({FAMILY_PE, FAMILY_NATIVEAOT} | UNIX_CODE_FAMILIES, IdaInvestigateUnit.preview_member),
        FAMILY_SHELLCODE: IdaRawCodeUnit.preview_member,
        FAMILY_DOTNET: DotnetInvestigateUnit.preview_member,
        **dict.fromkeys(DOCUMENT_FAMILIES, DocumentInvestigateUnit.preview_member),
        FAMILY_MIME: MimeInvestigateUnit.preview_member,
        FAMILY_LNK: LnkParseUnit.preview_member,
        **dict.fromkeys(PACKAGE_FAMILIES, PackageInventoryUnit.preview_member),
        **dict.fromkeys(JVM_PACKAGE_FAMILIES | {FAMILY_JVM_CLASS, FAMILY_DEX}, JvmDecompileUnit.preview_member),
        **dict.fromkeys(SCRIPT_FAMILIES, ScriptInvestigateUnit.preview_member),
        **dict.fromkeys(MEDIA_FAMILIES, MediaExtractUnit.preview_member),
    }))

# Tool.name → engine 内 L4 host handler(caller_task_id, arguments)。不在表中的领域工具按前缀交 AnalysisSessionManager。
HOST_TOOL_HANDLERS: Mapping[str, Callable[[TaskId, dict[str, object]], Awaitable[ToolExecution]]] = (
    MappingProxyType({**IDA_HOST_TOOL_HANDLERS, **DOTNET_HOST_TOOL_HANDLERS, **DOCUMENT_HOST_TOOL_HANDLERS}))


# 通用调查的完整可执行表与 provider 工具视图：RUNTIME_TOOLS、ROUTE_REGISTRY 实际引用的专属 ReAct 的领域工具与 ANALYSIS_TOOLS，按 Tool.name 去重。
ROOT_EXECUTABLE_TOOLS: tuple[Tool, ...] = tuple({tool.name: tool for tool in (
    *RUNTIME_TOOLS,
    *(tool for route in ROUTE_REGISTRY.values() if route and route[-1] in REACT_ANALYSIS_UNITS_BY_ID
      for tool in REACT_ANALYSIS_UNITS_BY_ID[route[-1]].tools),
    *ANALYSIS_TOOLS)}.values())
