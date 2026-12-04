# IDA 领域闭集；worker 进程的第一个项目 import，只依赖 L1。
import re
from pathlib import Path

from analyst.core.llm.tool import HEX_INTEGER_PATTERN
from analyst.core.store.content import SOURCE_ROOT_PATH

# 唯一领域标识：后端启动与会话寻址共用，与领域工具前缀一致。
IDA_REACT_TYPE = "ida"

# 自定义函数签名（docs/third-party/function_signatures.md）：IDB 首建末尾由 IDA 插件按 DIEC 主体识别选出的签名库给仍是自动地址名的函数起名。
# 部署的 IDA 安装目录：worker 进程的 IDADIR，也存放签名插件与签名库。
IDA_INSTALL_DIR = Path(SOURCE_ROOT_PATH).parent / "runtime-deps" / "tools" / "ida"
FUNCTION_SIGNATURE_DIR = IDA_INSTALL_DIR / "funcsig"
FUNCTION_SIGNATURE_PLUGIN_PATH = IDA_INSTALL_DIR / "plugins" / "analyst_funcsig.so"
# 编译器家族：DIEC 主体识别 (类型, 名称) → 家族键；命中家族加载 _FUNCTION_SIGNATURE_FAMILY_BASES 里该家族的基础签名库 <名>_<arch>。
# Rich 头被抹掉时 DIEC 报不出编译器，只有 db_extra 按链接器版本补报的 Microsoft Linker。
FUNCTION_SIGNATURE_FAMILIES = (
    ("compiler", "Microsoft Visual C/C++", "msvc"),
    ("linker", "Microsoft Linker", "msvc"),
    ("compiler", "MinGW", "gcc"),
    ("compiler", "LLVM MinGW", "llvm"),
    ("compiler", "Go", "go"),
)
# STL 模板实例编进程序自身的目标文件，DIEC 认不出，随 MSVC 家族加载
_FUNCTION_SIGNATURE_FAMILY_BASES = {
    "msvc": ("msvc_runtime", "msvc_stl"),
    "gcc": ("gcc_runtime",),
    "llvm": ("llvm_runtime",),
    "go": ("go_runtime",),
}
# 库：识别出 (类型, 名称) 且家族命中时加载 <库>_<家族>_<arch>；家族不混合（另一家族的变体会抢走孪生函数的名字）。
# 识别项除 DIEC 主体识别外还有语言事实 ("language", 语言)：剥离的 Rust 程序 DIEC 只报出链接它的 C 工具链。
FUNCTION_SIGNATURE_LIBRARIES = (
    ("library", "zlib", "zlib", ("msvc", "gcc", "llvm")),
    ("library", "SQLite", "sqlite", ("msvc", "gcc", "llvm")),
    ("library", "mbedTLS", "mbedtls", ("msvc", "gcc", "llvm")),
    ("library", "LibTomCrypt", "tomcrypt", ("msvc", "gcc", "llvm")),
    ("library", "libsodium", "sodium", ("msvc", "gcc", "llvm")),
    ("library", "OpenSSL", "openssl", ("msvc", "gcc", "llvm")),
    ("library", "Curl", "curl", ("msvc", "gcc", "llvm")),
    ("library", "MFC", "mfc", ("msvc",)),
    ("library", "JsonCpp", "jsoncpp", ("msvc", "gcc", "llvm")),
    ("library", "Protobuf", "protobuf", ("msvc", "gcc", "llvm")),
    ("library", "Boost", "boost", ("msvc", "gcc", "llvm")),
    ("language", "rust", "rust", ("msvc", "gcc")),
)
_FUNCTION_SIGNATURE_ARCHITECTURES = {32: "x86", 64: "x64"}


def select_function_signature_names(identified: set, bitness: int) -> tuple:
    """识别项 (类型, 名称) 集合（DIEC 主体识别与语言事实）与 IDB 应用位宽 → 本次加载的签名库名，按名排序；未识别出家族时为空。"""
    families = {family for value_type, value_name, family in FUNCTION_SIGNATURE_FAMILIES if (value_type, value_name) in identified}
    architecture = _FUNCTION_SIGNATURE_ARCHITECTURES[bitness]
    names = {f"{base}_{architecture}" for family in families for base in _FUNCTION_SIGNATURE_FAMILY_BASES[family]}
    names |= {f"{library}_{family}_{architecture}" for value_type, value_name, library, library_families in FUNCTION_SIGNATURE_LIBRARIES
              if (value_type, value_name) in identified for family in families if family in library_families}
    return tuple(sorted(names))

IDA_DECOMPILE_VIEW_PSEUDOCODE = "pseudocode"
IDA_DECOMPILE_VIEW_DISASSEMBLY = "disassembly"
IDA_DECOMPILE_VIEWS = frozenset({IDA_DECOMPILE_VIEW_PSEUDOCODE, IDA_DECOMPILE_VIEW_DISASSEMBLY})

IDA_ENTRY_POINT_TLS_CALLBACK = "tls_callback"
IDA_ENTRY_POINT_IMAGE = "image_entry"
IDA_ENTRY_POINT_USER = "user_entry"
IDA_ENTRY_POINT_EXPORT = "export"

IDA_XREF_TYPE_CALL = "call"
IDA_XREF_TYPE_JUMP = "jump"
IDA_XREF_TYPE_CODE = "code"
IDA_XREF_TYPE_READ = "read"
IDA_XREF_TYPE_WRITE = "write"
IDA_XREF_TYPE_DATA = "data"

# worker 内部 handler 名（非模型 Tool）：engine 经 AnalysisSessionManager 调用。
IDA_RAW_CODE_INITIALIZE_HANDLER = "ida__initialize_raw_code"
IDA_INVENTORY_HANDLER = "ida__read_inventory"
IDA_EMULATION_WRITE_BACK_HANDLER = "ida__write_emulation_facts"
# engine 侧 handler 的地址参数（ida__emulate）按 IDB 名字解析时调用；名字表只在 worker 的 IDB 里。
IDA_RESOLVE_TARGET_HANDLER = "ida__resolve_target"

# 所有 IDA 工具地址参数共用的说明尾句：worker 的 resolve_target_address 是唯一解析实现。
# 中文译文：带 0x 前缀的十六进制 EA，或与 IDA 中拼写完全一致的函数名或全局变量名；
# 局部变量名、参数名和静态变量名无法解析。
IDA_TARGET_DESCRIPTION = ("hex EA with 0x prefix, or a function or global variable name spelled exactly as in IDA; "
                          "local variable, parameter and static variable names cannot be resolved")

# 裸码 IDB 唯一段的段名前缀：段名恒为 "stage_<n>"，n 为绑定 Stage 的号。
IDA_STAGE_SEGMENT_NAME_PREFIX = "stage_"


def parse_hex_argument(name: str, value: str) -> dict:  # Result：True → {value: int}，False → {detail}
    """engine handler 与 worker handler 共用的十六进制整数参数解析。"""
    if re.fullmatch(HEX_INTEGER_PATTERN, value) is None:
        return {"status": False, "detail": f"{name}={value} is not a 0x-prefixed hexadecimal number"}
    return {"status": True, "value": int(value, 16)}
