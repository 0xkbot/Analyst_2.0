"""各语言运行库/标准库的名字与路径形态规则：符号面四个判定与字符串面的符号残片判定。"""
import re

from string_semantics.libraries import (
    is_library_module,
    is_library_name,
    is_library_namespace,
    is_library_source_path,
    list_cargo_crate_roots,
    read_declaration_scopes,
)

# ── C/C++ ────────────────────────────────────────────────────────────────────────────────────────

# C/C++ 运行库符号：实现保留标识符（__ 或 _ 加大写开头；_Z / _R 是修饰名前缀不算）、CRT 入口、glibc 启动桩、MinGW 运行时固定名、
# Itanium 的 thunk（Th / Tv / Tc）、事务克隆（GTt）与函数局部名（Z）前缀之后同样按声明所属判定、
# Itanium 修饰名中 std / __gnu_cxx / __cxxabiv1 声明所属（i386 另带一个下划线前缀，.refptr. 是引用桩）、
# MSVC 修饰名中 std / stdext / Concurrency 声明所属（RTTI 类型描述符名以 .? 开头，作为字符串出现在映像里），
# 以及 CRT 自己的全局 type_info 类描述符。
_C_RUNTIME_SYMBOL_PATTERN = re.compile(
    r"^(?:\.refptr\.|@?(?:__(?!_?Z)|_(?![ZR])[A-Z]|\w*CRTStartup$|UserMathErrorFunction$|_head_"
    r"|_(?:pei386|tls_|gnu_exception|mingw|matherr|fpreset|setargv|amsg_exit|onexit|fmode|commode|newmode|dowildcard"
    r"|guard_|initterm|cexit|purecall|invoke_watson|except_handler|seh_|chkstk|alloca_probe|security_|errno|lock|unlock"
    r"|[sg]et_invalid_parameter_handler|configthreadlocale|crt_)"
    r"|mingw_|pre_c_init$|pre_cpp_init$|mark_section_writable$|atexit$|register_frame_ctor$"
    r"|(?:de)?register_tm_clones$|frame_dummy$|_init$|_fini$|_start$|DW\.ref\."
    r"|_?_Z(?:T[hv](?:[^_]*_)+|Tc(?:[^_]*_)+|Z|T[VIST]|GV|TH|TW|GTt)?N?[KLR]*(?:S[tsabiod]|\d+__gnu_(?:cxx|internal|debug)|\d+__cxxabiv1)"
    r"|_?_Z(?:d[la]|n[wa])"
    r"|\.?\?.*@(?:std|stdext|Concurrency)@@|\.\?AVtype_info@@))")
# C/C++ 符号信息形态的字符串：Itanium 修饰名、std 类型的修饰 typeinfo 名、匿名命名空间 typeinfo 名、
# __gnu_cxx / __cxxabiv1 的修饰 typeinfo 名。修饰名前可能粘着一个相邻结构的可打印字节（n_ZN7QThread…），
# 其后是嵌套名、特殊名、局部名或长度前缀时同判。
_C_SYMBOL_STRING_PATTERN = re.compile(r"^(?:\*|[!-~](?=_?_Z[NTL\d]))?(?:_?_Z|N?St\d+[A-Za-z_]\w*$|N\d+_GLOBAL__N_1|N\d+__(?:gnu_cxx|cxxabiv1))")
_API_SET_PATTERN = re.compile(r"(?i)(?:api|ext)-ms-win-[\w-]+(?:\.dll)?")

# ── 系统根表 ─────────────────────────────────────────────────────────────────────────────────────

# Go 只认标准库路径首段，第三方路径首段带域名。
_GO_STANDARD_ROOTS = frozenset({
    "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto", "database", "debug", "embed",
    "encoding", "errors", "expvar", "flag", "fmt", "go", "hash", "html", "image", "index", "internal", "io", "iter",
    "log", "maps", "math", "mime", "net", "os", "path", "plugin", "reflect", "regexp", "runtime", "slices", "sort",
    "strconv", "strings", "structs", "sync", "syscall", "testing", "text", "time", "unicode", "unique", "unsafe",
    "golang.org", "vendor", "weak"})
# 各语言系统库/运行时库节点，按库/模块名首段（. 或 :: 分隔）匹配；Go 另按 / 首段与编译器生成的 type.. 组判定，
# Delphi 另排除随 RTL 发行的 Indy（Id*）与 IPPeer 单元。
_SYSTEM_MODULE_ROOTS = {
    "rust": frozenset({"std", "core", "alloc", "compiler_builtins", "panic_unwind", "panic_abort", "unwind", "hashbrown",
                       "gimli", "addr2line", "miniz_oxide", "object", "rustc_demangle", "std_detect", "memchr", "adler",
                       "adler2", "libc", "__rustc", "windows_sys", "windows_targets", "windows_link"}),
    "c_cpp": frozenset({"std", "__gnu_cxx", "__cxxabiv1", "stdext", "Concurrency"}),
    "delphi": frozenset({"System", "Vcl", "Winapi", "FMX", "Data", "Datasnap", "Soap", "Xml", "REST", "Web", "IBX",
                         "FireDAC", "Bde", "DUnitX", "Posix", "Androidapi", "iOSapi", "Macapi"}),
    "nativeaot": frozenset({"System", "Microsoft", "Internal"}),
}
# 与语言无关的解码文本：`::` 限定名的首段落在 C/C++ 或 Rust 系统根；object 是普通词，只在语言已确认为 Rust 时作系统根。
_DECLARATION_SYSTEM_ROOTS = (_SYSTEM_MODULE_ROOTS["c_cpp"] | _SYSTEM_MODULE_ROOTS["rust"]) - {"object"}
_C_RESERVED_ROOT_PATTERN = re.compile(r"__|_[A-Z]")
_MODULE_ROOT_SEPARATOR_PATTERN = re.compile(r"\.|::")

# ── Delphi ───────────────────────────────────────────────────────────────────────────────────────

_DELPHI_RUNTIME_UNIT_PATTERN = re.compile(r"Id[A-Z]|IPPeer|uCEF[A-Z]")
# XE2 之前无命名空间的 Delphi RTL / VCL 单元名（小写比较）；XE2+ 的同名单元带 System. / Vcl. / Winapi. 前缀，由根表判定。
_DELPHI_LEGACY_UNITS = frozenset({
    "system", "sysinit", "sysutils", "sysconst", "classes", "variants", "varutils", "types", "windows", "messages",
    "math", "strutils", "dateutils", "masks", "consts", "rtlconsts", "typinfo", "contnrs", "syncobjs", "inifiles",
    "registry", "shellapi", "shlobj", "activex", "comobj", "comconst", "oleconst", "olectrls", "axctrls", "graphics",
    "controls", "forms", "dialogs", "stdctrls", "extctrls", "comctrls", "commctrl", "commdlg", "menus", "buttons",
    "imglist", "actnlist", "actnman", "stdactns", "listactns", "extactns", "printers", "clipbrd", "themes", "uxtheme",
    "grids", "extdlgs", "mask", "dbctrls", "db", "dbgrids", "dbtables", "dbcommon", "adodb", "dbclient", "provider",
    "midaslib", "sqlexpr", "mapi", "mmsystem", "multimon", "imm", "imagehlp", "winsock", "winsock2", "wininet",
    "winsvc", "winspool", "urlmon", "tlhelp32", "psapi", "flatsb", "toolwin", "tabs", "tabnotbk", "checklst", "spin",
    "gauges", "scktcomp", "sockets", "httpapp", "webbroker", "xmldoc", "xmlintf", "xmldom", "msxml", "jpeg", "gifimg",
    "pngimage", "zlib", "character", "ansistrings", "widestrings", "widestrutils", "encddecd", "generics", "rtti",
    "ioutils", "diagnostics", "timespan", "zip", "netencoding", "json", "regularexpressions", "objauto", "oleauto",
    "varcmplx", "convutils", "stdconvs", "graphutil", "gestures", "touch", "appevnts", "filectrl", "jvcl", "helpintfs",
    "oleserver", "shdocvw"})
# 老版本 Delphi 里没开 {$M+} 的 RTL / VCL 类没有 typeinfo，取不到单元名，只能按类名判定；Indy 的类另按 TId* / EId* 前缀，CEF4Delphi 按 TCef* / TCEF* / TChromium* 前缀（单元 uCEF*）。
_DELPHI_RUNTIME_CLASS_PATTERN = re.compile(r"^(?:[TE]Id[A-Z]|T(?:Cef|CEF)[A-Z]|TChromium)")
_DELPHI_LEGACY_CLASSES = frozenset({
    "TObject", "TInterfacedObject", "TAggregatedObject", "TContainedObject", "TClassFinder", "TEncoding", "TMonitor",
    "Exception", "EAbort", "EHeapException", "EOutOfMemory", "EInOutError", "EExternal", "EExternalException", "EIntError",
    "EDivByZero", "ERangeError", "EIntOverflow", "EMathError", "EInvalidOp", "EZeroDivide", "EOverflow", "EUnderflow",
    "EInvalidPointer", "EInvalidCast", "EConvertError", "EAccessViolation", "EPrivilege", "EStackOverflow", "EControlC",
    "EVariantError", "EAssertionFailed", "EAbstractError", "EIntfCastError", "EOSError", "EWin32Error", "ESafecallException",
    "EMonitor", "EMonitorLockException", "ENoMonitorSupportException", "EPropertyConvertError", "EPropReadOnly", "EPropWriteOnly",
    "EThreadLocalCounter", "TThreadLocalCounter", "TMultiReadExclusiveWriteSynchronizer", "TSimpleRWSync", "TCustomVariantType",
    "TInvokeableVariantType", "TPublishableVariantType", "EVariantInvalidOpError", "EVariantTypeCastError", "EVariantOverflowError",
    "EVariantInvalidArgError", "EVariantBadVarTypeError", "EVariantBadIndexError", "EVariantArrayLockedError",
    "EVariantArrayCreateError", "EVariantNotImplError", "EVariantOutOfMemoryError", "EVariantUnexpectedError",
    "EVariantDispatchError", "EVariantInvalidNullOpError",
    "EStreamError", "EFileStreamError", "EFCreateError", "EFOpenError", "EFilerError", "EReadError", "EWriteError",
    "EClassNotFound", "EMethodNotFound", "EInvalidImage", "EResNotFound", "EListError", "EBitsError", "EStringListError",
    "EComponentError", "EOutOfResources", "EInvalidOperation", "EParserError", "EThread", "EThreadExternalException",
    "TList", "TThreadList", "TBits", "TStream", "THandleStream", "TFileStream", "TCustomMemoryStream", "TMemoryStream",
    "TStringStream", "TResourceStream", "TStreamAdapter", "TFiler", "TReader", "TWriter", "TParser", "TThread",
    "TBasicActionLink", "TRegGroup", "TRegGroups", "TIntConst", "TPropFixup", "TPropIntfFixup", "TObjectList",
    "TComponentList", "TClassList", "TOrderedList", "TStack", "TObjectStack", "TQueue", "TObjectQueue", "TBucketList",
    "TObjectBucketList", "TCustomBucketList", "TSynchroObject", "TCriticalSection", "THandleObject", "TEvent", "TSimpleEvent",
    "TMutex", "TSemaphore", "TSpinLock", "TSpinWait", "TConditionVariableCS", "TConditionVariableMutex", "TCountdownEvent",
    "TLightweightEvent", "TLightweightMREW", "TLightweightSemaphore",
    "EHelpSystemException", "THelpViewerNode", "THelpManager", "TWinHelpViewer", "EIniFileException", "TCustomIniFile",
    "TIniFile", "TMemIniFile", "ERegistryException", "TRegistry", "TRegIniFile", "TRegistryIniFile",
    "EInvalidGraphic", "EInvalidGraphicOperation", "TSharedImage", "TMetafileImage", "TBitmapImage", "TIconImage",
    "TResourceManager", "TBrushResourceManager", "TPenResourceManager", "TFontResourceManager", "TFileFormatsList",
    "TClipboardFormats", "TPatternManager", "TThemeServices", "EMenuError", "TMenuActionLink", "TPopupList",
    "TMenuItemStack", "TDragObject", "TBaseDragControlObject", "TDragControlObject", "TDragControlObjectEx", "TDragDockObject",
    "TDragDockObjectEx", "TControlActionLink", "TWinControlActionLink", "TDockZone", "TDockTree", "TMouse", "TSiteList",
    "TChangeLink", "TActionLink", "TListActionLink", "TListViewActionLink", "TComboBoxExActionLink",
    "TComboBoxExEnumerator", "TButtonActionLink", "TConversion", "ETreeViewError", "TCustomAdapter", "TAdapterNotifier",
    "TFontAdapter", "TPictureAdapter", "TEventDispatch", "TServerEventDispatch", "EOleError", "EOleSysError", "EOleException",
    "EOleRegistrationError", "CoXMLHTTPRequest", "TCustomZlibStream", "TCompressionStream", "TDecompressionStream",
    "TZCompressionStream", "TZDecompressionStream", "EZlibError", "ECompressionError", "EDecompressionError", "EZCompressionError",
    "EZDecompressionError", "TAuthListObject", "TReadFileExclusiveStream",
    # pngimage / gifimg 自 Delphi 2009 随 VCL 发行
    "EPNGOutMemory", "EPngError", "EPngUnexpectedEnd", "EPngInvalidCRC", "EPngInvalidIHDR", "EPNGMissingMultipleIDAT",
    "EPNGZLIBError", "EPNGInvalidPalette", "EPNGInvalidFileHeader", "EPNGIHDRNotFirst", "EPNGSizeExceeds",
    "EPNGUnknownCriticalChunk", "EPNGUnknownCompression", "EPNGUnknownInterlace", "EPNGNoImageData", "EPNGHeaderNotPresent",
    "EPNGCouldNotLoadResource", "EPNGCannotChangeTransparent", "EPNGCannotChangeSize", "EPNGNotExists", "EPNGUnknownPalEntry",
    "TPNGPointerList", "TPNGList", "TChunk", "TChunkIEND", "TChunkIHDR", "TChunkgAMA", "TChunkPLTE", "TChunktRNS", "TChunkIDAT",
    "TChunktIME", "TChunktEXt", "TChunkzTXt", "TChunkpHYs", "TChunkbKGD", "TChunksRGB", "TChunkcHRM", "TChunkiTXt",
    "GIFException", "TGIFBlock", "TCustomGIFRenderer", "TGIFRenderer", "TColorLookup", "TSlowColorLookup", "TNetscapeColorLookup",
    "TGrayScaleLookup", "TMonochromeLookup", "TDIB", "TDIBReader", "TDIBWriter", "TDitherEngine", "TFloydSteinbergDitherer",
    "T5by3Ditherer", "TStuckiDitherer", "TSierraDitherer", "TJaJuNiDitherer", "TSteveArcheDitherer", "TBurkesDitherer",
    "TOctreeNode", "TColorQuantizer", "TDIBQuantizer", "TGIFStream", "TGIFReader", "TGIFWriter", "TGIFBitReader", "THashTable",
    "TGIFEncoder", "TLZWEncoder", "TRLEEncoder", "TExtensionList", "TAppExtensionList", "TGIFColorMap", "TGIFPainter",
})
# 字符串面只认带点的限定单元名：裸单元名与 Data / Soap / Xml / REST / Web / Posix 这类根都是普通词。
_DELPHI_QUALIFIED_UNIT_PATTERN = re.compile(
    r"(?:System|Vcl|Winapi|FMX|Datasnap|FireDAC|IBX|Bde|DUnitX|Androidapi|iOSapi|Macapi)(?:\.[A-Z][A-Za-z0-9_]*)+")

# ── Rust ─────────────────────────────────────────────────────────────────────────────────────────

# Rust 解码名中 impl 自身类型的 crate 根；自身类型不是路径（引用、切片、基本类型）时取 as 后面 trait 的 crate 根。
_RUST_PATH_ROOT_PATTERN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)::")
_RUST_TRAIT_ROOT_PATTERN = re.compile(r" as ([A-Za-z_][A-Za-z0-9_]*)::")
_RUST_PRIMITIVE_SELF_PATTERN = re.compile(
    r"^<[&*\[(]*(?:mut |const )?(?:[ui](?:8|16|32|64|128|size)|f(?:16|32|64|128)|bool|char|str|\[_\]|\(\))[\]>;,) ]")
# v0 修饰名：_R、可选长度数字，再接路径起始标签（C 根、N 嵌套、I 泛型、M/X impl、Y trait 对象、B 回引用）；
# legacy 修饰名是 Itanium 形态，由 C/C++ 规则覆盖。
_RUST_V0_SYMBOL_PATTERN = re.compile(r"_R\d*[CNIMXYB][0-9A-Za-z_]+")

# ── Go ───────────────────────────────────────────────────────────────────────────────────────────

# Go 编译器/链接器生成的类型名、切片与数组类型、itab、相等/哈希桩、泛型形状名及 buildinfo 行：符号信息，不是程序使用的字符串。
# go: / type: 是 Go 1.20+ 的链接器名前缀，go. / type.. 是更早版本的同一类名字（go.itab.、go.string.、type..eq.）。
_GO_GENERATED_NAME_PATTERN = re.compile(
    r"^(\*[A-Za-z_\[]|\[\d*\]|map\[|chan |func\(|struct \{|go:|type:|go\.|type\.\.|(build|path|mod|dep)\t)|go\.shape\.")

# ── 工具链源码目录 ───────────────────────────────────────────────────────────────────────────────

# 标准库/工具链源码目录。Go：trimpath 之后只剩 `runtime/proc.go` 这类相对路径，由根表判定；未裁剪的 GOROOT 形如
# `/usr/local/go/src/runtime/…`、`C:/Program Files/Go/src/…`、`/opt/hostedtoolcache/go/1.21.5/x64/src/…`，模块缓存形如
# `pkg/mod/golang.org/x/sys@v0.1.0/…`。Rust：工具链源码树与 vendored 依赖；panic 文案与其定位路径连成一条候选。
# C/C++：MSVC CRT/STL、mingw-w64、gcc 运行库与 glibc 源码树。
# 路径可能嵌在多行文案中间，所以左边界是「不是路径字符」而不是行首。
_GO_TOOLCHAIN_SOURCE_PATTERN = re.compile(
    r"(?i)(?<![\w.\-])go[^/]*(?:/[^/]+){0,2}/src/(?P<root>[^/]+)/|(?<![\w.\-])pkg/mod/(?P<module>[^@]+)@")
# 工具链源码树（rustc/<hash>/、本地 rust-src 的 rustlib/src/rust/、library/<标准 crate>/src/）与 1.75 起 bootstrap 重映射的 /rust/deps/；
# 更早工具链里 std 依赖的注册表路径按 Cargo 依赖目录归一后查 Rust 系统根。
_RUST_TOOLCHAIN_SOURCE_PATTERN = re.compile(
    r"(?<![\w.\-])rustc/[0-9a-f]+/|/rust/deps|rustlib/src/rust/"
    r"|(?<![\w.\-])library/(?:std|core|alloc|panic_unwind|panic_abort|unwind|proc_macro|test|stdarch|portable-simd|backtrace"
    r"|std_detect|compiler-builtins|windows_targets|profiler_builtins)/src/")
_C_TOOLCHAIN_SOURCE_PATTERN = re.compile(
    r"(?i)/vctools/|/minkernel/|mingw-w64|-w64-mingw32/|/usr/lib/gcc/|/usr/include/|/libgcc/|/libstdc\+\+|/glibc-|/sysdeps/|/ucrt/"
    r"|(?:^|/)gcc-[\d.]+/")


def is_library_symbol_name(name: str) -> bool:
    if _C_RUNTIME_SYMBOL_PATTERN.match(name) is not None or is_library_name(name):
        return True
    if "::" not in name:
        return False
    scopes = read_declaration_scopes(name)
    return bool(scopes) and scopes[0] in _DECLARATION_SYSTEM_ROOTS


def is_system_module(language: str, name: str, dependencies: frozenset[str]) -> bool:
    """dependencies 是本语言包管理器安装的依赖身份（list_dependency_roots），其节点同样整体排除。"""
    if is_library_namespace(name):
        return True
    if language == "go":
        return name.startswith("type..") or name.split("/")[0] in _GO_STANDARD_ROOTS or _is_go_dependency(name, dependencies)
    if language == "delphi" and (_DELPHI_RUNTIME_UNIT_PATTERN.match(name) or name.lower() in _DELPHI_LEGACY_UNITS):
        return True
    root = _MODULE_ROOT_SEPARATOR_PATTERN.split(name)[0]
    # C/C++ 实现保留标识符（__x、_X）开头的命名空间属于编译器与运行库（mingw 的 __mingw_uuidof_s）。
    if language == "c_cpp" and _C_RESERVED_ROOT_PATTERN.match(root):
        return True
    return root in _SYSTEM_MODULE_ROOTS.get(language, frozenset()) or (language == "rust" and root in dependencies)


def is_system_symbol_name(language: str, name: str, demangled_name: str, dependencies: frozenset[str]) -> bool:
    if is_library_symbol_name(name) or is_library_symbol_name(demangled_name):
        return True
    if language == "go":
        # gc 编译的函数一律带包名限定；pclntab 里没有包名的名字只来自工具链汇编（runtime / crypto 的 asm 主体、_rt0 入口）。
        return ("." not in name or _read_go_root(name) in _GO_STANDARD_ROOTS
                or name.startswith(("go:", "type:", "go.", "type.."))
                or _is_go_dependency(_read_go_package(name), dependencies))
    if language == "rust":
        # 原生类型（u8、str、切片、char…）上的固有方法只能由 core / alloc / std 定义；用户 trait 的实现仍按 trait 的 crate 根判定。
        root = _read_rust_root(demangled_name)
        return (root in _SYSTEM_MODULE_ROOTS["rust"] or root in dependencies
                or (_RUST_TRAIT_ROOT_PATTERN.search(demangled_name) is None
                    and _RUST_PRIMITIVE_SELF_PATTERN.match(demangled_name) is not None))
    if language == "delphi":
        class_name = name.split(".", 1)[0]
        return _DELPHI_RUNTIME_CLASS_PATTERN.match(class_name) is not None or class_name in _DELPHI_LEGACY_CLASSES
    return False


def is_system_source_path(language: str, path: str) -> bool:
    if language == "go" and (path.startswith("<") or _read_go_root(path) in _GO_STANDARD_ROOTS):
        return True
    return _is_toolchain_source_path(path) or is_library_source_path(path)


def is_symbol_text(value: str, dependencies: frozenset[str]) -> bool:
    """字符串候选整条是否为符号残片、已登记库名称、包管理器依赖的限定名、库源码路径或工具链源码路径。"""
    return (is_library_symbol_name(value) or _C_SYMBOL_STRING_PATTERN.match(value) is not None
            or _API_SET_PATTERN.fullmatch(value) is not None or _RUST_V0_SYMBOL_PATTERN.fullmatch(value) is not None
            or _DELPHI_QUALIFIED_UNIT_PATTERN.fullmatch(value) is not None or _is_go_symbol_text(value, dependencies)
            or _is_dependency_declaration(value, dependencies)
            or _is_toolchain_source_path(value) or is_library_source_path(value))


def _read_go_root(name: str) -> str:
    """Go 限定名的根：首个 / 之前的段（域名根含点），没有 / 时为首个 . 之前的包名。"""
    return name.split("/", 1)[0] if "/" in name else name.split(".", 1)[0]


def _read_go_package(name: str) -> str:
    """Go 限定名的包路径：泛型实参之前、末个 / 之后的首个 . 之前；链接器把末段里的点转义成 %2e，切分后再还原。"""
    head = name.split("[", 1)[0]
    dot = head.find(".", head.rfind("/") + 1)
    return (head if dot < 0 else head[:dot]).replace("%2e", ".")


def _is_go_dependency(path: str, dependencies: frozenset[str]) -> bool:
    """包路径或模块路径等于某个依赖模块，或在其下的子包里；按 / 边界比较，github.com/a/b 不匹配 github.com/a/bc。"""
    if not dependencies:
        return False
    parts = path.split("/")
    return any("/".join(parts[:count]) in dependencies for count in range(1, len(parts) + 1))


def _read_rust_root(demangled_name: str) -> str:
    text = demangled_name.lstrip("<&*[(")
    for prefix in ("mut ", "const ", "dyn "):
        text = text.removeprefix(prefix)
    path = _RUST_PATH_ROOT_PATTERN.match(text)
    if path is not None:
        return path.group(1)
    trait = _RUST_TRAIT_ROOT_PATTERN.search(demangled_name)
    return trait.group(1) if trait is not None else ""


def _is_toolchain_source_path(text: str) -> bool:
    normalized = text.replace("\\", "/")
    go_toolchain = _GO_TOOLCHAIN_SOURCE_PATTERN.search(normalized)
    if go_toolchain is not None:
        module = go_toolchain.group("root") or go_toolchain.group("module")
        # 这里是目录首段（golang.org、runtime），不是限定名：不能按点截断。
        if module.split("/", 1)[0] in _GO_STANDARD_ROOTS or is_library_module(module):
            return True
    return (_RUST_TOOLCHAIN_SOURCE_PATTERN.search(normalized) is not None
            or _C_TOOLCHAIN_SOURCE_PATTERN.search(normalized) is not None
            or any(root in _SYSTEM_MODULE_ROOTS["rust"] for root in list_cargo_crate_roots(text)))


def _is_go_symbol_text(value: str, dependencies: frozenset[str]) -> bool:
    """标准库/运行时根下的函数名、源码路径与包限定名：名字表片段带同样的根却不在符号数组里，所以按根表判定而不只精确匹配。
    斜杠根要求其后含 .（符号或源码文件），text/html 一类 MIME 值保留；点根要求有续段且无空白。
    名字表的 varint 长度字节可打印时成为首字符：首字符不是字母，或其后紧接类型名形态（* 或 [）时，去掉一个再判；
    只去一个，Rust 的十进制查表一类长数字串不能一路剥到底。"""
    return _is_go_symbol_name(value, dependencies) or (
        len(value) > 1 and (not value[0].isalpha() or value[1] in "*[") and _is_go_symbol_name(value[1:], dependencies))


def _is_go_symbol_name(value: str, dependencies: frozenset[str]) -> bool:
    if _GO_GENERATED_NAME_PATTERN.search(value):
        return True
    slash_root, _, slash_remainder = value.partition("/")
    dot_root, _, dot_remainder = value.partition(".")
    no_space = not any(character.isspace() for character in value)
    # 已登记模块路径整条就是包路径；标准库根要求 / 后含 .，text/html 一类 MIME 值保留；依赖模块下的包路径与限定名同判。
    return is_library_module(value) or (slash_root in _GO_STANDARD_ROOTS and "." in slash_remainder) or (
        dot_root in _GO_STANDARD_ROOTS and bool(dot_remainder) and no_space) or (
        bool(slash_remainder) and no_space and _is_go_dependency(_read_go_package(value), dependencies))


def _is_dependency_declaration(value: str, dependencies: frozenset[str]) -> bool:
    """Rust 依赖 crate 下的限定名（类型名、panic 文案里的路径）：作用域链首段是依赖 crate 根。"""
    if not dependencies or "::" not in value:
        return False
    scopes = read_declaration_scopes(value)
    return bool(scopes) and scopes[0] in dependencies
