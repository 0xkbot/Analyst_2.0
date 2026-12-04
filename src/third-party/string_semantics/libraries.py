"""已登记库与框架的名称、命名空间与源码路径判据：符号面与字符串面共用。"""
import re
from pathlib import Path

# 声明所属的最外层命名空间 / Rust crate 根；依据各库官方源码的命名空间与 crate 名。
# Electron：electron / gin / gin_helper；Node：node 与 Node-API 的 napi_env__ / node_napi_env__ 结构；V8：v8 / v8_inspector / cppgc 与 heap::base；
# Chromium：blink / mojo / viz / partition_alloc / perfetto / crashpad / webrtc / dawn / skgpu / SkSL；
# Qt：Qt 命名空间、Designer 的 qdesigner_internal 与 qfloat16（Qt* 命名空间与全局类见下方正则与类表）；Flutter：flutter / fml / impeller / tonic / dart（Dart VM）；
# Tauri：tauri* crate、wry、tao；wxWidgets：wxPrivate；
# 其它浏览器引擎与内嵌浏览器：WebKit 的 WebCore / WTF / JSC / WebKit / bmalloc，Gecko 的 mozilla，Ultralight、Sciter、litehtml；
# WebView 封装：webview/webview 的 C++ 命名空间 webview。
_LIBRARY_ROOTS = frozenset({
    "electron", "gin", "gin_helper", "node", "napi_env__", "node_napi_env__", "v8", "v8_inspector", "cppgc",
    "blink", "mojo", "viz", "partition_alloc", "perfetto", "crashpad", "webrtc", "dawn", "skgpu", "SkSL",
    "Qt", "qdesigner_internal", "qfloat16",
    "flutter", "fml", "impeller", "tonic", "dart",
    "tauri", "tauri_runtime", "tauri_runtime_wry", "tauri_utils", "tauri_macros", "tauri_codegen", "wry", "tao",
    "wxPrivate", "boost", "absl", "grpc", "fmt", "spdlog", "nlohmann", "rapidjson", "Poco", "Eigen", "tbb", "llvm",
    "CryptoPP", "Botan", "ATL", "WebCore", "WTF", "JSC", "WebKit", "bmalloc", "mozilla", "ultralight", "sciter", "litehtml",
    "webview",
    # Rust：顶层 crate 与它们的实现层依赖（hyper 的 hyper_util / h2，clap 4 的 clap_builder，tokio 的 tokio_util…），
    # 只登记顶层时下层符号仍会漏进首轮。
    "tokio", "tokio_util", "tokio_rustls", "tokio_native_tls", "tokio_tungstenite", "async_tungstenite", "tungstenite",
    "hyper", "hyper_util", "hyper_tls", "hyper_rustls", "h2", "httparse", "http_body", "reqwest", "ureq", "socket2",
    "serde", "serde_json", "serde_urlencoded", "bincode", "prost", "percent_encoding", "form_urlencoded", "idna",
    "clap", "clap_builder", "clap_lex", "tracing", "tracing_core", "tracing_subscriber", "env_logger",
    "futures", "futures_util", "futures_core", "futures_channel", "futures_io", "futures_task", "futures_executor",
    "futures_sink", "mio", "rustls", "rustls_pki_types", "rustls_pemfile", "webpki", "webpki_roots", "native_tls",
    "schannel", "openssl", "openssl_sys", "anyhow", "thiserror", "chrono", "sha1", "sha2", "sha3", "aes_gcm",
    "chacha20poly1305", "chacha20", "poly1305", "x25519_dalek", "curve25519_dalek", "ed25519_dalek", "generic_array",
    "typenum", "zeroize", "rand_core", "rand_chacha", "getrandom", "aho_corasick", "regex_syntax", "regex_automata",
    "winapi", "winapi_util", "ntapi", "windows_core", "windows_result", "windows_strings", "winreg", "widestring",
    "libloading", "sysinfo", "once_cell", "lazy_static", "parking_lot", "parking_lot_core", "lock_api", "rayon",
    "rayon_core", "smallvec", "arrayvec", "indexmap", "itertools", "num_traits", "num_bigint", "num_integer", "num_cpus",
    "byteorder", "flate2", "crc32fast", "zstd", "zstd_sys", "encoding_rs", "bitflags", "scopeguard", "pin_project_lite",
    "bstr", "encoding_rs_io", "anstyle", "anstyle_parse", "anstyle_query", "anstyle_wincon", "anstream", "colorchoice",
    "utf8parse", "unicode_segmentation", "unicode_width", "unicode_ident", "termcolor", "serde_yaml", "itoa", "ryu", "git2",
    "libgit2_sys", "textwrap", "strsim", "globset", "walkdir", "same_file", "syntect", "onig", "onig_sys", "terminal_size",
    "is_terminal", "memmap2",
    # idna 1.x 经 idna_adapter 引入 ICU4X：icu_* 由根正则覆盖，这里是它的数据结构与工具 crate。
    "idna_adapter", "utf8_iter", "utf16_iter", "write16", "zerovec", "zerofrom", "yoke", "writeable", "tinystr", "litemap",
    "zerotrie", "potential_utf", "displaydoc", "synstructure", "stable_deref_trait",
    # Servo 系 HTML / CSS 解析与 WebView2、WebKitGTK 绑定。
    "html5ever", "xml5ever", "markup5ever", "cssparser", "string_cache", "servo_arc", "tendril", "scraper", "ego_tree",
    "webview2_com", "webview2_com_sys", "web_view", "webview_sys", "webkit2gtk", "webkit2gtk_sys", "javascriptcore", "javascriptcore_sys",
    # C/C++ GUI 与应用框架：WTL、DuiLib、Dear ImGui 及其扩展 ImPlot / ImPlot3D / imnodes（含两份 demo 的 MyImPlot*）、FLTK、
    # SFML、OpenCV、libtorrent、Scintilla / Lexilla 与 wxWidgets 内部命名空间。
    "WTL", "DuiLib", "ImGui", "ImStb", "ImGuiFreeType", "ImPlot", "ImPlot3D", "ImNodes", "MyImPlot", "MyImPlot3D", "Fl",
    "sf", "cv", "libtorrent", "Scintilla", "Lexilla",
    "wxMSWImpl", "wxGTKImpl", "wxOSXImpl", "wxGTKPrivate", "wxGridPrivate", "wxMSWDarkMode", "wxMSWKeyboard", "wxMSWMenuImpl",
    "wxMSWButton", "wxMSWClip", "wxMSWDateControls", "wxMSWMessageDialog", "wxMouseCapture", "wxSpinCtrlImpl",
    "wxGenericCustomizer", "wxWinAPI", "wxWinRT", "wxCEF", "wxWayland", "wxSVG", "wxJSON", "wxLibSecret",
    "wxWebPImageFormat", "wxTerminal", "wxdebug",
    # C/C++ 库：BoringSSL、7-Zip、ZeroMQ、LevelDB / RocksDB、cpp-httplib、yaml-cpp、tinyxml2、pugixml、log4cplus、gflags、GLM、Catch2。
    "bssl", "NArchive", "NCompress", "NCrypto", "NWindows", "zmq", "leveldb", "rocksdb", "httplib", "YAML", "tinyxml2", "pugi",
    "log4cplus", "gflags", "glm", "Catch",
})
# 没有命名空间、类本身在全局作用域的框架：类名就是作用域首段。MFC 取 Learn 文档类层次（去掉 CObject、CFile、CRect、CButton
# 一类样本与游戏引擎常自定义的同名类）；Dear ImGui 取 imgui.h 与 imgui_internal.h 的全局类型，扩展库取 implot3d_internal.h 与
# imnodes_internal.h 里不带品牌前缀的全局结构（带前缀的由 _LIBRARY_ROOT_RE 认）。只在修饰名、解码名与 RTTI 名的
# 作用域首段比较，整条裸类名不判定：MFC 的 CRuntimeClass 名串与应用自己的同名字面量无从区分。
_LIBRARY_CLASSES = frozenset({
    "CAccelerateDecelerateTransition", "CAnimateCtrl", "CAnimationBaseObject", "CAnimationColor",
    "CAnimationController", "CAnimationGroup", "CAnimationManagerEventHandler", "CAnimationPoint", "CAnimationRect",
    "CAnimationSize", "CAnimationStoryboardEventHandler", "CAnimationTimerEventHandler", "CAnimationValue",
    "CAnimationVariable", "CAnimationVariableChangeHandler", "CAnimationVariableIntegerChangeHandler", "CArchive",
    "CArchiveException", "CAsyncMonikerFile", "CAsyncSocket", "CAutoHideDockSite", "CBaseKeyFrame", "CBasePane",
    "CBaseTabbedPane", "CBaseTransition", "CBitmapButton", "CBitmapRenderTarget", "CByteArray",
    "CCachedDataPathProperty", "CCheckListBox", "CClientDC", "CCmdTarget", "CCmdUI", "CColorDialog", "CComboBoxEx",
    "CCommandLineInfo", "CCommonDialog", "CConnectionPoint", "CConstantTransition", "CContextMenuManager",
    "CControlBar", "CCreateContext", "CCtrlView", "CCubicTransition", "CCustomInterpolator", "CCustomTransition",
    "CD2DBitmap", "CD2DBitmapBrush", "CD2DBrush", "CD2DBrushProperties", "CD2DEllipse", "CD2DGeometry",
    "CD2DGeometrySink", "CD2DGradientBrush", "CD2DLayer", "CD2DLinearGradientBrush", "CD2DMesh", "CD2DPathGeometry",
    "CD2DPointF", "CD2DPointU", "CD2DRadialGradientBrush", "CD2DRectF", "CD2DRectU", "CD2DResource", "CD2DRoundedRect",
    "CD2DSizeF", "CD2DSizeU", "CD2DSolidColorBrush", "CD2DTextFormat", "CD2DTextLayout", "CDBException", "CDBVariant",
    "CDC", "CDCRenderTarget", "CDHtmlDialog", "CDWordArray", "CDaoDatabase", "CDaoDatabaseInfo", "CDaoErrorInfo",
    "CDaoException", "CDaoFieldExchange", "CDaoFieldInfo", "CDaoIndexFieldInfo", "CDaoIndexInfo", "CDaoParameterInfo",
    "CDaoQueryDef", "CDaoQueryDefInfo", "CDaoRecordView", "CDaoRecordset", "CDaoRelationFieldInfo", "CDaoRelationInfo",
    "CDaoTableDef", "CDaoTableDefInfo", "CDaoWorkspace", "CDaoWorkspaceInfo", "CDataExchange", "CDataPathProperty",
    "CDataRecoveryHandler", "CDateTimeCtrl", "CDialog", "CDialogBar", "CDialogEx", "CDiscreteTransition", "CDocItem",
    "CDocObjectServer", "CDocObjectServerItem", "CDocTemplate", "CDockSite", "CDockState", "CDockablePane",
    "CDockablePaneAdapter", "CDockingManager", "CDockingPanesRow", "CDocument", "CDragListBox", "CDrawingManager",
    "CDumpContext", "CEditView", "CFieldExchange", "CFileDialog", "CFileException", "CFileFind", "CFindReplaceDialog",
    "CFolderPickerDialog", "CFontDialog", "CFontHolder", "CFormView", "CFrameWnd", "CFrameWndEx", "CFtpConnection",
    "CFtpFileFind", "CGdiObject", "CGlobalUtils", "CGopherConnection", "CGopherFile", "CGopherFileFind",
    "CGopherLocator", "CHeaderCtrl", "CHotKeyCtrl", "CHtmlEditCtrl", "CHtmlEditCtrlBase", "CHtmlEditDoc",
    "CHtmlEditView", "CHtmlView", "CHttpConnection", "CHttpFile", "CHwndRenderTarget", "CIPAddressCtrl", "CImageList",
    "CInstantaneousTransition", "CInternetConnection", "CInternetException", "CInternetFile", "CInternetSession",
    "CInterpolatorBase", "CInvalidArgException", "CJumpList", "CKeyboardManager", "CLinearTransition",
    "CLinearTransitionFromSpeed", "CLinkCtrl", "CListCtrl", "CListView", "CLongBinary", "CMDIChildWnd",
    "CMDIChildWndEx", "CMDIFrameWnd", "CMDIFrameWndEx", "CMDITabInfo", "CMFCAcceleratorKey",
    "CMFCAcceleratorKeyAssignCtrl", "CMFCAutoHideBar", "CMFCAutoHideButton", "CMFCBaseTabCtrl", "CMFCBaseToolBar",
    "CMFCBaseVisualManager", "CMFCButton", "CMFCCaptionBar", "CMFCCaptionButton", "CMFCCmdUsageCount", "CMFCColorBar",
    "CMFCColorButton", "CMFCColorDialog", "CMFCColorMenuButton", "CMFCColorPickerCtrl", "CMFCColorPopupMenu",
    "CMFCCustomColorsPropertyPage", "CMFCDesktopAlertDialog", "CMFCDesktopAlertWnd", "CMFCDesktopAlertWndButton",
    "CMFCDesktopAlertWndInfo", "CMFCDisableMenuAnimation", "CMFCDragFrameImpl", "CMFCDropDownFrame",
    "CMFCDropDownToolBar", "CMFCDropDownToolbarButton", "CMFCDynamicLayout", "CMFCEditBrowseCtrl",
    "CMFCFilterChunkValueImpl", "CMFCFontComboBox", "CMFCFontInfo", "CMFCHeaderCtrl", "CMFCImageEditorDialog",
    "CMFCImageEditorPaletteBar", "CMFCImagePaintArea", "CMFCKeyMapDialog", "CMFCLinkCtrl", "CMFCListCtrl",
    "CMFCMaskedEdit", "CMFCMenuBar", "CMFCMenuButton", "CMFCOutlookBar", "CMFCOutlookBarPane", "CMFCOutlookBarTabCtrl",
    "CMFCPopupMenu", "CMFCPopupMenuBar", "CMFCPreviewCtrlImpl", "CMFCPrintPreviewToolBar",
    "CMFCPropertyGridColorProperty", "CMFCPropertyGridCtrl", "CMFCPropertyGridFileProperty",
    "CMFCPropertyGridFontProperty", "CMFCPropertyGridProperty", "CMFCPropertyGridToolTipCtrl", "CMFCPropertyPage",
    "CMFCPropertySheet", "CMFCReBar", "CMFCRibbonApplicationButton", "CMFCRibbonBar", "CMFCRibbonBaseElement",
    "CMFCRibbonButton", "CMFCRibbonButtonsGroup", "CMFCRibbonCategory", "CMFCRibbonCheckBox", "CMFCRibbonColorButton",
    "CMFCRibbonComboBox", "CMFCRibbonContextCaption", "CMFCRibbonCustomizeDialog", "CMFCRibbonCustomizePropertyPage",
    "CMFCRibbonEdit", "CMFCRibbonFontComboBox", "CMFCRibbonGallery", "CMFCRibbonGalleryMenuButton", "CMFCRibbonLabel",
    "CMFCRibbonLinkCtrl", "CMFCRibbonMainPanel", "CMFCRibbonMiniToolBar", "CMFCRibbonPanel", "CMFCRibbonProgressBar",
    "CMFCRibbonQuickAccessToolBarDefaultState", "CMFCRibbonSeparator", "CMFCRibbonSlider", "CMFCRibbonStatusBar",
    "CMFCRibbonStatusBarPane", "CMFCRibbonUndoButton", "CMFCShellListCtrl", "CMFCShellTreeCtrl", "CMFCSpinButtonCtrl",
    "CMFCStandardColorsPropertyPage", "CMFCStatusBar", "CMFCTabCtrl", "CMFCTabDropTarget", "CMFCTabToolTipInfo",
    "CMFCTasksPane", "CMFCTasksPaneTask", "CMFCTasksPaneTaskGroup", "CMFCToolBar", "CMFCToolBarButton",
    "CMFCToolBarComboBoxButton", "CMFCToolBarComboBoxEdit", "CMFCToolBarDateTimeCtrl", "CMFCToolBarEditBoxButton",
    "CMFCToolBarFontComboBox", "CMFCToolBarFontSizeComboBox", "CMFCToolBarImages", "CMFCToolBarInfo",
    "CMFCToolBarMenuButton", "CMFCToolBarsCustomizeDialog", "CMFCToolTipCtrl", "CMFCToolTipInfo", "CMFCVisualManager",
    "CMFCVisualManagerOffice2003", "CMFCVisualManagerOffice2007", "CMFCVisualManagerOfficeXP",
    "CMFCVisualManagerVS2005", "CMFCVisualManagerWindows", "CMFCVisualManagerWindows7", "CMFCWindowsManagerDialog",
    "CMapPtrToPtr", "CMapPtrToWord", "CMapStringToOb", "CMapStringToPtr", "CMapStringToString", "CMapWordToOb",
    "CMapWordToPtr", "CMemoryException", "CMemoryState", "CMenuTearOffManager", "CMetaFileDC", "CMiniFrameWnd",
    "CMonikerFile", "CMonthCalCtrl", "CMouseManager", "CMultiDocTemplate", "CMultiLock", "CMultiPageDHtmlDialog",
    "CMultiPaneFrameWnd", "CNetAddressCtrl", "CNotSupportedException", "CODBCFieldInfo", "CObArray", "CObList",
    "COccManager", "COleBusyDialog", "COleChangeIconDialog", "COleChangeSourceDialog", "COleClientItem", "COleCmdUI",
    "COleControl", "COleControlContainer", "COleControlModule", "COleControlSite", "COleConvertDialog", "COleCurrency",
    "COleDBRecordView", "COleDataObject", "COleDataSource", "COleDialog", "COleDispatchDriver", "COleDispatchException",
    "COleDocObjectItem", "COleDocument", "COleDropSource", "COleDropTarget", "COleException", "COleIPFrameWnd",
    "COleIPFrameWndEx", "COleInsertDialog", "COleLinkingDoc", "COleLinksDialog", "COleMessageFilter",
    "COleObjectFactory", "COlePasteSpecialDialog", "COlePropertiesDialog", "COlePropertyPage", "COleResizeBar",
    "COleSafeArray", "COleServerDoc", "COleServerItem", "COleStreamFile", "COleTemplateServer", "COleUpdateDialog",
    "COleVariant", "CPageSetupDialog", "CPagerCtrl", "CPaintDC", "CPane", "CPaneContainer", "CPaneContainerManager",
    "CPaneDialog", "CPaneDivider", "CPaneFrameWnd", "CParabolicTransitionFromAcceleration", "CPictureHolder",
    "CPrintDialog", "CPrintDialogEx", "CPrintInfo", "CProgressCtrl", "CPropExchange", "CPropertyPage", "CPropertySheet",
    "CPtrArray", "CPtrList", "CReBar", "CReBarCtrl", "CRecentDockSiteInfo", "CRecentFileList", "CRecordView",
    "CRecordset", "CRectTracker", "CResourceException", "CReversalTransition", "CRichEditCntrItem", "CRichEditCtrl",
    "CRichEditDoc", "CRichEditView", "CRuntimeClass", "CScrollView", "CSettingsStore", "CSettingsStoreSP",
    "CSharedFile", "CShellManager", "CSimpleException", "CSingleDocTemplate", "CSingleLock",
    "CSinusoidalTransitionFromRange", "CSinusoidalTransitionFromVelocity", "CSliderCtrl", "CSmartDockingInfo",
    "CSmoothStopTransition", "CSocketFile", "CSpinButtonCtrl", "CSplitButton", "CSplitterWnd", "CSplitterWndEx",
    "CStatusBar", "CStatusBarCtrl", "CStdioFile", "CStringArray", "CStringList", "CSyncObject", "CTabCtrl", "CTabView",
    "CTabbedPane", "CTaskDialog", "CToolBar", "CToolBarCtrl", "CToolTipCtrl", "CTooltipManager", "CTreeCtrl",
    "CTreeView", "CTypedPtrArray", "CTypedPtrList", "CTypedPtrMap", "CUIntArray", "CUserException", "CUserTool",
    "CUserToolsManager", "CVSListBox", "CView", "CWaitCursor", "CWinApp", "CWinAppEx", "CWinFormsControl",
    "CWinFormsDialog", "CWinFormsView", "CWinThread", "CWindowDC", "CWnd", "CWordArray",
    "ImBitArray", "ImBitVector", "ImChunkStream", "ImColor", "ImDrawChannel", "ImDrawCmd", "ImDrawCmdHeader",
    "ImDrawData", "ImDrawDataBuilder", "ImDrawList", "ImDrawListSharedData", "ImDrawListSplitter", "ImDrawVert",
    "ImFont", "ImFontAtlas", "ImFontAtlasBuilder", "ImFontAtlasPostProcessData", "ImFontAtlasRect",
    "ImFontAtlasRectEntry", "ImFontBaked", "ImFontConfig", "ImFontGlyph", "ImFontGlyphRangesBuilder", "ImFontLoader",
    "ImFontStackData", "ImGuiBoxSelectState", "ImGuiColorMod", "ImGuiComboPreviewData", "ImGuiContext",
    "ImGuiContextHook", "ImGuiDataTypeInfo", "ImGuiDataTypeStorage", "ImGuiDeactivatedItemData", "ImGuiDebugAllocEntry",
    "ImGuiDebugAllocInfo", "ImGuiDebugItemPathQuery", "ImGuiErrorRecoveryState", "ImGuiFocusScopeData",
    "ImGuiGroupData", "ImGuiIDStackTool", "ImGuiIO", "ImGuiInputEvent", "ImGuiInputEventAppFocused",
    "ImGuiInputEventKey", "ImGuiInputEventMouseButton", "ImGuiInputEventMousePos", "ImGuiInputEventMouseWheel",
    "ImGuiInputEventText", "ImGuiInputTextCallbackData", "ImGuiInputTextDeactivateData",
    "ImGuiInputTextDeactivatedState", "ImGuiInputTextState", "ImGuiKeyData", "ImGuiKeyOwnerData", "ImGuiKeyRoutingData",
    "ImGuiKeyRoutingTable", "ImGuiLastItemData", "ImGuiListClipper", "ImGuiListClipperData", "ImGuiListClipperRange",
    "ImGuiLocEntry", "ImGuiMenuColumns", "ImGuiMetricsConfig", "ImGuiMultiSelectIO", "ImGuiMultiSelectState",
    "ImGuiMultiSelectTempData", "ImGuiNavItemData", "ImGuiNextItemData", "ImGuiNextWindowData", "ImGuiOldColumnData",
    "ImGuiOldColumns", "ImGuiOnceUponAFrame", "ImGuiPackedDate", "ImGuiPayload", "ImGuiPlatformIO",
    "ImGuiPlatformImeData", "ImGuiPopupData", "ImGuiPtrOrIndex", "ImGuiSelectionBasicStorage",
    "ImGuiSelectionExternalStorage", "ImGuiSelectionRequest", "ImGuiSettingsCleanupArgs", "ImGuiSettingsHandler",
    "ImGuiShrinkWidthItem", "ImGuiSizeCallbackData", "ImGuiStackLevelInfo", "ImGuiStorage", "ImGuiStoragePair",
    "ImGuiStyle", "ImGuiStyleMod", "ImGuiStyleVarInfo", "ImGuiTabBar", "ImGuiTabItem", "ImGuiTable",
    "ImGuiTableCellData", "ImGuiTableColumn", "ImGuiTableColumnSettings", "ImGuiTableColumnSortSpecs",
    "ImGuiTableColumnsSettings", "ImGuiTableHeaderData", "ImGuiTableInstanceData", "ImGuiTableReconcileColumnData",
    "ImGuiTableSettings", "ImGuiTableSortSpecs", "ImGuiTableTempData", "ImGuiTextBuffer", "ImGuiTextFilter",
    "ImGuiTextFilterItem", "ImGuiTextIndex", "ImGuiTreeNodeStackData", "ImGuiTypingSelectRequest",
    "ImGuiTypingSelectState", "ImGuiViewport", "ImGuiViewportP", "ImGuiWindow", "ImGuiWindowSettings",
    "ImGuiWindowStackData", "ImGuiWindowTempData", "ImNewWrapper", "ImPool", "ImRect", "ImSmallStack_", "ImSpan",
    "ImSpanAllocator", "ImStableVector", "ImTextureData", "ImTextureRect", "ImTextureRef", "ImVec1", "ImVec2",
    "ImVec2i", "ImVec2ih", "ImVec4", "ImVector",
    "ImDrawList3D", "ImObjectPool", "ImOptionalIndex", "ImNodeData", "ImPinData", "ImLinkData", "ImClickInteractionState",
}) | frozenset(
    # Qt 5 / 6 全局类：Qt 自己的类不带命名空间，由 Qt 动态库导出符号与 Python 绑定的类声明生成到同目录数据文件。
    line for line in (Path(__file__).parent / "qt_classes.txt").read_text(encoding="utf-8").splitlines()
    if line and not line.startswith("# "))
# 根本身是普通词、只有带第二层才属于库的命名空间：V8 的 heap::base、protobuf / glog / gflags 的 google::、jsoncpp 的 Json::、
# googletest 的 testing::。
_LIBRARY_NESTED_ROOTS = frozenset({
    ("heap", "base"), ("Json", "Value"), ("Json", "Reader"), ("Json", "Writer"), ("Json", "FastWriter"), ("Json",
    "StyledWriter"), ("Json", "StyledStreamWriter"), ("Json", "CharReader"), ("Json", "CharReaderBuilder"), ("Json",
    "StreamWriter"), ("Json", "StreamWriterBuilder"), ("Json", "ValueIteratorBase"), ("Json", "ValueIterator"), ("Json",
    "ValueConstIterator"), ("Json", "OurReader"), ("Json", "OurCharReader"), ("Json", "BuiltStyledStreamWriter"),
    ("Json", "Features"), ("Json", "Exception"), ("Json", "RuntimeError"), ("Json", "LogicError"), ("Json",
    "throwRuntimeError"), ("Json", "throwLogicError"), ("Json", "valueToString"), ("Json", "valueToQuotedString"),
    ("Json", "Path"), ("Json", "PathArgument"), ("Json", "StaticString"), ("google", "protobuf"), ("google",
    "LogMessage"), ("google", "LogMessageFatal"), ("google", "LogMessageVoidify"), ("google", "LogDestination"),
    ("google", "LogSink"), ("google", "logging"), ("google", "glog_internal_namespace_"), ("google",
    "InitGoogleLogging"), ("google", "ShutdownGoogleLogging"), ("google", "InstallFailureSignalHandler"), ("google",
    "SetLogDestination"), ("google", "FlushLogFiles"), ("google", "ParseCommandLineFlags"), ("google",
    "SetUsageMessage"), ("google", "FlagRegisterer"), ("google", "CommandLineFlagInfo"), ("google",
    "GetCommandLineOption"), ("google", "SetCommandLineOption"), ("google", "ShowUsageWithFlags"), ("testing",
    "internal"), ("testing", "Test"), ("testing", "TestInfo"), ("testing", "TestSuite"), ("testing", "TestCase"),
    ("testing", "UnitTest"), ("testing", "TestPartResult"), ("testing", "TestPartResultArray"), ("testing",
    "AssertionResult"), ("testing", "AssertionSuccess"), ("testing", "AssertionFailure"), ("testing", "Message"),
    ("testing", "Environment"), ("testing", "TestEventListener"), ("testing", "TestEventListeners"), ("testing",
    "EmptyTestEventListener"), ("testing", "ScopedTrace"), ("testing", "InitGoogleTest"), ("testing", "InitGoogleMock"),
    ("testing", "Matcher"), ("testing", "Mock"), ("testing", "DefaultValue"), ("testing", "Expectation"), ("testing",
    "Sequence"), ("testing", "InSequence"), ("testing", "Cardinality")
})
# 写成正则的根：CEF 包装库 libcef_dll 的 CppToC / CToCpp 桥接类，CefViewCore 与 QCefView 的全局类，Qt WebEngine 的 QWebEngine* 类；tauri-plugin-* crate；ICU 的版本化命名空间与 ICU4X 的 icu_* crate 根。
# Qt 的 Qt[A-Z0-9]* 命名空间（QtPrivate、QtCharts、Qt3DCore、QtWayland…）与 d 指针 Q*Private 类；
# MFC 的 AFX_ / _AFX_ 内部结构（AFX_MODULE_STATE、_AFX_THREAD_STATE）、FLTK 的 Fl_ 类与 ImPlot / ImPlot3D / imnodes 的全局类型。
_LIBRARY_ROOT_RE = re.compile(
    r"Cef\w*(?:CppToC|CToCpp)(?:RefCounted|Scoped)?|CefView[A-Z]\w*|QCef[A-Z]\w*|QWebEngine[A-Z]\w*|Qt[A-Z0-9]\w*|Q[A-Z]\w*Private|tauri_plugin_\w+|icu_(?:\d+|(?:normalizer|properties|collections|provider|locale_core|locid)\w*)|crossbeam(?:_\w+)?|_?AFX_[A-Z][A-Z0-9_]*|Fl_[A-Z]\w*|TiXml[A-Z]\w*"
    r"|ImPlot(?:3D)?[A-Z]\w*|ImNodes[A-Z]\w*")
_LIBRARY_MESSAGE_RE = re.compile(r"(?P<owner>[A-Za-z_]\w*)(?:::~?\w+(?:\(\))?)*: |(?:QT|WEBVIEW2)_[A-Z0-9_]+$")
# 官方 C API 的固定前缀（整条为标识符时）。第一组沿用小写续字：Node-API、libuv、llhttp、Node 调试元数据、Chromium 改名的 zlib、
# Qt 内部 C 入口、CEF C API、webview/webview 的 C API；Dart / Flutter 嵌入 API 续大写；其余库的前缀后大小写都有（SSL_CTX_new、mbedtls_ssl_init）。
_C_API_NAME_RE = re.compile(
    r"(?:napi_|node_api_|uv_|llhttp_|nodedbg_|Cr_z_|qt_|cef_|webview_)[a-z0-9]\w*|node_module_register"
    r"|Dart_[A-Z]\w*|Flutter(?:Engine|Desktop)[A-Z]\w*"
    r"|(?:SSL_|EVP_|BIO_|X509_|OPENSSL_|CRYPTO_|ASN1_|PEM_|BN_|RSA_|EC_|HMAC_|mbedtls_|wolfSSL_|sqlite3_|curl_|Curl_"
    r"|ZSTD_|LZ4_|lzma_|png_|jpeg_|lua_|luaL_|av_|avcodec_|avformat_|avutil_|swscale_|SDL_|nghttp2_|ares_|zmq_|libssh2_"
    r"|pcap_|pcre2_|MH_)[A-Za-z0-9]\w*|Detour[A-Z]\w*"
    # WebView2 加载器的导出与它向运行时取的内部入口
    r"|(?:Create|Get)\w*CoreWebView2\w*|Create(?:Shared)?WebViewEnvironment\w*"
    # MFC 全局函数与全局变量、GLFW 公开与内部 API、FLTK / GTK / Scintilla(GTK) 的 C API、ImGui 后端入口、Scintilla Win32 入口。
    r"|Afx[A-Z]\w*|_?afx[A-Z]\w*|_?glfw[A-Z]\w*|_GLFW[a-z]\w*|(?:fl_|_?(?:gtk|gdk|gsk)_|scintilla_)[a-z]\w*"
    r"|ImGui_Impl[A-Za-z0-9]+_\w+|Scintilla_[A-Z]\w*"
    # C 库与嵌入运行时：小写续字的独占前缀；续字不限大小写的前缀；只认 CamelCase 续字的前缀（不碰全大写宏）；
    # 无下划线的品牌前缀（同 Detour 先例）；短前缀或普通词前缀只收登记的第二段（应用的 archive_open、红黑树 rb_*、音频 mono_*）。
    r"|(?:sodium_|_sodium_|randombytes_|gcry_|_gcry_|gpgrt_|gpg_err_|gnutls_|_gnutls_|nettle_|_nettle_|evbuffer_|bufferevent_"
    r"|evhttp_|evdns_|evutil_|evconnlistener_|evrpc_|evtag_|evthread_|event_base_|lws_|_lws_|leveldb_|rocksdb_|mysql_|mariadb_"
    r"|duk_|ruby_|zend_|GOMP_|omp_|kmp_|ompt_|_vcomp_|ptw32_|pthread_win32_|vpx_|vp[89]_|vp8[cd]x_|aom_|sws_|swr_|avfilter_"
    r"|avdevice_|avio_|avsubtitle_|tdefl_|tinfl_|luaJIT_|MHD_|nghttp3_|ngtcp2_)[a-z0-9]\w*"
    r"|(?:BZ2_|cJSON_|cJSONUtils_|LZ4F_|ZDICT_|ZSTDv0[1-7]_|BORINGSSL_|OSSL_|PKCS7_|PKCS12_|PKCS5_|OCSP_|CMS_|RAND_|ECDSA_|DSA_|DH_"
    r"|d2i_|i2d_)[A-Za-z0-9]\w*"
    r"|(?:XML_|JS_|Tcl_|Tk_|Ttk_|FT_|FTC_|IMG_|TTF_|Mix_)[A-Z][a-z]\w*|SDLNet_[A-Z]\w*"
    r"|Py(?!Init_)(?:[A-Z][A-Za-z0-9]*)?_[A-Za-z]\w*"
    r"|Pa(?:Util|WinMme|WinDs|WinWdm|Wasapi|WinUtil|Asio|Alsa|Jack|MacCore|PulseAudio)?_[A-Z]\w*"
    r"|lua[A-Z]_\w+|luaopen_(?:base|package|coroutine|table|io|os|string|math|utf8|debug|bit|bit32|jit|ffi)"
    r"|(?:Lzma2?(?:Dec|Enc)|LzmaProps|Lzma86|Xz(?:Block|Check|DecMt|Unpacker|Enc|Dec)?|SzArEx|SzAr|Ppmd[78]z?|Bcj2(?:Dec|Enc)"
    r"|MatchFinder(?:Mt)?)_[A-Z]\w*|Lzma(?:Compress|Uncompress)|XXH(?:32|64|3|128)\w*"
    r"|k?Brotli[A-Z]\w*|WebP[A-Z]\w*|unz[A-Z]\w*|exslt[A-Z]\w*|xslt[A-Z]\w*|sqlite3[A-Z]\w*"
    r"|xml(?:XPath|SAX2|TextReader|TextWriter|Schema|RelaxNG|C14N|XInclude|Catalog|Nano(?:HTTP|FTP)|Ctxt)[A-Z]\w*|PQ(?!ueue)[a-z]\w*"
    r"|crypto_(?:box|secretbox|secretstream|sign|aead|auth|generichash|shorthash|pwhash|kx|kdf|scalarmult|stream|onetimeauth|core"
    r"|verify)_\w+"
    r"|archive_(?:read|write|entry|match)_\w+|archive_(?:version_\w+|error_string|errno|filter_\w+|format(?:_name)?|clear_error"
    r"|set_error|copy_error|free|file_count)"
    r"|mz_(?:zip|stream|os|crypt)_\w+|mdb_(?:env|txn|dbi|cursor|reader)_\w+|mdb_(?:get|put|del|drop|strerror|version|stat|cmp|dcmp)"
    r"|mg_(?:mgr|http|ws|mqtt|tls|sntp|dns|websocket)_\w+"
    r"|mg_(?:start|start2|stop|get_request_info|set_request_handler|init_library|exit_library|version)"
    r"|hb_(?:buffer|font|face|blob|shape|ot|set|map|unicode|language|script|feature|glyph|draw|paint|subset|ft|icu|coretext"
    r"|directwrite|uniscribe|gdi|graphite2|segment_properties|variation|style)_\w+|hb_shape|hb_version\w*"
    r"|rb_(?:define|funcall|eval|str|ary|hash|intern|raise|require|gc|iv|ivar|cv|gv|const|obj|class|mod|sym|protect|yield|block"
    r"|proc|exc|io|num|int|float|range|struct|thread|mutex)\w*|rb_[cem][A-Z]\w*"
    r"|mono_(?:jit|domain|assembly|runtime|class|method|object|string|image|thread|array|field|property|gchandle|gc|debug|config"
    r"|metadata|profiler|exception|raise|add_internal_call|set_dirs|install|trace|value|type|signature)\w*"
    r"|JNI_(?:CreateJavaVM|GetCreatedJavaVMs|GetDefaultJavaVMInitArgs)|js_(?:std|os)_\w+")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*")
_MSVC_GLOBAL_ENTITY_RE = re.compile(r"\?(?:A[VUT]|AW4)?([A-Za-z_$][\w$]*)@@")
_ITANIUM_GLOBAL_ENTITY_RE = re.compile(r"_{0,2}_Z(?:T[VIS])?(\d+)")
# 内置模块与接口标识：Node 内部模块 id、Electron js2c 模块 id、Electron 模块名与链接绑定名、Mojo 接口名、
# Qt 内置资源路径、Flutter 框架包与 Dart SDK 私有库。
_BUILTIN_ID_RE = re.compile(
    r"(?:node:)?internal/[a-z0-9_\-]+(?:/[a-z0-9_\-]+)*"
    r"|(?:node:)?electron/js2c/[a-z0-9_]+|electron/(?:common|main|renderer|utility)"
    r"|electron_(?:browser|common|renderer|utility)_[a-z0-9_]+"
    r"|[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*\.mojom\.[A-Z]\w*(?:\.\w+)*"
    # 窗口类与注册名：MFC 内置窗口类与 Afx:%x:%x 动态类名、WTL 窗口类、ImGui 后端名、GLFW 与 SFML 窗口类、DuiLib 阴影窗口、
    # OpenCV HighGUI 窗口类；GTK 的 GResource 路径。
    r"|Afx(?:Wnd|ControlBar|MDIFrame|FrameOrView|OleControl)\d{2,3}s?u?d?"
    r"|Afx(?::(?:%[px]|[0-9A-Fa-f]+)){2}(?:(?::(?:%[px]|[0-9A-Fa-f]+)){3})?"
    r"|WTL_[A-Z]\w*|imgui_impl_[a-z0-9]+|GLFW30|GLFW3 Helper|SFML_Window|DuiShadowWnd|(?:Main )?HighGUI class"
    r"|/org/gtk/lib(?:gtk|gdk)/\S*"
    r"|(?:qrc)?:/qt-project\.org/\S*|package:(?:flutter|sky_engine)/\S+|dart:_[a-z_]+")

# 构建树源码路径：GN 构建从 out/<配置> 引用源码，路径以 ../ 开头，其后是登记的框架目录。
# Chromium 顶层目录与 Electron、CEF、Flutter 引擎在同一源码树中的目录；third_party 只登记随框架发行的子目录。
_BUILD_TREE_ROOTS = (
    r"(?:android_webview|base|build|cc|chrome|components|content|crypto|device|extensions|gin|google_apis|gpu|"
    r"headless|ipc|media|mojo|net|pdf|ppapi|printing|sandbox|services|skia|sql|storage|ui|url|v8|"
    r"electron[\\/]+shell|cef[\\/]+libcef|flutter|"
    r"third_party[\\/]+(?:blink|webrtc|webrtc_overrides|electron_node|v8|skia|dawn|angle|boringssl|perfetto|"
    r"crashpad|ffmpeg|icu|abseil-cpp|protobuf|libyuv|libvpx|libaom|opus|pdfium|sqlite|zlib|harfbuzz-ng|freetype|"
    r"re2|ink|litert|tflite|ruy|rust|rust-toolchain|libc\+\+|libc\+\+abi|openscreen|leveldatabase|libxml|libxslt|"
    r"pthreadpool|cld_3|dart)|gtk|gdk|gsk)")
_SOURCE_EXTENSIONS = r"(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inc|inl|ipp|m|mm|rs|js|mjs|cjs|ts|S|s|asm)"
_COMPONENT = r"[\w$~@+.\-]+"
_LINE_SUFFIX = r"(?::\d+(?::\d+)?|\(\d+\))?"
# 左侧不接路径字符：前面是乱码字节（指针、长度前缀）时仍认，从 .. 起算。只从整段路径的首组件起匹配，
# 不在分隔符之后重新起算：Base64 一类含 / 的长块里逐段重试会退化成平方。
_LIBRARY_PATH_RE = re.compile(
    r"(?<![.\\/])(?:\.\.[\\/]+)+(?:gen[\\/]+)?" + _BUILD_TREE_ROOTS
    + rf"(?:[\\/]+{_COMPONENT})+\.{_SOURCE_EXTENSIONS}{_LINE_SUFFIX}(?![\w.\\/])"
    # 发行目录下的源码，不要求构建树前缀：Qt 子模块源码树、CEF 包装库、wxWidgets 源码与头文件。前缀目录可含空格与括号
    # （Program Files (x86)、Microsoft Visual Studio）。
    + r"|(?<![\w$~@+.\-\\/:])(?:[A-Za-z]:)?[\\/]*(?:[\w$~@+.\- ()]+[\\/]+)*"
    r"(?:qt(?:base|declarative|svg|imageformats|multimedia|webengine|websockets|webchannel|serialport|tools|5compat)"
    r"[\\/]+src|libcef_dll|(?:QCefView|CefViewCore)[\w.\-]*[\\/]+(?:src|include)"
    # WebKit 源码树（Source/<子项目>）、Gecko 源码树（gecko / mozilla-* 检出下的引擎目录）、litehtml。
    r"|Source[\\/]+(?:WebCore|JavaScriptCore|WTF|WebKit|WebKitLegacy|bmalloc|WebInspectorUI)"
    r"|(?:gecko|mozilla-(?:central|release|beta|esr\d*))[\\/]+(?:dom|layout|gfx|js|xpcom|netwerk|widget|toolkit|mfbt|ipc|image)"
    r"|litehtml[\w.\-]*[\\/]+(?:src|include)|wxWidgets[\w.\-]*[\\/]+(?:src|include[\\/]+wx)"
    # Boost 头文件树与发行目录；OpenSSL、mbedTLS、wolfSSL、curl 的源码目录。
    r"|boost|boost_\d+(?:_\d+)*|openssl[\w.\-]*[\\/]+(?:crypto|ssl|providers)"
    r"|mbedtls[\w.\-]*[\\/]+library|wolfssl[\w.\-]*[\\/]+src|curl[\w.\-]*[\\/]+lib"
    # MFC / ATL 随 VS 安装的源码与头文件（新版大写 ATLMFC\Src\MFC）、WTL、DuiLib、Dear ImGui 及其扩展、FLTK、GLFW、SFML、
    # OpenCV（CV_Assert 在发行版仍带 __FILE__）、Scintilla / Lexilla、libtorrent、POCO（poco_assert 同理）、FFmpeg 各库目录。
    r"|(?i:atlmfc)[\\/]+(?i:include|src[\\/]+(?:mfc|mfcm|atl))|WTL[\w.\-]*[\\/]+Include"
    r"|DuiLib[\\/]+(?:Core|Control|Layout|Utils)|imgui[\w.\-]*|imnodes|implot(?:3d)?|fltk[\w.\-]*[\\/]+src|glfw[\w.\-]*[\\/]+src"
    r"|src[\\/]+SFML|opencv[\w.\-]*[\\/]+(?:modules|3rdparty)|opencv_contrib[\w.\-]*[\\/]+modules"
    r"|scintilla[\w.\-]*[\\/]+(?:src|win32|gtk|cocoa|qt|lexlib|lexers)|lexilla[\w.\-]*[\\/]+(?:src|lexlib|lexers)"
    r"|libtorrent[\w.\-]*[\\/]+(?:src|include[\\/]+libtorrent)|include[\\/]+Poco"
    r"|poco[\w.\-]*(?:[\\/]+[\w.\-]+){0,2}[\\/]+(?:Foundation|Net|NetSSL_OpenSSL|NetSSL_Win|Crypto|Util|XML|JSON|Data|Zip|JWT"
    r"|Redis|MongoDB|Encodings|ActiveRecord|Prometheus)[\\/]+(?:src|include)"
    r"|libav(?:codec|format|util|filter|device|resample)|libsw(?:scale|resample)|libpostproc"
    # OpenSSL 构建记录的相对路径没有库名前缀，只认它独有的子目录（crypto/ 与 ssl/ 下的通用名如 aes、sha 不认）。
    r"|providers[\\/]+(?:common|implementations)|ssl[\\/]+(?:record|statem)"
    r"|crypto[\\/]+(?:asn1|bio|bn|evp|x509|pem|pkcs7|pkcs12|ocsp|cms|conf|engine|objects|lhash|stack|encode_decode|property|ffc"
    r"|ec[\\/]+curve448|modes)"
    # C 库与嵌入运行时的源码目录；根目录平铺的库（libevent、nettle、bzip2、libxml2）只认带库名或版本号的目录。
    r"|libsodium[\w.\-]*[\\/]+src[\\/]+libsodium|libgcrypt[\w.\-]*[\\/]+(?:cipher|src|random|mpi)|gnutls[\w.\-]*[\\/]+lib"
    r"|nettle-\d[\w.\-]*|libressl[\w.\-]*[\\/]+(?:crypto|ssl|tls)|boringssl[\\/]+(?:src[\\/]+)?(?:crypto|ssl|decrepit)"
    r"|bzip2-\d[\w.\-]*|brotli[\w.\-]*[\\/]+c[\\/]+(?:enc|dec|common)|libarchive[\w.\-]*[\\/]+libarchive|contrib[\\/]+minizip"
    r"|minizip-ng[\w.\-]*|lzma\d+[\\/]+C|CPP[\\/]+7zip|libevent[\w.\-]*|libwebsockets[\w.\-]*[\\/]+lib|civetweb[\w.\-]*[\\/]+src"
    r"|src[\\/]+microhttpd|leveldb[\w.\-]*[\\/]+(?:db|table|util|port|helpers)"
    r"|rocksdb[\w.\-]*[\\/]+(?:db|table|util|env|file|cache|memtable|options|utilities|monitoring|logging|port)"
    r"|liblmdb|libmysql|libmariadb|interfaces[\\/]+libpq|expat[\w.\-]*[\\/]+lib|lib_json|yaml-cpp[\w.\-]*[\\/]+src"
    r"|pugixml[\w.\-]*[\\/]+src|libxml2-\d[\w.\-]*|libxslt[\w.\-]*[\\/]+(?:libxslt|libexslt)"
    r"|(?:Python-\d[\w.]*|cpython)[\\/]+(?:Python|Objects|Modules|Parser)|duktape[\w.\-]*[\\/]+src(?:-input)?"
    r"|t(?:cl|k)\d[\w.]*[\\/]+(?:generic|win|unix|macosx)|(?:php-src|php-\d[\w.]*)[\\/]+(?:Zend|main|ext|TSRM|sapi)"
    r"|mono[\\/]+(?:metadata|mini|utils|sgen|eglib)|lua-\d[\w.]*[\\/]+src|LuaJIT[\w.\-]*[\\/]+src"
    r"|freetype[\w.\-]*[\\/]+src|harfbuzz[\w.\-]*[\\/]+src|libwebp[\w.\-]*[\\/]+src"
    r"|libvpx[\w.\-]*[\\/]+(?:vp8|vp9|vpx|vpx_dsp|vpx_mem|vpx_scale|vpx_util)|portaudio[\w.\-]*[\\/]+src"
    r"|libgomp|openmp[\\/]+runtime[\\/]+src|winpthreads[\\/]+src|pthreads-w32[\w.\-]*"
    r"|(?:glog|gflags|log4cplus)[\w.\-]*[\\/]+src|google(?:test|mock)[\\/]+(?:src|include))"
    + rf"(?:[\\/]+{_COMPONENT})+\.{_SOURCE_EXTENSIONS}{_LINE_SUFFIX}(?![\w.\\/])")
# 依赖目录里的源码路径。包管理器安装的目录只装已发布的依赖，不含作者自己的代码，整类判为库：Cargo 注册表、Go 模块缓存
# pkg/mod 与 trimpath 的 <模块>@<版本>、npm 的 node_modules、Python 的 site-packages / dist-packages、NuGet 全局包目录、
# vcpkg、Conan、Homebrew Cellar、Nix store 与 RubyGems 的 gems/<名>-<版本>。Cargo 的 git 检出与 vendor 可能是作者自己的代码，
# 取出 <包名>-<版本> 后查已登记的 crate 根：未登记的依赖（混淆、注入、加载器一类）本身就是线索。
_DEPENDENCY_PATH_RE = re.compile(
    rf"(?<![\w$~@+.\-\\/:])(?:[A-Za-z]:)?[\\/]*(?:[\w$~@+.\- ()]+[\\/]+)*?(?:"
    r"(?:(?P<checkout>\.cargo[\\/]+git[\\/]+checkouts|vendor)|registry[\\/]+src[\\/]+[\w.\-]+"
    r"|cargo[\\/]+registry[\\/]+(?!src[\\/])[\w.\-]+|usr[\\/]+share[\\/]+cargo[\\/]+registry)[\\/]+(?P<crate>[\w.+\-]+)"
    r"|pkg[\\/]+mod[\\/]+(?P<gomod>[^@\s]+)@[^\\/\s]+|(?P<gotrim>[a-z0-9\-]+(?:\.[a-z0-9\-]+)+/[^@\s]+)@v\d[^\\/\s]*"
    r"|node_modules|(?:site|dist)-packages|\.nuget[\\/]+packages"
    r"|vcpkg[\\/]+(?:buildtrees|packages|installed)|vcpkg_installed|\.conan2?[\\/]+(?:data|p)|Cellar|nix[\\/]+store"
    r"|gems[\\/]+[\w.\-]+-\d[\w.\-]*)"
    rf"(?:[\\/]+{_COMPONENT})+\.(?:{_SOURCE_EXTENSIONS[3:-1]}|go|py|pyc|pyd|cs|java|kt|rb|json|node){_LINE_SUFFIX}(?![\w.\\/])")
_CARGO_VERSION_SUFFIX_RE = re.compile(r"-(?:\d+\.\d+\.\d+[\w.+\-]*|[0-9a-f]{16})$")
# 包名与库名不一致的少数 crate。
_CARGO_CRATE_ALIASES = {"md_5": "md5", "rustls_webpki": "webpki"}

# 带层级模块路径的生态里已登记的库：限定名本身写出完整模块路径（Go 导入路径、.NET 命名空间、Java 包），按各生态自己的写法登记，
# 在任何语言的符号、节点名、源码路径与字符串里按前缀比较。前缀以 / 结尾的是整个 org 或域名。github.com 一类托管域名、
# 普通词根不整体登记：样本作者自己的包正是 github.com/<作者>/<工具>/pkg 形态。
_LIBRARY_MODULE_PREFIXES = (
    "google.golang.org/", "go.uber.org/", "gopkg.in/", "k8s.io/", "sigs.k8s.io/", "go.opentelemetry.io/",
    "cloud.google.com/", "go.etcd.io/", "modernc.org/", "nhooyr.io/", "golang.zx2c4.com/", "charm.land/",
    "github.com/golang/", "github.com/gorilla/", "github.com/spf13/", "github.com/sirupsen/logrus",
    "github.com/Sirupsen/logrus", "github.com/fatih/", "github.com/mattn/", "github.com/shirou/gopsutil",
    "github.com/klauspost/", "github.com/andybalholm/brotli", "github.com/pkg/", "github.com/google/uuid",
    "github.com/google/gopacket", "github.com/google/go-cmp", "github.com/google/shlex",
    "github.com/google/go-containerregistry", "github.com/go-ole/", "github.com/StackExchange/wmi",
    "github.com/yusufpapurcu/wmi", "github.com/Microsoft/go-winio", "github.com/microsoft/go-winio", "github.com/lxn/",
    "github.com/kardianos/", "github.com/miekg/dns", "github.com/quic-go/quic-go", "github.com/lucas-clemente/quic-go",
    "github.com/hashicorp/yamux", "github.com/hashicorp/go-multierror", "github.com/hashicorp/hcl",
    "github.com/hashicorp/golang-lru", "github.com/hashicorp/errwrap", "github.com/hashicorp/go-version",
    "github.com/hashicorp/go-retryablehttp", "github.com/hashicorp/go-cleanhttp", "github.com/hashicorp/go-hclog",
    "github.com/xtaci/", "github.com/armon/go-socks5", "github.com/elazarl/goproxy", "github.com/valyala/",
    "github.com/gin-gonic/", "github.com/coder/websocket", "github.com/cloudflare/circl", "github.com/golang-jwt/",
    "github.com/json-iterator/go", "github.com/tidwall/", "github.com/BurntSushi/toml", "github.com/urfave/",
    "github.com/stretchr/", "github.com/davecgh/go-spew", "github.com/pmezard/go-difflib", "github.com/mitchellh/",
    "github.com/gogo/", "github.com/rs/zerolog", "github.com/dustin/go-humanize", "github.com/vmihailenco/",
    "github.com/tinylib/msgp", "github.com/AlecAivazis/survey", "github.com/charmbracelet/", "github.com/muesli/",
    "github.com/mgutz/ansi", "github.com/inconshreveable/mousetrap", "github.com/rodaine/table",
    "github.com/alecthomas/", "github.com/rivo/", "github.com/lucasb-eyer/go-colorful",
    "github.com/microcosm-cc/bluemonday", "github.com/yuin/goldmark", "github.com/briandowns/spinner",
    "github.com/cenkalti/backoff", "github.com/henvic/httpretty", "github.com/opentracing/",
    "github.com/zalando/go-keyring", "github.com/godbus/dbus", "github.com/danieljoos/wincred", "github.com/go-logr/",
    "github.com/prometheus/", "github.com/beorn7/perks", "github.com/cespare/xxhash", "github.com/munnerz/goautoneg",
    "github.com/samber/lo", "github.com/pelletier/go-toml", "github.com/magiconair/properties",
    "github.com/subosito/gotenv", "github.com/fsnotify/fsnotify", "github.com/go-viper/", "github.com/sagikazarmark/",
    "github.com/sourcegraph/conc", "github.com/Azure/go-ntlmssp", "github.com/go-jose/", "github.com/sigstore/",
    "github.com/containerd/", "github.com/opencontainers/", "github.com/docker/", "github.com/moby/", "dario.cat/",
    "go.yaml.in/", "github.com/asaskevich/govalidator", "github.com/aymanbagabas/go-osc52",
    "github.com/aymerick/douceur", "github.com/blang/semver", "github.com/catppuccin/go", "github.com/clipperhouse/",
    "github.com/coreos/go-oidc", "github.com/cyberphone/json-canonicalization", "github.com/digitorus/",
    "github.com/distribution/reference", "github.com/dlclark/regexp2", "github.com/gabriel-vasile/mimetype",
    "github.com/gdamore/", "github.com/google/certificate-transparency-go", "github.com/go-openapi/",
    "github.com/grpc-ecosystem/", "github.com/huandu/xstrings", "github.com/in-toto/", "github.com/itchyny/",
    "github.com/joho/godotenv", "github.com/kballard/go-shellquote", "github.com/MakeNowJust/heredoc",
    "github.com/Masterminds/", "github.com/oklog/ulid", "github.com/secure-systems-lab/",
    "github.com/shibumi/go-pathspec", "github.com/shopspring/decimal", "github.com/shurcooL/", "github.com/templexxx/",
    "github.com/theupdateframework/", "github.com/transparency-dev/", "github.com/twitchtv/twirp",
    "github.com/xo/terminfo", "github.com/youmark/pkcs8", "github.com/yuin/goldmark-emoji", "github.com/tjfoc/gmsm",
    "github.com/muhammadmuzzammil1998/jsonc", "github.com/thlib/go-timezone-local", "Newtonsoft.Json", "NLog",
    "Serilog", "log4net", "Google.Protobuf", "Grpc.Core", "Grpc.Net", "Org.BouncyCastle", "ICSharpCode.SharpZipLib",
    "SharpCompress", "Ionic.Zip", "Ionic.Zlib", "HtmlAgilityPack", "YamlDotNet", "CsvHelper", "RestSharp", "Polly",
    "MessagePack", "ProtoBuf", "Dapper", "AutoMapper", "Humanizer", "Avalonia", "ReactiveUI", "MahApps.Metro",
    "MaterialDesignThemes", "MaterialDesignColors", "SQLitePCL", "Npgsql", "MySql.Data", "MySqlConnector",
    "StackExchange.Redis", "Quartz", "Castle.Core", "Castle.DynamicProxy", "FluentValidation", "MediatR",
    "Websocket.Client", "WebSocketSharp", "DotNetty", "MQTTnet", "NAudio", "SharpDX", "OpenTK", "ZXing", "QRCoder",
    "Xceed", "DevExpress", "Telerik", "Syncfusion", "CommunityToolkit", "Prism", "Caliburn.Micro", "Autofac", "Ninject",
    "Unity.Container", "SimpleInjector", "com.google.gson", "com.google.common", "com.google.protobuf",
    "com.fasterxml.jackson", "org.apache.commons", "org.apache.http", "org.apache.hc", "org.apache.logging",
    "org.apache.log4j", "org.slf4j", "ch.qos.logback", "okhttp3", "okio", "retrofit2", "kotlin", "kotlinx",
    "org.bouncycastle", "io.netty", "org.json", "com.squareup", "org.jetbrains", "io.reactivex", "org.yaml.snakeyaml",
    "com.alibaba.fastjson", "cn.hutool", "org.springframework", "io.grpc",
    # 内嵌浏览器与 WebView 封装：WebView2、CefSharp、CefGlue、CefNet、GeckoFX、EO.WebBrowser、DotNetBrowser、Photino、
# Windows Community Toolkit WebView、JCEF、JxBrowser、AndroidX WebKit、Go 的 webview / Wails / go-webview2 / Lorca。
    "Microsoft.Web.WebView2", "CefSharp", "Xilium.CefGlue", "CefGlue", "CefNet", "Gecko", "EO.WebBrowser", "EO.Base",
    "DotNetBrowser", "Photino", "Microsoft.Toolkit.Wpf.UI.Controls.WebView", "Microsoft.Toolkit.Forms.UI.Controls.WebView",
    "org.cef", "com.teamdev.jxbrowser", "androidx.webkit", "github.com/webview/", "github.com/wailsapp/",
    "github.com/jchv/go-webview2", "github.com/zserge/lorca", "github.com/zserge/webview",
)
# 链接器名把路径末段里的点转义成 %2e（gopkg.in/yaml%2ev3），模块缓存目录把大写转义成 !小写（github.com/!stack!exchange/wmi）。
_ESCAPED_UPPER_RE = re.compile(r"!([a-z])")
_PATH_SEPARATOR_RE = re.compile(r"[\\/]+")
_MODULE_HEAD_RE = re.compile(r"[/.:@%]")
# 按首段（github、Newtonsoft、com）分桶：符号面逐个 IDA 函数调用，不能每次扫完整前缀表。
_MODULE_PREFIX_INDEX: dict[str, list[str]] = {}
for _prefix in _LIBRARY_MODULE_PREFIXES:
    _MODULE_PREFIX_INDEX.setdefault(_MODULE_HEAD_RE.split(_prefix, 1)[0], []).append(_prefix)

_CALLING_CONVENTIONS = frozenset({"__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__clrcall"})
# 解码名中名字前可出现的关键字：访问说明、存储类、调用约定与内建类型。其余标识符至多一个（返回类型）。
_DECLARATION_KEYWORDS = _CALLING_CONVENTIONS | frozenset({
    "public:", "private:", "protected:", "virtual", "static", "const", "volatile", "struct", "class", "union",
    "enum", "void", "bool", "char", "short", "int", "long", "unsigned", "signed", "float", "double", "wchar_t",
    "__int64", "__ptr64"})
_ANONYMOUS_NAMESPACE = "(anonymous namespace)"
_DECLARED_NAME_RE = re.compile(r"[<\x00~A-Za-z_]")
_RUST_HASH_RE = re.compile(r"::h[0-9a-f]{16}$")
_RUST_LEGACY_HASH_RE = re.compile(r"h[0-9a-f]{16}")
_TEMPLATE_ARGUMENTS_RE = re.compile(r"<[^<>]*>")
_OPERATOR_RE = re.compile(r"(?<![\w$])operator(?![\w$]).*")
# c++filt 给类型元数据的写法：`vtable for 类型` 一类，实体是元数据，作用域就是该类型。
_DEMANGLED_METADATA_PREFIXES = ("vtable for ", "typeinfo for ", "typeinfo name for ", "VTT for ")
_MSVC_NUMBER_RE = re.compile(r"\??(?:[0-9]|[A-P]*@)")
_MSVC_SPECIAL_NAME_RE = re.compile(r"\?(?:[0-9A-Z]|_[0-9A-QS-Z]|_R0\?A[VU]|_R[234])")
_ITANIUM_PREFIX_RE = re.compile(r"_{0,2}_Z(?:(?P<metadata>T[VIST])|GV|TH|TW|L)?(?P<nested>N[rVKRO]*)?")
_ITANIUM_LENGTH_RE = re.compile(r"\d+")
# MSVC 限定名之后的函数类别码 A—X（私有 / 保护 / 公有的普通、静态、虚成员与 this 调整 thunk）、$ / $R 加 0—5（vtordisp
# thunk）与变量存储类 0—2（私有 / 保护 / 公有静态数据成员）只用于类成员；Y / Z 是全局或命名空间函数，3 / 4 是全局与局部静态变量。
_MSVC_MEMBER_CODE_RE = re.compile(r"[A-X012]|\$R?[0-5]")
_ITANIUM_ANONYMOUS_NAMESPACE = "_GLOBAL__N_1"


def is_library_name(name: str) -> bool:
    """修饰名与解码名按声明所属的最外层命名空间判定（参数、返回值与模板参数中的库类型不改变归属），
    另认官方 C API 前缀与内置模块标识。"""
    name = name.strip()
    if _BUILTIN_ID_RE.fullmatch(name) or is_library_module(name):
        return True
    if _IDENTIFIER_RE.fullmatch(name):
        if _C_API_NAME_RE.fullmatch(name) is not None or _is_library_scopes(_read_itanium_path(name)):
            return True
        # Itanium 非嵌套名（全局函数 _Z10AfxWinMain…、全局类的 typeinfo / vtable _ZTI4CWnd）按名字本身判定。
        entity = _ITANIUM_GLOBAL_ENTITY_RE.match(name)
        if entity is None:
            return False
        declared = name[entity.end():entity.end() + int(entity.group(1))]
        return _C_API_NAME_RE.fullmatch(declared) is not None or _is_library_root(declared)
    # RTTI 类型描述符名（.?AV…）去掉前导点就是 MSVC 修饰名。
    if name.startswith(("?", ".?")):
        path = _read_msvc_path(name)
        if path is not None and len(path) > 1:
            return _is_library_scopes(path)
        # 全局实体没有作用域：按实体名本身认 C API 前缀、库根与全局类表（?AfxWinMain@@…、RTTI 的 ?AVCWnd@@）。
        entity = _MSVC_GLOBAL_ENTITY_RE.match(name.removeprefix("."))
        return entity is not None and (_C_API_NAME_RE.fullmatch(entity.group(1)) is not None
                                       or _is_library_root(entity.group(1)))
    path = _read_demangled_path(name)
    # 全局作用域的函数声明（`void __cdecl napi_xxx(...)`）按名字本身认 C API 前缀。
    return _is_library_scopes(path) or (path is not None and len(path) == 1
                                         and _C_API_NAME_RE.fullmatch(path[0]) is not None)


def read_declaration_scopes(name: str) -> list[str] | None:
    """声明的限定作用域链，最外层在前，不含实体自身的名字；构造/析构函数与虚表、RTTI、typeinfo 一类类型元数据的作用域
    就是所属的类，MSVC 局部名取外层函数的作用域。不认识的形态为 None，全局作用域的实体为 []。"""
    name = name.strip()
    if name.startswith(("?", ".?")):
        path = _read_msvc_path(name)
    elif _IDENTIFIER_RE.fullmatch(name):
        path = _read_itanium_path(name)
    else:
        path = _read_demangled_path(name)
    return None if path is None else path[:-1]


def is_member_declaration(name: str) -> bool:
    """修饰名在文法上声明的是类成员，作用域链末项即所属类：MSVC 按限定名结束后的类别码；Itanium 嵌套名带 cv / ref 限定
    （_ZNK…、_ZNV…、_ZNR…、_ZNO…，只有非静态成员函数有隐式对象参数）。解码名、局部名与 RTTI 一类特殊名不判定。"""
    name = name.strip()
    if name.startswith("?"):
        # 用文法解析器定位限定名结束：模板实参里嵌套的 @@ 不是结束；局部名解析到串尾，没有类别码。
        parsed = _parse_msvc_symbol(name, 0)
        return parsed is not None and len(parsed[0]) > 1 and _MSVC_MEMBER_CODE_RE.match(name, parsed[1]) is not None
    match = _ITANIUM_PREFIX_RE.match(name)
    return match is not None and not match.group("metadata") and len(match.group("nested") or "") > 1


def is_library_namespace(name: str) -> bool:
    return is_library_module(name) or _is_library_scopes([part for part in re.split(r"::|\.", name) if part])


def is_library_message(value: str) -> bool:
    """整条是已登记库的诊断文案或库读取的环境变量名：以全局类表或正则根里的类名开头、后接可选的 ::成员 与 ": "
    （QThread::start: …、QAction: …），或整条是 Qt 的 QT_* 与 WebView2 的 WEBVIEW2_* 环境变量名。命名空间根多是普通词，不作文案开头。"""
    match = _LIBRARY_MESSAGE_RE.match(value)
    return match is not None and (match.group("owner") is None or match.group("owner") in _LIBRARY_CLASSES
                                  or _LIBRARY_ROOT_RE.fullmatch(match.group("owner")) is not None)


def is_library_source_path(path: str) -> bool:
    path = path.strip()
    if _LIBRARY_PATH_RE.fullmatch(path) is not None or is_library_module(path):
        return True
    dependency = _DEPENDENCY_PATH_RE.fullmatch(path)
    return dependency is not None and _is_library_dependency(dependency)


def remove_library_source_paths(value: str) -> str:
    return _DEPENDENCY_PATH_RE.sub(lambda match: " " if _is_library_dependency(match) else match.group(),
                                   _LIBRARY_PATH_RE.sub(" ", value))


def contains_library_source_path(value: str) -> bool:
    return _LIBRARY_PATH_RE.search(value) is not None or any(
        _is_library_dependency(match) for match in _DEPENDENCY_PATH_RE.finditer(value))


def list_cargo_crate_roots(value: str) -> list[str]:
    """正文中每段 Cargo 依赖源码路径归一后的 crate 根；符号面用它判定旧工具链 std 依赖的注册表路径。"""
    return [_read_cargo_crate_root(match.group("crate")) for match in _DEPENDENCY_PATH_RE.finditer(value) if match.group("crate")]


def list_dependency_roots(paths: list[str]) -> frozenset[str]:
    """包管理器目录里的源码路径给出的依赖身份：Go 模块路径与 Cargo 注册表 crate 根；符号面据此排除依赖的节点与符号。"""
    roots = set()
    for path in paths:
        match = _DEPENDENCY_PATH_RE.fullmatch(path.strip())
        if match is None:
            continue
        if match.group("crate") and match.group("checkout") is None:
            roots.add(_read_cargo_crate_root(match.group("crate")))
        elif match.group("gomod") or match.group("gotrim"):
            module = _PATH_SEPARATOR_RE.sub("/", match.group("gomod") or match.group("gotrim"))
            roots.add(_ESCAPED_UPPER_RE.sub(lambda escaped: escaped.group(1).upper(), module))
    return frozenset(roots)


def is_library_module(name: str) -> bool:
    """限定名、节点名或路径是否以已登记的层级模块前缀起始；先反转义 Go 链接器与模块缓存的两种写法。"""
    name = _ESCAPED_UPPER_RE.sub(lambda match: match.group(1).upper(), name.replace("%2e", "."))
    return any(name.startswith(prefix) and (prefix.endswith("/") or len(name) == len(prefix) or name[len(prefix)] in "/.:@%")
               for prefix in _MODULE_PREFIX_INDEX.get(_MODULE_HEAD_RE.split(name, 1)[0], []))


def _is_library_dependency(match: re.Match) -> bool:
    return match.group("checkout") is None or _is_library_root(_read_cargo_crate_root(match.group("crate")))


def _read_cargo_crate_root(component: str) -> str:
    # git 检出目录是 <仓库>-<16 位 hash>，仓库名常带 -rs 后缀（winapi-rs）。
    root = _CARGO_VERSION_SUFFIX_RE.sub("", component).replace("-", "_").removesuffix("_rs")
    return _CARGO_CRATE_ALIASES.get(root, root)


def _is_library_scopes(scopes: list[str] | None) -> bool:
    if not scopes:
        return False
    return _is_library_root(scopes[0]) or tuple(scopes[:2]) in _LIBRARY_NESTED_ROOTS


def _is_library_root(root: str) -> bool:
    return root in _LIBRARY_ROOTS or root in _LIBRARY_CLASSES or _LIBRARY_ROOT_RE.fullmatch(root) is not None


# ── Itanium ──────────────────────────────────────────────────────────────────────────────────────

def _read_itanium_path(name: str) -> list[str] | None:
    """Itanium / Rust legacy 修饰名的限定路径（最外层在前，末项是实体名）；虚表、typeinfo 与构造/析构函数的实体名为空串。
    St 之外的替换压缩、转换运算符、lambda 与局部名不判定。"""
    match = _ITANIUM_PREFIX_RE.match(name)
    if match is None:
        return None
    metadata = [""] if match.group("metadata") else []
    position = match.end()
    if not match.group("nested"):
        length = _ITANIUM_LENGTH_RE.match(name, position)
        if length is None:
            return None
        return [name[length.end():length.end() + int(length.group())], *metadata]
    path = ["std"] if name.startswith("St", position) else []
    position += 2 * len(path)
    while position < len(name) and name[position] != "E":
        character, following = name[position], name[position + 1:position + 2]
        if character.isdigit():
            length = _ITANIUM_LENGTH_RE.match(name, position)
            position = length.end() + int(length.group())
            component = name[length.end():position]
            path.append(_ANONYMOUS_NAMESPACE if component == _ITANIUM_ANONYMOUS_NAMESPACE else component)
        elif not path:
            return None
        elif character == "I":
            position = _skip_itanium_group(name, position)
            if position < 0:
                return None
        elif character == "B" and following.isdigit():
            length = _ITANIUM_LENGTH_RE.match(name, position + 1)
            position = length.end() + int(length.group())
        elif character in "CD" and following.isdigit():
            path.append("")
            position += 2
        elif character.islower() and following.isalpha() and name[position + 2:position + 3] in ("E", "I"):
            path.append("operator")
            position += 2
        else:
            return None
    if position >= len(name) or not path:
        return None
    if _RUST_LEGACY_HASH_RE.fullmatch(path[-1]) and len(path) > 1:
        path.pop()
    return path + metadata


def _skip_itanium_group(name: str, position: int) -> int:
    """从模板实参 I、嵌套名 N 一类开括号跳到配对 E 之后，失败为 -1。名字按长度前缀整段跳过（名字里可以有 E）；
    字面量 L…E、替换 S…_ 与模板参数 T…_ 整段跳过。"""
    depth = 0
    while position < len(name):
        character, following = name[position], name[position + 1:position + 2]
        if character.isdigit():
            length = _ITANIUM_LENGTH_RE.match(name, position)
            position = length.end() + int(length.group())
            continue
        # 开括号：模板实参 I、嵌套名 N、表达式 X、参数包 J、函数类型 F、局部名 Z、decltype Dt / DT、lambda 闭包 Ul。
        if character in "INXJFZ" or (character == "D" and following in ("t", "T")) or name.startswith("Ul", position):
            depth += 1
            position += 1 + (character in "DU")
            continue
        if character == "E":
            depth -= 1
            if depth == 0:
                return position + 1
        elif character == "L":
            # 字面量 L 类型 值 E：类型是内建字母、长度前缀名或 N…E 嵌套名，值里没有 E。
            length = _ITANIUM_LENGTH_RE.match(name, position + 1)
            if following == "_":
                return -1
            value = (_skip_itanium_group(name, position + 1) if following == "N"
                     else length.end() + int(length.group()) if length else position + 2)
            close = name.find("E", value) if value >= 0 else -1
            if close < 0:
                return -1
            position = close
        elif character in "TA" or (character == "S" and not following.islower()):
            close = name.find("_", position)
            if close < 0:
                return -1
            position = close
        elif character in "SD":
            position += 1
        position += 1
    return -1


# ── MSVC ─────────────────────────────────────────────────────────────────────────────────────────

def _read_msvc_path(name: str) -> list[str] | None:
    """`?名字@作用域…@` 的限定路径（最外层在前，末项是实体名，特殊名为空串）；遇到不认识的编码返回 None。
    RTTI 类型名 `.?AV…` / `.?AU…` 就是类型描述符 `??_R0?AV…` 去掉前缀。"""
    if name.startswith((".?AV", ".?AU")):
        name = "??_R0" + name[1:]
    parsed = _parse_msvc_symbol(name.removeprefix("."), 0)
    return parsed[0] if parsed is not None else None


def _parse_msvc_symbol(text: str, position: int) -> tuple[list[str], int] | None:
    if not text.startswith("?", position):
        return None
    position += 1
    backrefs: list[str] = []
    if text.startswith("?$", position):
        parsed = _parse_msvc_template_name(text, position)
        if parsed is not None:
            backrefs.append(parsed[0])
    elif text.startswith("?", position):
        # 特殊名：?0 构造、?1 析构、?_7 虚表、?_R0?AV 类型描述符、?_R2—?_R4 RTTI 结构等运算符与辅助名，其后是所属类的
        # 作用域链；?_R1 与 ?__ 带编号或嵌套名字，不判定。
        special = _MSVC_SPECIAL_NAME_RE.match(text, position)
        if special is None:
            return None
        parsed = ("", special.end())
    else:
        parsed = _parse_msvc_identifier(text, position, backrefs)
    if parsed is None:
        return None
    entity, position = parsed
    scopes: list[str] = []
    while position < len(text) and text[position] != "@":
        if text[position].isdigit():
            index = int(text[position])
            if index >= len(backrefs):
                return None
            scopes.append(backrefs[index])
            position += 1
        elif text.startswith("?$", position):
            parsed = _parse_msvc_template_name(text, position)
            if parsed is None:
                return None
            scopes.append(parsed[0])
            backrefs.append(parsed[0])
            position = parsed[1]
        elif text.startswith("?A", position):
            end = text.find("@", position)
            if end < 0:
                return None
            scopes.append(_ANONYMOUS_NAMESPACE)
            position = end + 1
        elif text.startswith("?", position):
            # 局部作用域 ?<编号>?<外层函数修饰名>：名字的归属就是外层函数的归属。
            number = _MSVC_NUMBER_RE.match(text, position + 1)
            if number is None or not text.startswith("?", number.end()):
                return None
            enclosing = _parse_msvc_symbol(text, number.end() + 1)
            if enclosing is None:
                return None
            return enclosing[0], len(text)
        else:
            parsed = _parse_msvc_identifier(text, position, backrefs)
            if parsed is None:
                return None
            scopes.append(parsed[0])
            position = parsed[1]
    if position >= len(text):
        return None
    return [*scopes[::-1], entity], position + 1


def _parse_msvc_identifier(text: str, position: int, backrefs: list[str]) -> tuple[str, int] | None:
    end = text.find("@", position)
    if end <= position:
        return None
    identifier = text[position:end]
    if len(backrefs) < 10:
        backrefs.append(identifier)
    return identifier, end + 1


def _parse_msvc_template_name(text: str, position: int) -> tuple[str, int] | None:
    """?$名字@模板实参…@；实参有独立的回引表，只为跳过它们。"""
    parsed = _parse_msvc_identifier(text, position + 2, [])
    if parsed is None:
        return None
    position = parsed[1]
    backrefs: list[str] = []
    while position < len(text) and text[position] != "@":
        position = _skip_msvc_argument(text, position, backrefs)
        if position < 0:
            return None
    return (parsed[0], position + 1) if position < len(text) else None


def _skip_msvc_argument(text: str, position: int, backrefs: list[str]) -> int:
    if text.startswith(("$0", "$2"), position) or text.startswith("?", position):
        number = _MSVC_NUMBER_RE.match(text, position + (2 if text[position] == "$" else 1))
        return number.end() if number is not None else -1
    if text.startswith(("$$V", "$$Z", "$$T"), position):
        return position + 3
    if text.startswith("$S", position):
        return position + 2
    if text.startswith(("$$C", "$$Q", "$$R"), position):
        return _skip_msvc_type(text, position + 3 + (text[position + 2] == "C"), backrefs)
    return _skip_msvc_type(text, position, backrefs)


def _skip_msvc_type(text: str, position: int, backrefs: list[str]) -> int:
    if position >= len(text):
        return -1
    code = text[position]
    if code.isdigit():
        return position + 1
    if code in "CDEFGHIJKMNOXZ":
        return position + 1
    if code == "_":
        return position + 2
    if code in "PQRSAB":
        position += 1
        while position < len(text) and text[position] in "EFI":
            position += 1
        if position >= len(text) or text[position] not in "ABCD":
            return -1
        return _skip_msvc_type(text, position + 1, backrefs)
    if code in "VUT" or text.startswith("W4", position):
        position += 2 if code == "W" else 1
        while position < len(text) and text[position] != "@":
            if text[position].isdigit():
                position += 1
            elif text.startswith("?$", position):
                parsed = _parse_msvc_template_name(text, position)
                if parsed is None:
                    return -1
                backrefs.append(parsed[0])
                position = parsed[1]
            elif text.startswith("?A", position):
                end = text.find("@", position)
                if end < 0:
                    return -1
                position = end + 1
            elif text[position] == "?":
                return -1
            else:
                parsed = _parse_msvc_identifier(text, position, backrefs)
                if parsed is None:
                    return -1
                position = parsed[1]
        return position + 1 if position < len(text) else -1
    return -1


# ── 解码名 ───────────────────────────────────────────────────────────────────────────────────────

def _read_demangled_path(text: str) -> list[str] | None:
    """解码后的声明（undname、__FUNCSIG__、__PRETTY_FUNCTION__、c++filt 与 Rust 解码名）的限定路径，末项是实体名。
    没有 `::` 也没有参数表的文本（C 名字、`f@8`、`f.cold`）不是声明。名字前只允许访问说明、调用约定、内建类型与
    至多一个返回类型，以免把提到限定名的普通文案当成声明。"""
    text = _RUST_HASH_RE.sub("", text.replace(_ANONYMOUS_NAMESPACE, "\x00"))
    if text.startswith(_DEMANGLED_METADATA_PREFIXES):
        text = text.split(" for ", 1)[1] + "::"
    if "::" not in text and "(" not in text:
        return None
    # 运算符名之后是运算符记号、转换目标类型与参数表，其中的 `<`、`::` 与空格都不属于路径。
    text = _OPERATOR_RE.sub("operator", text)
    tokens, depth, start = [], 0, 0
    for index, character in enumerate(text):
        if character == "<":
            depth += 1
        elif character == ">" and depth > 0 and text[index - 1] != "-":
            depth -= 1
        elif depth == 0 and character == "(":
            break
        elif depth == 0 and character == " ":
            tokens.append(text[start:index])
            start = index + 1
    else:
        index = len(text)
    tokens.append(text[start:index])
    tokens = [token.lstrip("*&") for token in tokens if token.lstrip("*&")]
    if not tokens:
        return None
    declared = tokens[-1]
    for keyword in _CALLING_CONVENTIONS:
        declared = declared.rpartition(keyword)[2] if keyword in declared else declared
    others = [token for token in tokens[:-1] if token.rstrip("*&") not in _DECLARATION_KEYWORDS
              and not any(convention in token for convention in _CALLING_CONVENTIONS)]
    if len(others) > 1 or _DECLARED_NAME_RE.match(declared) is None:
        return None
    if declared.startswith("<"):
        # Rust impl 形态 <自身类型 as Trait>::方法：作用域取自身类型；自身类型不是路径时取 trait。
        close = declared.rfind(">")
        self_type, _, trait = declared[1:close].partition(" as ") if close > 0 else ("", "", "")
        declared = (self_type.lstrip("&*[(") if "::" in self_type else trait) + declared[close + 1:]
    stripped = None
    while stripped != declared:
        stripped, declared = declared, _TEMPLATE_ARGUMENTS_RE.sub("", declared)
    path = [part.split("<", 1)[0].replace("\x00", _ANONYMOUS_NAMESPACE) for part in declared.split("::")]
    return path if path[0] else None
