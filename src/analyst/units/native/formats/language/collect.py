# 函数 worker 侧：按格式适用的语言依次采集，装配 file_view.language（LanguageSymbols）。
from analyst.units.native.formats.language.c_cpp import collect_c_cpp_language
from analyst.units.native.formats.language.delphi import collect_delphi_language
from analyst.units.native.formats.language.go import collect_go_language
from analyst.units.native.formats.language.nativeaot import collect_nativeaot_language
from analyst.units.native.formats.language.rust import collect_rust_language
from analyst.units.native.formats.language.symbols import ImageView, build_language_info
from analyst.units.native.formats.language.vb6 import collect_vb6_language

FILE_LANGUAGE_GO = "go"
FILE_LANGUAGE_RUST = "rust"
FILE_LANGUAGE_C_CPP = "c_cpp"
FILE_LANGUAGE_DELPHI = "delphi"
FILE_LANGUAGE_VB6 = "vb6"
FILE_LANGUAGE_NATIVEAOT = "nativeaot"

_STRUCTURED_COLLECTORS = {
    FILE_LANGUAGE_GO: collect_go_language,
    FILE_LANGUAGE_RUST: collect_rust_language,
    FILE_LANGUAGE_DELPHI: collect_delphi_language,
    FILE_LANGUAGE_VB6: collect_vb6_language,
    FILE_LANGUAGE_NATIVEAOT: collect_nativeaot_language,
}
# Delphi / VB6 / NativeAOT 只有 Windows PE 形态；C/C++ 最后采集，只收其它语言未认领的格式符号。
PE_LANGUAGES = (FILE_LANGUAGE_GO, FILE_LANGUAGE_RUST, FILE_LANGUAGE_DELPHI, FILE_LANGUAGE_VB6, FILE_LANGUAGE_NATIVEAOT)
UNIX_LANGUAGES = (FILE_LANGUAGE_GO, FILE_LANGUAGE_RUST)


def collect_languages(image: ImageView, languages: tuple[str, ...]) -> dict:
    """{language: LanguageSymbols, details: detail 句子, excluded_ranges: 语言名字表的文件范围}；完整检测没有结构证据时
    language 为 {}。名字表范围供格式解析从字符串扫描中剔除：符号名与源码路径由 LanguageInfo 交付，不再当字符串。"""
    drafts = {name: draft for name in languages if (draft := _STRUCTURED_COLLECTORS[name](image)) is not None}
    language = {name: build_language_info(draft["modules"], draft["unowned"], draft["source_paths"], draft.get("obfuscated_names"))
                for name, draft in drafts.items()}
    claimed_offsets = {symbol["file_offset"] for info in language.values() for symbol in info.get("symbols", [])}
    c_cpp_draft = collect_c_cpp_language(image, claimed_offsets)
    if c_cpp_draft is not None:
        drafts[FILE_LANGUAGE_C_CPP] = c_cpp_draft
        language[FILE_LANGUAGE_C_CPP] = build_language_info(c_cpp_draft["modules"], c_cpp_draft["unowned"],
                                                            c_cpp_draft["source_paths"], c_cpp_draft.get("obfuscated_names"))
    details = [f"{name}：{detail}" for name, draft in drafts.items() for detail in draft["details"]]
    excluded_ranges = [file_range for draft in drafts.values() for file_range in draft.get("excluded_ranges", [])]
    return {"language": language, "details": details, "excluded_ranges": excluded_ranges}


def subtract_ranges(ranges: list[tuple[int, int]], excluded: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """从扫描范围中剔除若干区间，保留两侧剩余部分。"""
    for excluded_start, excluded_end in excluded:
        kept = []
        for start, end in ranges:
            if end <= excluded_start or start >= excluded_end:
                kept.append((start, end))
                continue
            if start < excluded_start:
                kept.append((start, excluded_start))
            if end > excluded_end:
                kept.append((excluded_end, end))
        ranges = kept
    return ranges
