from string_semantics import is_library_symbol_name, is_system_module, is_system_symbol_name, list_dependency_roots

from analyst.units.native.formats.language.symbols import FILE_SYMBOL_KIND_FUNCTION


def split_library_symbols(language: str, info: dict) -> dict:
    """按系统库判据拆分一种语言的 LanguageInfo：{kept_modules: [(保留的库/模块, 其保留的类)], omitted_indices: 不列入的符号下标,
    omitted: 省略的节点数}。
    系统库模块与库类（按完整限定名判定，`::` 全局命名空间下就是类名）整节点省略，其成员与系统库符号不列入；
    源码路径落在包管理器目录里的 Go 模块与 Rust crate 是依赖，同样省略。"""
    dependencies = list_dependency_roots(info.get("source_paths", []))
    kept = []
    omitted_indices: set[int] = set()
    omitted = 0
    # 没有取得符号集合时节点不带符号范围，只按节点省略。
    has_symbols = "symbols" in info
    for module in info["modules"]:
        if is_system_module(language, module["name"], dependencies):
            omitted += 1
            if has_symbols:
                omitted_indices.update(range(module["symbol_start"], module["symbol_end"]))
            continue
        classes = []
        for class_node in module["hierarchy"]:
            qualified = class_node["name"] if module["name"] == "::" else f"{module['name']}::{class_node['name']}"
            if is_library_symbol_name(qualified) or is_system_module(language, qualified, dependencies):
                omitted += 1
                if has_symbols:
                    omitted_indices.update(range(class_node["symbol_start"], class_node["symbol_end"]))
                continue
            classes.append(class_node)
        kept.append((module, classes))
    omitted_indices.update(index for index, symbol in enumerate(info.get("symbols", []))
                           if is_system_symbol_name(language, symbol["name"], symbol.get("demangled_name", ""), dependencies))
    return {"kept_modules": kept, "omitted_indices": omitted_indices, "omitted": omitted}


def list_library_function_offsets(languages: dict) -> set[int]:
    """不列入的函数符号文件偏移：首建 FUNC_LIB 据此标记，函数导航与 ida__list_functions 的沉底随之生效。"""
    offsets = set()
    for language, info in languages.items():
        omitted_indices = split_library_symbols(language, info)["omitted_indices"]
        offsets.update(symbol["file_offset"] for index, symbol in enumerate(info.get("symbols", []))
                       if index in omitted_indices and symbol["kind"] == FILE_SYMBOL_KIND_FUNCTION)
    return offsets
