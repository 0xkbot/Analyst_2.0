from string_semantics import is_system_symbol_name, list_dependency_roots

from analyst.units.native.formats.language.collect import FILE_LANGUAGE_GO
from analyst.units.native.formats.pe import PE_IMPORT_SYMBOL_KIND_NAME


def list_file_dependencies(file_view: dict) -> frozenset[str]:
    """全部语言 source_paths 给出的包管理器依赖身份（PE / ELF 的 file_view 与 Mach-O 各切片合并）；字符串面据此判定依赖的限定名。"""
    return frozenset().union(*(list_dependency_roots(info.get("source_paths", []))
                               for holder in (file_view, *file_view.get("slices", ()))
                               for info in holder.get("language", {}).values()))


def list_known_names(file_view: dict) -> set[str]:
    """导入表符号名、导出名，以及已确认语言的符号名（含解码名）、库/模块名、类名与源码路径（PE / ELF 的 file_view 与 Mach-O
    各切片合并）；它们已由导入组、函数导航、变量与语言小节交付并已改名进 IDB。
    Go 标准库根与依赖模块下的函数与方法另加末段裸名：类型描述符的方法名表只给裸名，字符串里大量出现。"""
    names = {symbol["name"] for descriptor in file_view.get("imports", ()) for symbol in descriptor.get("symbols", ())
             if symbol["kind"] == PE_IMPORT_SYMBOL_KIND_NAME}
    for holder in (file_view, *file_view.get("slices", ())):
        for export in holder.get("exports", ()):
            names.update(export.get("names", ()))
            if "name" in export:
                names.add(export["name"])
        for language, info in holder.get("language", {}).items():
            names.update(symbol["name"] for symbol in info.get("symbols", ()))
            names.update(symbol["demangled_name"] for symbol in info.get("symbols", ()) if "demangled_name" in symbol)
            names.update(info.get("source_paths", ()))
            for module in info["modules"]:
                names.add(module["name"])
                names.update(class_node["name"] for class_node in module["hierarchy"])
            if language == FILE_LANGUAGE_GO:
                dependencies = list_dependency_roots(info.get("source_paths", []))
                names.update(symbol["name"].rsplit(".", 1)[-1] for symbol in info.get("symbols", ())
                             if is_system_symbol_name(FILE_LANGUAGE_GO, symbol["name"], "", dependencies))
    return names


def repeats_known_name(value: str, known_names: set[str]) -> bool:
    # 名字表的 varint 长度字节可打印时成为首字符，所以非字母首字符去掉一个后同值也算重复。
    return value in known_names or (not value[0].isalpha() and value[1:] in known_names)


def order_by_references(counts: dict[str, int]) -> tuple[int, int]:
    """IDA 引用三档：有非库函数引用的按引用数降序排最前，无引用的居中，只被库函数引用的沉底。"""
    return (0, -counts["code"]) if counts["code"] else ((2, 0) if counts["library"] else (1, 0))
