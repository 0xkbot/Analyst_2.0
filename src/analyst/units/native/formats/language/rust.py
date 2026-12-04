# 函数 worker 侧：Rust 修饰名、DWARF 编译单元与 panic Location 结构采集。
import contextlib
import io
import re

import numpy
import rust_demangler

from analyst.units.native.formats.language.symbols import ImageView, place_symbols

_LEGACY_MANGLED = re.compile(r"_ZN.+17h[0-9a-f]{16}E")
_V0_MANGLED = re.compile(r"_R\d*[CNMXYIB][0-9A-Za-z_]")
_SELF_TYPE_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_]*::")
_DW_LANG_RUST = 0x1c
_MAX_PATH_BYTES = 4096


def collect_rust_language(image: ImageView) -> dict | None:
    placements: list[dict] = []
    undecoded = 0
    for symbol in image.symbols:
        mangled = _match_mangled(symbol["name"])
        if mangled is None or "kind" not in symbol:
            continue
        record = {key: symbol[key] for key in ("name", "kind", "file_offset", "declaration_file_offset") if key in symbol}
        demangled = _demangle(mangled)
        if demangled is None and not mangled.startswith("_ZN"):
            continue
        if demangled is None:
            undecoded += 1
            placements.append({"symbol": record})
            continue
        record["demangled_name"] = demangled
        owner = _split_owner(demangled)
        placements.append({**({"module": ("crate", owner["crate"])} if "crate" in owner else {}),
                           **({"class": ("type", owner["type"])} if "type" in owner else {}), "symbol": record})
    source_paths = [unit["name"] for unit in image.compile_units if unit["language"] == _DW_LANG_RUST]
    # core::panic::Location{file: &str, line: u32, col: u32}：文件串指针与长度指回非执行段内以 .rs 结尾的
    # UTF-8 正文且行列非零时，交付该源码路径。
    data_segments = [segment for segment in image.segments if not segment["executable"]]
    size = image.pointer_size
    dtype = numpy.dtype(f"{'<' if image.byte_order == 'little' else '>'}u{size}")
    for segment in data_segments:
        skip = -segment["virtual_address"] % size
        count = (min(segment["file_size"], len(image.data) - segment["file_offset"]) - skip) // size
        if count < 4:
            continue
        words = numpy.frombuffer(image.data, dtype=dtype, count=count, offset=segment["file_offset"] + skip)
        pointers, lengths = words[:-2], words[1:-1]
        mask = (lengths >= 4) & (lengths <= _MAX_PATH_BYTES)
        in_data = numpy.zeros(len(pointers), dtype=bool)
        for target in data_segments:
            in_data |= (pointers >= target["virtual_address"]) & (pointers < target["virtual_address"] + target["file_size"])
        for index in numpy.flatnonzero(mask & in_data).tolist():
            raw = image.read(int(pointers[index]), int(lengths[index]))
            tail = image.read(segment["virtual_address"] + skip + (index + 2) * size, 8)
            if raw is None or tail is None or not raw.endswith(b".rs"):
                continue
            line, column = int.from_bytes(tail[:4], image.byte_order), int.from_bytes(tail[4:], image.byte_order)
            if not (0 < line < 10_000_000 and 0 < column < 100_000):
                continue
            try:
                path = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if path.isprintable():
                source_paths.append(path)
    if not placements and not source_paths:
        return None
    details = [f"{undecoded} 个修饰名未能可靠解码，只保留原名"] if undecoded else []
    placed = place_symbols(placements)
    return {**placed, "source_paths": source_paths, "details": details}


def _match_mangled(name: str) -> str | None:
    """Mach-O 与 32 位 COFF 的 C 符号多一个前导下划线；去掉后再认 legacy（带哈希段）或 v0 形态。"""
    for candidate in (name, name[1:]):
        if _LEGACY_MANGLED.fullmatch(candidate) or _V0_MANGLED.match(candidate):
            return candidate
    return None


def _demangle(mangled: str) -> str | None:
    # rust_demangler 对畸形输入会抛各种内部异常并向 stdout 打印，v0 失败时以 "?" 占位；这些都是该库的已知失败面，
    # 一律视为未能可靠解码，不交付占位名。legacy 解码名末段是哈希 `::h<16 hex>`，不是名字的一部分。
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            demangled = rust_demangler.demangle(mangled)
        except Exception:
            return None
    if mangled.startswith("_ZN"):
        demangled = demangled.removesuffix(mangled[-18:-1]).removesuffix("::")
    return None if not demangled or "?" in demangled else demangled


def _split_owner(demangled: str) -> dict:
    """解码名 → {crate?, type?: impl 自身类型}；未确认的项缺席，自身类型不是路径（引用、切片、元组等）时都不确认。"""
    if not demangled.startswith("<"):
        head, separator, _ = demangled.partition("::")
        return {"crate": head} if separator and head else {}
    depth = 0
    for index, character in enumerate(demangled):
        depth += {"<": 1, ">": -1}.get(character, 0)
        if depth == 0:
            inner = demangled[1:index]
            break
    else:
        return {}
    self_type = inner.split(" as ", 1)[0]
    if not _SELF_TYPE_PATH.match(self_type):
        return {}
    return {"crate": self_type.split("::", 1)[0], "type": self_type}
