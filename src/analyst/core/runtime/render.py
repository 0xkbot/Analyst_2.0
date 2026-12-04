from collections.abc import Iterable, Mapping

from analyst.core.llm.prompt import escape_line_value, format_scalar, measure_text_line, render_tsv_rows
from analyst.core.runtime.windows import split_item_windows


def render_text_record(record: Mapping[str, object], columns: tuple[str, ...]) -> str:
    return "\n".join(f"{column}: {escape_line_value(format_scalar(record[column]))}"
                     for column in columns if column in record)


def render_tsv(records: Iterable[Mapping[str, object]], columns: tuple[str, ...]) -> str:
    rows = render_tsv_rows(records, columns)
    return "\n".join(["\t".join(columns), *rows]) if rows else ""


def render_tsv_windows(records: Iterable[Mapping[str, object]], columns: tuple[str, ...],
                       rows_per_window: int, budget_bytes: int) -> list[str]:
    rows = render_tsv_rows(records, columns)
    if not rows:
        return [""]
    header = "\t".join(columns)
    # 每行按自身字节加连接换行计费；表头每窗重附，先从预算中扣除。
    windows = split_item_windows(rows, [len(row.encode("utf-8")) + 1 for row in rows], rows_per_window,
                                 budget_bytes - len(header.encode("utf-8")))
    return ["\n".join([header, *window]) for window in windows]


_HEX_DUMP_ROW_BYTES = 16
# 右栏只留可打印 ASCII，制表与换行同样写成 "."，每行等宽；左栏原值才是字节事实。
_HEX_DUMP_TEXT_TABLE = bytes(value if 32 <= value <= 126 else 0x2E for value in range(256))


def _measure_address_width(last_address: int) -> int:
    return 8 if last_address <= 0xFFFFFFFF else 16


def split_hex_dump_windows(start_address: int, length: int, budget_bytes: int) -> list[tuple[int, int]]:
    """把 [start_address, start_address + length) 切成各自放得进 budget_bytes 的 (起点, 字节数)；
    窗尾落在 16 字节行边界上，续窗行首与上一窗衔接。"""
    row_bytes = _measure_address_width(start_address + length) + 71
    rows_per_window = max(budget_bytes // row_bytes, 1)
    windows = []
    cursor = start_address
    while cursor < start_address + length:
        window_end = min(start_address + length,
                         cursor - cursor % _HEX_DUMP_ROW_BYTES + rows_per_window * _HEX_DUMP_ROW_BYTES)
        windows.append((cursor, window_end - cursor))
        cursor = window_end
    return windows


def render_hex_dump(data: bytes, start_address: int) -> str:
    """010 Editor 式双栏：每行按 16 字节绝对边界对齐，行首为该行起点地址，列位置即地址低 4 位；
    中栏十六进制每 8 字节空一格，右栏为 ASCII 投影。首行起点前与末行终点后的空位留空白。"""
    width = _measure_address_width(start_address + len(data))
    lines = []
    row_address = start_address - start_address % _HEX_DUMP_ROW_BYTES
    while row_address < start_address + len(data):
        lead = max(start_address - row_address, 0)
        chunk = data[max(row_address - start_address, 0):row_address + _HEX_DUMP_ROW_BYTES - start_address]
        cells = ["  "] * lead + [f"{value:02x}" for value in chunk]
        cells += ["  "] * (_HEX_DUMP_ROW_BYTES - len(cells))
        text = " " * lead + chunk.translate(_HEX_DUMP_TEXT_TABLE).decode("ascii")
        lines.append(f"{row_address:0{width}x}  {' '.join(cells[:8])}  {' '.join(cells[8:])}  |{text}|")
        row_address += _HEX_DUMP_ROW_BYTES
    return "\n".join(lines)


# ═══════════ 预算内的缩进节点树 ═══════════
# 节点 {name, path, parent, depth, children, rows, header}；行 {name, location, suffix, priority}。
# 省略说明行按固定字节预留。
_HIDDEN_LINE_BYTES = 24


def build_tree_root() -> dict:
    """根节点不出行：它的成员是未归属的顶格行，子节点是顶层节点。"""
    return {"name": "", "path": [], "parent": None, "depth": -1, "children": [], "rows": [], "header": None}


def build_tree_node(name: str, parent: dict) -> dict:
    return {"name": name, "path": [*parent["path"], name], "parent": parent, "depth": parent["depth"] + 1,
            "children": [], "rows": [], "header": None}


def attach_tree_row(node: dict, full_name: str, location: str, suffix: str, priority: tuple) -> None:
    # 去掉父节点链已经表达的前缀：Go / Delphi / Java 以 `.` 连接（Go 指针接收者写作 `(*类型).`），C/C++ 以 `::` 连接；
    # 某层不匹配就保留这一层。
    name = full_name
    for prefix in node["path"]:
        for head in (f"{prefix}.", f"{prefix}::", f"(*{prefix})."):
            if name.startswith(head) and len(name) > len(head):
                name = name[len(head):]
                break
    node["rows"].append({"name": name, "location": location, "suffix": suffix, "priority": priority})


def merge_tree_headers(node: dict) -> None:
    """子节点与父节点里某个成员同名（Go 闭包挂在所属函数名下、类的方法挂在类名下）时，该成员行代替子节点行。"""
    for child in node["children"]:
        header = next((row for row in node["rows"] if row["name"] == child["name"]), None)
        if header is not None:
            node["rows"].remove(header)
            child["header"] = header
        merge_tree_headers(child)


def prune_tree(node: dict) -> bool:
    """去掉没有成员的子树，成员按优先级排序，子节点按子树内最优成员排序；返回本节点是否仍有成员。"""
    node["children"] = [child for child in node["children"] if prune_tree(child)]
    node["rows"].sort(key=lambda row: row["priority"])
    node["best"] = min([row["priority"] for row in node["rows"]] + [child["best"] for child in node["children"]]
                       + ([node["header"]["priority"]] if node["header"] else []), default=None)
    node["children"].sort(key=lambda child: child["best"])
    return node["best"] is not None


def _render_tree_row(row: dict) -> str:
    return " ".join(part for part in (row["location"], escape_line_value(row["name"])) if part) + row["suffix"]


def render_tree(root: dict, budget_bytes: int, head: str, notes: list[str]) -> dict:  # {text, hidden}
    """按优先级在预算内选成员，首次出现的祖先节点行及其省略说明一并计费；返回 {text: 缩进文本, hidden: 未展示成员数}。
    有归属的成员在节点树下；顶层的未归属成员与顶层节点按优先级交错（节点按子树内最优成员），入口这类最优成员因此在最前；
    节点下未展示的成员与子节点合计写一行“…另 N 个未展示”。"""
    def render_node_line(node: dict) -> str:
        return "  " * node["depth"] + (_render_tree_row(node["header"]) if node["header"] else escape_line_value(node["name"]))

    candidates: list[dict] = []  # {row, node, is_header}

    def collect(node: dict) -> None:
        candidates.extend({"row": row, "node": node, "is_header": False} for row in node["rows"])
        if node["header"]:
            candidates.append({"row": node["header"], "node": node, "is_header": True})
        for child in node["children"]:
            collect(child)

    collect(root)
    shown_nodes: set[int] = set()
    shown_rows: set[int] = set()
    used = measure_text_line(head) + sum(measure_text_line(note) for note in notes) + _HIDDEN_LINE_BYTES
    for candidate in sorted(candidates, key=lambda candidate: candidate["row"]["priority"]):
        row, node = candidate["row"], candidate["node"]
        opening = []
        ancestor = node
        while ancestor is not root and id(ancestor) not in shown_nodes:
            opening.append(ancestor)
            ancestor = ancestor["parent"]
        cost = sum(measure_text_line(render_node_line(item)) + _HIDDEN_LINE_BYTES for item in opening)
        if not candidate["is_header"]:
            cost += measure_text_line("  " * (node["depth"] + 1) + _render_tree_row(row))
        if used + cost > budget_bytes:
            break
        used += cost
        shown_nodes.update(id(item) for item in opening)
        shown_rows.add(id(row))
    lines = [head]

    def emit(node: dict) -> None:
        indent = "  " * (node["depth"] + 1)
        rows = [row for row in node["rows"] if id(row) in shown_rows]
        children = [child for child in node["children"] if id(child) in shown_nodes]
        if node is root:
            for item in sorted([{"priority": row["priority"], "row": row} for row in rows]
                               + [{"priority": child["best"], "child": child} for child in children], key=lambda item: item["priority"]):
                if "row" in item:
                    lines.append(indent + _render_tree_row(item["row"]))
                else:
                    emit(item["child"])
        else:
            lines.append(render_node_line(node))
            lines.extend(indent + _render_tree_row(row) for row in rows)
            for child in children:
                emit(child)
        hidden = len(node["rows"]) - len(rows) + len(node["children"]) - len(children)
        if hidden:
            lines.append(f"{indent}… {hidden} more not shown")

    emit(root)
    return {"text": "\n".join([*lines, *notes]), "hidden": len(candidates) - len(shown_rows)}


# 容器文件树：每个目录首轮的直接条目名额（子目录与文件合计，子目录先占名额），以及目录行最多占预算的百分比。
_FILE_TREE_DIRECTORY_INITIAL_ENTRIES = 8
_FILE_TREE_DIRECTORY_BUDGET_PERCENT = 50


def render_file_tree(leaves: list[dict], columns: tuple[str, ...], directory_notes: Mapping[tuple[str, ...], str],
                     budget_bytes: int) -> dict:  # {lines, shown_indices, hidden}
    """所有容器类文件树的唯一渲染：先按层铺目录（目录最多用一半预算），再按优先级填文件；每个目录受直接条目名额约束，
    预算有余时名额逐轮加一。
    leaves 每项 {directories: tuple[str, ...], row: Mapping, key: tuple, notes: list[str], shared_note: str | None, pinned: bool}：
    key 只表达调用方的业务优先级；同一 key 的叶子由文件树按路径（目录、行首列的名字）定序，与调用方列表顺序无关。
    notes 是叶行前的注释行；shared_note 在同目录连续相同或等于祖先目录注释时只写一次；pinned 叶子不受名额与预算约束。
    directory_notes 是写在目录行上方的注释。只有一个子目录、没有文件也没有注释的目录与子目录并成一行。
    返回 {lines: 表头与树行, shown_indices: 已显示叶子的下标，按文件树的优先顺序排列, hidden: 未显示的叶子数}。"""
    root = {"name": "", "depth": -1, "dirs": {}, "files": [], "note": None}
    for index, leaf in enumerate(leaves):
        node = root
        for depth, directory in enumerate(leaf["directories"]):
            if directory not in node["dirs"]:
                node["dirs"][directory] = {"name": directory, "depth": depth, "dirs": {}, "files": [],
                                           "note": directory_notes.get(leaf["directories"][:depth + 1])}
            node = node["dirs"][directory]
        node["files"].append({**leaf, "index": index, "order": (leaf["key"], leaf["directories"], str(leaf["row"][columns[0]]))})
    _merge_single_chains(root)
    _settle_file_tree(root, -1)
    directories: list[tuple[dict, dict]] = []
    leaf_placements: list[tuple[dict, dict]] = []
    parents: dict[int, dict] = {}

    def collect(node: dict) -> None:
        leaf_placements.extend((leaf, node) for leaf in node["files"])
        for child in node["dirs"].values():
            directories.append((child, node))
            parents[id(child)] = node
            collect(child)

    collect(root)
    leaf_placements.sort(key=lambda pair: pair[0]["order"])
    shown_dirs = {id(root)}
    shown_leaves: set[int] = set()
    slots: dict[int, int] = {id(root): 0}
    used = measure_text_line("\t".join(columns))

    def show_directory(directory: dict) -> None:
        nonlocal used
        used += sum(measure_text_line(line) for line in _list_directory_lines(directory))
        shown_dirs.add(id(directory))
        slots[id(parents[id(directory)])] += 1
        slots[id(directory)] = 0

    def file_cost(leaf: dict, directory: dict) -> int:
        return sum(measure_text_line(line) for line in _list_file_lines(leaf, columns, directory["depth"], set(), None))

    for leaf, directory in leaf_placements:
        if not leaf["pinned"]:
            continue
        chain = []
        node = directory
        while id(node) not in shown_dirs:
            chain.append(node)
            node = parents[id(node)]
        for node in reversed(chain):
            show_directory(node)
        used += file_cost(leaf, directory)
        shown_leaves.add(id(leaf))
        slots[id(directory)] += 1
    # 按层铺开：浅层目录先于深层，同层按子树最优键；父目录总先于子目录被考虑。
    directory_budget = budget_bytes * _FILE_TREE_DIRECTORY_BUDGET_PERCENT // 100

    def directory_cost(directory: dict) -> int:
        return sum(measure_text_line(line) for line in _list_directory_lines(directory))

    def order_directory(directory: dict) -> tuple:
        return directory["depth"], directory["best"], directory["name"]

    for directory, parent in sorted(directories, key=lambda pair: order_directory(pair[0])):
        if id(directory) in shown_dirs or id(parent) not in shown_dirs:
            continue
        if slots[id(parent)] >= _FILE_TREE_DIRECTORY_INITIAL_ENTRIES or used + directory_cost(directory) > directory_budget:
            continue
        show_directory(directory)
    for leaf, directory in leaf_placements:
        if id(leaf) in shown_leaves or id(directory) not in shown_dirs or slots[id(directory)] >= _FILE_TREE_DIRECTORY_INITIAL_ENTRIES:
            continue
        cost = file_cost(leaf, directory)
        if used + cost > budget_bytes:
            break
        used += cost
        shown_leaves.add(id(leaf))
        slots[id(directory)] += 1
    # 预算有余时所有已展示目录的名额逐轮加一：先展开下一个子目录，没有可展开的就收下一个文件；放不下的跳过。
    nodes = [root, *(directory for directory, _ in directories)]
    limit = _FILE_TREE_DIRECTORY_INITIAL_ENTRIES
    added = True
    while added:
        added = False
        limit += 1
        for node in sorted((node for node in nodes if id(node) in shown_dirs), key=order_directory):
            if slots[id(node)] >= limit:
                continue
            child = next((child for child in sorted(node["dirs"].values(), key=lambda child: (child["best"], child["name"]))
                          if id(child) not in shown_dirs), None)
            if child is not None and used + directory_cost(child) <= directory_budget:
                show_directory(child)
                added = True
                continue
            leaf = next((leaf for leaf in node["files"] if id(leaf) not in shown_leaves), None)
            if leaf is not None and used + file_cost(leaf, node) <= budget_bytes:
                used += file_cost(leaf, node)
                shown_leaves.add(id(leaf))
                slots[id(node)] += 1
                added = True
    lines = ["\t".join(columns)]
    shown_indices: list[int] = []
    hidden = _emit_file_tree(root, columns, shown_dirs, shown_leaves, set(), lines, shown_indices)
    emitted = set(shown_indices)
    return {"lines": lines, "shown_indices": [leaf["index"] for leaf, _ in leaf_placements if leaf["index"] in emitted],
            "hidden": hidden}


def _merge_single_chains(node: dict) -> None:
    for name in list(node["dirs"]):
        child = node["dirs"][name]
        while len(child["dirs"]) == 1 and not child["files"] and child["note"] is None:
            (grandchild,) = child["dirs"].values()
            if grandchild["note"] is not None:
                break
            child = {**grandchild, "name": f"{child['name']}/{grandchild['name']}"}
        node["dirs"][name] = child
        _merge_single_chains(child)


def _settle_file_tree(node: dict, depth: int) -> None:
    node["depth"] = depth
    for child in node["dirs"].values():
        _settle_file_tree(child, depth + 1)
    node["files"].sort(key=lambda leaf: leaf["order"])
    node["best"] = min([leaf["order"] for leaf in node["files"][:1]] + [child["best"] for child in node["dirs"].values()])


def _list_directory_lines(node: dict) -> list[str]:
    indent = "  " * node["depth"]
    return ([indent + node["note"]] if node["note"] else []) + [f"{indent}{escape_line_value(node['name'])}/"]


def _list_file_lines(leaf: dict, columns: tuple[str, ...], depth: int, ancestor_notes: set[str],
                     previous_note: str | None) -> list[str]:
    shared = leaf["shared_note"]
    lines = [] if shared is None or shared in ancestor_notes or shared == previous_note else [shared]
    row = render_tsv([leaf["row"]], columns).split("\n")[1]
    return ["  " * (depth + 1) + line for line in [*lines, *leaf["notes"], row]]


def _emit_file_tree(node: dict, columns: tuple[str, ...], shown_dirs: set[int], shown_leaves: set[int],
                    ancestor_notes: set[str], lines: list[str], shown_indices: list[int]) -> int:
    """子目录在前（按子树最优键），文件在后（按优先级）；有未显示条目的目录末尾写一行计数。返回本子树未显示的叶子数。"""
    hidden = 0
    shown_children = 0
    for child in sorted(node["dirs"].values(), key=lambda child: (child["best"], child["name"])):
        if id(child) not in shown_dirs:
            hidden += _count_tree_files(child)
            continue
        shown_children += 1
        lines.extend(_list_directory_lines(child))
        notes = ancestor_notes | ({child["note"]} if child["note"] else set())
        hidden += _emit_file_tree(child, columns, shown_dirs, shown_leaves, notes, lines, shown_indices)
    previous_note = None
    for leaf in node["files"]:
        if id(leaf) not in shown_leaves:
            continue
        lines.extend(_list_file_lines(leaf, columns, node["depth"], ancestor_notes, previous_note))
        previous_note = leaf["shared_note"]
        shown_indices.append(leaf["index"])
    hidden_here = len(node["files"]) - sum(id(leaf) in shown_leaves for leaf in node["files"])
    hidden_entries = hidden_here + len(node["dirs"]) - shown_children
    if hidden_entries:
        lines.append(f"{'  ' * (node['depth'] + 1)}… {hidden_entries} more not shown")
    return hidden + hidden_here


def _count_tree_files(node: dict) -> int:
    return len(node["files"]) + sum(_count_tree_files(child) for child in node["dirs"].values())
