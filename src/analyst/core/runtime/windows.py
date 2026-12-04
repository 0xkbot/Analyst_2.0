# 所有工具结果的单窗字节预算；反编译 / 反汇编 / IL 正文另受各 owner 的行数常量约束。
TOOL_WINDOW_MAX_BYTES = 50 * 1024


def split_item_windows(items: list, item_sizes: list[int], items_per_window: int, budget_bytes: int) -> list[list]:
    windows: list[list] = [[]]
    window_bytes = 0
    for item, item_size in zip(items, item_sizes, strict=True):
        if windows[-1] and (len(windows[-1]) == items_per_window or window_bytes + item_size > budget_bytes):
            windows.append([])
            window_bytes = 0
        windows[-1].append(item)
        window_bytes += item_size
    return windows
