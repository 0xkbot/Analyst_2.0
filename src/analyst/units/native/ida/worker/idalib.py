# idapro 必须先于任何 ida_* 导入：它把 IDA 的 python 目录接进 sys.path 并初始化内核，按字母序排的 import 块保证不了
# 这个次序，所以 worker 里的 ida_* 一律从本模块取。HOME / IDAUSR 由 engine 在进程 env 中给定，idapro 导入时据此找许可。
import idapro

# IDA 的装载与分析输出进 worker 日志；这一行同时把两组 import 隔开，免得 isort 把 idapro 排到 ida_* 后面。
idapro.enable_console_messages(True)

import ida_auto  # noqa: E402
import ida_bytes  # noqa: E402
import ida_entry  # noqa: E402
import ida_expr  # noqa: E402
import ida_funcs  # noqa: E402
import ida_hexrays  # noqa: E402
import ida_ida  # noqa: E402
import ida_idaapi  # noqa: E402
import ida_idp  # noqa: E402
import ida_lines  # noqa: E402
import ida_loader  # noqa: E402
import ida_nalt  # noqa: E402
import ida_name  # noqa: E402
import ida_netnode  # noqa: E402
import ida_segment  # noqa: E402
import ida_strlist  # noqa: E402
import ida_typeinf  # noqa: E402
import ida_ua  # noqa: E402
import ida_xref  # noqa: E402
import idaapi  # noqa: E402
import idautils  # noqa: E402
import idc  # noqa: E402

__all__ = [
    "ida_auto", "ida_bytes", "ida_entry", "ida_expr", "ida_funcs", "ida_hexrays", "ida_ida", "ida_idaapi", "ida_idp",
    "ida_lines", "ida_loader", "ida_nalt", "ida_name", "ida_netnode", "ida_segment", "ida_strlist", "ida_typeinf", "ida_ua",
    "ida_xref", "idaapi", "idapro", "idautils", "idc",
]
