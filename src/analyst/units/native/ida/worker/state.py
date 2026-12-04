import json
import os
from pathlib import Path

from analyst.core.classify.contract import FAMILY_SHELLCODE
from analyst.core.contract import read_id_number
from analyst.units.native.formats.language.collect import FILE_LANGUAGE_GO
from analyst.units.native.ida.contract import IDA_STAGE_SEGMENT_NAME_PREFIX
from analyst.units.native.ida.worker.handlers.functions import apply_go_main_entry
from analyst.units.native.ida.worker.handlers.symbols import (
    apply_function_signatures,
    apply_init_table_names,
    apply_language_symbols,
    build_import_index,
    read_language_map,
)
from analyst.units.native.ida.worker.idalib import (
    ida_auto,
    ida_entry,
    ida_ida,
    ida_loader,
    ida_nalt,
    ida_netnode,
    ida_segment,
    idapro,
)

_RECORD_NETNODE = "$ analyst.ida.node"
_RECORD_TAG = "S"
# IDA 持库期间内容摊在这些散件上，只有正常关库才打包成 .i64；被强杀后残留的散件会让下一次 open_database 直接失败。
_LOOSE_SUFFIXES = (".id0", ".id1", ".id2", ".nam", ".til")
# 裸码必须强制 Binary loader：shellcode 首字节常与固件 / 映像 magic 撞车，被别的 loader 接手时装载失败仍返回成功、只留空段。
_RAW_LOADER_ARGUMENT = "-TBinary"
_PROCESSOR_ARGUMENTS = {"x86": "-pmetapc", "x64": "-pmetapc", "arm": "-parm", "arm64": "-parm", "x86-16": "-pmetapc"}
_SEGMENT_BITNESS_BY_ARCHITECTURE = {"x86": 1, "x64": 2, "arm": 1, "arm64": 2, "x86-16": 0}
_APP_BITNESS_BY_ARCHITECTURE = {"x86": 32, "x64": 64, "arm": 32, "arm64": 64, "x86-16": 16}
# 裸码段恒给读写执行：Binary loader 的默认权限会把就地自解密执行的字节读成「不可执行」。
_RAW_SEGMENT_PERMISSIONS = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE | ida_segment.SEGPERM_EXEC


def _discard_loose_files(database_path: Path) -> None:
    for suffix in _LOOSE_SUFFIXES:
        database_path.with_suffix(suffix).unlink(missing_ok=True)


class IdaState:
    """一个 worker 进程里唯一的活动 IDB。

    record 是 netnode 里的会话记录：裸码配置后的 architecture / base_address、被换掉的旧架构 replaced_architectures，
    以及本工作写下的分析名称地址 analysis_named_addresses（模型可以继续改这些名字）；随 IDB 保存点一起恢复。
    """

    def __init__(self, stage: dict, content_path: Path, work_dir: Path) -> None:
        self.stage = stage
        self.content_path = content_path
        self.database_path = work_dir / "ida" / f"stage_{read_id_number(stage['stage_id']):x}.i64"
        self.is_raw_code = stage["family"] == FAMILY_SHELLCODE
        self.record: dict = {}
        # 按名缓存的查询索引；任何 IDB 修改后整组失效。
        self.indexes: dict[str, object] = {}

    def open_database(self) -> dict:  # Result：True → {diagnostics}，False → {detail}
        """开库即会话初始化：恢复已有保存点，否则首建并确认首个保存点；打不开时交回原因，不留半开状态。
        初始化中产生的现场（导入模块枚举失败）随成功结局交回，由 worker 主动随 opened 帧发出。"""
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        _discard_loose_files(self.database_path)
        if self.database_path.is_file():
            opened = self._open_file(self.database_path, False, "")
            if not opened["status"]:
                return opened
            self.record = json.loads(ida_netnode.netnode(_RECORD_NETNODE).getblob(0, _RECORD_TAG))
            return {"status": True, "diagnostics": build_import_index(self)}
        if self.is_raw_code:
            # 未配置的裸码只按 Binary 装字节、基址 0，不选架构、不跑自动分析。
            opened = self._open_file(self.content_path, False, f"{_RAW_LOADER_ARGUMENT} -o{self.database_path}")
            if not opened["status"]:
                return opened
            self._prepare_raw_segment(None, 0)
            diagnostics = build_import_index(self)
        else:
            opened = self._open_file(self.content_path, True, f"-o{self.database_path}")
            if not opened["status"]:
                return opened
            diagnostics = build_import_index(self)
            languages = read_language_map(self)
            apply_language_symbols(self, languages)
            apply_init_table_names(self)
            if FILE_LANGUAGE_GO in languages:
                apply_go_main_entry(self, languages[FILE_LANGUAGE_GO])
            # 语言符号是解析出来的权威名字，先写；签名只填仍是自动地址名的函数。
            apply_function_signatures(self, languages)
        self.write_record()
        if not self.save_checkpoint():
            idapro.close_database(False)
            return {"status": False, "detail": "IDA could not write the initial save point of this file; IDA analysis is unavailable for it"}
        return {"status": True, "diagnostics": diagnostics}

    def _open_file(self, path: Path, run_auto: bool, arguments: str) -> dict:  # Result：True → {}，False → {detail}
        code = idapro.open_database(str(path), run_auto, arguments)
        if code != 0:
            # 返回码只说明 IDA 拒绝装载（如格式头声明的处理器不受支持），同一输入再开结果相同。
            return {"status": False, "detail": f"IDA could not load {path.name} (open_database returned {code}); "
                                               "IDA analysis is unavailable for this file and reopening fails the same way; "
                                               "read it with runtime__read_bytes or runtime__run_script"}
        return {"status": True}

    def save_checkpoint(self) -> bool:
        return ida_loader.save_database(str(self.database_path), 0)

    def restore_checkpoint(self) -> None:
        idapro.close_database(False)
        idapro.open_database(str(self.database_path), False)
        self.record = json.loads(ida_netnode.netnode(_RECORD_NETNODE).getblob(0, _RECORD_TAG))
        self.indexes.clear()

    def write_record(self) -> None:
        ida_netnode.netnode(_RECORD_NETNODE, 0, True).setblob(
            json.dumps(self.record).encode("utf-8"), 0, _RECORD_TAG)

    def rebuild_raw_database(self, architecture: str, base_address: int, entry_offset: int) -> bool:
        """按新架构从原始字节旁路建库并替换保存点；旁路建库失败时重开原保存点并交回 False。

        调用方已确认当前库是保存点且没有可丢的分析事实。反编译器插件在开库那一刻按应用位宽选定，
        所以换位宽后必须关库再开。
        """
        side_path = self.database_path.with_name(f"{self.database_path.stem}.rebuild.i64")
        idapro.close_database(False)
        _discard_loose_files(side_path)
        side_arguments = f"{_RAW_LOADER_ARGUMENT} {_PROCESSOR_ARGUMENTS[architecture]} -o{side_path}"
        if idapro.open_database(str(self.content_path), False, side_arguments) != 0:
            _discard_loose_files(side_path)
            idapro.open_database(str(self.database_path), False)
            return False
        self._prepare_raw_segment(architecture, base_address)
        replaced = self.record.get("replaced_architectures", []) + (
            [self.record["architecture"]] if "architecture" in self.record else [])
        self.record = {"architecture": architecture, "base_address": base_address, "replaced_architectures": replaced}
        self.write_record()
        add_raw_entry(base_address + entry_offset)
        idapro.close_database(True)
        os.replace(side_path, self.database_path)
        idapro.open_database(str(self.database_path), False)
        self.indexes.clear()
        return True

    def _prepare_raw_segment(self, architecture: str | None, base_address: int) -> None:
        segment = ida_segment.getnseg(0)
        if segment.start_ea != base_address:
            ida_segment.rebase_program(base_address - segment.start_ea, ida_segment.MSF_FIXONCE)
            segment = ida_segment.getnseg(0)
        # Binary loader 把整块字节排进自动分析队列；不撤掉的话数据区会被线性扫成伪函数。已配置的裸码改由 add_raw_entry 从入口递归分析。
        ida_auto.auto_cancel(segment.start_ea, segment.end_ea)
        ida_auto.auto_unmark(segment.start_ea, segment.end_ea, ida_auto.AU_FINAL)
        ida_segment.set_segm_name(segment, f"{IDA_STAGE_SEGMENT_NAME_PREFIX}{read_id_number(self.stage['stage_id']):x}")
        segment.perm = _RAW_SEGMENT_PERMISSIONS
        if architecture is not None:
            segment.bitness = _SEGMENT_BITNESS_BY_ARCHITECTURE[architecture]
            ida_ida.inf_set_app_bitness(_APP_BITNESS_BY_ARCHITECTURE[architecture])
        ida_segment.update_segm(segment)
        ida_nalt.set_imagebase(base_address)


def add_raw_entry(entry_address: int) -> None:
    """登记入口并只沿入口可达的控制流建码建函数。"""
    ida_entry.add_entry(entry_address, entry_address, f"entry_{entry_address:x}", True)
    ida_auto.auto_make_proc(entry_address)
    ida_auto.auto_wait()
