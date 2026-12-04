"""MSI 解包：经调用方回调运行定制 7zz 解出 OLE 流与内嵌 CAB（流名、逐项结果见其同次写出的包信息），读关系表，
并按 File 表把 CAB 成员改成安装路径名。"""

import shutil
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path

from installer_text import render_installer_source
from package_info import SEVENZIP_INFO_SWITCH, read_package_info

from .control import CONTROL_TABLES, render_msi_control
from .tables import decode_msi_tables, resolve_member_names

_CONTROL_NAME = "msi_install_flow.txt"
_TABLES_READ = CONTROL_TABLES | {"File", "Component", "Directory", "Media"}


async def unpack_msi(
    path: str,
    work_dir: str,
    sevenz_binary: str,
    process_runner: Callable[[list[str], str], Awaitable[dict]],
    limits: dict,
) -> dict:  # MsiUnpack
    extraction: dict = {"members": [], "observations": []}
    members = extraction["members"]
    observations = extraction["observations"]
    budget = _Budget(limits, observations)
    temp_root = Path(tempfile.mkdtemp(prefix="msi-", dir=work_dir))
    try:
        streams = await _extract_with_info(sevenz_binary, process_runner, ["-tcompound", path], temp_root / "streams",
                                           "the OLE compound file", observations)
        if streams is None:
            return extraction
        # 表流名以 `!` 开头且位于根存储；表按列存放，没有完整解出的表不解码。
        table_items = [item for item in streams["items"] if item["path"].startswith("!") and "/" not in item["path"]]
        table_streams = {}
        for item in table_items:
            if item["result"] == "ok":
                table_streams[item["path"][1:]] = (streams["dir"] / item["path"]).read_bytes()
            else:
                observations.append(f"{item['path']}: table stream not extracted by 7zz ({item['result']}); the table was not decoded")
        decoded = decode_msi_tables(table_streams, _TABLES_READ)
        if decoded is None:
            if len(table_streams) == len(table_items):
                observations.append("the OLE file has no MSI string pool or column definitions; not an MSI database")
            return extraction
        tables, table_observations, codec = decoded
        for table, detail in table_observations:
            observations.append(f"{table}: {detail}")
        member_names = resolve_member_names(tables)
        text, scripts = render_msi_control(tables, member_names)
        if text:
            codepage = int.from_bytes(table_streams["_StringPool"][:4], "little") & 0x7FFFFFFF
            text = f"; MSI analysis text (UTF-8); string_pool_codepage={codepage}; codec={codec or 'unknown'}\n; b'...' denotes original bytes; quoted strings use Python literal escapes\n" + text
        if not text:
            observations.append("no decodable CustomAction, Sequence, Registry, ServiceInstall, ServiceControl or Property table rows")
        elif budget.admit(_CONTROL_NAME, len(text.encode("utf-8"))):
            extraction["control_script"] = {"name": _CONTROL_NAME, "text": text, "encoding": "utf-8"}
        for script_name, script in scripts:
            raw = script if isinstance(script, bytes) else script.encode("utf-8")
            data = render_installer_source(raw, codec if isinstance(script, bytes) else "utf-8").encode("utf-8")
            if budget.admit(script_name, len(data)):
                members.append({"name": script_name, "data": data, "is_control": True})
        cabinet_names = {row["Cabinet"][1:].casefold() for row in tables.get("Media", [])
                         if isinstance(row.get("Cabinet"), str) and row["Cabinet"].startswith("#")}
        cabinets = []
        for item in streams["items"]:
            if item["path"].startswith("!") and "/" not in item["path"]:
                continue
            if item["result"] != "ok":
                observations.append(f"{item['path']}: OLE stream not extracted by 7zz ({item['result']})")
            elif item["path"].casefold() in cabinet_names:
                cabinets.append(item["path"])
            elif budget.admit(item["path"], (stream_path := streams["dir"] / item["path"]).stat().st_size):
                members.append({"name": item["path"], "data": stream_path.read_bytes(), "is_control": False})
        for index, cabinet_name in enumerate(cabinets):
            cabinet = await _extract_with_info(sevenz_binary, process_runner, [str(streams["dir"] / cabinet_name)],
                                               temp_root / f"cabinet-{index}", f"embedded CAB {cabinet_name}", observations)
            if cabinet is None:
                continue
            for item in cabinet["items"]:
                name = member_names.get(item["path"], item["path"])
                if item["result"] != "ok":
                    observations.append(f"{name}: CAB member not extracted by 7zz ({item['result']})")
                elif budget.admit(name, (member_path := cabinet["dir"] / item["path"]).stat().st_size):
                    members.append({"name": name, "data": member_path.read_bytes(), "is_control": False})
        return extraction
    finally:
        shutil.rmtree(temp_root)


async def _extract_with_info(sevenz_binary: str, process_runner: Callable[[list[str], str], Awaitable[dict]],
                             arguments: list[str], run_dir: Path, subject: str, observations: list[str]) -> dict | None:
    """一次 7zz x 解出全部条目并读包信息 → {dir, items}；打不开时写一句观察并返回 None。
    同名条目由 -aou 改名，每条 ok 记录的 path 对应各自的字节。"""
    run_dir.mkdir()
    output_dir = run_dir / "out"
    info_path = run_dir / "package_info.jsonl"
    execution = await process_runner(
        [sevenz_binary, "x", *arguments, f"-o{output_dir}", "-y", "-aou", "-bd", "-bb0", f"{SEVENZIP_INFO_SWITCH}{info_path}"], str(run_dir))
    info = read_package_info(info_path)
    if "package" not in info or not info["package"]["opened"]:
        observations.append(f"7zz could not open {subject}; nothing was obtained from it")
        return None
    if not info["is_closed"]:
        observations.append(f"7zz did not get through {subject}; entries after the last reported one were not obtained")
    elif not execution["status"] or execution["exit_code"] != 0:
        observations.append(f"7zz did not finish {subject} normally; only entries it reported as fully extracted are used")
    return {"dir": output_dir, "items": [item for item in info["items"] if item["kind"] != "directory"]}


class _Budget:
    """依次接纳成员；成员数或总字节额度一旦耗尽，其后成员全部不再交出。"""

    def __init__(self, limits: dict, observations: list[str]) -> None:
        self.limits = limits
        self.observations = observations
        self.member_count = 0
        self.total_bytes = 0
        self.exhausted = False

    def admit(self, name: str, size: int) -> bool:
        if self.exhausted:
            return False
        if size > self.limits["max_member_bytes"]:
            self.observations.append(f"{name}: member expands to {size} bytes, exceeding max_member_bytes; not delivered")
            return False
        if self.member_count >= self.limits["max_members"] or self.total_bytes + size > self.limits["max_total_bytes"]:
            self.observations.append(
                f"max_members or max_total_bytes limit reached; the remaining members starting from {name} were not delivered")
            self.exhausted = True
            return False
        self.member_count += 1
        self.total_bytes += size
        return True
