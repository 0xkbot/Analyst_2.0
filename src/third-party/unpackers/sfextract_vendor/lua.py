"""按 MFC CArchive 对象结构从 irsetup.dat 取出 Lua 源码单元。

Lua 只出现在三类对象里：CGlobalIncludeLuaFile（全局脚本与包含文件）、CIREvent（界面、安装与卸载事件）、
CSetupDependency（依赖模块的检测与安装脚本）。每类读类声明所在的列表，CArchive 结构见 carchive。
事件分散在多个列表里，声明列表之外的事件按从声明列表学得的类引用标签在整份数据中搜索，
命中处只有标签后紧跟 schema 1 且三个串都能完整读出时才算事件对象。
"""

import re

from installer_text import decode_installer_text, render_installer_source

from . import carchive

_CLASS_GLOBAL = b"CGlobalIncludeLuaFile"
_CLASS_EVENT = b"CIREvent"
_CLASS_DEPENDENCY = b"CSetupDependency"


def _parse_global(data: bytes, position: int) -> dict:
    position = carchive.read_schema(data, position)
    is_include = carchive.read_integer(data, position, 4, "include flag") != 0
    label = carchive.read_mfc_string(data, position + 4)
    source = carchive.read_mfc_string(data, label["end"])
    position = carchive.skip_counted_strings(data, source["end"], "install-type count")
    unit = {"kind": "include" if is_include else "global", "name": carchive.read_basename(label) if is_include else label["raw"],
            "name_encoding": label["encoding"], "source": source}
    return {"units": [unit], "end": position}


def _parse_event(data: bytes, position: int) -> dict:
    arguments = carchive.read_mfc_string(data, carchive.read_schema(data, position))
    label = carchive.read_mfc_string(data, arguments["end"])
    source = carchive.read_mfc_string(data, label["end"])
    unit = {"kind": "event", "name": label["raw"], "name_encoding": label["encoding"], "source": source}
    if arguments["raw"]:
        unit["arguments"] = arguments["raw"]
        unit["arguments_encoding"] = arguments["encoding"]
    return {"units": [unit], "end": source["end"]}


def _parse_dependency(data: bytes, position: int) -> dict:
    module = carchive.parse_dependency(data, position)
    name = module["name"]
    units = [
        {"kind": "dependency_detection", "name": name["raw"], "name_encoding": name["encoding"], "source": module["detection"],
         "function": module["function"]["raw"], "function_encoding": module["function"]["encoding"]},
        {"kind": "dependency_install", "name": name["raw"], "name_encoding": name["encoding"], "source": module["install"]},
    ]
    return {"units": units, "end": module["end"]}


def find_lua_units(data: bytes) -> dict:
    """返回 {units, observations}：units 按源码偏移排序，空源码不交出；observations 每项一句话说明没有取得的对象。"""
    units = []
    observations = []
    event_reference_tag = None
    event_declared = False
    for class_name, parse_object in ((_CLASS_GLOBAL, _parse_global), (_CLASS_DEPENDENCY, _parse_dependency), (_CLASS_EVENT, _parse_event)):
        try:
            for record in carchive.iterate_declared_list(data, class_name, parse_object):
                if "declared_at" in record:
                    declared_at = record["declared_at"]
                    if class_name == _CLASS_EVENT:
                        event_declared = True
                if "reference_tag" in record and class_name == _CLASS_EVENT:
                    event_reference_tag = record["reference_tag"]
                if "object" in record:
                    units.extend(record["object"]["units"])
        except carchive.IrsetupParseError as error:
            observations.append(f"the {class_name.decode()} list declared at 0x{declared_at:x} could not be read to its end: {error}; the objects from there to the end of the list were not recovered")

    # 事件分散在各界面和安装阶段的列表里，声明所在列表之外的事件按学得的引用标签读取。
    if event_reference_tag is not None:
        seen = {unit["source"]["offset"] for unit in units if unit["kind"] == "event"}
        for match in re.finditer(re.escape(event_reference_tag), data):
            try:
                parsed = _parse_event(data, match.end())
            except carchive.IrsetupParseError:
                continue  # 标签字节偶然出现在其它数据里
            source_offset = parsed["units"][0]["source"]["offset"]
            if source_offset not in seen:
                seen.add(source_offset)
                units.extend(parsed["units"])
    elif event_declared:
        observations.append("CIREvent: the class reference tag could not be learned from the declaring event list; events in other lists were not recovered")

    delivered = [unit for unit in units if unit["source"]["raw"]]
    delivered.sort(key=lambda unit: unit["source"]["offset"])
    return {"units": delivered, "observations": observations}


def render_lua_unit(unit: dict, source_member: str, ordinal: int) -> str:
    name = decode_installer_text(unit["name"], unit["name_encoding"])
    header = f"-- ==== unit {ordinal} · kind={unit['kind']} · name={repr(name)}"
    for key in ("arguments", "function"):
        if key in unit:
            header += f" · {key}={repr(decode_installer_text(unit[key], unit[key + '_encoding']))}"
    source = unit["source"]
    header += f" · member={repr(source_member)} · offset=0x{source['offset']:x} ===="
    return f"{header}\n{render_installer_source(source['raw'], source['encoding'])}"
