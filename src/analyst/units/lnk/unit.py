import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT, IDENTIFICATION_KIND_DECLARED
from analyst.core.classify.identification import FAMILY_BATCH_SCRIPT, FAMILY_PLAINTEXT, FAMILY_POWERSHELL_SCRIPT, FAMILY_UNKNOWN
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    Diagnostic,
    StageId,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information
from analyst.core.store.content import ensure_preparation_workspace_dir
from analyst.units.file_info import parse_file_info
from analyst.units.lnk.parse import (
    FLAG_DISABLE_LINK_PATH_TRACKING,
    FLAG_FORCE_NO_LINK_INFO,
    FLAG_HAS_ARGUMENTS,
    FLAG_HAS_ICON_LOCATION,
    FLAG_HAS_LINK_INFO,
    FLAG_HAS_WORKING_DIR,
    FLAG_PREFER_ENVIRONMENT_PATH,
)

# 已知解释器到重建命令子节点 family 的静态映射；映射外目标仍保留为 LNK 事实。
_COMMAND_FAMILY_OF_INTERPRETER = {
    "powershell": FAMILY_POWERSHELL_SCRIPT, "pwsh": FAMILY_POWERSHELL_SCRIPT,
    "cmd": FAMILY_BATCH_SCRIPT, "mshta": FAMILY_PLAINTEXT, "wscript": FAMILY_PLAINTEXT,
    "cscript": FAMILY_PLAINTEXT, "rundll32": FAMILY_PLAINTEXT, "regsvr32": FAMILY_PLAINTEXT,
    "msiexec": FAMILY_PLAINTEXT, "certutil": FAMILY_PLAINTEXT,
}

_UNIT_ID = "lnk.parse"
_PARSE_REFERENCE = "analyst.units.lnk.parse:parse_shell_link"

_TARGET_SOURCE_NOTE = "a ::{CLSID} segment is a shell namespace, with its common name in parentheses; <uninterpreted 0xNN> is a shell item that could not be interpreted structurally, so that source is only partially restored"
# (标志名, 位, 置位含义)；字段声明类标志的名字自明，不附含义
_FLAG_DECLARATIONS = (
    ("HasArguments", FLAG_HAS_ARGUMENTS, ""),
    ("HasLinkInfo", FLAG_HAS_LINK_INFO, ""),
    ("HasWorkingDir", FLAG_HAS_WORKING_DIR, ""),
    ("HasIconLocation", FLAG_HAS_ICON_LOCATION, ""),
    ("ForceNoLinkInfo", FLAG_FORCE_NO_LINK_INFO, "requires ignoring LinkInfo"),
    ("DisableLinkPathTracking", FLAG_DISABLE_LINK_PATH_TRACKING, "declares path tracking disabled; the environment variable target block is ignored"),
    ("PreferEnvironmentPath", FLAG_PREFER_ENVIRONMENT_PATH, "declares the environment target preferred"),
)
_SHOW_COMMAND_NAMES = {1: "SW_SHOWNORMAL", 3: "SW_SHOWMAXIMIZED", 7: "SW_SHOWMINNOACTIVE"}


def _find_overlay_range(file_view: dict, size: int) -> dict | None:
    """overlay 只取与结构结束偏移和实际尾部长度唯一匹配的 trailing_bytes 范围。"""
    structure_end_offset = file_view["structure_end_offset"]
    matches = [extent for extent in file_view.get("trailing_bytes", [])
               if extent["file_offset"] == structure_end_offset and extent["size"] == size - structure_end_offset]
    return matches[0] if size > structure_end_offset and len(matches) == 1 else None


def _list_derived_stages(stage: dict, attribute_name: str) -> list[dict]:
    stage_number = read_id_number(stage["stage_id"])
    return [state.g_file_graph.get_stage(build_id(STAGE_ID_PREFIX, split_edge_id(edge['edge_id'])["target_number"]))
            for edge in state.g_file_graph.list_edges()
            if split_edge_id(edge["edge_id"])["source_number"] == stage_number and edge["producer"] == _UNIT_ID
            and attribute_name in edge["attributes"]]


class LnkParseUnit(DeterministicUnit):
    """LNK 派生对象发布：读取物化阶段已保存的 Stage.file_view 语义事实，解释器命中 LOLBin 时把重建命令行交成子节点，尾部 overlay 认得出承载就一并交出。"""
    unit_id = _UNIT_ID

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        file_view = stage["file_view"]
        if "link_flags" not in file_view:
            return
        relative_path = stage["relative_path"]
        workspace_dir = ensure_preparation_workspace_dir(
            state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
        requests = []
        if "effective_target" in file_view and file_view.get("arguments"):
            interpreter = file_view["effective_target"].replace("\\", "/").rsplit("/", 1)[-1].strip().lower().removesuffix(".exe")
            if interpreter in _COMMAND_FAMILY_OF_INTERPRETER:
                command_path = workspace_dir / "command.txt"
                with open(command_path, "xb") as command_file:
                    command_file.write(f"{file_view['effective_target']} {file_view['arguments']}".encode("utf-8"))
                requests.append({
                    "content_path": command_path, "file_path": f"{relative_path}.extracted/command.txt",
                    "producer": _UNIT_ID, "source_file_path": relative_path, "source_task_id": source_task_id,
                    "edge_kind": EDGE_KIND_BRANCH,
                    "edge_attributes": {"request_analysis": False, "interpreter": interpreter,
                                        "description": "command line rebuilt from the shortcut's parsed launch target and arguments"},
                    "identification": {"kind": IDENTIFICATION_KIND_DECLARED,
                                       "family": _COMMAND_FAMILY_OF_INTERPRETER[interpreter]}})
        overlay_range = _find_overlay_range(file_view, stage["size"])
        if overlay_range is not None:
            overlay_path = workspace_dir / "overlay.bin"
            with (state.g_content_dir / relative_path).open("rb") as content_file, open(overlay_path, "xb") as overlay_file:
                content_file.seek(overlay_range["file_offset"])
                overlay_file.write(content_file.read(overlay_range["size"]))
            file_path = f"{relative_path}.extracted/overlay.bin"
            file_identification = (await identify_files(
                [str(overlay_path)], state.g_settings["format_parse_wall_s"], state.g_process_pool))[0]
            state.add_diagnostic_lines(source_task_id, file_identification["diagnostics"], file_path)
            if file_identification["status"] == TOOL_STATUS_FAILED:
                driver.record_problem(source_task_id, file_path, "file type of the appended content not identified; kept in the shortcut",
                                      file_identification["detail"])
            # 未识别的尾部没有独立路线，与 PE overlay、图片尾随同样留在父文件，按坐标回读。
            elif file_identification["family"] != FAMILY_UNKNOWN:
                requests.append({
                    "content_path": overlay_path, "file_path": file_path, "producer": _UNIT_ID,
                    "source_file_path": relative_path, "source_task_id": source_task_id, "edge_kind": EDGE_KIND_BRANCH,
                    "edge_attributes": {"request_analysis": True, "description": (f"bytes appended after the end of the ShellLink structure, "
                                                        f"file offset 0x{overlay_range['file_offset']:x}, {overlay_range['size']} bytes"),
                                        **overlay_range},
                    "identification": {"kind": IDENTIFICATION_KIND_CONTENT},
                    "file_identification": file_identification})
        materialized = await driver.materialize_outputs(tuple(requests))
        stage_results = materialized["stage_results"]
        for request, stage_result in zip(requests, stage_results, strict=True):
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                driver.record_problem(source_task_id, request["file_path"], "LNK derived file publication path conflict; not published",
                                      stage_result["detail"])

    @staticmethod
    async def parse_lnk_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, _PARSE_REFERENCE, frozenset({"link_flags"}))

    @staticmethod
    async def preview_member(file_path: str) -> dict:  # {facts, diagnostics}
        stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
        file_view = stage["file_view"]
        facts: dict[str, object] = build_file_information(stage, [])
        if "link_flags" not in file_view:
            facts[PREVIEW_DETAILS_KEY] = "ShellLink parse material not obtained; this does not mean the shortcut has no launch target, arguments or appended bytes"
            return {"facts": facts, "diagnostics": []}
        link_flags = file_view["link_flags"]
        if "effective_target" in file_view:
            facts["Launch target (static reduction of fields, not resolved on a live machine)"] = file_view["effective_target"]
        if "arguments" in file_view:
            facts["Arguments"] = file_view["arguments"] or "none"
        else:
            facts["Arguments"] = "the Arguments field is declared, but its raw text was not obtained"
        if "working_directory" in file_view:
            facts["Working directory"] = file_view["working_directory"]
        facts["Target sources"] = {"columns": ["source", "raw_value"],
                                   "rows": [{"source": source["source"], "raw_value": source["value"]} for source in file_view["target_sources"]],
                                   "notes": [_TARGET_SOURCE_NOTE]} if file_view["target_sources"] else "none"
        if "common_path_suffix" in file_view:
            facts["Path suffix"] = file_view["common_path_suffix"]
        if file_view["parse_observations"]:
            facts["Not uniquely reduced or not parsed"] = "\n".join(file_view["parse_observations"])
        set_flags = [f"{name} ({meaning})" if meaning else name
                     for name, bit, meaning in _FLAG_DECLARATIONS if link_flags & bit]
        facts["Target and field flags"] = f"set: {', '.join(set_flags)}" if set_flags else "none"
        show_command = file_view["show_command"]
        facts["Show command"] = (f"{_SHOW_COMMAND_NAMES[show_command]} (declared value {show_command})"
                         if show_command in _SHOW_COMMAND_NAMES else f"uninterpreted declared value {show_command}")
        if "icon_location" in file_view:
            facts["Icon location"] = file_view["icon_location"]
        command_stages = _list_derived_stages(stage, "interpreter")
        if len(command_stages) == 1:
            facts["Rebuilt command file_path"] = command_stages[0]["relative_path"]
        if "trailing_bytes" not in file_view:
            overlay = {"Presence": "TerminalBlock not obtained; whether bytes are appended after the end of the structure is not confirmed"}
        elif not file_view["trailing_bytes"]:
            overlay = {"Presence": "confirmed: no bytes appended after the end of the structure"}
        elif (overlay_range := _find_overlay_range(file_view, stage["size"])) is None:
            overlay = {"Presence": "bytes appended after the end of the structure; the range cannot be uniquely tied to the structure end; not registered as a separate file"}
        else:
            coordinates = f"file_offset {overlay_range['file_offset']:#x} ({overlay_range['size']} bytes)"
            overlay_stages = _list_derived_stages(stage, "file_offset")
            if len(overlay_stages) != 1:
                overlay = {"Presence": "bytes appended after the end of the structure; not registered as a separate file (file type not identified or not obtained)",
                           "Coordinates": f"the appended bytes are in this shortcut at {coordinates}; read them with runtime__read_bytes"}
            else:
                overlay = {"Presence": "bytes appended after the end of the structure registered",
                           "Coordinates": (f"the appended file is a copy of this shortcut from {coordinates}; "
                                           "offsets used by commands are relative to the whole shortcut"),
                           "family": overlay_stages[0]["family"], "file_path": overlay_stages[0]["relative_path"]}
        facts["Appended content"] = overlay
        return {"facts": facts, "diagnostics": []}
