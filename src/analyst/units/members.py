from pathlib import PurePosixPath

import analyst.core.runtime.state as state
from analyst.core.llm.prompt import escape_line_value
from analyst.core.runtime.render import render_file_tree
from analyst.core.runtime.tools.files import RANK_CURRENT, RANK_UNOBTAINED, rank_object
from analyst.units.contract import (
    MEMBER_KIND_ALTERNATE_DATA_STREAM,
    MEMBER_KIND_CONTROL_SCRIPT,
    MEMBER_KIND_DIRECTORY,
    MEMBER_KIND_FILE,
    MEMBER_KIND_HARD_LINK,
    MEMBER_KIND_OTHER,
    MEMBER_KIND_SYMBOLIC_LINK,
)

MEMBER_KIND_LABELS = {
    MEMBER_KIND_FILE: "file", MEMBER_KIND_DIRECTORY: "directory", MEMBER_KIND_SYMBOLIC_LINK: "symbolic link", MEMBER_KIND_HARD_LINK: "hard link",
    MEMBER_KIND_ALTERNATE_DATA_STREAM: "alternate data stream", MEMBER_KIND_CONTROL_SCRIPT: "control script", MEMBER_KIND_OTHER: "other directory entry",
}
_NOTE_COLUMNS = ("name", "note", "file_path")
_MEMBER_NOTES_MAX_BYTES = 32 * 1024
_RELOCATED_NOTE = "actual file path differs from the original location"
_UNCONFIRMED_MEMBER_NAME = "original member identity unconfirmed"
# 样本给的成员名逐段写进文件系统，单段超过常见 255 字节上限会让写入失败。
_SEGMENT_BYTE_LIMIT = 200


class ExtractedPaths:
    """一次展开内的落盘路径分配：样本名逐段清洗；与已分配文件同名或与已写目录互为前缀时，给冲突段追加 ~n，
    保证每次出现各占一个文件、物化目标路径不冲突。"""

    def __init__(self) -> None:
        self.file_paths: set[str] = set()
        self.directory_paths: set[str] = set()

    def allocate(self, name: str) -> str:
        parts = _clean_member_path(name)
        for index, part in enumerate(parts):
            is_last = index == len(parts) - 1
            suffix_number = 1
            while True:
                prefix = "/".join(parts[:index + 1])
                if prefix not in self.file_paths and not (is_last and prefix in self.directory_paths):
                    break
                suffix_number += 1
                parts[index] = f"{PurePosixPath(part).stem}~{suffix_number}{PurePosixPath(part).suffix}"
            if not is_last:
                self.directory_paths.add(prefix)
        relative_path = "/".join(parts)
        self.file_paths.add(relative_path)
        return relative_path


def _clean_member_path(name: str) -> list[str]:
    parts = [_clean_segment(part) for part in name.replace("\\", "/").split("/") if part not in ("", ".", "..")]
    return parts or ["member"]


def _clean_segment(segment: str) -> str:
    # replace 把样本名里的孤立代理码位换成 ?，否则后续 UTF-8 日志与 JSON 写入会失败。
    cleaned = segment.replace("\0", "_").encode("utf-8", "replace")[:_SEGMENT_BYTE_LIMIT].decode("utf-8", "ignore")
    return cleaned if cleaned not in ("", ".", "..") else "member"


def render_member_notes(base: str, member_results: list[dict]) -> str:
    """有说明的成员按成员路径挂成容器文件树，说明是一列；成员按全图文件树的档位排序，控制脚本最前。"""
    entries = []
    for member in member_results:
        # 目录声明是结构，位置由文件树的目录行表达；只有带缺口说明时才列出。
        if member.get("kind") == MEMBER_KIND_DIRECTORY and "detail" not in member:
            continue
        notes = []
        if member.get("kind", MEMBER_KIND_FILE) != MEMBER_KIND_FILE:
            notes.append(MEMBER_KIND_LABELS[member["kind"]])
        if "name" in member and member["kind"] != MEMBER_KIND_ALTERNATE_DATA_STREAM and member["name"] != member["member_path"]:
            notes.append(f"original name {member['name']}")
        if member.get("encrypted"):
            notes.append("encrypted")
        if "detail" in member:
            notes.append(member["detail"])
        elif "file_path" not in member:
            notes.append("not registered: content not obtained")
        # 已入图且就在 <base>/<member_path> 的成员由文件树给出位置，只有路径对不上时才写实际路径。
        relocated = "file_path" in member and ("member_path" not in member or member["file_path"] != f"{base}/{member['member_path']}")
        if not notes and not relocated:
            continue
        segments = member["member_path"].split("/") if "member_path" in member else [_UNCONFIRMED_MEMBER_NAME]
        row = {"name": segments[-1], "note": "; ".join(notes) or _RELOCATED_NOTE,
               **({"file_path": member["file_path"]} if relocated else {})}
        entries.append({"directories": tuple(segments[:-1]), "row": row, "key": (_rank_member(member),),
                        "notes": [], "shared_note": None, "pinned": False})
    if not entries:
        return f"# All members were registered at their original locations under {escape_line_value(base)}/ with no extra attributes; list their paths with runtime__list_files"
    head = (f"# Member paths are relative to {escape_line_value(base)}/; unlisted members were registered at their original "
            "locations with no extra attributes; list their paths with runtime__list_files")
    tail = f"# {len(entries)} more members with notes not shown; list members with runtime__list_files"
    file_tree = render_file_tree(entries, _NOTE_COLUMNS, {},
                                        _MEMBER_NOTES_MAX_BYTES - len(f"{head}\n{tail}\n".encode("utf-8")))
    lines = file_tree["lines"]
    hidden = file_tree["hidden"]
    tail_lines = [f"# {hidden} more members with notes not shown; list members with runtime__list_files"] if hidden else []
    return "\n".join([head, *lines, *tail_lines])


def _rank_member(member: dict) -> int:
    if member.get("kind") == MEMBER_KIND_CONTROL_SCRIPT:
        return RANK_CURRENT
    if "file_path" not in member:
        return RANK_UNOBTAINED
    file_graph = state.g_file_graph
    node = file_graph.get_node_of_stage(file_graph.get_stage_id_by_relative_path(member["file_path"]))
    return rank_object(False, file_graph.get_current_stage(node["node_id"])["family"],
                       file_graph.get_stage(node["origin_stage_id"]))
