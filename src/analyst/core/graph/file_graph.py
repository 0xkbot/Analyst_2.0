import asyncio
import hashlib
import os
from collections import Counter
from pathlib import Path

from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT
from analyst.core.classify.identification import FAMILY_UNKNOWN
from analyst.core.contract import (
    NODE_ID_PREFIX,
    ROOT_NODE_ID,
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    EdgeId,
    NodeId,
    StageId,
    TaskId,
    build_edge_id,
    build_edge_sort_key,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_ADVANCE, EDGE_KIND_BRANCH, EDGE_KIND_LINK
from analyst.core.store.content import build_content_dir

STAGE_WRITE_DISPOSITION_EDGE = "edge"
STAGE_WRITE_DISPOSITION_OVERLAP = "overlap"
STAGE_WRITE_DISPOSITION_CONFLICT = "conflict"

_HASH_CHUNK_BYTES = 1_048_576


def _compute_digests(content_path: Path) -> dict:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    size = 0
    with content_path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            sha256.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest(), "size": size}


def _build_stage(stage_number: int, relative_path: str, digests: dict, identification: dict,
                 file_identification: dict) -> dict:  # Stage
    if identification["kind"] != IDENTIFICATION_KIND_CONTENT:
        family = identification["family"]
    elif file_identification["status"] == TOOL_STATUS_FAILED:
        family = FAMILY_UNKNOWN
    else:
        family = file_identification["family"]
    stage = {"stage_id": build_id(STAGE_ID_PREFIX, stage_number), "relative_path": relative_path, **digests,
             "family": family, "file_view": {}}
    if "diec_report" in file_identification:
        stage["diec_report"] = file_identification["diec_report"]
    return stage


def _sort_by_id_number(records: dict[str, dict]) -> list[dict]:
    return [records[record_id] for record_id in sorted(records, key=lambda record_id: read_id_number(record_id))]


def _build_conflict(relative_path: str, detail: str, sha256: str) -> dict:  # StageWriteResult
    return {"disposition": STAGE_WRITE_DISPOSITION_CONFLICT, "relative_path": relative_path,
            "detail": detail, "incoming_sha256": sha256}


class FileGraph:
    def __init__(self, analysis_dir: Path, nodes: list[dict], stages: list[dict], edges: list[dict]) -> None:
        self._content_dir = build_content_dir(analysis_dir).absolute()
        self._lock = asyncio.Lock()
        self._nodes: dict[NodeId, dict] = {node["node_id"]: node for node in nodes}
        self._stages: dict[StageId, dict] = {stage["stage_id"]: stage for stage in stages}
        self._edges: dict[EdgeId, dict] = {edge["edge_id"]: edge for edge in edges}
        self._stage_id_by_sha256: dict[str, StageId] = {}
        self._stage_id_by_relative_path: dict[str, StageId] = {}
        self._node_id_by_stage_id: dict[StageId, NodeId] = {}
        self._tail_stage_id_by_node_id: dict[NodeId, StageId] = {}
        self._stage_ids_by_node_id: dict[NodeId, list[StageId]] = {}
        # Structural topology: the branch edges a node produced, and the one branch edge that created a node.
        self._branch_edge_ids_by_source_node_id: dict[NodeId, list[EdgeId]] = {}
        self._branch_edge_id_by_target_node_id: dict[NodeId, EdgeId] = {}
        # Keyed by (source_number, target_number); the next relationship number of that directed pair.
        self._edge_count_by_endpoints: Counter[tuple[int, int]] = Counter(
            (edge_numbers["source_number"], edge_numbers["target_number"])
            for edge_numbers in (split_edge_id(edge_id) for edge_id in self._edges))
        node_id_by_origin_stage_id = {node["origin_stage_id"]: node["node_id"] for node in nodes}
        advance_source_by_target = {edge_numbers["target_number"]: edge_numbers["source_number"]
                                    for edge_id, edge in self._edges.items() if edge["kind"] == EDGE_KIND_ADVANCE
                                    for edge_numbers in [split_edge_id(edge_id)]}
        # Stage numbers follow commit order, so an advance source is indexed before its target.
        for stage in _sort_by_id_number(self._stages):
            if stage["stage_id"] in node_id_by_origin_stage_id:
                node_id = node_id_by_origin_stage_id[stage["stage_id"]]
            else:
                source_number = advance_source_by_target[read_id_number(stage["stage_id"])]
                node_id = self._node_id_by_stage_id[build_id(STAGE_ID_PREFIX, source_number)]
            self._index_stage(stage, node_id)
        for edge_id in sorted(self._edges, key=build_edge_sort_key):
            self._index_edge(self._edges[edge_id])

    # ═══════════════════ writes ═══════════════════

    async def add_root(self, source_path: Path, relative_path: str,
                       file_identification: dict) -> dict:  # Stage
        digests = await asyncio.to_thread(_compute_digests, source_path)
        stage = _build_stage(0, relative_path, digests, {"kind": IDENTIFICATION_KIND_CONTENT}, file_identification)
        async with self._lock:
            target = self._content_dir / relative_path
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(source_path, target)
            self._nodes[ROOT_NODE_ID] = {"node_id": ROOT_NODE_ID, "origin_stage_id": stage["stage_id"]}
            self._stages[stage["stage_id"]] = stage
            self._index_stage(stage, ROOT_NODE_ID)
            return stage

    async def compute_digests(self, content_path: Path) -> dict:  # {sha256, md5, size}
        return await asyncio.to_thread(_compute_digests, content_path)

    async def add_child_stage(self, content_path: Path, digests: dict, source_stage_id: StageId,
                              edge_attributes: dict, relative_path: str,
                              identification: dict, task_id: TaskId | None, producer: str,
                              file_identification: dict) -> dict:  # StageWriteResult
        return await self._write_stage(EDGE_KIND_BRANCH, content_path, digests, source_stage_id, edge_attributes,
                                       relative_path, identification, task_id, producer, file_identification)

    async def advance_stage(self, content_path: Path, digests: dict, source_stage_id: StageId,
                            edge_attributes: dict, relative_path: str,
                            identification: dict, task_id: TaskId | None, producer: str,
                            file_identification: dict) -> dict:  # StageWriteResult
        return await self._write_stage(EDGE_KIND_ADVANCE, content_path, digests, source_stage_id, edge_attributes,
                                       relative_path, identification, task_id, producer, file_identification)

    async def add_link(self, source_stage_id: StageId, target_stage_id: StageId,
                       attributes: dict, task_id: TaskId | None, producer: str) -> dict:  # Edge
        async with self._lock:
            return self._add_edge(source_stage_id, target_stage_id, EDGE_KIND_LINK, attributes, task_id, producer)

    async def save_stage_file_view(self, stage_id: StageId, fields: dict[str, object]) -> dict:
        async with self._lock:
            file_view = self._stages[stage_id]["file_view"]
            if file_view.keys().isdisjoint(fields):
                file_view.update(fields)
            return file_view

    async def replace_stage_file_view(self, stage_id: StageId, field_names: tuple[str, ...],
                                      fields: dict[str, object]) -> dict:
        async with self._lock:
            file_view = self._stages[stage_id]["file_view"]
            for field_name in field_names:
                file_view.pop(field_name, None)
            file_view.update(fields)
            return file_view

    async def declare_stage_family(self, stage_id: StageId, declared_family: str) -> None:
        async with self._lock:
            stage = self._stages[stage_id]
            # 声明等于把该节点的数据换成新类型的数据：字节、路径、摘要、拓扑与原始报告保留，已采集事实整份作废。
            stage["family"] = declared_family
            stage["file_view"] = {}

    async def _write_stage(self, edge_kind: str, content_path: Path, digests: dict, source_stage_id: StageId,
                           edge_attributes: dict, relative_path: str, identification: dict, task_id: TaskId | None,
                           producer: str, file_identification: dict) -> dict:  # StageWriteResult
        content_path = content_path.absolute()
        async with self._lock:
            sha256 = digests["sha256"]
            # An empty path or a leading "/" both yield an empty segment.
            if ("\0" in relative_path or "\\" in relative_path
                    or any(part in ("", ".", "..") for part in relative_path.split("/"))):
                return _build_conflict(relative_path, f"{relative_path!r} is not a valid relative path inside the content directory: it must be non-empty and not absolute, "
                                                      "split by /, with no segment empty, . or .., and contain no NUL or backslash", sha256)
            if relative_path in self._stage_id_by_relative_path:
                existing_stage_id = self._stage_id_by_relative_path[relative_path]
                existing_sha256 = self._stages[existing_stage_id]["sha256"]
                if existing_sha256 != sha256:
                    return {**_build_conflict(relative_path, f"{relative_path} is already bound to {existing_stage_id}, whose content differs from these bytes",
                                              sha256), "existing_stage_id": existing_stage_id, "existing_sha256": existing_sha256}
            attributes = {**edge_attributes, "relative_path": relative_path}
            if sha256 in self._stage_id_by_sha256:
                target_stage_id = self._stage_id_by_sha256[sha256]
                if edge_kind == EDGE_KIND_ADVANCE and target_stage_id == source_stage_id:
                    write_result = {"disposition": STAGE_WRITE_DISPOSITION_OVERLAP, "relative_path": relative_path,
                                    "stage_id": target_stage_id}
                else:
                    edge = self._add_edge(source_stage_id, target_stage_id, EDGE_KIND_LINK, attributes, task_id, producer)
                    write_result = {"disposition": STAGE_WRITE_DISPOSITION_EDGE, "edge": edge}
                # Script candidates sit inside content/; workspace candidates are reclaimed with their workspace.
                canonical_path = self._content_dir / self._stages[target_stage_id]["relative_path"]
                if content_path.is_relative_to(self._content_dir) and content_path != canonical_path:
                    content_path.unlink()
                return write_result
            target = self._content_dir / relative_path
            parent_directory = self._content_dir
            for part in relative_path.split("/")[:-1]:
                parent_directory = parent_directory / part
                if parent_directory.is_symlink() or parent_directory.exists() and not parent_directory.is_dir():
                    return _build_conflict(relative_path, f"{parent_directory.relative_to(self._content_dir)} is a symlink or file "
                                                          f"and cannot be the parent directory of {relative_path}", sha256)
            if target.is_symlink() or target.is_dir():
                return _build_conflict(relative_path, f"{relative_path} is already a symlink or directory", sha256)
            if target.exists() and content_path != target:
                return _build_conflict(relative_path, f"{relative_path} already holds an unregistered file", sha256)
            if edge_kind == EDGE_KIND_ADVANCE:
                node_id = self._node_id_by_stage_id[source_stage_id]
            else:
                node_id = build_id(NODE_ID_PREFIX, len(self._nodes))
            stage = _build_stage(len(self._stages), relative_path, digests, identification, file_identification)
            # A script candidate already at its final path is registered in place.
            if content_path != target:
                target.parent.mkdir(parents=True, exist_ok=True)
                os.replace(content_path, target)
            if edge_kind == EDGE_KIND_BRANCH:
                self._nodes[node_id] = {"node_id": node_id, "origin_stage_id": stage["stage_id"]}
            self._stages[stage["stage_id"]] = stage
            self._index_stage(stage, node_id)
            edge = self._add_edge(source_stage_id, stage["stage_id"], edge_kind, attributes, task_id, producer)
            return {"disposition": STAGE_WRITE_DISPOSITION_EDGE, "edge": edge}

    def _add_edge(self, source_stage_id: StageId, target_stage_id: StageId, kind: str, attributes: dict,
                  task_id: TaskId | None, producer: str) -> dict:  # Edge
        endpoints = (read_id_number(source_stage_id), read_id_number(target_stage_id))
        edge = {"edge_id": build_edge_id(source_stage_id, target_stage_id, self._edge_count_by_endpoints[endpoints]),
                "kind": kind, "task_id": task_id, "producer": producer, "attributes": attributes}
        self._edges[edge["edge_id"]] = edge
        self._edge_count_by_endpoints[endpoints] += 1
        self._index_edge(edge)
        return edge

    def _index_stage(self, stage: dict, node_id: NodeId) -> None:
        self._stage_id_by_sha256[stage["sha256"]] = stage["stage_id"]
        self._stage_id_by_relative_path[stage["relative_path"]] = stage["stage_id"]
        self._node_id_by_stage_id[stage["stage_id"]] = node_id
        self._tail_stage_id_by_node_id[node_id] = stage["stage_id"]
        self._stage_ids_by_node_id.setdefault(node_id, []).append(stage["stage_id"])

    def _index_edge(self, edge: dict) -> None:
        if edge["kind"] != EDGE_KIND_BRANCH:
            return
        edge_numbers = split_edge_id(edge["edge_id"])
        source_number, target_number = edge_numbers["source_number"], edge_numbers["target_number"]
        source_node_id = self._node_id_by_stage_id[build_id(STAGE_ID_PREFIX, source_number)]
        target_node_id = self._node_id_by_stage_id[build_id(STAGE_ID_PREFIX, target_number)]
        self._branch_edge_ids_by_source_node_id.setdefault(source_node_id, []).append(edge["edge_id"])
        self._branch_edge_id_by_target_node_id[target_node_id] = edge["edge_id"]

    # ═══════════════════ reads ═══════════════════

    def get_root(self) -> dict:  # Node
        return self._nodes[ROOT_NODE_ID]

    def get_node(self, node_id: NodeId) -> dict | None:  # Node
        return self._nodes.get(node_id)

    def list_nodes(self) -> list[dict]:  # list[Node]
        return _sort_by_id_number(self._nodes)

    def get_stage(self, stage_id: StageId) -> dict:  # Stage
        return self._stages[stage_id]

    def get_stage_id_by_sha256(self, sha256: str) -> StageId | None:
        return self._stage_id_by_sha256.get(sha256)

    def get_stage_id_by_relative_path(self, relative_path: str) -> StageId | None:
        return self._stage_id_by_relative_path.get(relative_path)

    def get_node_of_stage(self, stage_id: StageId) -> dict:  # Node
        return self._nodes[self._node_id_by_stage_id[stage_id]]

    def list_stages_of_node(self, node_id: NodeId) -> list[dict]:  # list[Stage]，按提交顺序，链尾在最后
        return [self._stages[stage_id] for stage_id in self._stage_ids_by_node_id[node_id]]

    def get_current_stage(self, node_id: NodeId) -> dict:  # Stage
        return self._stages[self._tail_stage_id_by_node_id[node_id]]

    def get_edge(self, edge_id: EdgeId) -> dict:  # Edge
        return self._edges[edge_id]

    def list_edges(self) -> tuple[dict, ...]:  # tuple[Edge, ...]
        return tuple(self._edges[edge_id] for edge_id in sorted(self._edges, key=build_edge_sort_key))

    def list_branch_edges_of_node(self, node_id: NodeId) -> list[dict]:  # 该节点各形态交出的 branch 边，按边号顺序
        return [self._edges[edge_id] for edge_id in self._branch_edge_ids_by_source_node_id.get(node_id, [])]

    def get_branch_edge_of_node(self, node_id: NodeId) -> dict:  # 创建该节点的 branch 边；根没有，自然 KeyError
        return self._edges[self._branch_edge_id_by_target_node_id[node_id]]
