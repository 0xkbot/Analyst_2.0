from collections import Counter

import analyst.core.runtime.state as state
from analyst.core.classify.contract import SCRIPT_FAMILIES
from analyst.core.contract import (
    ROOT_NODE_ID,
    TASK_ID_PREFIX,
    NodeId,
    TaskId,
    build_id,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.llm.prompt import escape_line_value, render_markdown
from analyst.core.runtime.contract import ANALYSIS_INVESTIGATE_UNIT_ID
from analyst.core.runtime.react_unit import ReactUnit
from analyst.core.runtime.render import render_file_tree
from analyst.core.runtime.task_background import list_history_task_ids
from analyst.core.runtime.tools.files import RANK_UNOBTAINED, rank_object
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information, preview_member, runtime__preview_member
from analyst.units.contract import MEMBER_KIND_CONTROL_SCRIPT, MEMBER_KIND_DIRECTORY
from analyst.units.jvm.unit import rank_derived_sources
from analyst.units.script.preview_member import preview_script_triage

_TREE_KEY = "File tree"
_TRIAGE_KEY = "Triage"
# 当前对象与控制入口优先取得定位及完整预览，仍计入共同预算。
_ORDER_CURRENT, _ORDER_CONTROL_SCRIPT, _ORDER_OTHER = range(3)
_TREE_COLUMNS = ("name", "family", "size")
_UNREGISTERED_NOTE = "# not registered"
_TREE_NOTES = (
    "# directory levels record which file was derived from which, not execution or launch order",
    "# rows marked \"not registered\" are container members without a file; their notes are in Members and streams of the container's preview",
    "# the tree also lists files accepted by other tasks, marked with the accepting task",
)

# 中文译文：你分析一个没有对应专属类型分析的文件，以及从它派生的文件。
_DOMAIN_ROLE = "You analyze a file that has no dedicated analysis for its type, together with the files derived from it."


ANALYSIS_TOOLS = (runtime__preview_member,)


def _render_preview(facts: dict) -> str:
    # File information 与文件树的身份重复三行，已接受；剔除要逐行解析文本。
    return render_markdown({("Not obtained" if key == PREVIEW_DETAILS_KEY else key): value
                            for key, value in facts.items()})


def _describe_parent(path: str, parent: dict) -> str | None:  # parent: {source_path, description?}
    parent_path = parent["source_path"]
    if path.startswith(f"{parent_path}."):
        return f"# {escape_line_value(parent['description'])}" if "description" in parent else None
    return f"# from {escape_line_value(parent_path)}: {escape_line_value(parent['description'])}" if "description" in parent else None


_PREVIEW_OMISSION_NOTE = ("# Display omission: some object previews are not shown within the first-turn budget. "
                          "Use runtime__preview_member for type highlights; use domain queries and runtime__read_bytes for full evidence.")
_PROJECTION_OMISSION_NOTE = ("The business projection is not shown within the first-turn budget; "
                             "the task background identifies the target, and runtime__list_files lists its files.")


def _build_projection(file_tree: dict, leaf_count: int, previews: dict[int, str], preview_indices: list[int]) -> dict:
    tree_lines = [f"# shown: {leaf_count - file_tree['hidden']}", f"# total: {leaf_count}", *_TREE_NOTES, *file_tree["lines"]]
    if file_tree["hidden"]:
        tree_lines.append(f"# {file_tree['hidden']} more files not shown; list a directory with runtime__list_files path_pattern")
    triage_lines = [f"# shown: {len(previews)}\n# total: {len(preview_indices)}",
                    *(previews[index] for index in preview_indices if index in previews)]
    if len(previews) < len(preview_indices):
        triage_lines.append(_PREVIEW_OMISSION_NOTE)
    return {_TREE_KEY: "\n".join(tree_lines), _TRIAGE_KEY: "\n\n".join(triage_lines)}


def _select_file_tree(leaves: list[dict], directory_notes: dict, previews: dict[int, str], preview_indices: list[int],
                      budget_bytes: int) -> dict:
    tree_budget = budget_bytes
    while True:
        file_tree = render_file_tree(leaves, _TREE_COLUMNS, directory_notes, tree_budget)
        projection = _build_projection(file_tree, len(leaves), previews, preview_indices)
        excess = len(render_markdown(projection).encode("utf-8")) - budget_bytes
        if excess <= 0:
            return file_tree
        tree_budget = max(tree_budget - excess, 0)


class AnalysisInvestigateUnit(ReactUnit):
    unit_id = ANALYSIS_INVESTIGATE_UNIT_ID

    def __init__(self, task_id: TaskId) -> None:
        super().__init__(task_id, _DOMAIN_ROLE, state.g_registry.ROOT_EXECUTABLE_TOOLS)

    async def build_first_turn(self) -> dict[str, object]:
        file_graph = state.g_file_graph
        task = state.g_task_graph.get_task(self.task_id)
        current_node_id = file_graph.get_node_of_stage(task["task_view"]["analysis_stage_id"])["node_id"]
        # 每个 Stage 只深拷贝一次：stage 号 → {node_id, relative_path}；节点当前形态是其 Stage 链尾。
        stage_locations: dict[int, dict] = {}
        stages_by_node: dict[NodeId, list[dict]] = {}
        origin_stage_ids: dict[NodeId, str] = {}
        for node in file_graph.list_nodes():
            stages = file_graph.list_stages_of_node(node["node_id"])
            stage_locations.update({read_id_number(stage["stage_id"]): {"node_id": node["node_id"], "relative_path": stage["relative_path"]}
                                    for stage in stages})
            stages_by_node[node["node_id"]] = stages
            origin_stage_ids[node["node_id"]] = node["origin_stage_id"]
        edges = [{"edge": edge, "source": stage_locations[edge_numbers["source_number"]], "target": stage_locations[edge_numbers["target_number"]]}
                 for edge in file_graph.list_edges() for edge_numbers in [split_edge_id(edge["edge_id"])]]
        # 根任务覆盖整张图；非根任务从当前对象与本任务 TaskEdge 指向的依赖对象出发，沿 branch 闭包。link 不扩张范围。
        if current_node_id == ROOT_NODE_ID:
            scope = list(stages_by_node)
        else:
            task_number = read_id_number(task["task_id"])
            reached_node_ids = {current_node_id} | {
                state.g_file_graph.get_node_of_stage(state.g_task_graph.get_task(build_id(TASK_ID_PREFIX, target))["stage_id"])["node_id"]
                for target in (edge_numbers["target_number"] for edge_numbers in (split_edge_id(task_edge["edge_id"]) for task_edge in state.g_task_graph.list_edges())
                               if edge_numbers["source_number"] == task_number)}
            branch_targets: dict[NodeId, list[NodeId]] = {}
            for located in edges:
                if located["edge"]["kind"] == EDGE_KIND_BRANCH:
                    branch_targets.setdefault(located["source"]["node_id"], []).append(located["target"]["node_id"])
            pending = list(reached_node_ids)
            while pending:
                for target_node_id in branch_targets.get(pending.pop(), []):
                    if target_node_id not in reached_node_ids:
                        reached_node_ids.add(target_node_id)
                        pending.append(target_node_id)
            scope = [node_id for node_id in stages_by_node if node_id in reached_node_ids]
        scope_set = set(scope)
        owners = {node_id: owner["task_id"] for node_id in scope if node_id != current_node_id
                  for owner in [state.g_task_graph.get_node_entry_task(node_id)] if owner is not None}

        # 控制脚本是当前容器的执行入口，由本任务直接读取核实。
        control_script_node_ids = {
            file_graph.get_node_of_stage(file_graph.get_stage_id_by_relative_path(member["file_path"]))["node_id"]
            for member in file_graph.get_stage(task["task_view"]["analysis_stage_id"])["file_view"].get("member_results", ())
            if member.get("kind") == MEMBER_KIND_CONTROL_SCRIPT and "file_path" in member}

        # 跨节点首条入边的说明是关系注释；同节点的形态推进与负责任务也写成该行注释；其余入边只在来源行汇总计数。
        parents: dict[NodeId, dict] = {}  # {source_node_id, source_path, description?}
        notes: dict[NodeId, list[str]] = {}
        merged_targets: dict[NodeId, set[NodeId]] = {}
        for located in edges:
            source_node, source_path, target_node = located["source"]["node_id"], located["source"]["relative_path"], located["target"]["node_id"]
            if target_node not in scope_set or source_node not in scope_set:
                continue
            attributes = located["edge"]["attributes"]
            if source_node == target_node:
                origin = f"derived from {escape_line_value(source_path)}"
                notes.setdefault(target_node, []).append(
                    f"# {escape_line_value(attributes['description'])} ({origin})" if "description" in attributes else f"# {origin}")
            elif target_node not in parents:
                parents[target_node] = {"source_node_id": source_node, "source_path": source_path,
                                        **({"description": attributes["description"]} if "description" in attributes else {})}
            elif parents[target_node]["source_node_id"] != source_node:
                # 同一来源的重复出现（如容器内内容相同的成员）已挂在该来源下，位置差异由容器成员说明交付。
                merged_targets.setdefault(source_node, set()).add(target_node)
        for node_id, targets in merged_targets.items():
            paths = ", ".join(escape_line_value(stages_by_node[target][-1]["relative_path"]) for target in sorted(targets))
            notes.setdefault(node_id, []).append(
                f"# also derived {len(targets)} files listed under another source: {paths}; list their file sources with runtime__list_files")
        history_ids = set(list_history_task_ids(self.task_id))
        for node_id, owner_id in owners.items():
            notes.setdefault(node_id, []).append(f"# accepted by {owner_id}" + ("; report in History task details" if owner_id in history_ids else ""))

        # 叶行：图节点的当前形态，以及容器声明了但没有交付正文的成员；按档位全局入账，同档内反编译源码再按包档位（应用自身包优先）。
        package_ranks = {path: rank for node_id in scope for stage in stages_by_node[node_id]
                         if "derived_results" in stage["file_view"] for path, rank in rank_derived_sources(stage).items()}
        leaves = []  # {key: 排序键, path, family?, size?, node_id?}
        for node_id in scope:
            stage = stages_by_node[node_id][-1]
            rank = rank_object(node_id == current_node_id, stage["family"],
                                   next(origin for origin in stages_by_node[node_id] if origin["stage_id"] == origin_stage_ids[node_id]))
            order = (_ORDER_CURRENT if node_id == current_node_id
                     else _ORDER_CONTROL_SCRIPT if node_id in control_script_node_ids else _ORDER_OTHER)
            leaves.append({"key": (order, rank, package_ranks.get(stage["relative_path"], 0)),
                           "path": stage["relative_path"], "family": stage["family"], "size": stage["size"], "node_id": node_id})
            for container in stages_by_node[node_id]:
                for member in container["file_view"].get("member_results", ()):
                    if "file_path" not in member and "member_path" in member and member["kind"] != MEMBER_KIND_DIRECTORY:
                        leaves.append({"key": (_ORDER_OTHER, RANK_UNOBTAINED, 0),
                                       "path": f"{container['relative_path']}.extracted/{member['member_path']}",
                                       **({"size": member["size"]} if "size" in member else {})})

        # 父节点派生目录（如 x.dex.decompiled）→ 其下最多叶行共用的关系注释；写在目录行上方，同关系的叶行不再写。
        relation_counts: dict[tuple[str, ...], Counter] = {}
        tree_leaves = []
        for leaf in leaves:
            leaf_path, leaf_node_id = leaf["path"], leaf.get("node_id")
            *directories, name = leaf_path.split("/")
            relation_line = _describe_parent(leaf_path, parents[leaf_node_id]) if leaf_node_id in parents else None
            parent_path = parents[leaf_node_id]["source_path"] if leaf_node_id in parents else None
            if relation_line is not None and leaf_path.startswith(f"{parent_path}.") and "/" in leaf_path[len(parent_path):]:
                relation_counts.setdefault(tuple(leaf_path[:leaf_path.index("/", len(parent_path))].split("/")), Counter())[relation_line] += 1
            tree_leaves.append({"directories": tuple(directories), "key": leaf["key"], "pinned": leaf["key"][0] != _ORDER_OTHER,
                                "notes": notes.get(leaf_node_id, []) if "node_id" in leaf else [_UNREGISTERED_NOTE],
                                "shared_note": relation_line,
                                "row": {"name": name, **({"family": leaf["family"]} if "family" in leaf else {}),
                                        **({"size": leaf["size"]} if "size" in leaf else {})}})
        directory_notes = {directory: counts.most_common(1)[0][0] for directory, counts in relation_counts.items()}
        budget_bytes = state.g_settings["working_context_tokens"] * 20 // 100
        triage_indices = sorted((index for index, leaf in enumerate(leaves) if "node_id" in leaf and leaf["node_id"] not in owners),
                                key=lambda index: (leaves[index]["key"], tree_leaves[index]["directories"],
                                                   tree_leaves[index]["row"]["name"]))
        previews: dict[int, str] = {}
        # 最小树只保留当前对象与控制入口；先给完整领域事实空间，再用剩余额度扩展导航。
        minimum_tree = render_file_tree(tree_leaves, _TREE_COLUMNS, directory_notes, 0)
        projection = _build_projection(minimum_tree, len(leaves), previews, triage_indices)
        if len(render_markdown(projection).encode("utf-8")) > budget_bytes:
            omission = {"Display omission": _PROJECTION_OMISSION_NOTE}
            return omission if len(render_markdown(omission).encode("utf-8")) <= budget_bytes else {}
        deferred_previews: dict[int, str | None] = {}
        # 优先完整的当前对象和控制入口；其余份额在导航与其它预览之间分配一次，再回流。
        for phase in range(3):
            if phase == 0:
                indices = [index for index in triage_indices if leaves[index]["key"][0] != _ORDER_OTHER]
                limit_bytes = budget_bytes
            elif phase == 1:
                priority_cost = len(render_markdown(_build_projection(minimum_tree, len(leaves), previews, triage_indices)).encode("utf-8"))
                remaining = budget_bytes - priority_cost
                navigation = _select_file_tree(tree_leaves, directory_notes, previews, triage_indices,
                                               priority_cost + remaining // 2)
                for index in navigation["shown_indices"]:
                    tree_leaves[index]["pinned"] = True
                minimum_tree = render_file_tree(tree_leaves, _TREE_COLUMNS, directory_notes, 0)
                navigation_cost = len(render_markdown(_build_projection(minimum_tree, len(leaves), previews, triage_indices)).encode("utf-8"))
                limit_bytes = navigation_cost + remaining - remaining // 2
                indices = [index for index in triage_indices if leaves[index]["key"][0] == _ORDER_OTHER]
            else:
                indices = list(deferred_previews)
                limit_bytes = budget_bytes
            for index in indices:
                leaf = leaves[index]
                node_id = leaf["node_id"]
                stage = stages_by_node[node_id][-1]
                # 身份下界也装不下时不生成正文；这里只预判必要成本，不改变领域的事实或布局。
                identity = _render_preview(build_file_information(stage, []))
                identity_projection = _build_projection(minimum_tree, len(leaves), {**previews, index: identity}, triage_indices)
                identity_cost = len(render_markdown(identity_projection).encode("utf-8"))
                if identity_cost > limit_bytes:
                    if phase == 1 and identity_cost <= budget_bytes:
                        deferred_previews[index] = None
                    continue
                preview_text = deferred_previews.pop(index, None)
                if preview_text is None:
                    preview = (preview_script_triage if stage["family"] in SCRIPT_FAMILIES and node_id not in control_script_node_ids
                               else preview_member)
                    previewed = await preview(stage["relative_path"])
                    state.add_diagnostic_lines(self.task_id, previewed["diagnostics"], stage["relative_path"])
                    preview_text = _render_preview(previewed["facts"])
                candidate_previews = {**previews, index: preview_text}
                candidate_cost = len(render_markdown(_build_projection(minimum_tree, len(leaves), candidate_previews, triage_indices)).encode("utf-8"))
                if candidate_cost > limit_bytes:
                    if phase == 1 and candidate_cost <= budget_bytes:
                        deferred_previews[index] = preview_text
                    continue
                # 完整预览与它的规范身份共同取舍，已选导航保持；不拆正文、坐标、说明和缺口。
                was_pinned = tree_leaves[index]["pinned"]
                tree_leaves[index]["pinned"] = True
                candidate_tree = render_file_tree(tree_leaves, _TREE_COLUMNS, directory_notes, 0)
                candidate_projection = _build_projection(candidate_tree, len(leaves), candidate_previews, triage_indices)
                candidate_cost = len(render_markdown(candidate_projection).encode("utf-8"))
                if candidate_cost <= limit_bytes:
                    previews = candidate_previews
                    minimum_tree = candidate_tree
                else:
                    tree_leaves[index]["pinned"] = was_pinned
                    if phase == 1 and candidate_cost <= budget_bytes:
                        deferred_previews[index] = preview_text

        # 两边未用份额全部回流到导航；pinned 不能绕过最终两个小节的整体计费。
        file_tree = _select_file_tree(tree_leaves, directory_notes, previews, triage_indices, budget_bytes)
        return _build_projection(file_tree, len(leaves), previews, triage_indices)
