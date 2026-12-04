import asyncio

from analyst.core.contract import (
    TASK_ID_PREFIX,
    EdgeId,
    NodeId,
    TaskId,
    build_edge_id,
    build_edge_sort_key,
    build_id,
    build_utc_timestamp,
    read_id_number,
    split_edge_id,
)
from analyst.core.graph.contract import (
    TASK_EDGE_KIND_BRANCH,
    TASK_EDGE_KIND_LINK,
    TASK_STATUS_QUEUED,
    TASK_STATUS_RUNNING,
    TASK_TERMINAL_STATUSES,
)
from analyst.core.graph.file_graph import FileGraph


class TaskGraph:
    def __init__(self, file_graph: FileGraph, tasks: list[dict], edges: list[dict]) -> None:
        self._file_graph = file_graph
        self._tasks: dict[TaskId, dict] = {task["task_id"]: task for task in tasks}
        self._edges: dict[EdgeId, dict] = {edge["edge_id"]: edge for edge in edges}
        self._task_id_by_node_id: dict[NodeId, TaskId] = {
            file_graph.get_node_of_stage(task["stage_id"])["node_id"]: task["task_id"] for task in tasks
        }
        self._lock = asyncio.Lock()
        self._condition = asyncio.Condition(self._lock)

    async def submit_tasks(self, source_task_id: TaskId | None,
                           submissions: tuple[dict, ...]) -> tuple[dict[str, object], ...]:
        async with self._lock:
            # 整批在副本上判定，get_node_of_stage 中途抛错时活动表不留半批。
            tasks = dict(self._tasks)
            edges = dict(self._edges)
            task_id_by_node_id = dict(self._task_id_by_node_id)
            results = []
            next_task_number = max((read_id_number(task_id) for task_id in tasks), default=-1) + 1
            for submission in submissions:
                stage_id = submission["stage_id"]
                node_id = self._file_graph.get_node_of_stage(stage_id)["node_id"]
                task_id = task_id_by_node_id.get(node_id)
                is_new_task = task_id is None
                if is_new_task:
                    task_id = build_id(TASK_ID_PREFIX, next_task_number)
                result = {"status": True, "stage_id": stage_id if is_new_task else tasks[task_id]["stage_id"],
                          "node_id": node_id, "task_id": task_id}
                if source_task_id is not None:
                    edge_id = build_edge_id(source_task_id, task_id, 0)
                    if edge_id not in edges:
                        detail = self._check_wait_edge(edges, source_task_id, task_id)
                        if detail is not None:
                            results.append({"status": False, "stage_id": stage_id, "node_id": node_id,
                                            "detail": detail})
                            continue
                        edges[edge_id] = {"edge_id": edge_id,
                                          "kind": TASK_EDGE_KIND_BRANCH if is_new_task else TASK_EDGE_KIND_LINK,
                                          "attributes": submission["edge_attributes"]}
                    result["edge_id"] = edge_id
                if is_new_task:
                    tasks[task_id] = {"task_id": task_id, "stage_id": stage_id, "status": TASK_STATUS_QUEUED,
                                      "task_view": {}}
                    task_id_by_node_id[node_id] = task_id
                    next_task_number += 1
                results.append(result)
            self._tasks = tasks
            self._edges = edges
            self._task_id_by_node_id = task_id_by_node_id
            self._condition.notify_all()
            return tuple(results)

    async def get_task_for_execution(self) -> dict[str, object]:
        async with self._condition:
            while True:
                tasks = self._list_task_records()
                queued_task = next((task for task in tasks if task["status"] == TASK_STATUS_QUEUED), None)
                if queued_task is not None:
                    queued_task["status"] = TASK_STATUS_RUNNING
                    queued_task["started_at"] = build_utc_timestamp()
                    self._condition.notify_all()
                    return {"status": True, "task": queued_task}
                if not any(task["status"] == TASK_STATUS_RUNNING for task in tasks):
                    return {"status": False}
                await self._condition.wait()

    async def set_task_status(self, task_id: TaskId, status: str) -> None:
        async with self._lock:
            task = self._tasks[task_id]
            task["status"] = status
            task["finished_at"] = build_utc_timestamp()
            self._condition.notify_all()

    async def wait_task_outcome(self, task_id: TaskId) -> dict:
        async with self._condition:
            await self._condition.wait_for(lambda: self._tasks[task_id]["status"] in TASK_TERMINAL_STATUSES)
            return self._tasks[task_id]

    def get_task(self, task_id: TaskId | None) -> dict | None:
        return self._tasks.get(task_id)

    def list_tasks(self) -> tuple[dict, ...]:
        return tuple(self._list_task_records())

    def get_edge(self, edge_id: EdgeId) -> dict:
        return self._edges[edge_id]

    def list_edges(self) -> tuple[dict, ...]:
        return tuple(self._edges[edge_id] for edge_id in sorted(self._edges, key=build_edge_sort_key))

    def reaches_task(self, source_task_id: TaskId, target_task_id: TaskId) -> bool:
        """source 就是 target，或沿任务依赖边可达 target。"""
        return _reaches_task(self._edges, read_id_number(source_task_id), read_id_number(target_task_id))

    def get_node_entry_task(self, node_id: NodeId) -> dict | None:
        if node_id not in self._task_id_by_node_id:
            return None
        return self._tasks[self._task_id_by_node_id[node_id]]

    async def set_task_verdict(self, task_id: TaskId, verdict: dict) -> None:
        async with self._lock:
            self._tasks[task_id]["verdict"] = verdict

    async def replace_task_view(self, task_id: TaskId, task_view: dict) -> None:
        async with self._lock:
            self._tasks[task_id]["task_view"] = task_view

    def _list_task_records(self) -> list[dict]:
        return [self._tasks[task_id] for task_id in sorted(self._tasks, key=lambda task_id: read_id_number(task_id))]

    def _check_wait_edge(self, edges: dict[EdgeId, dict], source_task_id: TaskId, target_task_id: TaskId) -> str | None:
        if target_task_id == source_task_id:
            return f"the target object's analysis task {source_task_id} is the current task; a task cannot depend on itself"
        if _reaches_task(edges, read_id_number(target_task_id), read_id_number(source_task_id)):
            return (f"the target object's analysis task {target_task_id} already depends directly or indirectly on the current task {source_task_id}; "
                    "depending on it would form a wait cycle")
        return None


def _reaches_task(edges: dict[EdgeId, dict], source_number: int, target_number: int) -> bool:
    pending_numbers = [source_number]
    seen_numbers = set(pending_numbers)
    while pending_numbers:
        number = pending_numbers.pop()
        if number == target_number:
            return True
        for edge_id in edges:
            edge_numbers = split_edge_id(edge_id)
            if edge_numbers["source_number"] == number and edge_numbers["target_number"] not in seen_numbers:
                seen_numbers.add(edge_numbers["target_number"])
                pending_numbers.append(edge_numbers["target_number"])
    return False
