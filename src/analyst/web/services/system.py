import os
import socket
import threading
import time
from pathlib import Path

from analyst.core.contract import build_utc_timestamp
from analyst.core.graph.contract import ANALYSIS_STATUS_QUEUED, ANALYSIS_STATUS_RUNNING
from analyst.core.graph.sqlite import Database

# 构造时等一个短窗口取得首个 CPU 差值，此后每次请求都有有效 percent，不让请求等待采样。
_CPU_BASELINE_S = 0.1


class HostMetricsSampler:
    def __init__(self, data_root: Path) -> None:
        self._data_root = data_root
        self._lock = threading.Lock()
        first_ticks = _read_cpu_ticks()
        time.sleep(_CPU_BASELINE_S)
        self._cpu_ticks = _read_cpu_ticks()
        self._cpu_percent = _compute_cpu_percent(first_ticks, self._cpu_ticks)

    def collect(self) -> dict[str, object]:  # SystemMetrics 的主机快照部分
        with self._lock:
            cpu_ticks = _read_cpu_ticks()
            # total tick 尚未前进时沿用上一份有效 percent。
            if cpu_ticks["total"] > self._cpu_ticks["total"]:
                self._cpu_percent = _compute_cpu_percent(self._cpu_ticks, cpu_ticks)
            self._cpu_ticks = cpu_ticks
            cpu_percent = self._cpu_percent
        meminfo = {line.split(":")[0]: int(line.split()[1]) * 1024
                   for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines()}
        memory_used = meminfo["MemTotal"] - meminfo["MemAvailable"]
        filesystem = os.statvfs(self._data_root)
        disk_total = filesystem.f_blocks * filesystem.f_frsize
        disk_used = (filesystem.f_blocks - filesystem.f_bfree) * filesystem.f_frsize
        return {
            "captured_at": build_utc_timestamp(),
            "hostname": socket.gethostname(),
            "uptime_s": int(float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])),
            "cpu": {"logical_cores": os.cpu_count(), "load_1m": os.getloadavg()[0], "percent": cpu_percent},
            "memory": {"total_bytes": meminfo["MemTotal"], "used_bytes": memory_used,
                       "available_bytes": meminfo["MemAvailable"],
                       "percent": round(100 * memory_used / meminfo["MemTotal"], 1)},
            "disk": {"total_bytes": disk_total, "used_bytes": disk_used,
                     "free_bytes": filesystem.f_bavail * filesystem.f_frsize,
                     "percent": round(100 * disk_used / disk_total, 1)},
        }


def build_system_metrics(database: Database, sampler: HostMetricsSampler) -> dict[str, object]:  # SystemMetrics
    counts = database.query_rows(
        "SELECT COUNT(*) FILTER (WHERE status = ?) AS analyses_running, COUNT(*) FILTER (WHERE status = ?) AS queue"
        " FROM analyses", (ANALYSIS_STATUS_RUNNING, ANALYSIS_STATUS_QUEUED))[0]
    return sampler.collect() | counts


def _read_cpu_ticks() -> dict:
    # /proc/stat 首行 user nice system idle iowait irq softirq steal；guest 已计入 user。
    ticks = [int(field) for field in Path("/proc/stat").read_text(encoding="ascii").split("\n", 1)[0].split()[1:9]]
    return {"total": sum(ticks), "idle": ticks[3] + ticks[4]}


def _compute_cpu_percent(previous_ticks: dict, cpu_ticks: dict) -> float:
    busy_ratio = 1 - (cpu_ticks["idle"] - previous_ticks["idle"]) / (cpu_ticks["total"] - previous_ticks["total"])
    return round(100 * busy_ratio, 1)
