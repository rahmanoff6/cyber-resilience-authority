"""Live host monitor (mounted at ``/api/system``): real CPU, memory, disk, network and process figures.

Uses the optional ``psutil`` library (component ``system_monitor``). Everything is read from
this computer at request time; nothing is stored or sent anywhere. This is resource
monitoring, not malware detection: high usage is reported as "resource pressure".

The endpoint is a plain ``def`` so FastAPI runs it in a worker thread: psutil calls block, and
inside an ``async def`` they would pause every other request. Reading the memory of every
process costs most of a second on Windows, so the process table is refreshed at most every
``PROCESS_REFRESH_SECONDS``; the CPU, memory, disk and network figures are read on every call.
"""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from backend import native

router = APIRouter()
TOP_PROCESSES = 8
PROCESS_REFRESH_SECONDS = 15.0

_process_lock = threading.Lock()
_process_cache: dict = {"at": 0.0, "items": []}


def _psutil():
    try:
        native.require("system_monitor")
    except native.NativeComponentUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    import psutil
    return psutil


def _read_processes(psutil, total_memory: int) -> list[dict]:
    processes = []
    # memory_percent is derived from rss here; asking psutil for it would read each process's memory twice.
    for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
        try:
            info = proc.info
            if info["memory_info"] is None:
                continue
            rss = info["memory_info"].rss
            processes.append({"pid": info["pid"], "name": str(info["name"] or "?")[:60],
                              "rss_mb": round(rss / 1048576, 1),
                              "memory_percent": round(100.0 * rss / total_memory, 2) if total_memory else 0.0,
                              "cpu_percent": round(info["cpu_percent"] or 0.0, 1)})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    processes.sort(key=lambda item: item["rss_mb"], reverse=True)
    return processes[:TOP_PROCESSES]


def _top_processes(psutil, total_memory: int) -> tuple[list[dict], float]:
    """The busiest processes by memory and when they were read (monotonic time)."""
    if time.monotonic() - _process_cache["at"] < PROCESS_REFRESH_SECONDS:
        return _process_cache["items"], _process_cache["at"]
    # Only one thread refreshes; the others keep showing the previous table instead of waiting.
    # The very first call has no table yet, so it waits for one.
    if not _process_lock.acquire(blocking=not _process_cache["at"]):
        return _process_cache["items"], _process_cache["at"]
    try:
        if time.monotonic() - _process_cache["at"] >= PROCESS_REFRESH_SECONDS:
            items = _read_processes(psutil, total_memory)
            _process_cache.update(at=time.monotonic(), items=items)
        return _process_cache["items"], _process_cache["at"]
    finally:
        _process_lock.release()


@router.get("/live")
def live():
    psutil = _psutil()
    memory = psutil.virtual_memory()
    swap = psutil.swap_memory()
    cpu = psutil.cpu_percent(interval=None)
    top, read_at = _top_processes(psutil, memory.total)
    try:
        process_count = len(psutil.pids())
    except OSError:
        process_count = None
    try:
        disk = psutil.disk_usage(os.path.abspath(os.sep))
        disk_info = {"total_gb": round(disk.total / 1073741824, 1), "used_gb": round(disk.used / 1073741824, 1),
                     "percent": disk.percent}
    except OSError:
        disk_info = None
    try:
        net = psutil.net_io_counters()
        net_info = {"bytes_sent": net.bytes_sent, "bytes_recv": net.bytes_recv}
    except (OSError, AttributeError):
        net_info = None
    boot = psutil.boot_time()
    pressure = "high" if memory.percent >= 90 or cpu >= 90 else "elevated" if memory.percent >= 75 or cpu >= 75 else "normal"
    return {
        "sampled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cpu_percent": cpu, "cpu_count": psutil.cpu_count(logical=True),
        "memory": {"total_gb": round(memory.total / 1073741824, 2), "used_gb": round(memory.used / 1073741824, 2),
                   "available_gb": round(memory.available / 1073741824, 2), "percent": memory.percent},
        "swap_percent": swap.percent, "disk": disk_info, "network": net_info,
        "process_count": process_count, "top_processes": top,
        "processes_age_seconds": round(max(0.0, time.monotonic() - read_at), 1),
        "uptime_seconds": int(time.time() - boot),
        "boot_time": datetime.fromtimestamp(boot, tz=timezone.utc).isoformat(timespec="seconds"),
        "resource_pressure": pressure,
        "data_basis": "Read from this computer by psutil at request time. Resource monitoring, not malware detection.",
    }
