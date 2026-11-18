"""Live host monitor (mounted at ``/api/system``): real CPU, memory, disk, network and process figures.

Uses the optional ``psutil`` library (component ``system_monitor``). Everything is read from
this computer at request time; nothing is stored or sent anywhere. This is resource
monitoring, not malware detection: high usage is reported as "resource pressure".
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from backend import native

router = APIRouter()
TOP_PROCESSES = 8


def _psutil():
    try:
        native.require("system_monitor")
    except native.NativeComponentUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    import psutil
    return psutil


@router.get("/live")
async def live():
    psutil = _psutil()
    memory = psutil.virtual_memory()
    swap = psutil.swap_memory()
    cpu = psutil.cpu_percent(interval=None)
    processes = []
    for proc in psutil.process_iter(["pid", "name", "memory_info", "memory_percent", "cpu_percent"]):
        try:
            info = proc.info
            if info["memory_info"] is None:
                continue
            processes.append({"pid": info["pid"], "name": str(info["name"] or "?")[:60],
                              "rss_mb": round(info["memory_info"].rss / 1048576, 1),
                              "memory_percent": round(info["memory_percent"] or 0.0, 2),
                              "cpu_percent": round(info["cpu_percent"] or 0.0, 1)})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    processes.sort(key=lambda item: item["rss_mb"], reverse=True)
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
        "process_count": len(processes), "top_processes": processes[:TOP_PROCESSES],
        "uptime_seconds": int(time.time() - boot),
        "boot_time": datetime.fromtimestamp(boot, tz=timezone.utc).isoformat(timespec="seconds"),
        "resource_pressure": pressure,
        "data_basis": "Read from this computer by psutil at request time. Resource monitoring, not malware detection.",
    }
