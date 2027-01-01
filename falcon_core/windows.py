"""Read-only Windows process inventory using psutil.

The collector intentionally omits command-line arguments because they can
contain passwords, tokens, and other sensitive values.
"""
from __future__ import annotations

import os
from typing import Any

import psutil


def collect_process_inventory() -> list[dict[str, Any]]:
    """Return a best-effort snapshot of process identity and parent metadata."""
    if os.name != "nt":
        raise OSError("The FALCON Windows collector can only run on Windows.")

    processes: dict[int, dict[str, Any]] = {}
    for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "create_time"]):
        try:
            info = proc.info
            pid = info.get("pid")
            if pid is None:
                continue
            processes[pid] = {
                "pid": pid,
                "ppid": info.get("ppid"),
                "name": info.get("name") or "unknown",
                "exe": info.get("exe"),
                "create_time": info.get("create_time"),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return [processes[pid] for pid in sorted(processes)]


def build_process_ancestry(pid: int, inventory: list[dict[str, Any]], max_depth: int = 12) -> list[dict[str, Any]]:
    """Build a bounded child-to-parent chain from a captured process snapshot."""
    by_pid = {item["pid"]: item for item in inventory}
    chain: list[dict[str, Any]] = []
    seen: set[int] = set()
    current = pid
    while current in by_pid and current not in seen and len(chain) < max_depth:
        item = by_pid[current]
        chain.append(item)
        seen.add(current)
        parent = item.get("ppid")
        if not isinstance(parent, int):
            break
        current = parent
    return chain
