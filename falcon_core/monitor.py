"""Read-only process polling monitor that emits structured FALCON events."""
from __future__ import annotations

import time
from typing import Callable

from .events import JsonlEventStore, SecurityEvent
from .windows import collect_process_inventory, build_process_ancestry


def monitor_processes(
    store: JsonlEventStore,
    emit: Callable[[SecurityEvent], None] | None = None,
    interval: float = 1.0,
    stop_after: float | None = None,
) -> None:
    """Record processes created after startup, including bounded ancestry.

    The first snapshot is a baseline and is not reported as new activity.
    Polling can miss short-lived processes. PID plus creation time is used as
    the observed identity so PID reuse does not silently merge two processes.
    """
    if interval <= 0:
        raise ValueError("interval must be greater than zero")
    initial = collect_process_inventory()
    known = {
        (item["pid"], item.get("create_time"))
        for item in initial
    }
    started = time.monotonic()

    def publish(event: SecurityEvent) -> None:
        store.append(event)
        if emit:
            emit(event)

    while True:
        inventory = collect_process_inventory()
        for item in inventory:
            identity = (item["pid"], item.get("create_time"))
            if identity in known:
                continue
            known.add(identity)
            ancestry = build_process_ancestry(item["pid"], inventory)
            publish(SecurityEvent(
                event_type="process.observed",
                source="process_shield",
                summary=f"Observed process {item['name']} (PID {item['pid']}).",
                details={"process": item, "ancestry": ancestry},
            ))
        if stop_after is not None and time.monotonic() - started >= stop_after:
            return
        time.sleep(interval)
