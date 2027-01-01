"""Safe, directory-scoped filesystem activity monitoring for FALCON's lab folder.

The monitor records metadata only. It never opens file contents, encrypts, deletes,
quarantines, or blocks files. Paths in events are relative to the watched lab root.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path
import threading
import time
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .events import JsonlEventStore, SecurityEvent


class FileActivityTracker:
    """Rolling-window file activity heuristic with a one-alert cooldown."""
    def __init__(self, window_seconds: float = 10.0,
                 event_threshold: int = 20, path_threshold: int = 15,
                 cooldown_seconds: float = 60.0) -> None:
        if window_seconds <= 0 or event_threshold < 1 or path_threshold < 1:
            raise ValueError("Invalid file activity thresholds.")
        self.window_seconds = window_seconds
        self.event_threshold = event_threshold
        self.path_threshold = path_threshold
        self.cooldown_seconds = cooldown_seconds
        self._events: deque[tuple[float, str, str]] = deque()
        self._last_alert = 0.0
        self._lock = threading.Lock()

    def add(self, operation: str, relative_path: str,
            now: float | None = None) -> tuple[dict, bool]:
        stamp = time.monotonic() if now is None else now
        with self._lock:
            self._events.append((stamp, operation, relative_path))
            cutoff = stamp - self.window_seconds
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()
            relevant = [(op, path) for _, op, path in self._events
                        if op in {"write", "modify", "rename", "delete"}]
            distinct = {path for _, path in relevant}
            counts = {name: sum(1 for op, _ in relevant if op == name)
                      for name in ("write", "modify", "rename", "delete")}
            triggered = (len(relevant) >= self.event_threshold
                         and len(distinct) >= self.path_threshold
                         and stamp - self._last_alert >= self.cooldown_seconds)
            if triggered:
                self._last_alert = stamp
            snapshot = {
                "event_count": len(relevant),
                "distinct_paths": len(distinct),
                "window_seconds": self.window_seconds,
                "operation_counts": counts,
                "rule_id": "FALCON-RW-001",
                "severity": "medium" if triggered else "informational",
            }
            return snapshot, triggered

    def recent(self) -> list[dict]:
        stamp = time.monotonic()
        with self._lock:
            cutoff = stamp - self.window_seconds
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()
            return [{"operation": op, "path": path}
                    for _, op, path in self._events]


class _LabHandler(FileSystemEventHandler):
    def __init__(self, root: Path, store: JsonlEventStore,
                 tracker: FileActivityTracker,
                 notify: Callable[[SecurityEvent], None] | None = None) -> None:
        self.root = root.resolve()
        self.store = store
        self.tracker = tracker
        self.notify = notify

    def _record(self, operation: str, source_path: str) -> None:
        try:
            target = Path(source_path).resolve()
            relative = target.relative_to(self.root).as_posix()
        except (OSError, ValueError):
            return
        if not relative or relative == ".":
            return
        try:
            size = target.stat().st_size if target.is_file() else None
        except OSError:
            size = None
        snapshot, alert = self.tracker.add(operation, relative)
        event = SecurityEvent(
            event_type="file.activity",
            source="lab_file_monitor",
            summary=f"Lab file {operation}: {relative}",
            details={"operation": operation, "path": relative,
                     "size_bytes": size, **snapshot},
        )
        self.store.append(event)
        if self.notify:
            self.notify(event)
        if alert:
            warning = SecurityEvent(
                event_type="ransomware.suspected_activity",
                source="ransomware_shield",
                summary="Rapid file-activity heuristic threshold crossed in the FALCON lab folder.",
                details={**snapshot, "scope": "FALCON lab folder only",
                         "process_attribution": "not available from filesystem events",
                         "recommended_action": "Review the file timeline and identify the responsible process; FALCON has not blocked or changed anything."},
            )
            self.store.append(warning)
            if self.notify:
                self.notify(warning)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._record("write", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._record("modify", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._record("delete", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._record("rename", event.dest_path)


class LabFileMonitor:
    """Watch only the explicitly supplied FALCON lab directory."""
    def __init__(self, folder: str | Path, store: JsonlEventStore,
                 tracker: FileActivityTracker | None = None,
                 notify: Callable[[SecurityEvent], None] | None = None) -> None:
        self.folder = Path(folder).resolve()
        self.folder.mkdir(parents=True, exist_ok=True)
        self.tracker = tracker or FileActivityTracker()
        self.observer = Observer()
        self.observer.schedule(_LabHandler(self.folder, store, self.tracker, notify),
                               str(self.folder), recursive=True)
        self._started = False

    def start(self) -> None:
        if not self._started:
            self.observer.start()
            self._started = True

    def stop(self) -> None:
        if self._started:
            self.observer.stop()
            self.observer.join(timeout=5)
            self._started = False
