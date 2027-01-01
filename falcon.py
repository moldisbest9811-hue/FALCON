"""FALCON Windows-first security monitor. Read-only prototype."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from falcon_core.events import JsonlEventStore
from falcon_core.monitor import monitor_processes
from falcon_core.shields import SHIELDS, ShieldStatus


def project_paths() -> tuple[Path, Path]:
    root = Path(__file__).resolve().parent
    return root / "logs" / "falcon-events.jsonl", root


def main() -> int:
    parser = argparse.ArgumentParser(description="FALCON read-only security monitor")
    parser.add_argument("--list-shields", action="store_true", help="show the 30-shield roadmap")
    parser.add_argument("--snapshot", action="store_true", help="print a one-time process inventory")
    args = parser.parse_args()

    if args.list_shields:
        for shield in SHIELDS:
            print(f"{shield.number:02d}. [{shield.status.value.upper():7}] {shield.name} — {shield.purpose}")
        return 0

    if os.name != "nt":
        parser.error("The current process collector requires Windows.")

    if args.snapshot:
        from falcon_core.windows import collect_process_inventory
        print(json.dumps(collect_process_inventory(), indent=2))
        return 0

    log_path, _ = project_paths()
    store = JsonlEventStore(log_path)
    print("FALCON WINDOWS MONITOR v0.2")
    print(f"Mode: READ-ONLY | Event log: {log_path}")
    print("No process termination, quarantine, firewall changes, or network isolation.")
    print("Press Ctrl+C to stop.")
    try:
        monitor_processes(store, emit=lambda event: print(
            f"[{event.event_type}] {event.summary}"
        ))
    except KeyboardInterrupt:
        print("\n[FALCON] Monitoring stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
