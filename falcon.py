"""FALCON Windows-first security monitor. Read-only prototype."""
from __future__ import annotations
import argparse, json, os
from pathlib import Path
from falcon_core.events import JsonlEventStore
from falcon_core.monitor import monitor_processes
from falcon_core.shield_framework import ShieldContext
from falcon_core.shield_modules import build_default_manager

def project_paths():
    root = Path(__file__).resolve().parent
    return root / "logs" / "falcon-events.jsonl", root

def main():
    parser = argparse.ArgumentParser(description="FALCON read-only security monitor")
    parser.add_argument("--list-shields", action="store_true", help="show all 30 shields and implementation state")
    parser.add_argument("--check-shields", action="store_true", help="run implemented read-only shield checks")
    parser.add_argument("--snapshot", action="store_true", help="print a one-time process inventory")
    args = parser.parse_args()
    manager = build_default_manager()
    if args.list_shields:
        for shield, state in manager.inventory():
            print(f"{shield.number:02d}. [{state.upper():16}] {shield.name} — {shield.purpose}")
        print(f"\nRegistered: {manager.count}/30")
        return 0
    log_path, _ = project_paths()
    store = JsonlEventStore(log_path)
    if args.check_shields:
        if os.name != "nt":
            parser.error("Implemented Windows collectors require Windows.")
        print("FALCON SHIELD CHECK | READ-ONLY")
        context = ShieldContext({"event_store": store})
        for number in range(1, 31):
            result = manager.run(number, context)
            print(f"[{result.execution_status.upper()}] {number:02d} {result.shield.name}: {result.message}")
            for finding in result.findings:
                print(f"  - {finding.severity.upper()}: {finding.summary}")
        return 0
    if os.name != "nt":
        parser.error("The current process collector requires Windows.")
    if args.snapshot:
        from falcon_core.windows import collect_process_inventory
        print(json.dumps(collect_process_inventory(), indent=2))
        return 0
    print("FALCON WINDOWS MONITOR v0.3-dev")
    print(f"Mode: READ-ONLY | Event log: {log_path}")
    print("No process termination, quarantine, firewall changes, or network isolation.")
    print("Press Ctrl+C to stop.")
    try:
        monitor_processes(store, emit=lambda event: print(f"[{event.event_type}] {event.summary}"))
    except KeyboardInterrupt:
        print("\n[FALCON] Monitoring stopped.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
