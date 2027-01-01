"""FALCON Windows-first security monitor. Read-only prototype."""
from __future__ import annotations
import argparse, json, os
from pathlib import Path
from falcon_core.advanced import scan_selected_files
from falcon_core.audit import collect_windows_audit_events
from falcon_core.events import JsonlEventStore
from falcon_core.monitor import monitor_processes
from falcon_core.network import collect_connections, collect_dns_cache, collect_firewall_profiles, collect_local_devices
from falcon_core.system import collect_current_token_elevation, collect_kernel_drivers, collect_process_memory, collect_system_file_signatures
from falcon_core.shield_framework import ShieldContext
from falcon_core.shield_modules import build_default_manager
from falcon_core.persistence import collect_startup_entries
from falcon_core.windows import collect_process_inventory

def project_paths():
    root = Path(__file__).resolve().parent
    return root / "logs" / "falcon-events.jsonl", root

def collect_readonly_context():
    context, errors = {}, {}
    try:
        context["process_inventory"] = collect_process_inventory()
        executable_paths = sorted({p["exe"] for p in context["process_inventory"] if p.get("exe")})
        context["file_scan_records"] = scan_selected_files(executable_paths)
    except Exception as exc:
        errors["process_inventory"] = f"{type(exc).__name__}: {exc}"
    try:
        context["startup_entries"] = collect_startup_entries()
    except Exception as exc:
        errors["startup_entries"] = f"{type(exc).__name__}: {exc}"
    collectors = {
        "network_connections": collect_connections,
        "firewall_profiles": collect_firewall_profiles,
        "dns_cache": collect_dns_cache,
        "local_devices": collect_local_devices,
        "process_memory": collect_process_memory,
        "kernel_drivers": collect_kernel_drivers,
        "system_file_signatures": collect_system_file_signatures,
        "token_elevation": collect_current_token_elevation,
    }
    for key, collector in collectors.items():
        try:
            context[key] = collector()
        except Exception as exc:
            context[key] = None
            errors[key] = f"{type(exc).__name__}: {exc}"
    try:
        audit_data = collect_windows_audit_events()
        for key in ("authentication_events", "credential_events", "privilege_events", "session_events"):
            context[key] = audit_data.get(key)
        errors.update(audit_data.get("collector_errors", {}))
    except Exception as exc:
        for key in ("authentication_events", "credential_events", "privilege_events", "session_events"):
            context[key] = None
        errors["windows_audit_events"] = f"{type(exc).__name__}: {exc}"
    context["collector_errors"] = errors
    return context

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
        if os.name != "nt": parser.error("Implemented Windows collectors require Windows.")
        print("FALCON SHIELD CHECK | READ-ONLY")
        data = collect_readonly_context()
        data["event_store"] = store
        for key, error in data.get("collector_errors", {}).items():
            print(f"[COLLECTOR WARNING] {key}: {error}")
        context = ShieldContext(data)
        for number in range(1, 31):
            try:
                result = manager.run(number, context)
                print(f"[{result.execution_status.upper()}] {number:02d} {result.shield.name}: {result.message}")
                for finding in result.findings:
                    print(f"  - {finding.severity.upper()}: {finding.summary}")
            except Exception as exc:
                shield = manager.get(number).shield
                print(f"[ERROR] {number:02d} {shield.name}: shield failed safely ({type(exc).__name__}); remaining shields will continue.")
        return 0
    if os.name != "nt": parser.error("The current process collector requires Windows.")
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
