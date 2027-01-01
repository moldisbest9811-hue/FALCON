"""Default read-only implementations and explicit placeholders for all shields."""
from __future__ import annotations
import os
from .advanced import build_advanced_shields
from .intelligence import assess
from .network import summarize_connection_patterns
from .persistence import collect_startup_entries
from .shield_framework import PlannedShield, ShieldContext, ShieldFinding, ShieldManager, ShieldModule, ShieldRunResult
from .shields import SHIELDS, get_shield
from .system import collect_current_token_elevation, collect_kernel_drivers, collect_process_memory, collect_system_file_signatures
from .windows import collect_process_inventory

class ProcessShield:
    shield = get_shield(1)
    def run(self, context):
        inventory = context.data.get("process_inventory")
        if inventory is None:
            if os.name != "nt": return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            inventory = collect_process_inventory()
        finding = ShieldFinding(1, "informational", "process.inventory_collected",
            f"Collected metadata for {len(inventory)} running processes.", {"process_count": len(inventory)})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only process inventory completed.")

class MemoryShield:
    shield = get_shield(2)
    def run(self, context):
        summary = context.data.get("process_memory")
        if summary is None:
            if os.name != "nt": return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            summary = collect_process_memory()
        finding = ShieldFinding(2, "informational", "memory.process_usage_inventory",
            f"Observed working-set metadata for {summary['process_count']} processes; process memory contents were not inspected.",
            {"process_count": summary["process_count"], "inaccessible_process_count": summary["inaccessible_process_count"],
             "total_rss_bytes": summary["total_rss_bytes"]})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only process memory-usage inventory completed.")

class KernelShield:
    shield = get_shield(3)
    def run(self, context):
        drivers = context.data.get("kernel_drivers")
        if drivers is None:
            if os.name != "nt": return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            drivers = collect_kernel_drivers()
        finding = ShieldFinding(3, "informational", "kernel.driver_inventory",
            f"Inventoried {len(drivers)} Windows driver service records; no kernel memory was inspected.",
            {"driver_count": len(drivers)})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only driver metadata inventory completed.")

class SystemIntegrityShield:
    shield = get_shield(4)
    def run(self, context):
        signatures = context.data.get("system_file_signatures")
        if signatures is None:
            if os.name != "nt": return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            signatures = collect_system_file_signatures()
        statuses = {}
        for item in signatures:
            status = str(item.get("Status", "Unknown"))
            statuses[status] = statuses.get(status, 0) + 1
        finding = ShieldFinding(4, "informational", "integrity.authenticode_inventory",
            f"Collected Authenticode metadata for {len(signatures)} selected Windows binaries. Signature status is not a complete integrity verdict.",
            {"file_count": len(signatures), "signature_status_counts": statuses})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only Windows binary signature inventory completed.")

class PrivilegeShield:
    shield = get_shield(5)
    def run(self, context):
        token = context.data.get("token_elevation")
        if token is None:
            if os.name != "nt": return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            token = collect_current_token_elevation()
        elevated = bool(token.get("falcon_process_is_elevated"))
        finding = ShieldFinding(5, "informational", "privilege.current_process_token",
            f"FALCON is running with an {'elevated' if elevated else 'unelevated'} process token. This does not inventory other users or processes.",
            {"falcon_process_is_elevated": elevated})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only current-process token check completed.")

class PersistenceShield:
    shield = get_shield(20)
    def run(self, context):
        entries = context.data.get("startup_entries")
        if entries is None:
            if os.name != "nt": return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            entries = collect_startup_entries()
        finding = ShieldFinding(20, "informational", "persistence.inventory_collected",
            f"Inventoried {len(entries)} startup entries; no entry was changed.",
            {"entry_count": len(entries), "entries": entries})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only startup inventory completed.")

class BehaviorShield:
    shield = get_shield(21)
    def run(self, context):
        evidence = context.data.get("evidence", [])
        if not isinstance(evidence, (list, tuple)) or not all(isinstance(x, str) for x in evidence):
            return ShieldRunResult(self.shield, "invalid_input", message="evidence must be a list of indicator keys.")
        assessment = assess(evidence)
        finding = ShieldFinding(21, assessment.level, "behavior.risk_assessment",
            f"Evidence score {assessment.score}/100 ({assessment.level}); this is not a malware verdict.",
            {"score": assessment.score, "matched_indicators": list(assessment.matched_indicators),
             "explanations": list(assessment.explanations)})
        return ShieldRunResult(self.shield, "completed", (finding,), "Explainable assessment completed.")

class BlackboxShield:
    shield = get_shield(28)
    def run(self, context):
        store = context.data.get("event_store")
        if store is None or not hasattr(store, "read_all"):
            return ShieldRunResult(self.shield, "needs_event_store", message="Supply the shared JSONL event store.")
        count = len(store.read_all())
        finding = ShieldFinding(28, "informational", "blackbox.log_available",
            f"Shared event log contains {count} recorded events.", {"event_count": count})
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only event-log inspection completed.")

class NetworkInventoryShield:
    def __init__(self, number, data_key, summary_key, description):
        self.shield = get_shield(number)
        self.data_key, self.summary_key, self.description = data_key, summary_key, description
    def run(self, context):
        records = context.data.get(self.data_key)
        if records is None:
            error = context.data.get("collector_errors", {}).get(self.data_key, "collector did not provide data")
            return ShieldRunResult(self.shield, "collector_unavailable", message=f"{self.description}: {error}")
        finding = ShieldFinding(self.shield.number, "informational",
            f"network.{self.summary_key}_collected",
            f"Collected {len(records)} {self.description} records; no network settings were changed.",
            {"record_count": len(records)})
        return ShieldRunResult(self.shield, "completed", (finding,),
            f"Read-only {self.description} inventory completed.")

class IntrusionShield:
    shield = get_shield(14)
    def run(self, context):
        connections = context.data.get("network_connections")
        if connections is None:
            error = context.data.get("collector_errors", {}).get("network_connections", "collector did not provide data")
            return ShieldRunResult(self.shield, "collector_unavailable", message=f"Local connection telemetry: {error}")
        summary = summarize_connection_patterns(connections)
        finding = ShieldFinding(14, "informational", "network.connection_pattern_summary",
            f"Observed {summary['connection_count']} connections across {summary['remote_endpoint_count']} remote endpoints. This is descriptive telemetry, not an intrusion verdict.",
            summary)
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only connection pattern summary completed.")

def build_default_manager() -> ShieldManager:
    implementations: dict[int, ShieldModule] = build_advanced_shields()
    implementations.update({
        1: ProcessShield(), 2: MemoryShield(), 3: KernelShield(),
        4: SystemIntegrityShield(), 5: PrivilegeShield(),
        11: NetworkInventoryShield(11, "firewall_profiles", "firewall_profile", "firewall profile"),
        12: NetworkInventoryShield(12, "dns_cache", "dns_cache", "local DNS cache"),
        13: NetworkInventoryShield(13, "network_connections", "connection", "local network connection"),
        14: IntrusionShield(),
        15: NetworkInventoryShield(15, "local_devices", "local_device", "cached local ARP neighbor"),
        20: PersistenceShield(), 21: BehaviorShield(), 28: BlackboxShield(),
    })
    return ShieldManager([implementations.get(s.number, PlannedShield(s)) for s in SHIELDS])
