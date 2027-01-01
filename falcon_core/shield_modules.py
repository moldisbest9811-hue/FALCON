"""Default read-only implementations and explicit placeholders for all shields."""
from __future__ import annotations
import os
from .intelligence import assess
from .network import summarize_connection_patterns
from .persistence import collect_startup_entries
from .shield_framework import PlannedShield, ShieldContext, ShieldFinding, ShieldManager, ShieldModule, ShieldRunResult
from .shields import SHIELDS, get_shield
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
    implementations: dict[int, ShieldModule] = {
        1: ProcessShield(),
        11: NetworkInventoryShield(11, "firewall_profiles", "firewall_profile", "firewall profile"),
        12: NetworkInventoryShield(12, "dns_cache", "dns_cache", "local DNS cache"),
        13: NetworkInventoryShield(13, "network_connections", "connection", "local network connection"),
        14: IntrusionShield(),
        15: NetworkInventoryShield(15, "local_devices", "local_device", "cached local ARP neighbor"),
        20: PersistenceShield(), 21: BehaviorShield(), 28: BlackboxShield(),
    }
    return ShieldManager([implementations.get(s.number, PlannedShield(s)) for s in SHIELDS])
