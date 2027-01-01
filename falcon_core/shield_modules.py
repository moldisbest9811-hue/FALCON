"""Default read-only implementations and explicit placeholders for all shields."""
from __future__ import annotations

import os

from .intelligence import assess
from .persistence import collect_startup_entries
from .shield_framework import (
    PlannedShield, ShieldContext, ShieldFinding, ShieldManager, ShieldModule,
    ShieldRunResult,
)
from .shields import SHIELDS, get_shield
from .windows import collect_process_inventory


class ProcessShield:
    shield = get_shield(1)

    def run(self, context: ShieldContext) -> ShieldRunResult:
        inventory = context.data.get("process_inventory")
        if inventory is None:
            if os.name != "nt":
                return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            inventory = collect_process_inventory()
        finding = ShieldFinding(
            1, "informational", "process.inventory_collected",
            f"Collected metadata for {len(inventory)} running processes.",
            {"process_count": len(inventory)},
        )
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only process inventory completed.")


class PersistenceShield:
    shield = get_shield(20)

    def run(self, context: ShieldContext) -> ShieldRunResult:
        entries = context.data.get("startup_entries")
        if entries is None:
            if os.name != "nt":
                return ShieldRunResult(self.shield, "unsupported", message="Windows-only collector.")
            entries = collect_startup_entries()
        finding = ShieldFinding(
            20, "informational", "persistence.inventory_collected",
            f"Inventoried {len(entries)} startup entries; no entry was changed.",
            {"entry_count": len(entries), "entries": entries},
        )
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only startup inventory completed.")


class BehaviorShield:
    shield = get_shield(21)

    def run(self, context: ShieldContext) -> ShieldRunResult:
        evidence = context.data.get("evidence", [])
        if not isinstance(evidence, (list, tuple)) or not all(isinstance(x, str) for x in evidence):
            return ShieldRunResult(self.shield, "invalid_input", message="evidence must be a list of indicator keys.")
        assessment = assess(evidence)
        finding = ShieldFinding(
            21, assessment.level, "behavior.risk_assessment",
            f"Evidence score {assessment.score}/100 ({assessment.level}); this is not a malware verdict.",
            {"score": assessment.score, "matched_indicators": list(assessment.matched_indicators),
             "explanations": list(assessment.explanations)},
        )
        return ShieldRunResult(self.shield, "completed", (finding,), "Explainable assessment completed.")


class BlackboxShield:
    shield = get_shield(28)

    def run(self, context: ShieldContext) -> ShieldRunResult:
        store = context.data.get("event_store")
        if store is None or not hasattr(store, "read_all"):
            return ShieldRunResult(self.shield, "needs_event_store", message="Supply the shared JSONL event store.")
        count = len(store.read_all())
        finding = ShieldFinding(
            28, "informational", "blackbox.log_available",
            f"Shared event log contains {count} recorded events.",
            {"event_count": count},
        )
        return ShieldRunResult(self.shield, "completed", (finding,), "Read-only event-log inspection completed.")


def build_default_manager() -> ShieldManager:
    """Create all 30 modules; unfinished shields remain explicit placeholders."""
    implementations: dict[int, ShieldModule] = {
        1: ProcessShield(),
        20: PersistenceShield(),
        21: BehaviorShield(),
        28: BlackboxShield(),
    }
    modules = [implementations.get(shield.number, PlannedShield(shield)) for shield in SHIELDS]
    return ShieldManager(modules)
