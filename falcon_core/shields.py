"""Catalog of FALCON's planned defensive shields.

A catalog entry is not a claim that the capability is implemented. Statuses
make that distinction explicit and keep the roadmap honest.
"""
from dataclasses import dataclass
from enum import Enum


class ShieldStatus(str, Enum):
    ACTIVE = "active"
    PARTIAL = "partial"
    PLANNED = "planned"


@dataclass(frozen=True)
class Shield:
    number: int
    name: str
    domain: str
    purpose: str
    status: ShieldStatus = ShieldStatus.PLANNED


SHIELDS: tuple[Shield, ...] = (
    Shield(1, "Process Shield", "system", "Observe process creation and metadata.", ShieldStatus.PARTIAL),
    Shield(2, "Memory Shield", "system", "Collect supported indicators of suspicious memory behavior."),
    Shield(3, "Kernel Shield", "system", "Monitor supported Windows kernel and driver security signals."),
    Shield(4, "System Integrity Shield", "system", "Compare selected system files with trusted baselines."),
    Shield(5, "Privilege Shield", "system", "Monitor privilege and elevation events."),
    Shield(6, "Malware Shield", "malware", "Combine signatures, reputation, and static analysis for file scanning."),
    Shield(7, "Ransomware Shield", "malware", "Detect rapid, unusual file activity consistent with ransomware."),
    Shield(8, "Trojan Shield", "malware", "Correlate software identity, provenance, and behavior."),
    Shield(9, "Rootkit Shield", "malware", "Identify inconsistencies and suspicious driver or kernel indicators."),
    Shield(10, "Script Shield", "malware", "Analyze supported script-host activity and suspicious execution patterns."),
    Shield(11, "Firewall Shield", "network", "Audit Windows Firewall state and unexpected rule changes."),
    Shield(12, "DNS Shield", "network", "Identify known-bad destinations and anomalous DNS behavior."),
    Shield(13, "Connection Shield", "network", "Associate network connections with local processes."),
    Shield(14, "Intrusion Shield", "network", "Detect suspicious connection patterns and network activity."),
    Shield(15, "Device Shield", "network", "Inventory devices on networks the operator is authorized to monitor."),
    Shield(16, "Credential Shield", "identity", "Detect indicators of unauthorized access to credential resources."),
    Shield(17, "Authentication Shield", "identity", "Analyze Windows authentication and logon events."),
    Shield(18, "Session Shield", "identity", "Monitor unexpected local and remote session activity."),
    Shield(19, "Escalation Shield", "identity", "Correlate privilege changes with process and account activity."),
    Shield(20, "Persistence Shield", "identity", "Audit startup entries, services, and scheduled tasks.", ShieldStatus.PARTIAL),
    Shield(21, "Behavior Shield", "behavior", "Build explainable baselines and detect unusual behavior.", ShieldStatus.PARTIAL),
    Shield(22, "Zero-Day Shield", "behavior", "Identify suspicious behavior without relying solely on signatures."),
    Shield(23, "Exploit Shield", "behavior", "Correlate supported exploit and mitigation signals."),
    Shield(24, "Lateral Movement Shield", "behavior", "Identify indicators of unauthorized movement between devices."),
    Shield(25, "Deception Shield", "behavior", "Use harmless decoy resources to alert on unexpected interaction."),
    Shield(26, "Tamper Shield", "recovery", "Verify FALCON components and detect unauthorized configuration changes."),
    Shield(27, "Containment Shield", "recovery", "Coordinate narrowly scoped, approved defensive containment."),
    Shield(28, "Blackbox Shield", "recovery", "Record security events for incident timelines.", ShieldStatus.PARTIAL),
    Shield(29, "Backup Shield", "recovery", "Verify backup availability and integrity."),
    Shield(30, "Recovery Shield", "recovery", "Guide restoration and post-incident validation."),
)


def get_shield(number: int) -> Shield:
    """Return a shield by its stable number."""
    for shield in SHIELDS:
        if shield.number == number:
            return shield
    raise KeyError(f"Unknown FALCON shield number: {number}")


def shields_by_domain() -> dict[str, tuple[Shield, ...]]:
    """Group the catalog by domain without changing its stable ordering."""
    domains: dict[str, list[Shield]] = {}
    for shield in SHIELDS:
        domains.setdefault(shield.domain, []).append(shield)
    return {name: tuple(items) for name, items in domains.items()}
