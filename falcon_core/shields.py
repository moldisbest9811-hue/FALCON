"""Catalog of FALCON's planned defensive shields."""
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
    Shield(2, "Memory Shield", "system", "Inventory process memory usage without reading memory contents.", ShieldStatus.PARTIAL),
    Shield(3, "Kernel Shield", "system", "Inventory Windows driver service metadata; no kernel memory inspection.", ShieldStatus.PARTIAL),
    Shield(4, "System Integrity Shield", "system", "Collect Authenticode metadata for selected Windows binaries.", ShieldStatus.PARTIAL),
    Shield(5, "Privilege Shield", "system", "Inspect the elevation state of the FALCON process token.", ShieldStatus.PARTIAL),
    Shield(6, "Malware Shield", "malware", "Combine signatures, reputation, and static analysis for file scanning."),
    Shield(7, "Ransomware Shield", "malware", "Detect rapid, unusual file activity consistent with ransomware."),
    Shield(8, "Trojan Shield", "malware", "Correlate software identity, provenance, and behavior."),
    Shield(9, "Rootkit Shield", "malware", "Identify inconsistencies and suspicious driver or kernel indicators."),
    Shield(10, "Script Shield", "malware", "Analyze supported script-host activity and suspicious execution patterns.", ShieldStatus.PARTIAL),
    Shield(11, "Firewall Shield", "network", "Audit Windows Firewall state and unexpected rule changes.", ShieldStatus.PARTIAL),
    Shield(12, "DNS Shield", "network", "Identify known-bad destinations and anomalous DNS behavior.", ShieldStatus.PARTIAL),
    Shield(13, "Connection Shield", "network", "Associate network connections with local processes.", ShieldStatus.PARTIAL),
    Shield(14, "Intrusion Shield", "network", "Summarize local connection patterns; no intrusion verdict yet.", ShieldStatus.PARTIAL),
    Shield(15, "Device Shield", "network", "Inventory cached local ARP neighbors; no active network scan.", ShieldStatus.PARTIAL),
    Shield(16, "Credential Shield", "identity", "Detect indicators of unauthorized access to credential resources.", ShieldStatus.PARTIAL),
    Shield(17, "Authentication Shield", "identity", "Analyze Windows authentication and logon events.", ShieldStatus.PARTIAL),
    Shield(18, "Session Shield", "identity", "Monitor unexpected local and remote session activity.", ShieldStatus.PARTIAL),
    Shield(19, "Escalation Shield", "identity", "Correlate privilege changes with process and account activity.", ShieldStatus.PARTIAL),
    Shield(20, "Persistence Shield", "identity", "Audit common startup registry keys and Startup folders.", ShieldStatus.PARTIAL),
    Shield(21, "Behavior Shield", "behavior", "Score supplied evidence with explainable rules; no autonomous model.", ShieldStatus.PARTIAL),
    Shield(22, "Zero-Day Shield", "behavior", "Identify suspicious behavior without relying solely on signatures.", ShieldStatus.PARTIAL),
    Shield(23, "Exploit Shield", "behavior", "Correlate supported exploit and mitigation signals.", ShieldStatus.PARTIAL),
    Shield(24, "Lateral Movement Shield", "behavior", "Identify indicators of unauthorized movement between devices.", ShieldStatus.PARTIAL),
    Shield(25, "Deception Shield", "behavior", "Use harmless decoy resources to alert on unexpected interaction.", ShieldStatus.PARTIAL),
    Shield(26, "Tamper Shield", "recovery", "Verify FALCON components and detect unauthorized configuration changes.", ShieldStatus.PARTIAL),
    Shield(27, "Containment Shield", "recovery", "Coordinate narrowly scoped, approved defensive containment.", ShieldStatus.PARTIAL),
    Shield(28, "Blackbox Shield", "recovery", "Record security events for incident timelines.", ShieldStatus.PARTIAL),
    Shield(29, "Backup Shield", "recovery", "Verify backup availability and integrity.", ShieldStatus.PARTIAL),
    Shield(30, "Recovery Shield", "recovery", "Guide restoration and post-incident validation.", ShieldStatus.PARTIAL),
)

def get_shield(number: int) -> Shield:
    for shield in SHIELDS:
        if shield.number == number: return shield
    raise KeyError(f"Unknown FALCON shield number: {number}")

def shields_by_domain() -> dict[str, tuple[Shield, ...]]:
    domains: dict[str, list[Shield]] = {}
    for shield in SHIELDS: domains.setdefault(shield.domain, []).append(shield)
    return {name: tuple(items) for name, items in domains.items()}
