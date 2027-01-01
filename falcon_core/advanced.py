"""Conservative, evidence-driven implementations for the remaining FALCON shields.

These analyzers never modify files, processes, accounts, firewall rules, or networks.
They consume narrowly scoped records supplied by local collectors or test fixtures.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Callable

from .intelligence import assess
from .shield_framework import ShieldContext, ShieldFinding, ShieldRunResult
from .shields import get_shield


def hash_file(path: str | Path, max_bytes: int = 256 * 1024 * 1024) -> dict[str, Any]:
    """Hash one caller-selected regular file, with a hard size bound."""
    target = Path(path)
    info = target.stat()
    if not target.is_file():
        raise ValueError("Target is not a regular file.")
    if info.st_size > max_bytes:
        raise ValueError("File exceeds the configured scan size limit.")
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": str(target), "size_bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "sha256": digest.hexdigest()}


def scan_selected_files(paths: list[str], trusted_hashes: set[str] | None = None) -> list[dict[str, Any]]:
    """Hash only explicit paths; no recursive or whole-disk scanning."""
    trusted = {value.lower() for value in (trusted_hashes or set())}
    results = []
    for path in paths[:256]:
        try:
            row = hash_file(path)
            row["trusted_hash_match"] = row["sha256"].lower() in trusted
            results.append(row)
        except (OSError, ValueError) as exc:
            results.append({"path": str(path), "error": type(exc).__name__})
    return results


def _event_id(event: dict[str, Any]) -> int:
    try:
        return int(event.get("event_id", 0))
    except (TypeError, ValueError):
        return 0


def _finding(number: int, severity: str, code: str, summary: str,
             details: dict[str, Any] | None = None) -> ShieldFinding:
    return ShieldFinding(number, severity, code, summary, details or {})


def _need(number: int, key: str) -> ShieldRunResult:
    return ShieldRunResult(get_shield(number), "needs_input",
        message=f"Waiting for the {key} collector or an explicit test fixture; no clean verdict was inferred.")


class EvidenceShield:
    """Small shield adapter; each detector has an explicit input contract."""
    def __init__(self, number: int, required_key: str,
                 detector: Callable[[dict[str, Any]], tuple[list[ShieldFinding], str]]) -> None:
        self.shield = get_shield(number)
        self.required_key = required_key
        self.detector = detector

    def run(self, context: ShieldContext) -> ShieldRunResult:
        if self.required_key not in context.data:
            return _need(self.shield.number, self.required_key)
        findings, message = self.detector(context.data)
        return ShieldRunResult(self.shield, "completed", tuple(findings), message)


def _malware(data):
    rows = data["file_scan_records"]
    matched = [r for r in rows if r.get("trusted_hash_match") is True]
    findings = [_finding(6, "high", "malware.trusted_hash_match",
        "A scanned file matched a caller-supplied trusted malicious-hash set.",
        {"path": r.get("path"), "sha256": r.get("sha256")}) for r in matched]
    if not findings:
        findings = [_finding(6, "informational", "malware.file_hash_inventory",
            f"Hashed {len(rows)} explicitly selected files; no trusted hash match was supplied or observed.",
            {"scanned_count": len(rows), "errors": sum("error" in r for r in rows)})]
    return findings, "Selected-file hash scan completed; this is not a full antivirus scan."


def _ransomware(data):
    events = data["file_activity"]
    rewrites = [e for e in events if e.get("operation") in {"write", "modify", "rename", "delete"}]
    paths = {e.get("path") for e in rewrites if e.get("path")}
    if len(rewrites) >= 20 and len(paths) >= 15:
        f = _finding(7, "medium", "ransomware.rapid_file_activity",
            "A burst of file changes crossed the configured heuristic threshold; review the process and file timeline.",
            {"event_count": len(rewrites), "distinct_paths": len(paths), "window_seconds": data.get("file_activity_window_seconds", 60)})
    else:
        f = _finding(7, "informational", "ransomware.file_activity_observed",
            f"Observed {len(rewrites)} relevant file activity events across {len(paths)} paths; no threshold was crossed.",
            {"event_count": len(rewrites), "distinct_paths": len(paths)})
    return [f], "File-activity heuristic completed; no files were blocked or changed."


def _trojan(data):
    rows = data["file_scan_records"]
    suspicious = []
    for row in rows:
        path = str(row.get("path", "")).lower().replace("/", "\\")
        user_writable = any(token in path for token in ("\\appdata\\", "\\temp\\", "\\downloads\\"))
        if user_writable:
            suspicious.append({"path": row.get("path"), "sha256": row.get("sha256"),
                               "trusted_hash_match": row.get("trusted_hash_match", False)})
    f = _finding(8, "low" if suspicious else "informational", "trojan.provenance_review",
        f"{len(suspicious)} selected executable/file paths are in commonly user-writable locations; location alone does not prove a Trojan.",
        {"items": suspicious[:50], "review_required": bool(suspicious)})
    return [f], "Software provenance heuristic completed; no file was quarantined."


def _rootkit(data):
    rows = data["kernel_drivers"]
    unusual = [r for r in rows if not r.get("PathName") or
               ("\\windows\\system32\\drivers\\" not in str(r.get("PathName", "")).lower()
                and not str(r.get("PathName", "")).lower().startswith("\\systemroot\\system32\\drivers\\"))]
    f = _finding(9, "low" if unusual else "informational", "rootkit.driver_path_review",
        f"Reviewed {len(rows)} driver records; {len(unusual)} have missing or non-standard driver paths requiring review. This is not rootkit detection.",
        {"review_items": unusual[:50]})
    return [f], "Driver metadata review completed; kernel memory was not inspected."


def _script(data):
    hosts = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
    rows = [p for p in data["process_inventory"] if str(p.get("name", "")).lower() in hosts]
    f = _finding(10, "informational", "script.host_inventory",
        f"Observed {len(rows)} processes using recognized script-capable hosts; names alone are not suspicious.",
        {"processes": [{"pid": p.get("pid"), "name": p.get("name"), "exe": p.get("exe")} for p in rows[:100]]})
    return [f], "Script-host inventory completed; command lines and script contents were not collected."


def _credential(data):
    events = data["credential_events"]
    relevant = [e for e in events if _event_id(e) in {4656, 4663, 4673, 4674}]
    f = _finding(16, "informational", "credential.audit_event_inventory",
        f"Received {len(relevant)} credential-sensitive object/privilege audit events; event presence alone is not proof of credential theft.",
        {"event_count": len(relevant), "audit_policy_dependent": True})
    return [f], "Credential-access audit telemetry summarized; no credentials were read."


def _authentication(data):
    events = data["authentication_events"]
    failed = sum(_event_id(e) == 4625 for e in events)
    successful = sum(int(e.get("event_id", 0)) == 4624 for e in events)
    f = _finding(17, "informational", "authentication.logon_summary",
        f"Summarized {successful} successful and {failed} failed Windows logon events.",
        {"successful_logons": successful, "failed_logons": failed})
    return [f], "Authentication event summary completed; no account state was changed."


def _session(data):
    events = data["session_events"]
    relevant = [e for e in events if int(e.get("event_id", 0)) in {21, 22, 23, 24, 25, 40}]
    f = _finding(18, "informational", "session.remote_session_summary",
        f"Received {len(relevant)} Remote Desktop session lifecycle events.",
        {"event_count": len(relevant)})
    return [f], "Session event summary completed; no session was terminated."


def _escalation(data):
    events = data["privilege_events"]
    special = [e for e in events if int(e.get("event_id", 0)) in {4672, 4673, 4674}]
    f = _finding(19, "informational", "privilege.audit_event_summary",
        f"Received {len(special)} special-privilege use audit events; these require account/process context.",
        {"event_count": len(special)})
    return [f], "Privilege-use audit summary completed; no privilege was changed."


def _zero_day(data):
    signals = data["correlated_signals"]
    result = assess(signals)
    f = _finding(22, result.level, "zero_day.behavioral_signal_correlation",
        f"Correlated {len(result.matched_indicators)} recognized behavior indicators (score {result.score}/100); this cannot establish a zero-day exploit.",
        {"score": result.score, "matched_indicators": list(result.matched_indicators),
         "explanations": list(result.explanations)})
    return [f], "Behavioral correlation completed; no signature-independent zero-day guarantee is implied."


def _exploit(data):
    events = data["exploit_events"]
    f = _finding(23, "informational", "exploit.mitigation_event_inventory",
        f"Received {len(events)} caller-supplied exploit-protection or mitigation events.",
        {"event_count": len(events), "source": "caller-supplied telemetry"})
    return [f], "Exploit-mitigation event inventory completed; exploit prevention was not performed."


def _lateral(data):
    connections = data["network_connections"]
    auth = data.get("authentication_events", [])
    remote_logons = [e for e in auth if int(e.get("event_id", 0)) == 4624 and
                     str(e.get("logon_type", "")) in {"3", "10"}]
    remote_ports = {445, 3389, 5985, 5986}
    candidates = [c for c in connections if c.get("remote_port") in remote_ports and c.get("remote_address")]
    f = _finding(24, "informational", "lateral.remote_activity_correlation",
        f"Observed {len(candidates)} connections on common SMB/RDP/WinRM ports and {len(remote_logons)} network/remote-interactive logons; this is not proof of lateral movement.",
        {"candidate_connections": len(candidates), "remote_logon_events": len(remote_logons)})
    return [f], "Local lateral-movement indicators summarized; no remote host was contacted."


def _deception(data):
    events = data["decoy_events"]
    f = _finding(25, "high" if events else "informational", "deception.decoy_access",
        f"Observed {len(events)} accesses to explicitly configured FALCON decoy resources.",
        {"event_count": len(events), "events": events[:25]})
    return [f], "Decoy access review completed; no decoy was deployed or modified."


def _tamper(data):
    expected = data["integrity_manifest"]
    mismatches = []
    for item in expected:
        path, wanted = item.get("path"), str(item.get("sha256", "")).lower()
        try:
            actual = hash_file(path)["sha256"].lower()
            if actual != wanted:
                mismatches.append({"path": path, "expected": wanted, "actual": actual})
        except (OSError, ValueError, TypeError) as exc:
            mismatches.append({"path": path, "error": type(exc).__name__})
    f = _finding(26, "high" if mismatches else "informational", "tamper.manifest_verification",
        f"Verified {len(expected)} manifest entries; {len(mismatches)} mismatches or unreadable files require review.",
        {"checked_count": len(expected), "mismatches": mismatches[:50]})
    return [f], "Read-only component manifest verification completed."


def _containment(data):
    requests = data["containment_requests"]
    proposals = [{"target": r.get("target"), "reason": r.get("reason"),
                  "requires_explicit_approval": True, "action_taken": False} for r in requests[:25]]
    f = _finding(27, "informational", "containment.approval_queue",
        f"Prepared {len(proposals)} containment proposals; FALCON did not terminate processes, block traffic, or isolate devices.",
        {"proposals": proposals})
    return [f], "Containment proposal review completed; response actions are not implemented."


def _backup(data):
    entries = data["backup_manifest"]
    checked, failed = 0, []
    for item in entries:
        try:
            actual = hash_file(item["path"])["sha256"].lower()
            checked += 1
            if actual != str(item.get("sha256", "")).lower():
                failed.append(item["path"])
        except (OSError, ValueError, KeyError, TypeError):
            failed.append(item.get("path", "<missing path>"))
    f = _finding(29, "high" if failed else "informational", "backup.integrity_check",
        f"Checked {checked} backup files; {len(failed)} missing, unreadable, oversized, or mismatched entries.",
        {"checked_count": checked, "problem_paths": failed[:50]})
    return [f], "Backup manifest integrity check completed; no backup was created or restored."


def _recovery(data):
    checks = data["recovery_checks"]
    missing = [str(name) for name, passed in checks.items() if not passed]
    f = _finding(30, "medium" if missing else "informational", "recovery.readiness_review",
        f"Reviewed {len(checks)} recovery readiness checks; {len(missing)} are not confirmed.",
        {"checks": checks, "unconfirmed": missing, "restore_performed": False})
    return [f], "Recovery readiness review completed; no restore or system change was performed."


def build_advanced_shields():
    return {
        6: EvidenceShield(6, "file_scan_records", _malware),
        7: EvidenceShield(7, "file_activity", _ransomware),
        8: EvidenceShield(8, "file_scan_records", _trojan),
        9: EvidenceShield(9, "kernel_drivers", _rootkit),
        10: EvidenceShield(10, "process_inventory", _script),
        16: EvidenceShield(16, "credential_events", _credential),
        17: EvidenceShield(17, "authentication_events", _authentication),
        18: EvidenceShield(18, "session_events", _session),
        19: EvidenceShield(19, "privilege_events", _escalation),
        22: EvidenceShield(22, "correlated_signals", _zero_day),
        23: EvidenceShield(23, "exploit_events", _exploit),
        24: EvidenceShield(24, "network_connections", _lateral),
        25: EvidenceShield(25, "decoy_events", _deception),
        26: EvidenceShield(26, "integrity_manifest", _tamper),
        27: EvidenceShield(27, "containment_requests", _containment),
        29: EvidenceShield(29, "backup_manifest", _backup),
        30: EvidenceShield(30, "recovery_checks", _recovery),
    }
