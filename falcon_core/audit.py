"""Minimal, read-only Windows audit event collection.

Only event IDs, timestamps, log names, and logon type are retained. Event messages,
usernames, command lines, and credential material are deliberately excluded.
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any


def classify_security_events(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Split sanitized Security-log metadata into shield-specific inputs."""
    authentication = [row for row in rows if row.get("event_id") in {4624, 4625}]
    credential = [row for row in rows if row.get("event_id") in {4656, 4663, 4673, 4674}]
    privilege = [row for row in rows if row.get("event_id") in {4672, 4673, 4674}]
    return {
        "authentication_events": authentication,
        "credential_events": credential,
        "privilege_events": privilege,
    }


def _run_event_query(script: str, timeout: float = 20.0) -> list[dict[str, Any]]:
    completed = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
         "-ExecutionPolicy", "Restricted", "-Command", script],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("Windows event-log query failed or access was denied.")
    output = completed.stdout.strip()
    if not output:
        return []
    parsed = json.loads(output)
    if parsed is None:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        raise ValueError("Unexpected Windows event-log response.")
    return [row for row in parsed if isinstance(row, dict)]


def collect_windows_audit_events(hours: int = 24, max_events: int = 1000) -> dict[str, Any]:
    """Collect a bounded, sanitized set of recent Windows audit event metadata."""
    if os.name != "nt":
        raise OSError("Windows audit collection requires Windows.")
    if not 1 <= hours <= 168 or not 1 <= max_events <= 5000:
        raise ValueError("Audit collection bounds are outside the allowed range.")

    security_script = (
        "$ids=@(4624,4625,4656,4663,4672,4673,4674); "
        "$start=(Get-Date).AddHours(-" + str(hours) + "); "
        "Get-WinEvent -FilterHashtable @{LogName='Security';Id=$ids;StartTime=$start} "
        "-MaxEvents " + str(max_events) + " -ErrorAction Stop | ForEach-Object { "
        "$x=[xml]$_.ToXml(); $lt=$null; "
        "foreach($d in $x.Event.EventData.Data){if($d.Name -eq 'LogonType'){$lt=[string]$d.'#text'}}; "
        "[pscustomobject]@{event_id=[int]$_.Id; timestamp=$_.TimeCreated.ToUniversalTime().ToString('o'); "
        "log_name='Security'; logon_type=$lt} } | ConvertTo-Json -Compress"
    )
    session_script = (
        "$ids=@(21,22,23,24,25,40); "
        "$start=(Get-Date).AddHours(-" + str(hours) + "); "
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';"
        "Id=$ids;StartTime=$start} -MaxEvents " + str(max_events) + " -ErrorAction Stop | "
        "Select-Object @{Name='event_id';Expression={[int]$_.Id}},"
        "@{Name='timestamp';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}},"
        "@{Name='log_name';Expression={$_.LogName}} | ConvertTo-Json -Compress"
    )

    result: dict[str, Any] = {
        "authentication_events": None,
        "credential_events": None,
        "privilege_events": None,
        "session_events": None,
        "collector_errors": {},
    }
    try:
        result.update(classify_security_events(_run_event_query(security_script)))
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        result["collector_errors"]["security_audit_events"] = f"{type(exc).__name__}: {exc}"
    try:
        result["session_events"] = _run_event_query(session_script)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        result["collector_errors"]["session_events"] = f"{type(exc).__name__}: {exc}"
    return result
