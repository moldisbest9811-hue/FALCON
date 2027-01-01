"""Read-only Windows network telemetry collectors for FALCON."""
from __future__ import annotations
import ipaddress, json, os, re, socket, subprocess
from typing import Any
import psutil

def collect_connections() -> list[dict[str, Any]]:
    rows = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return rows
    for conn in connections:
        local, remote = conn.laddr, conn.raddr
        try:
            process_name = psutil.Process(conn.pid).name() if conn.pid else None
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            process_name = None
        rows.append({
            "pid": conn.pid, "process_name": process_name,
            "family": "ipv6" if conn.family == socket.AF_INET6 else "ipv4",
            "type": "tcp" if conn.type == socket.SOCK_STREAM else "udp",
            "local_address": getattr(local, "ip", None) if local else None,
            "local_port": getattr(local, "port", None) if local else None,
            "remote_address": getattr(remote, "ip", None) if remote else None,
            "remote_port": getattr(remote, "port", None) if remote else None,
            "status": conn.status,
        })
    return rows

def _powershell_json(command: str, timeout: float = 12.0) -> Any:
    if os.name != "nt":
        raise OSError("This collector requires Windows.")
    completed = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
         "-ExecutionPolicy", "Restricted", "-Command", command],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("Windows PowerShell query failed.")
    output = completed.stdout.strip()
    if not output:
        return []
    return json.loads(output)

def collect_firewall_profiles() -> list[dict[str, Any]]:
    result = _powershell_json(
        "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,"
        "DefaultOutboundAction | ConvertTo-Json -Compress"
    )
    if isinstance(result, dict): result = [result]
    if not isinstance(result, list): raise ValueError("Unexpected firewall response format.")
    keys = ("Name", "Enabled", "DefaultInboundAction", "DefaultOutboundAction")
    return [{key: row.get(key) for key in keys} for row in result if isinstance(row, dict)]

def collect_dns_cache() -> list[dict[str, Any]]:
    result = _powershell_json(
        "Get-DnsClientCache | Select-Object Entry,RecordName,Data,Type,Status,"
        "TimeToLive | ConvertTo-Json -Compress"
    )
    if isinstance(result, dict): result = [result]
    if not isinstance(result, list): raise ValueError("Unexpected DNS response format.")
    keys = ("Entry", "RecordName", "Data", "Type", "Status", "TimeToLive")
    return [{key: row.get(key) for key in keys} for row in result if isinstance(row, dict)]

def parse_arp_table(output: str) -> list[dict[str, str]]:
    found = {}
    pattern = re.compile(
        r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(dynamic|static)\s*$",
        re.IGNORECASE,
    )
    for line in output.splitlines():
        match = pattern.match(line)
        if not match: continue
        address, mac, kind = match.groups()
        try: ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError: continue
        found[address] = {"ip_address": address, "mac_address": mac.lower(), "type": kind.lower()}
    return list(found.values())

def collect_local_devices() -> list[dict[str, str]]:
    if os.name != "nt": raise OSError("This collector requires Windows.")
    completed = subprocess.run(["arp.exe", "-a"], capture_output=True, text=True, timeout=8.0, check=False)
    if completed.returncode != 0: raise RuntimeError("Local ARP table query failed.")
    return parse_arp_table(completed.stdout)

def summarize_connection_patterns(connections: list[dict[str, Any]]) -> dict[str, Any]:
    remote_endpoints = {(row.get("remote_address"), row.get("remote_port"))
                        for row in connections if row.get("remote_address")}
    by_pid: dict[str, set[tuple[str, int | None]]] = {}
    for row in connections:
        pid, address = row.get("pid"), row.get("remote_address")
        if pid is not None and address:
            by_pid.setdefault(str(pid), set()).add((address, row.get("remote_port")))
    return {
        "connection_count": len(connections),
        "remote_endpoint_count": len(remote_endpoints),
        "process_count_with_remote_connections": len(by_pid),
        "highest_remote_endpoint_count_for_one_process": max((len(x) for x in by_pid.values()), default=0),
    }
