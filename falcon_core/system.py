"""Read-only Windows system posture collectors for FALCON."""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import json
import os
import subprocess
from typing import Any
import psutil

def collect_process_memory() -> dict[str, Any]:
    """Summarize visible process working sets; does not inspect process memory."""
    rows = []
    inaccessible = 0
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            memory = proc.memory_info()
            rows.append({"pid": info.get("pid"), "name": info.get("name") or "unknown",
                         "exe": info.get("exe"), "rss_bytes": memory.rss, "vms_bytes": memory.vms})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            inaccessible += 1
    return {"process_count": len(rows), "inaccessible_process_count": inaccessible,
            "total_rss_bytes": sum(row["rss_bytes"] for row in rows), "processes": rows}

def _powershell_json(command: str, timeout: float = 20.0) -> Any:
    """Execute a fixed read-only PowerShell query; no caller-supplied script."""
    if os.name != "nt":
        raise OSError("This collector requires Windows.")
    completed = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
         "-ExecutionPolicy", "Restricted", "-Command", command],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("Windows system inventory query failed.")
    output = completed.stdout.strip()
    if not output:
        return []
    return json.loads(output)

def collect_kernel_drivers() -> list[dict[str, Any]]:
    """Inventory driver service metadata; does not inspect or modify kernel memory."""
    result = _powershell_json(
        "Get-CimInstance Win32_SystemDriver | "
        "Select-Object Name,DisplayName,State,StartMode,PathName | ConvertTo-Json -Compress"
    )
    if result is None: return []
    if isinstance(result, dict): result = [result]
    if not isinstance(result, list): raise ValueError("Unexpected driver inventory response format.")
    keys = ("Name", "DisplayName", "State", "StartMode", "PathName")
    return [{key: row.get(key) for key in keys} for row in result if isinstance(row, dict)]

def collect_system_file_signatures() -> list[dict[str, Any]]:
    """Read Authenticode metadata for a small fixed set of Windows system binaries."""
    command = r"""
$paths = @("$env:windir\System32\ntdll.dll", "$env:windir\System32\kernel32.dll", "$env:windir\System32\kernelbase.dll")
$results = foreach ($p in $paths) {
  if (Test-Path -LiteralPath $p) {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $subject = $null; $thumbprint = $null
    if ($s.SignerCertificate) { $subject = $s.SignerCertificate.Subject; $thumbprint = $s.SignerCertificate.Thumbprint }
    [pscustomobject]@{ Path = $p; Status = [string]$s.Status; Signer = $subject; Thumbprint = $thumbprint }
  }
}
@($results) | ConvertTo-Json -Compress
"""
    result = _powershell_json(command)
    if result is None: return []
    if isinstance(result, dict): result = [result]
    if not isinstance(result, list): raise ValueError("Unexpected Authenticode response format.")
    keys = ("Path", "Status", "Signer", "Thumbprint")
    return [{key: row.get(key) for key in keys} for row in result if isinstance(row, dict)]

def collect_current_token_elevation() -> dict[str, Any]:
    """Read whether this FALCON process token is elevated; no token changes."""
    if os.name != "nt": raise OSError("This collector requires Windows.")
    token = wintypes.HANDLE()
    elevation = wintypes.DWORD()
    returned = wintypes.DWORD()
    token_query, token_elevation_class = 0x0008, 20
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        if not advapi32.GetTokenInformation(token, token_elevation_class, ctypes.byref(elevation),
                                            ctypes.sizeof(elevation), ctypes.byref(returned)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation failed")
        return {"falcon_process_is_elevated": bool(elevation.value)}
    finally:
        kernel32.CloseHandle(token)
