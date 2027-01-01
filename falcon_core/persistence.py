"""Read-only inventory of common Windows startup locations.

Command contents are never returned or logged: startup command lines can
contain credentials or other sensitive arguments.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any


def collect_startup_entries() -> list[dict[str, Any]]:
    if os.name != "nt":
        raise OSError("Persistence inventory currently requires Windows.")

    import winreg

    entries: list[dict[str, Any]] = []
    registry_locations = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
    )
    for hive, subkey, label in registry_locations:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                index = 0
                while True:
                    try:
                        name, command, _kind = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    digest = hashlib.sha256(str(command).encode("utf-8", errors="replace")).hexdigest()
                    entries.append({
                        "kind": "registry",
                        "location": label,
                        "name": str(name),
                        "command_sha256": digest,
                    })
        except OSError:
            continue

    startup_dirs = []
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("PROGRAMDATA")
    if appdata:
        startup_dirs.append(("user_startup", Path(appdata) / "Microsoft/Windows/Start Menu/Programs/Startup"))
    if programdata:
        startup_dirs.append(("common_startup", Path(programdata) / "Microsoft/Windows/Start Menu/Programs/Startup"))
    for label, directory in startup_dirs:
        try:
            for item in directory.iterdir():
                try:
                    if item.is_file() or item.is_dir():
                        entries.append({
                            "kind": "startup_folder",
                            "location": label,
                            "name": item.name,
                            "is_directory": item.is_dir(),
                        })
                except OSError:
                    continue
        except OSError:
            continue
    return entries
