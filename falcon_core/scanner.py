"""Bounded, read-only FALCON quick and smart scans.

These checks identify review-worthy indicators; they are not a malware signature engine.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Iterable

import psutil

MAX_FILES = 1200
MAX_DEPTH = 3
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd",
                       ".ps1", ".vbs", ".js", ".hta", ".msi"}
DOCUMENT_SUFFIXES = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg",
                     ".png", ".txt", ".rtf"}


def default_scan_roots() -> list[Path]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData/Roaming"))
    program_data = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
    return [
        home / "Downloads",
        Path(tempfile.gettempdir()),
        appdata / "Microsoft/Windows/Start Menu/Programs/Startup",
        program_data / "Microsoft/Windows/Start Menu/Programs/Startup",
    ]


def _scan_roots(roots: Iterable[str | Path]) -> tuple[list[dict], int]:
    findings: list[dict] = []
    seen = 0
    for raw_root in roots:
        root = Path(raw_root)
        if not root.is_dir():
            continue
        root_depth = len(root.parts)
        for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
            current_path = Path(current)
            depth = len(current_path.parts) - root_depth
            dirs[:] = [d for d in dirs if not (current_path / d).is_symlink()]
            if depth >= MAX_DEPTH:
                dirs[:] = []
            for filename in files:
                if seen >= MAX_FILES:
                    return findings, seen
                seen += 1
                path = current_path / filename
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    suffix = path.suffix.lower()
                    if suffix not in EXECUTABLE_SUFFIXES:
                        continue
                    size = path.stat().st_size
                    if size > 128 * 1024 * 1024:
                        continue
                    # A document-looking double extension is a review indicator, not proof.
                    prior_suffix = Path(path.stem).suffix.lower()
                    disguised = prior_suffix in DOCUMENT_SUFFIXES
                    startup = "startup" in str(path).lower()
                    findings.append({
                        "kind": "double_extension" if disguised else
                                "startup_executable" if startup else "executable_in_user_location",
                        "severity": "review",
                        "path": str(path),
                        "size_bytes": size,
                        "explanation": (
                            "Executable suffix follows a document-like suffix; verify the file source."
                            if disguised else
                            "Executable is present in a Startup location; verify whether you recognize it."
                            if startup else
                            "Executable found in a commonly user-writable scan location; location alone is not malicious."
                        ),
                    })
                except OSError:
                    continue
    return findings, seen


def quick_scan(roots: Iterable[str | Path] | None = None) -> dict:
    """Inspect a bounded set of common user-writable and Startup locations."""
    selected = list(roots) if roots is not None else default_scan_roots()
    findings, files_reviewed = _scan_roots(selected)
    return {"scan_type": "quick", "roots_checked": [str(p) for p in selected],
            "files_reviewed": files_reviewed,
            "findings": findings, "read_only": True}


def smart_scan(roots: Iterable[str | Path] | None = None,
               process_rows: list[dict] | None = None) -> dict:
    """Run the bounded quick scan plus a metadata-only review of running processes."""
    selected = list(roots) if roots is not None else default_scan_roots()
    findings, files_reviewed = _scan_roots(selected)
    if process_rows is None:
        process_rows = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                process_rows.append(proc.info)
            except (psutil.Error, OSError):
                continue
    checked = 0
    for row in process_rows[:1000]:
        checked += 1
        exe = row.get("exe")
        if not exe:
            continue
        try:
            resolved = Path(exe)
            low = str(resolved).lower().replace("/", "\\")
            if any(token in low for token in ("\\appdata\\local\\temp\\",
                                               "\\downloads\\",
                                               "\\startup\\")):
                findings.append({
                    "kind": "process_from_user_writable_location",
                    "severity": "review",
                    "path": str(resolved),
                    "pid": row.get("pid"),
                    "process": row.get("name"),
                    "explanation": "Running process image is in a commonly user-writable location; verify its origin.",
                })
        except (OSError, TypeError, ValueError):
            continue
    return {"scan_type": "smart", "roots_checked": [str(p) for p in selected],
            "files_reviewed": files_reviewed, "processes_reviewed": checked, "findings": findings, "read_only": True}
