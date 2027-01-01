"""FALCON desktop console — Windows-first, read-only security monitor."""
from __future__ import annotations

import os
import queue
import threading
import time
import tempfile
from collections import deque
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

from falcon import collect_readonly_context
from falcon_core.events import JsonlEventStore, SecurityEvent
from falcon_core.file_monitor import FileActivityTracker, LabFileMonitor
from falcon_core.shield_framework import ShieldContext
from falcon_core.shield_modules import build_default_manager
from falcon_core.windows import collect_process_inventory
from falcon_core.scanner import quick_scan, smart_scan

APP_NAME = "FALCON"
BG = "#080d16"
PANEL = "#101a2a"
PANEL2 = "#142238"
EDGE = "#20344d"
TEXT = "#e7f1ff"
MUTED = "#8295ad"
CYAN = "#21c8f3"
BLUE = "#2878ff"
GREEN = "#36d69a"
AMBER = "#f3b64d"
RED = "#ff6377"


def app_home() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    root = base / "FALCON"
    root.mkdir(parents=True, exist_ok=True)
    (root / "lab_files").mkdir(exist_ok=True)
    return root


class FalconDesktop:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.home = app_home()
        self.lab_dir = self.home / "lab_files"
        self.store = JsonlEventStore(self.home / "logs" / "falcon-events.jsonl")
        self.manager = build_default_manager()
        self.tracker = FileActivityTracker()
        self.file_monitor: LabFileMonitor | None = None
        self.monitor_thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.events: queue.Queue[SecurityEvent] = queue.Queue()
        self.recent_events: deque[dict] = deque(maxlen=300)
        self.last_results = {}
        self.running = False
        self.current_page = "Overview"
        self.root.title("FALCON | Faster Than the Threat")
        self.root.geometry("1320x820")
        self.root.minsize(1060, 680)
        self.root.configure(bg=BG)
        self._style()
        self._build_shell()
        self._show_page("Overview")
        self._load_existing_events()
        self._refresh_clock()
        self._poll_events()
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=30, borderwidth=0)
        style.configure("Treeview.Heading", background=PANEL2, foreground=CYAN,
                        relief="flat", font=("Segoe UI Semibold", 9))
        style.map("Treeview", background=[("selected", "#1c4261")],
                  foreground=[("selected", "white")])
        style.configure("Vertical.TScrollbar", background=PANEL2,
                        troughcolor=BG, bordercolor=BG, arrowcolor=MUTED)

    def _label(self, parent, text, size=10, color=TEXT, weight="normal"):
        return tk.Label(parent, text=text, bg=parent.cget("bg"), fg=color,
                        font=("Segoe UI", size, weight), anchor="w")

    def _button(self, parent, text, command, primary=False):
        color = BLUE if primary else PANEL2
        fg = "white" if primary else TEXT
        return tk.Button(parent, text=text, command=command, bg=color, fg=fg,
                         activebackground=CYAN, activeforeground="#06101b",
                         relief="flat", bd=0, padx=15, pady=9,
                         font=("Segoe UI Semibold", 9), cursor="hand2")

    def _build_shell(self):
        shell = tk.Frame(self.root, bg=BG)
        shell.pack(fill="both", expand=True)
        side = tk.Frame(shell, bg="#0b1320", width=220)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg="#0b1320")
        brand.pack(fill="x", padx=18, pady=(24, 25))
        emblem = tk.Canvas(brand, width=46, height=46, bg="#0b1320",
                           highlightthickness=0)
        emblem.pack(side="left")
        emblem.create_polygon(23, 2, 43, 10, 40, 31, 23, 44, 6, 31, 3, 10,
                              fill="#102c46", outline=CYAN, width=2)
        emblem.create_polygon(11, 26, 21, 11, 35, 16, 25, 21, 35, 28, 22, 34,
                              fill="#dceeff", outline=CYAN, width=1)
        name = tk.Frame(brand, bg="#0b1320")
        name.pack(side="left", padx=10)
        tk.Label(name, text="FALCON", bg="#0b1320", fg=TEXT,
                 font=("Segoe UI Black", 17)).pack(anchor="w")
        tk.Label(name, text="SECURITY CONSOLE", bg="#0b1320", fg=CYAN,
                 font=("Segoe UI", 7, "bold")).pack(anchor="w")
        tk.Label(side, text="OPERATIONS", bg="#0b1320", fg=MUTED,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=20, pady=(0, 9))
        self.nav_buttons = {}
        for page, symbol in [("Overview", "◈"), ("30 Shields", "⬡"),
                             ("Live Activity", "⌁"), ("Event Log", "▤"),
                             ("Settings", "⚙")]:
            b = tk.Button(side, text=f"  {symbol}    {page}", anchor="w",
                          command=lambda p=page: self._show_page(p),
                          bg="#0b1320", fg=MUTED, activebackground=PANEL2,
                          activeforeground=TEXT, relief="flat", bd=0,
                          padx=16, pady=13, font=("Segoe UI Semibold", 10),
                          cursor="hand2")
            b.pack(fill="x", padx=10, pady=2)
            self.nav_buttons[page] = b
        spacer = tk.Frame(side, bg="#0b1320")
        spacer.pack(fill="both", expand=True)
        tk.Label(side, text="DEFENSIVE MODE  •  READ ONLY", bg="#0b1320",
                 fg=GREEN, font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=18, pady=(0, 5))
        tk.Label(side, text="Faster Than the Threat.", bg="#0b1320",
                 fg=MUTED, font=("Segoe UI", 8)).pack(anchor="w", padx=18, pady=(0, 20))

        main = tk.Frame(shell, bg=BG)
        main.pack(side="left", fill="both", expand=True)
        top = tk.Frame(main, bg=BG, height=68)
        top.pack(fill="x", padx=28, pady=(15, 8))
        top.pack_propagate(False)
        self.page_title = tk.Label(top, text="OVERVIEW", bg=BG, fg=TEXT,
                                   font=("Segoe UI Semibold", 18))
        self.page_title.pack(side="left", anchor="center")
        self.clock = tk.Label(top, text="", bg=BG, fg=MUTED,
                              font=("Consolas", 10))
        self.clock.pack(side="right", padx=10)
        self.status_dot = tk.Label(top, text="●  SYSTEM IDLE", bg=BG, fg=AMBER,
                                   font=("Segoe UI Semibold", 9))
        self.status_dot.pack(side="right", padx=22)
        self.content = tk.Frame(main, bg=BG)
        self.content.pack(fill="both", expand=True, padx=28, pady=(0, 24))

    def _card(self, parent, title, value, hint, accent=CYAN):
        card = tk.Frame(parent, bg=PANEL, highlightbackground=EDGE,
                        highlightthickness=1, padx=17, pady=14)
        tk.Label(card, text=title.upper(), bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(card, text=value, bg=PANEL, fg=accent,
                 font=("Segoe UI Semibold", 23)).pack(anchor="w", pady=(7, 0))
        tk.Label(card, text=hint, bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 0))
        return card

    def _section(self, parent, title, subtitle=None):
        head = tk.Frame(parent, bg=BG)
        head.pack(fill="x", pady=(13, 8))
        tk.Label(head, text=title, bg=BG, fg=TEXT,
                 font=("Segoe UI Semibold", 12)).pack(side="left")
        if subtitle:
            tk.Label(head, text=subtitle, bg=BG, fg=MUTED,
                     font=("Segoe UI", 8)).pack(side="right")
        return head

    def _show_page(self, page):
        self.current_page = page
        self.page_title.config(text=page.upper())
        for name, button in self.nav_buttons.items():
            button.config(bg=PANEL2 if name == page else "#0b1320",
                          fg=CYAN if name == page else MUTED)
        for child in self.content.winfo_children():
            child.destroy()
        if page == "Overview":
            self._overview()
        elif page == "30 Shields":
            self._shields_page()
        elif page == "Live Activity":
            self._activity_page()
        elif page == "Event Log":
            self._log_page()
        else:
            self._settings_page()

    def _overview(self):
        hero = tk.Frame(self.content, bg=PANEL, highlightbackground=EDGE,
                        highlightthickness=1, padx=22, pady=18)
        hero.pack(fill="x")
        left = tk.Frame(hero, bg=PANEL)
        left.pack(side="left", fill="both", expand=True)
        tk.Label(left, text="DEFEND. DETECT. UNDERSTAND.", bg=PANEL, fg=CYAN,
                 font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(left, text="Your endpoint.\nUnder observation.",
                 bg=PANEL, fg=TEXT, justify="left",
                 font=("Segoe UI Semibold", 22)).pack(anchor="w", pady=(8, 5))
        tk.Label(left, text="FALCON monitors selected Windows telemetry and a dedicated lab folder.",
                 bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")
        actions = tk.Frame(hero, bg=PANEL)
        actions.pack(side="right", padx=10)
        self._button(actions, "▶  RUN SECURITY CHECK", self._run_check, True).pack(fill="x", pady=5)
        self._button(actions, "⚡  QUICK SCAN", lambda: self._run_scan("quick"), True).pack(fill="x", pady=5)
        self._button(actions, "◈  SMART SCAN", lambda: self._run_scan("smart")).pack(fill="x", pady=5)
        self.monitor_button = self._button(actions, "◉  START LIVE MONITORING",
                                           self._toggle_monitor)
        self.monitor_button.pack(fill="x", pady=5)
        self._button(actions, "OPEN LAB FOLDER", self._open_lab).pack(fill="x", pady=5)
        self._button(actions, "⚡  RUN SAFE LAB DEMO", self._run_safe_demo).pack(fill="x", pady=5)

        cards = tk.Frame(self.content, bg=BG)
        cards.pack(fill="x", pady=14)
        self.card_values = {}
        for title, key, val, hint, accent in [
            ("Shield Modules", "shields", "30", "Registered in FALCON", CYAN),
            ("Last Check", "last", "Not run", "Run a fresh assessment", AMBER),
            ("Live Events", "events", str(len(self.recent_events)), "Recent events in local log", GREEN),
            ("Monitoring", "monitor", "OFFLINE", "Lab folder + process telemetry", AMBER),
        ]:
            c = self._card(cards, title, val, hint, accent)
            c.pack(side="left", fill="both", expand=True, padx=(0, 10))
            self.card_values[key] = c.winfo_children()[1]

        self._section(self.content, "SHIELD READINESS", "Select 30 Shields for module details")
        self.shield_summary = tk.Frame(self.content, bg=BG)
        self.shield_summary.pack(fill="both", expand=True)
        self._render_shield_summary()

        note = tk.Label(self.content,
            text="PROTOTYPE NOTICE  •  FALCON is experimental software, not a replacement for Microsoft Defender or a production EDR.",
            bg=BG, fg=AMBER, font=("Segoe UI", 8), anchor="w")
        note.pack(fill="x", pady=(10, 0))

    def _render_shield_summary(self):
        for child in self.shield_summary.winfo_children():
            child.destroy()
        groups = [("SYSTEM", range(1, 6)), ("MALWARE", range(6, 11)),
                  ("NETWORK", range(11, 16)), ("IDENTITY", range(16, 21)),
                  ("BEHAVIOR", range(21, 26)), ("RECOVERY", range(26, 31))]
        for idx, (title, nums) in enumerate(groups):
            col = idx % 3
            row = idx // 3
            box = tk.Frame(self.shield_summary, bg=PANEL, padx=12, pady=9,
                           highlightbackground=EDGE, highlightthickness=1)
            box.grid(row=row, column=col, sticky="nsew", padx=(0, 9), pady=5)
            tk.Label(box, text=title, bg=PANEL, fg=CYAN,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w")
            names = [self.manager.get(n).shield.name.replace(" Shield", "") for n in nums]
            tk.Label(box, text="  •  ".join(names), bg=PANEL, fg=TEXT,
                     font=("Segoe UI", 8), wraplength=280, justify="left").pack(anchor="w", pady=(5, 0))
        for c in range(3):
            self.shield_summary.grid_columnconfigure(c, weight=1)

    def _shields_page(self):
        self._section(self.content, "ALL 30 DEFENSIVE SHIELDS",
                      "Status is based on the latest local check")
        wrap = tk.Frame(self.content, bg=PANEL, highlightbackground=EDGE,
                        highlightthickness=1)
        wrap.pack(fill="both", expand=True)
        cols = ("number", "name", "domain", "status", "purpose")
        tree = ttk.Treeview(wrap, columns=cols, show="headings")
        self.shield_tree = tree
        tree.bind("<Double-1>", self._show_shield_details)
        widths = {"number": 55, "name": 205, "domain": 100, "status": 130, "purpose": 570}
        for col, title in zip(cols, ["ID", "SHIELD", "DOMAIN", "LATEST STATUS", "CAPABILITY / SCOPE"]):
            tree.heading(col, text=title)
            tree.column(col, width=widths[col], anchor="w")
        y = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=y.set)
        tree.pack(side="left", fill="both", expand=True, padx=8, pady=8)
        y.pack(side="right", fill="y", pady=8)
        for shield, state in self.manager.inventory():
            result = self.last_results.get(shield.number)
            status = result.execution_status.upper() if result else ("NOT CHECKED" if state == "partial" else "PLANNED")
            tree.insert("", "end", values=(f"{shield.number:02d}", shield.name,
                       shield.domain.upper(), status, shield.purpose))
        self._section(self.content, "IMPLEMENTATION TRANSPARENCY")
        tk.Label(self.content,
            text="A registered module is not necessarily a complete detector. NEEDS_INPUT means its required telemetry is unavailable; PLANNED means no implementation exists yet.",
            bg=BG, fg=MUTED, wraplength=950, justify="left",
            font=("Segoe UI", 9)).pack(anchor="w")

    def _activity_page(self):
        self._section(self.content, "LIVE TELEMETRY",
                      "Process starts + file metadata inside the FALCON lab folder")
        bar = tk.Frame(self.content, bg=BG)
        bar.pack(fill="x", pady=(0, 8))
        self._button(bar, "START MONITOR", self._start_monitor, True).pack(side="left", padx=(0, 8))
        self._button(bar, "STOP MONITOR", self._stop_monitor).pack(side="left", padx=(0, 8))
        self._button(bar, "OPEN LAB FOLDER", self._open_lab).pack(side="left", padx=(0, 8))
        self._button(bar, "RUN SAFE FILE DEMO", self._run_safe_demo, True).pack(side="left")
        self.activity_text = tk.Text(self.content, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                                     relief="flat", font=("Consolas", 9), wrap="word",
                                     padx=14, pady=12, height=24)
        self.activity_text.pack(fill="both", expand=True)
        self.activity_text.tag_configure("alert", foreground=RED)
        self.activity_text.tag_configure("file", foreground=CYAN)
        self.activity_text.tag_configure("process", foreground=GREEN)
        self.activity_text.insert("end", "Live activity appears here when monitoring is started.\n")
        for event in list(self.recent_events)[-80:]:
            self._append_activity(event)

    def _log_page(self):
        self._section(self.content, "BLACKBOX EVENT LOG",
                      "Local JSONL audit trail — stored on this device")
        bar = tk.Frame(self.content, bg=BG)
        bar.pack(fill="x", pady=(0, 8))
        self._button(bar, "REFRESH", self._refresh_logs).pack(side="left", padx=(0, 8))
        self._button(bar, "OPEN LOG DIRECTORY", self._open_logs).pack(side="left")
        self.log_text = tk.Text(self.content, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                                relief="flat", font=("Consolas", 9), wrap="none",
                                padx=14, pady=12)
        self.log_text.pack(fill="both", expand=True)
        self._refresh_logs()

    def _settings_page(self):
        self._section(self.content, "APPLICATION CONFIGURATION")
        info = [
            ("Application data", str(self.home)),
            ("Event log", str(self.store.path)),
            ("Dedicated lab folder", str(self.lab_dir)),
            ("Monitoring scope", "Process creation metadata + lab folder file metadata only"),
            ("Response policy", "READ ONLY — no process termination, quarantine, firewall edits, or network isolation"),
            ("File heuristic", "20 relevant changes across 15 distinct paths inside 60 seconds; heuristic only"),
        ]
        for label, value in info:
            row = tk.Frame(self.content, bg=PANEL, padx=16, pady=12,
                           highlightbackground=EDGE, highlightthickness=1)
            row.pack(fill="x", pady=4)
            tk.Label(row, text=label.upper(), bg=PANEL, fg=CYAN,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w")
            tk.Label(row, text=value, bg=PANEL, fg=TEXT, justify="left",
                     wraplength=950, font=("Segoe UI", 9)).pack(anchor="w", pady=(4, 0))
        self._section(self.content, "SAFETY")
        tk.Label(self.content,
            text="Keep the VM isolated for simulations. FALCON does not disable or replace Microsoft Defender. Filesystem events do not identify the responsible process. Alerts are heuristic and can be false positives.",
            bg=BG, fg=AMBER, wraplength=950, justify="left",
            font=("Segoe UI", 9)).pack(anchor="w")

    def _run_check(self):
        if getattr(self, "_checking", False):
            return
        self._checking = True
        self.status_dot.config(text="●  CHECK RUNNING", fg=CYAN)
        threading.Thread(target=self._check_worker, daemon=True).start()

    def _run_scan(self, scan_type):
        if getattr(self, "_scanning", False):
            return
        self._scanning = True
        self.status_dot.config(text=f"●  {scan_type.upper()} SCAN RUNNING", fg=CYAN)
        threading.Thread(target=self._scan_worker, args=(scan_type,), daemon=True).start()

    def _scan_worker(self, scan_type):
        try:
            result = quick_scan() if scan_type == "quick" else smart_scan()
            self.store.append(SecurityEvent(
                event_type=f"scan.{scan_type}.complete", source="falcon_scanner",
                summary=f"{scan_type.title()} scan completed with {len(result['findings'])} review indicator(s).",
                details={"roots_checked": result.get("roots_checked", []),
                         "processes_reviewed": result.get("processes_reviewed"),
                         "findings": result["findings"], "read_only": True}))
            self.root.after(0, lambda result=result: self._scan_complete(result))
        except Exception as exc:
            reason = type(exc).__name__
            self.root.after(0, lambda reason=reason: self._scan_failed(reason))

    def _scan_complete(self, result):
        self._scanning = False
        findings = result.get("findings", [])
        scan_type = result.get("scan_type", "security")
        self.status_dot.config(text=f"●  {scan_type.upper()} SCAN COMPLETE", fg=GREEN)
        if findings:
            lines = [f"Potentially suspicious indicators: {len(findings)}", "",
                     "FALCON has not confirmed these items are malware.", ""]
            for item in findings[:12]:
                lines.append(f"• {item.get('kind', 'indicator')}: {item.get('path', 'unknown path')}")
                lines.append(f"  {item.get('explanation', 'Review this item.')}")
            if len(findings) > 12:
                lines.append(f"\n...and {len(findings) - 12} more indicator(s).")
            messagebox.showwarning("THREATS DETECTED", "\n".join(lines))
        else:
            messagebox.showinfo("FALCON scan complete",
                "No suspicious indicators were found in the locations and metadata FALCON checked. This is not proof that the device is clean.")
        if self.current_page == "Event Log":
            self._refresh_logs()

    def _scan_failed(self, reason):
        self._scanning = False
        self.status_dot.config(text="●  SCAN FAILED", fg=RED)
        messagebox.showerror("FALCON scan failed", f"Scan could not complete ({reason}).")

    def _check_worker(self):
        try:
            data = collect_readonly_context()
            data["file_activity"] = self.tracker.recent()
            data["file_activity_window_seconds"] = self.tracker.window_seconds
            data["event_store"] = self.store
            context = ShieldContext(data)
            results = {}
            for number in range(1, 31):
                try:
                    results[number] = self.manager.run(number, context)
                except Exception as exc:
                    from falcon_core.shield_framework import ShieldRunResult
                    shield = self.manager.get(number).shield
                    results[number] = ShieldRunResult(shield, "error",
                        message=f"Shield failed safely: {type(exc).__name__}")
            self.root.after(0, lambda: self._check_complete(results, data.get("collector_errors", {})))
        except Exception as exc:
            reason = type(exc).__name__
            self.root.after(0, lambda reason=reason: self._check_failed(reason))
 
    def _check_complete(self, results, errors):
        self._checking = False
        self.last_results = results
        self.status_dot.config(text="●  CHECK COMPLETE", fg=GREEN)
        if self.current_page == "Overview" and self.card_values["last"].winfo_exists():
            self.card_values["last"].config(text=time.strftime("%H:%M:%S"))
        if self.current_page == "30 Shields":
            self._show_page("30 Shields")
        elif self.current_page == "Overview":
            self._render_shield_summary()
        completed = sum(1 for r in results.values() if r.execution_status == "completed")
        warning_text = ", ".join(errors.keys()) if errors else "none"
        self._notify(f"Check complete: {completed}/30 modules returned results.")
        messagebox.showinfo("FALCON security check",
            f"Completed modules: {completed}/30\\nCollector warnings: {len(errors)}\\n{warning_text}\\n\\nA completed inventory is not a guarantee that the device is clean.")
 
    def _check_failed(self, reason):
        self._checking = False
        self.status_dot.config(text="●  CHECK FAILED", fg=RED)
        messagebox.showerror("FALCON check failed", f"Security check could not complete ({reason}).")
 
    def _toggle_monitor(self):
        self._stop_monitor() if self.running else self._start_monitor()
 
    def _start_monitor(self):
        if self.running:
            return
        self.stop_event.clear()
        self.file_monitor = LabFileMonitor(self.lab_dir, self.store, self.tracker,
                                           notify=lambda e: self.events.put(e))
        self.file_monitor.start()
        self.monitor_thread = threading.Thread(target=self._process_loop, daemon=True)
        self.monitor_thread.start()
        self.running = True
        if hasattr(self, "monitor_button") and self.monitor_button.winfo_exists():
            self.monitor_button.config(text="■  STOP LIVE MONITORING")
        self.status_dot.config(text="●  LIVE MONITORING", fg=GREEN)
        if self.current_page == "Overview" and self.card_values["monitor"].winfo_exists():
            self.card_values["monitor"].config(text="ACTIVE")
        self._notify("Monitoring started. File watch is restricted to the dedicated FALCON lab folder.")
 
    def _stop_monitor(self):
        if not self.running:
            return
        self.stop_event.set()
        if self.file_monitor:
            self.file_monitor.stop()
            self.file_monitor = None
        self.running = False
        if hasattr(self, "monitor_button") and self.monitor_button.winfo_exists():
            self.monitor_button.config(text="◉  START LIVE MONITORING")
        self.status_dot.config(text="●  SYSTEM IDLE", fg=AMBER)
        if self.current_page == "Overview" and self.card_values["monitor"].winfo_exists():
            self.card_values["monitor"].config(text="OFFLINE")
        self._notify("Live monitoring stopped.")
 
    def _process_loop(self):
        try:
            baseline = {(p["pid"], p.get("create_time")) for p in collect_process_inventory()}
        except Exception:
            baseline = set()
        while not self.stop_event.wait(2.0):
            try:
                rows = collect_process_inventory()
                for proc in rows:
                    identity = (proc["pid"], proc.get("create_time"))
                    if identity in baseline:
                        continue
                    baseline.add(identity)
                    event = SecurityEvent(
                        event_type="process.observed", source="process_shield",
                        summary=f"Observed process {proc.get('name')} (PID {proc.get('pid')}).",
                        details={"process": proc, "scope": "local process metadata"},
                    )
                    self.store.append(event)
                    self.events.put(event)
            except Exception as exc:
                self.events.put(SecurityEvent("collector.warning", "process_monitor",
                    f"Process inventory warning: {type(exc).__name__}", {}))
 
    def _poll_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                row = {"event_type": event.event_type, "source": event.source,
                       "summary": event.summary, "details": event.details,
                       "timestamp": event.timestamp}
                self.recent_events.append(row)
                if self.current_page == "Overview" and self.card_values["events"].winfo_exists():
                    self.card_values["events"].config(text=str(len(self.recent_events)))
                if hasattr(self, "activity_text") and self.current_page == "Live Activity":
                    self._append_activity(row)
                if event.event_type == "ransomware.suspected_activity":
                    self.status_dot.config(text="●  REVIEW ALERT", fg=RED)
                    messagebox.showwarning(
                        "THREATS DETECTED",
                        "FALCON detected a rapid burst of file activity in its dedicated lab folder.\n\n"
                        "This is a behavioral warning, not proof of ransomware. Review the event timeline; "
                        "FALCON has not blocked or changed any files."
                    )
        except queue.Empty:
            pass
        self.root.after(250, self._poll_events)
 
    def _append_activity(self, row):
        if not hasattr(self, "activity_text"):
            return
        tag = "alert" if "ransomware" in row.get("event_type", "") else (
              "file" if row.get("event_type") == "file.activity" else "process")
        self.activity_text.insert("end", f"[{row.get('timestamp','')}] {row.get('summary','')}\n", tag)
        self.activity_text.see("end")
 

    def _show_shield_details(self, event=None):
        if not hasattr(self, "shield_tree"):
            return
        selected = self.shield_tree.selection()
        if not selected:
            return
        values = self.shield_tree.item(selected[0], "values")
        if not values:
            return
        number = int(values[0])
        shield = self.manager.get(number).shield
        result = self.last_results.get(number)
        lines = [f"{shield.name}", "", shield.purpose, ""]
        if result:
            lines += [f"Latest status: {result.execution_status.upper()}",
                      result.message or "No additional details."]
            lines += [f"• {f.severity.upper()}: {f.summary}" for f in result.findings]
        else:
            lines += ["Latest status: NOT RUN", "Run a security check to collect current evidence."]
        messagebox.showinfo(f"FALCON | {shield.name}", "\\n".join(lines))

    def _run_safe_demo(self):
        if not self.running:
            messagebox.showwarning("Monitoring is off",
                "Start live monitoring first so FALCON can observe the lab activity.")
            return
        if not messagebox.askyesno("Run harmless lab simulation",
            "FALCON will create 20 small disposable text files inside its own lab folder, modify them, then remove only that temporary test folder.\\n\\nNo encryption, malware, network activity, or personal files are involved. Continue?"):
            return
        threading.Thread(target=self._safe_demo_worker, daemon=True).start()
        self._notify("Safe lab simulation running...")

    def _safe_demo_worker(self):
        try:
            with tempfile.TemporaryDirectory(prefix="falcon_demo_", dir=str(self.lab_dir)) as temp:
                folder = Path(temp)
                for index in range(20):
                    target = folder / f"sample_{index:02d}.txt"
                    target.write_text("FALCON harmless lab fixture\\n", encoding="utf-8")
                    target.write_text("FALCON harmless modified fixture\\n", encoding="utf-8")
                    time.sleep(0.04)
            event = SecurityEvent("lab.simulation_complete", "lab_simulator",
                "Harmless file-activity simulation completed; only generated temporary files were removed.", {})
            self.store.append(event)
            self.events.put(event)
        except Exception as exc:
            event = SecurityEvent("lab.simulation_error", "lab_simulator",
                f"Harmless lab simulation failed ({type(exc).__name__}).", {})
            self.store.append(event)
            self.events.put(event)

    def _load_existing_events(self):
        try:
            for row in self.store.read_all()[-300:]:
                self.recent_events.append(row)
        except Exception:
            pass
 
    def _refresh_logs(self):
        if not hasattr(self, "log_text"):
            return
        self.log_text.delete("1.0", "end")
        try:
            rows = self.store.read_all()
            for row in rows[-1000:]:
                self.log_text.insert("end", f"{row.get('timestamp','')}  {row.get('event_type','')}  {row.get('summary','')}\n")
            self.log_text.insert("end", f"\nDisplayed {min(len(rows), 1000)} of {len(rows)} events.\n")
        except Exception as exc:
            self.log_text.insert("end", f"Unable to read event log: {type(exc).__name__}\n")
 
    def _open_lab(self):
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        os.startfile(str(self.lab_dir))
 
    def _open_logs(self):
        self.store.path.parent.mkdir(parents=True, exist_ok=True)
        os.startfile(str(self.store.path.parent))
 
    def _notify(self, message):
        self.status_dot.config(text="●  " + message[:70], fg=CYAN)
 
    def _refresh_clock(self):
        self.clock.config(text=time.strftime("%Y-%m-%d   %H:%M:%S"))
        self.root.after(1000, self._refresh_clock)
 
    def _close(self):
        self._stop_monitor()
        self.root.destroy()


def main():
    if os.name != "nt":
        print("FALCON Desktop currently requires Windows.")
        return 2
    root = tk.Tk()
    try:
        app = FalconDesktop(root)
        root.mainloop()
    except Exception as exc:
        messagebox.showerror("FALCON startup error",
                             f"FALCON could not start ({type(exc).__name__}).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
