"""
FALCON WATCHER — CORE MONITOR v0.1
Read-only process and dedicated-folder monitoring.

Run from C:\FALCON with the project's virtual environment activated:
    python falcon_watcher.py

Stop with Ctrl+C.
"""

import logging
import os
import threading
import time

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LAB_DIR = os.path.join(BASE_DIR, "lab_files")
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "falcon.log")

os.makedirs(LAB_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)


class FileMonitor(FileSystemEventHandler):
    def on_any_event(self, event):
        if event.is_directory:
            return

        message = (
            f"FILE EVENT | type={event.event_type} | "
            f"path={event.src_path}"
        )
        logging.info(message)
        print(f"[FILE] {message}")


def monitor_processes(stop_event):
    known_pids = {
        process.info["pid"]
        for process in psutil.process_iter(["pid"])
        if process.info.get("pid") is not None
    }

    print("[FALCON] Process monitoring started.")

    while not stop_event.is_set():
        try:
            for process in psutil.process_iter(["pid", "name", "exe"]):
                info = process.info
                pid = info.get("pid")

                if pid is None or pid in known_pids:
                    continue

                known_pids.add(pid)
                name = info.get("name") or "Unknown"
                exe = info.get("exe") or "Unavailable"

                message = (
                    f"NEW PROCESS | PID={pid} | "
                    f"NAME={name} | EXE={exe}"
                )
                logging.info(message)
                print(f"[PROCESS] {message}")

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        stop_event.wait(1)


def main():
    print("=" * 36)
    print("          FALCON WATCHER")
    print("          CORE MONITOR v0.1")
    print("=" * 36)
    print(f"Monitoring folder: {LAB_DIR}")
    print(f"Log file:          {LOG_FILE}")
    print("Mode:              READ-ONLY")
    print("Press Ctrl+C to stop.\n")

    stop_event = threading.Event()
    observer = Observer()
    observer.schedule(FileMonitor(), LAB_DIR, recursive=True)
    observer.start()

    process_thread = threading.Thread(
        target=monitor_processes,
        args=(stop_event,),
        daemon=True,
    )
    process_thread.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[FALCON] Stopping monitors...")
        stop_event.set()
        observer.stop()

    observer.join()
    process_thread.join(timeout=3)
    print("[FALCON] Monitoring stopped.")


if __name__ == "__main__":
    main()
