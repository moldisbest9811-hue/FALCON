# FALCON 30-Shield Architecture

FALCON is Windows-first. Thirty shield modules share a common lifecycle and telemetry pipeline. Each shield has a stable number, domain, purpose, and honest implementation state.

## Shared architecture

1. Least-privilege collectors gather local telemetry.
2. Event normalization stores structured observations.
3. Shield manager dispatches shared context by stable shield number.
4. Intelligence correlates evidence and returns explainable findings.
5. Future policy/response components may request approval for narrowly scoped actions. No response actions are implemented.
6. Blackbox and recovery preserve evidence and support validated restoration.

## Current read-only modules

- Process (1): process inventory, live polling, bounded ancestry.
- Memory (2): per-process working-set and virtual-memory metadata. No process memory contents are read.
- Kernel (3): Windows driver service metadata via CIM. No kernel memory inspection or driver verdict.
- System Integrity (4): Authenticode metadata for three selected Windows binaries. No trusted hash baseline; not a complete integrity verdict.
- Privilege (5): elevation state of the FALCON process token only.
- Firewall (11): Windows Firewall profile state and default actions; no rules are changed.
- DNS (12): local DNS client cache; no external lookups or reputation verdicts.
- Connection (13): visible local TCP/UDP sockets associated with PID/process name.
- Intrusion (14): descriptive counts of connections, remote endpoints, and per-process endpoint fan-out. No maliciousness verdict.
- Device (15): local ARP neighbor cache only; no network scan or probe.
- Persistence (20): common Run/RunOnce registry values and Startup-folder metadata. Registry command values are SHA-256 hashed.
- Malware (6): bounded SHA-256 inventory of explicitly selected process executable paths; trusted-hash matches only when a trusted set is explicitly supplied.
- Ransomware (7): conservative burst heuristic over supplied file-activity batches; no live event source is wired yet.
- Trojan (8): user-writable executable path review; weak contextual signal only.
- Rootkit (9): driver service path metadata review; no kernel memory inspection.
- Script (10): script-capable process-host inventory; no command-line or script-content capture.
- Credential (16), Authentication (17), Session (18), Escalation (19): summarize supplied Windows audit-event records; event-log collection is not yet wired into the CLI.
- Behavior (21): explainable scoring of supplied indicator keys; no autonomous sensor or trained model.
- Zero-Day (22), Exploit (23): summarize supplied behavior and mitigation signals; no exploit/zero-day guarantee.
- Lateral Movement (24): correlate local SMB/RDP/WinRM connections with supplied remote-logon records; authentication collection is not yet wired into the CLI.
- Deception (25): summarize supplied decoy-access events; no decoy deployment yet.
- Tamper (26): compare explicit file hashes to a caller-supplied manifest; no protected baseline provisioning yet.
- Containment (27): prepare approval-required proposals only; no response action is implemented.
- Blackbox (28): read-only inspection of shared JSONL event store.
- Backup (29): verify caller-supplied backup file manifests; does not create backups.
- Recovery (30): report caller-supplied recovery readiness checks; does not restore systems.
  
Advanced analyzers return `needs_input` when their required evidence is unavailable. The CLI currently supplies process executable hashes and selected process/driver/network/persistence metadata. The other advanced inputs require future collectors or explicit test fixtures.

System and network collectors run on demand during --check-shields. Windows may restrict process, driver, and socket visibility. The selected Authenticode checks cover only three binaries and do not compare hashes against a trusted baseline. Driver inventory describes service metadata; it does not prove a driver is safe or malicious. The privilege check describes only FALCON's own process token.

DNS cache, process metadata, and driver paths can be sensitive. Keep reports and logs private. Some advanced shields now have evidence-driven analyzers but still require telemetry collectors; they report needs_input rather than claiming a clean result. No placeholder is represented as a full antivirus, EDR, or autonomous response capability.

## Safety boundaries

- No process memory reading, packet injection, port scanning, remote probing, firewall modification, DNS modification, process termination, quarantine, or network isolation.
- No disabling Microsoft Defender or other endpoint protection.
- Collector failures are reported as unavailable, not as safe/clean.
- Unknown signals are not silently classified as malicious.
- High-impact response requires explicit human approval, audit trails, and rollback.
- Test only on systems and networks you own or administer.


### Windows audit telemetry

FALCON can query a bounded, recent window of Windows Security and Remote Desktop session event metadata. It retains event IDs, timestamps, log names, and logon type only; it does not retain event messages, usernames, command lines, or credential material. Collection depends on Windows audit policy, event-log availability, and the current account's permissions. Missing or inaccessible logs produce `needs_input`/collector warnings rather than a clean security verdict.
