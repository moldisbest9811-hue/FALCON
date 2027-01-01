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
- Behavior (21): explainable scoring of supplied indicator keys; no autonomous sensor or trained model.
- Blackbox (28): read-only inspection of shared JSONL event store.

System and network collectors run on demand during --check-shields. Windows may restrict process, driver, and socket visibility. The selected Authenticode checks cover only three binaries and do not compare hashes against a trusted baseline. Driver inventory describes service metadata; it does not prove a driver is safe or malicious. The privilege check describes only FALCON's own process token.

DNS cache, process metadata, and driver paths can be sensitive. Keep reports and logs private. Other shields remain explicit not_implemented placeholders.

## Safety boundaries

- No process memory reading, packet injection, port scanning, remote probing, firewall modification, DNS modification, process termination, quarantine, or network isolation.
- No disabling Microsoft Defender or other endpoint protection.
- Collector failures are reported as unavailable, not as safe/clean.
- Unknown signals are not silently classified as malicious.
- High-impact response requires explicit human approval, audit trails, and rollback.
- Test only on systems and networks you own or administer.
