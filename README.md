# FALCON

**Faster Than the Threat.**

FALCON is an experimental, defensive, Windows-first endpoint security project.

## Current status

**Prototype v0.3 development — not production security software.**

Implemented read-only capabilities:
- Process inventory, live process observation, and bounded process ancestry.
- Memory Shield: per-process working-set and virtual-memory usage metadata; it does not read process memory contents.
- Kernel Shield: inventory of Windows driver service metadata; it does not inspect kernel memory or validate driver safety.
- System Integrity Shield: Authenticode status metadata for three selected Windows system binaries; this is not a trusted baseline or complete integrity verdict.
- Privilege Shield: reports whether the FALCON process token is elevated; it does not inspect other processes or users.
- Structured security events and local JSON Lines recording.
- Shared registry and lifecycle contract for all 30 shield modules.
- Persistence inventory for common Run/RunOnce keys and Startup folders; command contents are hashed rather than retained.
- Firewall Shield: reads Windows Firewall profile state only.
- DNS Shield: reads the local DNS client cache only; it does not query external threat intelligence.
- Connection Shield: associates visible local TCP/UDP sockets with process metadata using psutil.
- Device Shield: parses the local ARP neighbor cache; it does not scan or probe the LAN.
- Intrusion Shield: summarizes connection counts and endpoint fan-out. These are descriptive observations, not intrusion verdicts.
- Behavior Shield: scores supplied indicator keys; it is not an autonomous sensor or trained model.
- Blackbox Shield: reads the shared local JSONL event store.
- Malware Shield: SHA-256 hashes at most 256 explicitly selected running-process executable paths, with a 256 MiB per-file limit. No malware verdict is possible without a trusted hash set.
- Trojan Shield: flags selected executable paths in common user-writable folders for review only; location is not a malware verdict.
- Rootkit Shield: reviews driver service path metadata for missing/non-standard paths; no kernel memory inspection or rootkit verdict.
- Script Shield: inventories selected script-capable process hosts by executable name; command lines and script contents are not collected.
- Ransomware Shield: evaluates supplied file-activity event batches using a conservative burst heuristic; a live filesystem event collector is not yet wired into the CLI.
- Credential, Authentication, Session, and Escalation Shields: query a bounded recent window of Windows Security and Remote Desktop session event metadata. Collection depends on audit policy, log availability, and permissions; messages and usernames are not retained.
- Zero-Day and Exploit Shields: analyze supplied behavior/mitigation signals; no zero-day or exploit prevention claim.
- Lateral Movement Shield: correlates local connections with collected remote-logon metadata; this remains a candidate indicator, not proof of lateral movement.
- Deception Shield: evaluates supplied decoy-access events; decoy deployment/monitoring is not yet implemented.
- Tamper Shield: verifies explicit SHA-256 manifests; trusted manifest creation/protection is not yet implemented.
- Containment Shield: creates approval-required action proposals only; it does not execute them.
- Backup Shield: verifies explicit backup file manifests; it does not create backups.
- Recovery Shield: reports supplied recovery-readiness checks; it does not restore systems.
- Advanced shields return needs_input when their required telemetry is absent. This is not a clean verdict.
- Explicit collector errors and not_implemented states; no fake detections.

All system and network telemetry is collected on demand by --check-shields, not continuously. Windows permissions and edition differences may limit collector visibility. DNS cache data, process metadata, and driver paths can be sensitive; keep output and logs private. No system or network configuration is changed.

The process monitor uses periodic polling and can miss short-lived processes. Persistence inventory does not yet enumerate scheduled tasks, services, WMI subscriptions, or every persistence location. The system signature check covers only three selected binaries and does not compare against a trusted hash baseline. The selected-process file hashing is an inventory, not a complete antivirus scan.

## Run on Windows

Use Python 3.13 in the virtual environment:

\`\`\`bat
.venv\\Scripts\\activate
python -m pytest -q
python falcon.py --list-shields
python falcon.py --check-shields
python falcon.py --snapshot
python falcon.py
\`\`\`

The check-shields command runs implemented read-only checks and explicitly reports unfinished modules. Events are written locally to logs/falcon-events.jsonl. Do not commit logs, real endpoint telemetry, credentials, tokens, or machine-specific configuration.

## Architecture

See docs/SHIELD_ARCHITECTURE.md.

## Safety

- Defensive use only on devices and networks you own or are authorized to administer.
- Read-only monitoring by default; no process termination, quarantine, firewall changes, network isolation, credential access, or automatic remediation.
- No disabling Microsoft Defender or other endpoint protection.
- High-impact response requires explicit human approval, audit trails, and rollback.
- Test with benign simulations in an isolated virtual machine.

FALCON is not a complete antivirus or EDR product and does not guarantee protection against compromise. Registered modules are not necessarily implemented.


### Windows audit telemetry

FALCON can query a bounded, recent window of Windows Security and Remote Desktop session event metadata. It retains event IDs, timestamps, log names, and logon type only; it does not retain event messages, usernames, command lines, or credential material. Collection depends on Windows audit policy, event-log availability, and the current account's permissions. Missing or inaccessible logs produce `needs_input`/collector warnings rather than a clean security verdict.
