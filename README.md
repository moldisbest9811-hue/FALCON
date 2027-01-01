# FALCON

**Faster Than the Threat.**

FALCON is an experimental, defensive, Windows-first endpoint security project.

## Current status

**Prototype v0.3 development — not production security software.**

Implemented read-only capabilities:
- Process inventory, live process observation, and bounded process ancestry.
- Structured security events and local JSON Lines recording.
- Shared registry and lifecycle contract for all 30 shield modules.
- Process, Behavior, Persistence, and Blackbox module entry points.
- Persistence inventory for common Run/RunOnce keys and Startup folders; command contents are hashed rather than retained.
- Firewall Shield: reads Windows Firewall profile state only.
- DNS Shield: reads the local DNS client cache only; it does not query external threat intelligence.
- Connection Shield: associates visible local TCP/UDP sockets with process metadata using psutil.
- Device Shield: parses the local ARP neighbor cache; it does not scan or probe the LAN.
- Intrusion Shield: summarizes connection counts and endpoint fan-out. These are descriptive observations, not intrusion verdicts.
- Explicit collector errors and not_implemented states; no fake detections.

Network telemetry is collected on demand by --check-shields, not continuously. Windows may restrict socket visibility without elevated permissions. Firewall/DNS PowerShell cmdlets may be unavailable on some Windows editions. ARP cache entries are incomplete and are not a full device inventory. DNS cache data can reveal browsing activity; keep output and logs private. No network configuration is changed.

The process monitor uses periodic polling and can miss short-lived processes. Persistence inventory does not yet enumerate scheduled tasks, services, WMI subscriptions, or every persistence location. Behavior scoring only evaluates supplied evidence; it is not a malware verdict.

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
