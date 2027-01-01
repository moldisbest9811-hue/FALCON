# FALCON

**Faster Than the Threat.**

FALCON is an experimental, defensive, Windows-first endpoint security project.

## Current status

**Prototype v0.3 development — not production security software.**

Implemented foundation:
- Read-only Windows process inventory and bounded process ancestry.
- Structured security events and local JSON Lines event recording.
- Shared registry, lifecycle contract, and manager for all 30 shield modules.
- Operational read-only Process, Behavior, Persistence, and Blackbox module entry points.
- Read-only startup inventory for common Run/RunOnce registry keys and Startup folders. Registry command contents are hashed, not logged.
- Explicit not_implemented results for unfinished shields; no fake detection.
- Tests for registry, scoring, event storage, process ancestry, manager registration, and module behavior.

The live process monitor uses periodic polling and can miss short-lived processes. Startup inventory does not yet enumerate scheduled tasks, services, WMI subscriptions, or every persistence location. Behavior scoring only evaluates supplied evidence; it is not a malware verdict. A process observation or unsigned binary is not proof of malicious activity.

## Run on Windows

Use Python 3.13 in the virtual environment:

```bat
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pytest -q
python falcon.py --list-shields
python falcon.py --check-shields
python falcon.py --snapshot
python falcon.py
```

The check-shields command runs implemented read-only checks and explicitly reports unfinished modules. Events are written locally to logs/falcon-events.jsonl. Do not commit logs, real endpoint telemetry, credentials, tokens, or machine-specific configuration.

## Architecture

The shared pipeline and safety boundaries are documented in docs/SHIELD_ARCHITECTURE.md.

## Development principles

- Defensive use only on devices and networks you own or are authorized to administer.
- Read-only monitoring by default.
- Human approval for high-impact response actions.
- Fail safely: analysis failure must not trigger destructive actions.
- Keep secrets and private telemetry out of source control.
- Test with benign simulations in an isolated virtual machine.

## Important limitations

FALCON is not a complete antivirus, EDR product, or guarantee against compromise. It does not yet perform comprehensive malware scanning, memory inspection, kernel monitoring, firewall enforcement, quarantine, or automated containment. A module being registered or having a callable interface does not mean its security capability is implemented.
