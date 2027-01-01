# FALCON

**Faster Than the Threat.**

FALCON is an experimental, defensive, Windows-first endpoint security project.
The long-term design includes 30 specialized shields, a shared intelligence core,
antivirus capabilities, network monitoring, forensics, and controlled recovery.

## Current status

**Prototype v0.2 foundation — not production security software.**

Implemented foundation:
- Read-only Windows process inventory with PID, parent PID, executable path,
  process name, and creation time.
- Bounded process ancestry reconstruction from a captured process snapshot.
- Structured security events with UTC timestamps and unique event IDs.
- Local JSON Lines event recording.
- Explainable risk scoring for a small set of explicitly supplied indicators.
- A registry describing all 30 planned shields and their implementation status.
- A command-line interface for listing shields and taking a process snapshot.
- Tests for the registry, scoring, event storage, and ancestry logic.

The live monitor uses periodic polling and can miss short-lived processes.
The first process snapshot is treated as a baseline. A process observation or
risk score is not, by itself, proof of malicious activity.

## Run on Windows

Use Python 3.13 in the existing virtual environment:

```bat
.venv\Scripts\activate
python -m pip install -r requirements.txt
python falcon.py --list-shields
python falcon.py --snapshot
python falcon.py
```

Run tests:

```bat
python -m pytest -q
```

Events are written locally to `logs/falcon-events.jsonl`. Do not commit logs,
real endpoint telemetry, credentials, tokens, or machine-specific configuration.

## Architecture

See [docs/SHIELD_ARCHITECTURE.md](docs/SHIELD_ARCHITECTURE.md).

## Development principles

- Defensive use only on devices and networks you own or are authorized to administer.
- Read-only monitoring by default.
- Human approval for high-impact response actions.
- Fail safely: if analysis fails, continue monitoring rather than taking destructive action.
- Keep secrets and private telemetry out of source control.
- Test with benign simulations in an isolated virtual machine.

## Important limitations

FALCON is not currently a complete antivirus, EDR product, or guarantee against
compromise. It does not yet perform comprehensive malware scanning, memory
inspection, kernel monitoring, firewall enforcement, quarantine, or automated
containment. The 30-shield registry is a roadmap, not a claim that all shields
are operational.
