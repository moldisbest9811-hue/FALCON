# FALCON

**Faster Than the Threat.**

FALCON is an experimental, defensive endpoint-monitoring project. Its initial development focuses on collecting observable security events, recording them locally, and building a transparent foundation for later analysis.

## Current status

**Prototype — not production security software.**

The first Windows prototype provides:
- New-process observation (periodic polling; short-lived processes may be missed).
- File create/modify/delete event observation inside a dedicated lab directory.
- Local event logging.
- Read-only operation: it does not terminate processes, quarantine files, or modify firewall/network settings.

These capabilities are telemetry, not proof that an event is malicious. FALCON does not currently provide comprehensive malware detection or guaranteed protection.

## Development principles

- Defensive use only on devices and networks you own or are authorized to administer.
- Read-only monitoring by default.
- Human approval for high-impact response actions.
- Fail safely: if analysis fails, continue monitoring rather than taking destructive action.
- Keep logs, credentials, tokens, and machine-specific configuration out of source control.
- Test using benign simulations in an isolated virtual machine.

## Planned components

1. **Core telemetry** — process and filesystem events.
2. **Threat analysis** — evidence-based rules, confidence, and explainable risk levels.
3. **Testing** — repeatable benign test cases and regression tests.
4. **Controlled response** — only after safeguards, approvals, audit logging, and recovery paths are implemented.

## Development setup

Windows prototype currently targets Python 3.13.

```bat
py -3.13 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Run the watcher from the project directory:

```bat
python falcon_watcher.py
```

The watcher creates its lab and log directories locally. Do not commit generated logs or real system telemetry.

## Safety

FALCON is not an antivirus replacement, EDR product, or guarantee against compromise. Do not run destructive malware. Use benign simulators and disposable test data in an isolated VM. Never use FALCON to access, disrupt, or retaliate against systems without authorization.
