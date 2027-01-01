# FALCON 30-Shield Architecture

FALCON is Windows-first. Thirty shield modules share a common lifecycle and telemetry pipeline. Each shield has a stable number, domain, purpose, and honest implementation state.

## Shared architecture

1. Collectors gather least-privilege local telemetry.
2. Event normalization stores observations as structured events.
3. Shield manager dispatches shared context to modules by stable shield number.
4. Intelligence correlates evidence and returns explainable findings.
5. Policy and response may eventually request approval for narrowly scoped actions. No response actions are implemented in this prototype.
6. Blackbox and recovery preserve evidence and support validated restoration.

## Module contract

A module receives a ShieldContext and returns a ShieldRunResult containing its registered shield, execution status, and zero or more structured findings. Unfinished modules return not_implemented; they do not fabricate findings. The manager requires exactly one module for each of the 30 shield numbers.

## Current operational entry points

- Process Shield: read-only process inventory; live polling and bounded ancestry.
- Behavior Shield: explainable scoring of explicitly supplied indicator keys. It has no autonomous behavioral sensor or trained model.
- Persistence Shield: read-only common Run/RunOnce registry values and Startup-folder metadata. Command values are SHA-256 hashed rather than retained. Scheduled tasks, services, WMI subscriptions, and other persistence mechanisms remain future work.
- Blackbox Shield: read-only inspection of the shared JSONL event store; event recording is provided by the shared event infrastructure.

Other shields are registered placeholders and report not_implemented.

## Domains

- System: process, memory, kernel, system integrity, privilege.
- Malware: malware, ransomware, trojan, rootkit indicators, scripts.
- Network: firewall, DNS, connections, intrusion indicators, device inventory.
- Identity: credentials, authentication, sessions, escalation, persistence.
- Behavior: behavioral baselines, unknown-threat anomalies, exploit indicators, lateral-movement indicators, deception.
- Recovery: tamper detection, containment, blackbox, backup integrity, recovery.

## Safety boundaries

- Read-only by default. No process termination, quarantine, firewall changes, network isolation, credential access, or automatic remediation.
- No disabling Microsoft Defender or other endpoint protection.
- Unknown signals are not silently classified as malicious.
- Polling can miss short-lived processes.
- High-impact response requires explicit human approval, audit trails, and rollback.
- Test only with benign simulations on systems and networks you own or administer.
