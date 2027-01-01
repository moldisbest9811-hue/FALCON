# FALCON 30-Shield Architecture

FALCON is Windows-first. The 30 shields are independently named capability areas
that consume shared telemetry and intelligence. A catalog entry is a roadmap item,
not proof of implementation; see `falcon_core/shields.py` for live status.

## Shared pipeline

1. **Collectors** gather least-privilege Windows events and process metadata.
2. **Event normalization** converts observations into structured events.
3. **Intelligence** correlates evidence and returns explainable risk assessments.
4. **Policy** decides whether to alert, request approval, or take a narrowly scoped
   action. This phase is not implemented in the current prototype.
5. **Audit and recovery** preserve evidence and support validated restoration.

## Shield domains

- System: process, memory, kernel, system integrity, privilege.
- Malware: malware, ransomware, trojan, rootkit indicators, scripts.
- Network: firewall, DNS, connections, intrusion indicators, device inventory.
- Identity: credentials, authentication, sessions, escalation, persistence.
- Behavior: behavioral baselines, unknown-threat anomalies, exploit indicators,
  lateral-movement indicators, deception.
- Recovery: tamper detection, containment, blackbox, backup integrity, recovery.

## Current implementation

- Process Shield: partial; periodic read-only process inventory.
- Behavior Shield: partial; explainable scoring for explicitly supplied indicators.
- Blackbox Shield: partial; local JSON Lines event recording.
- Remaining shields: planned.

## Safety boundaries

- Read-only by default. No process termination, quarantine, firewall changes,
  network isolation, credential access, or automatic remediation in this version.
- No disabling Microsoft Defender or other endpoint protection.
- Unknown signals are not silently classified as malicious.
- Polling can miss short-lived processes.
- High-impact response requires explicit human approval, audit trails, and rollback.
- Test only with benign simulations on systems and networks you own or administer.
