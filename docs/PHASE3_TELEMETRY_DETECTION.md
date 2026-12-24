# Phase 3 — Telemetry and detection intelligence

## Delivered vertical slice

Phase 3 adds a normalized, metadata-only event contract and a bounded explainable detection engine. The engine is integrated into the ULTRON brain, Qt command bridge, status reporting and SOC command centre's Detection Intelligence workspace.

Supported normalized event families:

- Network connection metadata: destination, protocol, port and outbound byte counts.
- Authentication metadata: success/failure, remote-logon indicator and pseudonymous identity reference.
- Process metadata: process and parent-process names only.
- File activity metadata: operation type and event count only; no file paths or contents.
- Cloud audit metadata: sensitive role, privilege, access-policy and bulk-download actions.

Implemented advisory detections:

- Password-spray patterns across multiple pseudonymous identities.
- Remote administrative network activity followed by remote logon/service-creation metadata.
- Ransomware-like write/rename/delete bursts using counts only.
- Large outbound byte counts to a destination not present in the retained host window.
- Host outbound-traffic baseline deviations after a minimum sample count.
- Office-application-to-script-interpreter process chains.
- Sensitive cloud audit actions.

Findings carry stable rule identifiers, severity, confidence, event references, rationale and an explicit analyst-validation requirement. When a finding is produced, ULTRON creates a persisted incident and attaches metadata-only evidence references to the normalized source events.

## Safety and limitations

- Only allowlisted event fields are retained. Identity and host labels are pseudonymized before entering the detector window.
- No usernames, command lines, file paths, file contents, packet payloads, secrets or raw cloud records are accepted into the normalized event.
- Event history, host baselines and lateral-movement candidates are bounded and process-local. Restart clears the baseline; findings disclose this limitation.
- Thresholds are conservative starting points, not calibrated production thresholds. Real-world false-positive/false-negative rates have not been measured.
- The dashboard intake accepts normalized events from an authorized adapter or operator. It is not itself a live authentication, EDR, cloud or filesystem collector.
- Missing or stale telemetry is not evidence that an attack did not occur.
- Findings are advisory only. No finding authorizes firewall, process, identity, cloud or recovery actions.

## Verification

Tests cover event schema validation, pseudonymization, duplicate handling, password-spray detection, lateral-movement correlation, ransomware-like metadata bursts, egress anomalies, process-chain detection, cloud audit signals and incident/evidence linking. Full CI is required before the code-level gate can be marked passed. Real endpoint, identity, cloud and file telemetry adapters, platform testing and measured detector quality remain outstanding.
