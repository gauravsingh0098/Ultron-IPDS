# SOC Operations Playbook

## Alert triage
1. Confirm source, timestamp, asset, protocol and detection rule.
2. Preserve the original alert and associated EVE JSONL records.
3. Separate observed facts from assumptions and list missing telemetry.
4. Correlate related events, identities, processes and destinations.
5. Assign severity using impact, confidence and scope—not score alone.

## Investigation
Build a timeline from packet, endpoint, authentication and application logs.
Record evidence provenance, hashes, hypotheses, confidence and alternative
explanations. Escalate suspected compromise to the incident commander.

## Containment
Use the least disruptive effective action. Prefer monitoring, rate limits and
time-bounded blocks. Protect management interfaces and administrator
addresses. Full isolation and emergency lockdown require administrator
approval, a recovery path and an audit record.

## Digital evidence
Collect originals into the approved evidence workspace. Record collector,
source, collection time, timezone and tool version. Generate SHA-256 manifests,
preserve originals read-only and maintain chain-of-custody records. ULTRON packet and alert logs retain payload length and SHA-256 fingerprints, not raw payloads or HTTP request bodies; query and fragment values are removed from persisted paths.

## Honeypot operations
Use isolated lab hosts and explicitly approved ports. The initial ULTRON
listener is loopback-only. Review connection metadata; never retaliate against
or interact offensively with connecting systems.

## Authorized red-team assessments
Obtain written authorization and scope before testing. Register allowed and
excluded assets, test window and rate limits. Start with passive inventory and
configuration review. Stop on instability or scope ambiguity. Report
reproducible findings, impact, remediation and retest results.

## Recovery and lessons learned
Validate eradication, restore from known-good backups, rotate affected
credentials with approval, verify service health and monitor recurrence.
Close only after recovery checks and evidence preservation.

## ULTRON boundaries
The model may summarize evidence and recommend actions. It receives no
unrestricted shell access. High-impact actions require administrator approval.
Every response needs an owner, reason, timestamp, expected effect, verification
result and rollback procedure.
