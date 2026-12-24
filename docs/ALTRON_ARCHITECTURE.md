# ULTRON Architecture

ULTRON is the integrated defensive intelligence and response orchestrator
inside the IPDS Pro application in the Ultron-IPDS repository. Detection engines remain independent telemetry producers.
ULTRON observes, investigates, plans, governs, records and verifies.

## Brain workflow
1. Observe structured IPDS alerts, host telemetry and supported sensors.
2. Reason over supplied evidence; separate facts, hypotheses and evidence gaps.
3. Plan proportionate responses from a fixed action allowlist.
4. Apply deterministic policy gates, protected-asset exclusions and approval rules.
5. Execute only through tested response adapters; verify outcomes and rollback.
6. Improve through reviewed incident outcomes and offline evaluation.

The local Ollama Sentinel pipeline is advisory. Model output is never execution
permission. No unrestricted reinforcement learning, self-rewriting code or
model-generated shell commands.

## Graduated containment
- Monitor and rate-limit.
- Temporary block or partial isolation with expiry and rollback.
- Full server isolation only with administrator approval and management-plane
  recovery safeguards.
- Emergency lockdown is last-resort and requires explicit authorization,
  evidence preservation and a recovery plan.

Database read-only mode, credential rotation, process termination and backup
restore require administrator approval.

## Forensics
EvidenceVault hashes files placed inside the evidence workspace and creates
SHA-256 manifests. Each manifest is limited to 100 files, 100 MB per file and
500 MB total hashing work. The evidence workspace is owner-only on POSIX where
permissions can be changed. Preserve originals, timestamps, collection context
and chain-of-custody notes. A hash supports integrity checking; it does not prove
authenticity or establish that an attack occurred. Packet and alert persistence
stores payload length and SHA-256 metadata, not raw packet contents or HTTP
request bodies; HTTP query and fragment values are excluded from stored paths.

## Honeypots
The initial honey-port manager binds only to loopback and uses explicitly
configured unprivileged ports. It records connection metadata and a hash of
a bounded received sample. It never executes input or exposes a shell.

## Red-team workflows
Support scope registration, asset inventory, passive configuration review,
findings, evidence and reporting. Any future active scanner adapter must use
written authorization, explicit target allowlists, rate limits, operator
approval and an isolated test environment. No arbitrary attack-tool execution.

## Capability boundaries
ULTRON can coordinate available telemetry, triage incidents, explain response
plans, audit actions, hash evidence, operate local honeypots and guide SOC
workflows. Its effectiveness depends on configured sensors and validated
integrations. It cannot guarantee detection, attribute an attacker from an IP,
replace an incident responder, or perform unrestricted penetration testing.
