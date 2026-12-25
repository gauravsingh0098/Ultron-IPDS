# ULTRON Backend Development Roadmap

## Purpose and delivery strategy

Build ULTRON in dependency order: **intelligence foundation → investigation → detection → detection validation → controlled response → production hardening**.

Shared intelligence and safety primitives must be implemented once and reused by specialist capabilities. Do not create a separate evidence model, AI orchestration path, policy engine, or audit mechanism for every feature.

This roadmap covers the 26 requested capabilities. Phase 0 is a backend stabilization gate. After Phase 0, each capability must be delivered as a coordinated full-application slice: backend contracts and services, frontend presentation and controls, and ULTRON orchestration/integration. A capability is not complete while any required layer is missing or disconnected.

## Existing foundations to preserve

- AI task routing with NVIDIA NIM and local Ollama fallback.
- SOC triage, threat intelligence, forensic evidence manifests and timelines, and incident correlation.
- Endpoint process history, socket metadata, and opt-in file integrity monitoring.
- Persistent analyst-reviewed case memory.
- Approval queue, policy checks, protected-network exclusions, and reversible-action allowlists.

A module's existence is not proof that its capability is complete or production-ready. Phase 0 must verify implementation, integration, limitations, and tests before a capability is marked complete.

## Phase map

| Phase | Objective | Exit condition |
|---|---|---|
| 0 | Audit and stabilize existing backend contracts | Current foundations, trust boundaries, interfaces, and safety defaults are verified by tests and documented. |
| 1 | Build the shared intelligence foundation | Specialist work can consume common evidence, provenance, case context, orchestration, and analyst feedback contracts. |
| 2 | Build investigation intelligence | An investigation can plan, collect, correlate, challenge, and report using traceable evidence without taking system actions. |
| 3 | Connect telemetry and detection capabilities | Detection features emit normalized, explainable findings that can be independently tested and correlated. |
| 4 | Add detection engineering and validation | Candidate detections and safe simulations can be tested in isolation before promotion. |
| 5 | Connect controlled response and recovery | Only deterministic policy-approved actions can reach adapters; sensitive actions require explicit human approval and verification. |
| 6 | Integrate and harden the complete backend | Cross-feature, security, privacy, performance, failure, and platform gates pass. |

## Phase 0 — Existing backend audit and safety contracts

<badge>Complete — code-level exit gate passed</badge>

**Goal:** establish what is already implemented, avoid duplication, and lock down interfaces every later phase must respect.

The audit report is [docs/PHASE0_BACKEND_AUDIT.md](PHASE0_BACKEND_AUDIT.md). The verified CI run passed 164 tests across 17 test modules. Privileged Linux/Windows firewall and live-capture validation remains deployment-specific and must be performed before production use.

Work:
- Inventory current modules, public APIs, data stores, event sources, and tests for all 26 capabilities.
- Record each capability as existing, partial, planned, or blocked; require code and test evidence for existing.
- Define shared contracts for normalized events, findings, incidents, assets, identities, evidence references, provenance, confidence, and timestamps.
- Verify schema versioning, migrations, retention, bounded storage, redaction, and database access controls.
- Verify policy evaluation, approval queue, protected-asset/network exclusions, audit events, idempotency, and reversible-action rules.
- Document trust boundaries between model-generated text, deterministic tools, telemetry collectors, and response adapters.

Exit tests:
- Existing regression suite passes.
- Invalid configuration and policy errors fail closed.
- Protected assets cannot be automatically acted on.
- AI-generated content cannot approve actions, alter policy, or directly invoke privileged operations.
- Data contracts and compatibility rules are documented.

## Phase 1 — Shared intelligence foundation

**Goal:** create reusable intelligence services before adding more detectors.

Capabilities:
1. **Multi-agent AI orchestration** — bounded specialist roles, explicit input/output schemas, deterministic routing, timeouts, and per-tool permissions.
2. **Persistent SOC case memory** — build on the existing analyst-reviewed store; add controlled retrieval, provenance, retention, and feedback quality checks.
3. **Self-critiquing intelligence** — independent evidence-gap, contradiction, and uncertainty checks; critique cannot promote its own output to fact.
4. **SOC knowledge graph** — bounded relationships among incidents, assets, identities, indicators, techniques, and evidence references.
5. **Adaptive learning** — consume only explicit analyst-reviewed outcomes; version proposed changes, evaluate offline, support rollback, and never silently train or deploy.
6. **Shared evidence and confidence services** — consistent source references, collection time, integrity metadata, confidence rationale, and uncertainty across all agents.

Exit tests:
- Every agent has a strict schema and bounded tool allowlist.
- Prompt injection in telemetry, logs, documents, and indicators is treated as untrusted data.
- Memory and graph results retain source references and cannot independently establish guilt or maliciousness.
- Learning changes are reproducible, reviewable, versioned, and reversible.
- Provider timeout, malformed output, and unavailable-model paths degrade safely.

### Phase 1 delivery status — full shared-intelligence slice

The coordinated Phase 1 implementation now includes role-scoped specialist orchestration, persistent analyst-reviewed case memory, deterministic investigation self-critique, a bounded provenance-aware graph for incidents/indicators/categories/correlations/evidence/assets/identities/validated MITRE techniques, an operator evidence-reference workflow, and versioned/reviewed/evaluated/rollbackable offline learning proposals. The SOC command centre exposes the operator workflows and specialist/graph status; ULTRON receives only specialist-specific analysis tool allowlists.

Learning proposal approval and rollback change proposal records only. They do not train a model, tune or deploy detection rules, suppress alerts, or change policy. Evidence references remain metadata-only pointers; graph relationships are contextual, not attribution.

The implementation and exit checklist are documented in [docs/PHASE1_SHARED_INTELLIGENCE.md](PHASE1_SHARED_INTELLIGENCE.md). **Phase 1 code-level exit gate passed:** GitHub Actions run [51578352430](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51578352430) passed 184 tests in 2.178 seconds, including Python compilation and dashboard JavaScript syntax checks. This is not production certification; platform-specific deployment validation remains environment-dependent.

## Phase 2 — Investigation intelligence

**Goal:** use the shared foundation to investigate incidents without autonomous host changes.

Capabilities:
- **Autonomous investigation engine:** bounded plan → collect → correlate → cross-check → report workflow.
- **AI threat hunting:** hypothesis-driven, read-only queries against explicitly configured and authorized sources.
- **Attack chain reconstruction:** evidence-linked sequence and relationship graph with missing-data markers.
- **AI root-cause analysis:** ranked candidate causes tied to supporting and contradicting evidence.
- **Advanced SOC reporting:** technical, case, executive, and audit reports with evidence references and uncertainty.

Exit tests:
- Every material conclusion links to evidence or is clearly marked as an inference.
- Investigation budgets cap time, event count, query count, and output size.
- Missing telemetry is reported as a gap, never interpreted as proof of absence.
- Repeat runs over the same fixture data are deterministic where expected.
- Investigation tools remain read-only and cannot call response adapters.

### Phase 2 delivery status — investigation workspace

The coordinated Phase 2 slice adds a bounded investigation engine over persisted normalized incidents, chronological same-source/correlation timelines, explicit evidence gaps, unconfirmed root-cause candidates, read-only bounded threat hunting, typed technical/executive/audit reports, and an operator Investigations workspace connected through the Qt bridge. It reuses Phase 1 evidence references and existing incident/correlation stores; it does not create a parallel evidence or incident database. The implementation and limits are documented in [docs/PHASE2_INVESTIGATION_INTELLIGENCE.md](PHASE2_INVESTIGATION_INTELLIGENCE.md). GitHub Actions run [51581310651](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51581310651) passed 196 tests, Python compilation and dashboard JavaScript syntax checks. Phase 2's code-level exit gate is passed; live source integration and desktop/platform validation remain separate.

## Phase 3 — Telemetry and detection intelligence

**Goal:** connect detectors to the common event, asset, identity, evidence, and correlation contracts.

Capabilities:
- **Zero-day behavioral detection:** explainable baselines, anomaly thresholds, drift controls, and false-positive measurement.
- **Ransomware early warning:** bounded metadata signals such as unusual write/rename bursts; no file-content collection by default.
- **Identity threat detection:** configured authentication, privilege, and account lifecycle events.
- **Insider threat intelligence:** privacy-reviewed access and data-movement signals with strict role-based access to sensitive data.
- **Lateral movement detection:** correlate remote logons, service creation, endpoint relationships, and network activity.
- **Data exfiltration intelligence:** egress volume, destination novelty, protocol anomalies, and data-source limitations.
- **Cloud security intelligence:** opt-in, read-only provider audit-log ingestion with least-privilege scopes.
- **Cross-platform EDR intelligence:** bounded Windows/Linux telemetry adapters and normalized endpoint events.
- **Vulnerability prioritization:** combine validated vulnerability data with asset criticality, exposure, and trustworthy exploit intelligence.
- **Security posture prediction:** trend-based risk indicators with explainable features and uncertainty; forecasts are not facts.

Exit tests:
- Each detector has isolated fixtures, unit tests, integration tests, negative cases, and measured false-positive/false-negative behavior.
- Collectors are opt-in, least-privilege, rate-limited, bounded, and privacy-minimized.
- Event source, timestamp, host identity, and parsing quality are preserved.
- Missing or stale telemetry is surfaced explicitly.
- Detection findings are advisory and do not execute response actions.

### Phase 3 delivery status — normalized telemetry detection slice

The expanded Phase 3 implementation now includes source-aware normalized events, endpoint process/socket collection through the existing psutil inventory, incremental read-only Linux authentication-log parsing, IPDS packet-alert metadata integration, explicit configured file-integrity scan integration, insider sensitive-data access analytics, vulnerability exposure prioritization, posture-regression trends, source freshness/coverage, provider-neutral batch ingestion, and labelled-fixture TP/FP/FN/TN metrics. All findings remain advisory. See [docs/PHASE3_TELEMETRY_DETECTION.md](PHASE3_TELEMETRY_DETECTION.md). The phase remains in progress because live AWS account verification, additional identity-provider APIs, live vulnerability-scanner integration, native event-driven EDR sensors/OS services and real labelled-data efficacy validation remain outstanding. AWS CloudTrail, Security Hub, Inspector2 and Config now have read-only API adapters; CloudTrail has an opt-in poller, while Security Hub/Inspector2/Config are one-shot operator commands. An opt-in 5–300-second in-process polling worker now continuously samples the existing bounded process/socket and authentication adapters while the app is running. A bounded offline SARIF 2.1.0 export adapter is now connected to the advisory vulnerability detector; it does not run scanners or establish scanner provenance. A bounded, read-only Windows Security Event Log adapter for events 4624/4625 is now implemented and covered by mocked tests; live Windows validation remains outstanding. CI verifies code and deterministic fixtures, not production detection quality.

## Phase 4 — Detection engineering and continuous validation

**Goal:** safely test detection quality before detections are trusted operationally.

Capabilities:
- **Detection engineering AI:** generate candidate Sigma, YARA, or Suricata rules; validate syntax, lint, test against fixtures, and require review before deployment.
- **Malware analysis sandbox:** disposable isolated environment with no host execution, strict resource limits, controlled networking, and artifact provenance.
- **Continuous security validation:** authorized lab-only simulations, detection coverage metrics, and regression datasets.

Exit tests:
- AI-generated rules are never deployed directly.
- Rule changes are versioned, reviewed, testable, and reversible.
- Malware samples never execute on the production host.
- Simulations require explicit scope and isolated lab targets.
- Validation cannot perform unrestricted scanning or destructive activity.

## Phase 5 — Controlled response, recovery, and zero trust

**Goal:** connect reliable findings to the existing deterministic policy and approval system.

Capabilities:
- **Automated incident response:** policy-evaluated adapters, approval queue, action allowlists, idempotency, audit records, and post-action verification.
- **Automated recovery intelligence:** recovery recommendations, backup integrity checks, recovery-point evidence, and operator-approved restoration.
- **Zero-trust security intelligence:** identity, device, session, and access context; policy-owned enforcement remains separate from model reasoning.

Safety requirements:
- Keep ULTRON disabled by default and assisted mode as the default.
- Model output is advisory and never grants authorization.
- Human approval is mandatory for disruptive, privileged, destructive, or difficult-to-reverse actions.
- Protected networks and protected assets remain excluded from automatic blocking or isolation.
- No arbitrary shell execution, unrestricted scanning, credential harvesting, or unbounded host modification.
- Every action has a policy decision, actor, reason, target, timestamp, audit record, and verification result.
- Recovery and rollback paths are documented and tested before an action is enabled.

Exit tests:
- Policy denial, approval denial, timeout, duplicate request, partial failure, and rollback paths are tested.
- No action can bypass approval and protected-asset checks through an alternate API.
- Response adapters are independently testable with mocks and safe lab fixtures.
- No AI agent can call privileged adapters directly.

## Phase 6 — Integration and production hardening

Work:
- Full regression and cross-module integration tests.
- Security review of authorization boundaries, prompt injection, secrets handling, input parsing, and dependency risks.
- Privacy review of telemetry, redaction, retention, and access control.
- Performance and resource limits for event ingestion, correlation, graph traversal, investigations, and model calls.
- Database migration, backup, restore, and corruption-recovery tests.
- Provider outage, network outage, malformed telemetry, clock skew, and partial-data tests.
- Kali/Linux and Windows runtime validation where the relevant platform is available.
- Operational runbooks, feature flags, configuration reference, limitations, and incident troubleshooting documentation.

Exit tests:
- CI passes on supported Python versions and platforms.
- No known critical/high security regression remains unresolved.
- Resource and retention bounds are demonstrated under load tests.
- Install, upgrade, rollback, backup, and recovery procedures are documented.
- Each feature has an explicit maturity status and known-limitations section.

## Standard delivery checklist for every feature

A feature is not complete until all applicable items are satisfied:

1. Scope, threat model, data sources, permissions, and non-goals documented.
2. Reuse shared contracts; no duplicate storage or parallel policy path without justification.
3. Unit tests for normal, boundary, malformed, unauthorized, and failure cases.
4. Integration and regression tests for affected modules.
5. Bounded resource use, timeouts, retention, and safe degradation.
6. Auditability and evidence provenance for security-relevant outputs.
7. Privacy and secret-redaction review.
8. Documentation of configuration, limitations, and rollback.
9. CI green and a reviewable, traceable change on the repository's selected workflow.
10. Follow the owner's explicit delivery instruction. For this repository, the owner may require direct work on `main` with no feature branch; never create a branch against that instruction.

## Capability-to-phase index

| # | Capability | Primary phase |
|---:|---|---|
| 1 | Multi-agent AI orchestration | 1 |
| 2 | Persistent SOC case memory | 1 |
| 3 | Autonomous investigation engine | 2 |
| 4 | Self-critiquing intelligence | 1 |
| 5 | Adaptive learning engine | 1 |
| 6 | SOC knowledge graph | 1 |
| 7 | Zero-day behavioral detection | 3 |
| 8 | Ransomware early warning | 3 |
| 9 | Identity threat detection | 3 |
| 10 | Insider threat intelligence | 3 |
| 11 | Advanced lateral movement detection | 3 |
| 12 | Data exfiltration intelligence | 3 |
| 13 | Cloud security intelligence | 3 |
| 14 | Malware analysis sandbox | 4 |
| 15 | AI threat hunting | 2 |
| 16 | Attack chain reconstruction | 2 |
| 17 | AI root-cause analysis | 2 |
| 18 | Detection engineering AI | 4 |
| 19 | Automated incident response | 5 |
| 20 | Automated recovery intelligence | 5 |
| 21 | Cross-platform EDR intelligence | 3 |
| 22 | Vulnerability prioritization | 3 |
| 23 | Continuous security validation | 4 |
| 24 | Security posture prediction | 3 |
| 25 | Advanced SOC reporting | 2 |
| 26 | Zero-trust security intelligence | 5 |

## Current implementation status and next step

Persistent analyst-reviewed case memory and its integration are present on main. Phase 0, Phase 1 and Phase 2 code-level exit gates have passed. Phase 3's expanded telemetry/detection implementation now connects existing IPDS network alerts, operator-triggered cross-platform process/socket inventory, Linux auth-log parsing and explicit file-integrity scans to the shared detection engine. Provider-specific identity/cloud, Windows Security Event Log and vulnerability/posture source integrations remain in progress.

The current verified run is [GitHub Actions 51588667529](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51588667529): 214 tests passed, Python compilation passed, and dashboard JavaScript syntax checks passed. This does not certify live collectors, real-world detection quality, or Kali/Windows desktop operation.

**Remaining Phase 3 work:** verify the read-only AWS CloudTrail, Security Hub and Config APIs in an authorized account; verify Inspector2 as a live vulnerability-scanner source in an authorized account and add other scanners only if approved; add identity-provider APIs only if separately approved; expand native event-driven EDR coverage beyond the new Linux auditd and Windows Security 4688 readers, and design an OS-managed service model beyond in-process collectors; broaden labelled datasets; measure detector quality against approved real data; and validate resource/retention bounds. Linux auditd rules/log availability and Windows process-auditing permissions still need real host checks. The built-in evaluator is fixture-only; it does not establish production efficacy. Do not enable autonomous response based on these advisory findings.


## Phase 4 incremental delivery status

The detection-engineering slice is integrated into the backend candidate registry and controlled deployment service. It provides immutable Sigma/YARA/Suricata candidate revisions, structural lint, native parser/compiler validation, export-only approval, reviewer-gated deployment, and rollback-as-a-new-version. Candidate validation and review are bound to the exact content SHA-256 and version. Deployment approval and AI auto-deployment require successful native validation plus passing semantic positive/negative fixtures for that exact version; AI auto-deployment remains disabled by default. Candidate semantic reports are recorded without retaining fixture contents. The native validation workflow is reusable and has automated harmless Sigma, YARA and Suricata self-tests; operator-supplied manual workflow_dispatch verification remains open.

The restricted Sigma evaluator now supports multiple named selectors and boolean and/or/not conditions with parentheses, and rejects unsupported syntax, YAML aliases/tags/merge keys and duplicate keys. YARA/Suricata semantic fixture scans require an explicitly disposable worker. The deterministic offline regression pack covers ten behavioural rule families with paired positive/negative synthetic metadata. Three ATT&CK mappings have analyst-reviewed source references; weaker mappings remain explicitly unverified. An offline lab planner enforces explicit, expiring private/test scopes and immutable scheduled regression plans, but it never contacts a target. The malware-analysis runner remains separately disabled, requires a digest-pinned image and explicit disposable-host gate, and has not executed samples; no real VM isolation or escape-resistance assessment has been performed. The detailed implementation and limitations are documented in [docs/PHASE4_DETECTION_ENGINEERING.md](PHASE4_DETECTION_ENGINEERING.md) and [docs/PHASE2_TO_PHASE4_EXIT_GATES.md](PHASE2_TO_PHASE4_EXIT_GATES.md). Phase 4 remains in progress pending owner-submitted manual workflow tests, broader operational Sigma coverage, Suricata EVE validation, a reviewed analysis image and real disposable-VM assessment, real lab-target simulation, and supported-platform validation.


## Current verification update — 2026-12-25

Linux backend CI run [51746998210](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51743864109) passed **367 tests** (five intentional skips), compilation and dashboard JavaScript syntax checks. Windows backend CI run [51746998163](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51743655767) passed **100 selected cross-platform tests** and compilation. Native rule validation [51746059118](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51742744026), offline behavioural regression [51742924328](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51742924328), and harmless Sigma/YARA/Suricata candidate workflow self-test [51743864071](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51743864071) all passed.

The AWS CloudTrail, Security Hub, Inspector2 and Config tests use fake clients; no live AWS account or API calls were used. Windows Event Log tests use mocks. No malware was executed and no real disposable-VM isolation test was performed. The owner-facing candidate workflow_dispatch path still needs representative manual submissions and artifact retrieval. Full Phase 2–4 exit conditions and environment blockers are tracked in [docs/PHASE2_TO_PHASE4_EXIT_GATES.md](PHASE2_TO_PHASE4_EXIT_GATES.md).

## Phase 6 incremental delivery — operational readiness snapshot

A read-only operational-readiness snapshot is now assembled by the Python backend and delivered through the existing Qt-to-dashboard status bridge. It reports the observed state of packet capture, GeoLite2 City/ASN readers, incident persistence, evidence-vault readability, endpoint telemetry, endpoint polling, detection engineering, managed rule deployment, the ULTRON control plane and the approval queue.

The snapshot distinguishes core-service degradation from partial availability caused by optional GeoIP enrichment. It reports component state and bounded counters only; it does not calculate a security score, infer detection efficacy, generate telemetry, or authorize response actions. The active ULTRON SOC workbench now displays this snapshot and connects its investigation, evidence, endpoint and detection-engineering workflows to the existing backend command handlers.

Implementation details and state semantics are documented in [docs/PHASE6_OPERATIONAL_READINESS.md](PHASE6_OPERATIONAL_READINESS.md). GitHub Actions run [51625340453](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51625340453) passed Python compilation, dashboard JavaScript syntax validation and the full unit-test suite for this increment. Desktop rendering, live packet capture, GeoLite2 database availability and real host telemetry still require validation on supported runtime hosts.
