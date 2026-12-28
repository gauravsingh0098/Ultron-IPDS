# ULTRON backend Phase 2–4 exit gates

**Scope:** backend completion only. Do not begin Phase 5 until the Phase 2–4
code-level gates and the explicitly listed environment-dependent checks have
been reviewed with the owner.

This document distinguishes implemented code, automated verification and
real-environment validation. A passing mock or synthetic fixture is not proof
of a live provider, endpoint, firewall or malware-sandbox capability.

## Phase 2 — Investigation and protection

**Code-level status: delivered; exit gate passed.**

Implemented and covered by the backend suite:

- Persisted incident lifecycle, investigation snapshots and action history.
- Evidence references, bounded metadata-only investigations, timelines and
  typed reports.
- Protected IPv4/IPv6 network enforcement, fail-closed invalid-address
  handling, protected-asset exclusions and approval-gated response decisions.
- Firewall adapter ownership markers, bounded commands, rollback and
  verification logic. CI mocks privileged commands; it does not change the
  runner's firewall.

**Remaining environment gate:** validate firewall add/remove/rollback and
protected-network behaviour on controlled, privileged Linux and Windows hosts.
No firewall command was executed as part of this development pass.

## Phase 3 — Telemetry and detection

**Code-level status: expanded implementation delivered; phase remains open.**

Implemented:

- Normalized, privacy-minimized telemetry and explainable behavioural rules.
- Source freshness/coverage, endpoint process/socket snapshots, incremental
  Linux authentication-log parsing, read-only Linux auditd process/file event
  parsing, and Windows Security Event Log authentication/process-creation
  adapter tests.
- Per-source endpoint health for process, network, authentication and Linux
  audit collection. Collector failures are isolated so one unavailable source
  does not suppress other sources; private exception text is excluded from
  operational summaries. Endpoint and CloudTrail polling workers expose
  bounded freshness, last-success, consecutive-failure and degraded/stale
  health states. The SOC dashboard and standalone endpoint-service summary
  surface the per-source states.
- Offline SARIF vulnerability import, bounded alert-only Suricata EVE JSONL
  import, and labelled positive/negative detection regression fixtures.
- AWS-only read-only API adapters:
  - CloudTrail lookup with an opt-in bounded polling worker.
  - Security Hub CVE-backed findings ingestion.
  - Amazon Inspector2 package-vulnerability findings ingestion.
  - AWS Config regional rule-compliance posture summaries.
- Explicit one-shot operator command for Security Hub/Config and an opt-in
  CloudTrail command. No AWS service is started automatically. boto3 remains
  optional and is not required by mock-based CI.

**Remaining Phase 3 gates:**

1. Live AWS account, IAM permission, region, service availability, throttling
   and credential-chain verification. No live AWS account/API call was used.
2. Broader native Linux/Windows EDR sensors and live sensor validation.
   The opt-in Linux auditd exec ruleset, hardened Linux systemd collector
   template, and optional Windows Service Control Manager host are now
   provided. None is installed or started automatically. The Windows service
   wraps the existing bounded process/socket and Security/System Event Log
   adapters; it is not a kernel sensor or a certified EDR agent. Windows 4688
   coverage still depends on the host's existing process-creation audit policy.
3. Authorized live verification of Inspector2 and the other AWS sources. Any
   additional vulnerability-scanner or identity-provider APIs remain out of
   scope unless separately approved (AWS only was selected for cloud API work).
4. Real, approved labelled data and measured production false-positive and
   false-negative rates. Synthetic regression scores are not efficacy claims.
5. Native Windows Security Event Log and supported Kali/Windows host validation.

## Phase 4 — Detection engineering and continuous validation

**Code-level status: expanded implementation delivered; phase remains open.**

Implemented:

- Versioned SQLite candidate registry for Sigma/YARA/Suricata, structural
  linting, native parser/compiler validation, reviewer decisions, export-only
  approval, guarded deployment and rollback-as-a-new-version.
- Candidate validation/review is bound to the exact content SHA-256 and version.
  Stale validation cannot authorize revised content. Deployment approval and
  AI auto-deployment require native validation plus passing semantic
  positive/negative fixtures for that exact version. AI auto-deployment remains
  explicitly disabled by default.
- Operator CLI for candidate semantic fixtures. Fixture contents are not
  persisted; only bounded reports and digests are recorded.
- Restricted Sigma semantic evaluator with multiple selectors, boolean
  `and/or/not`, parentheses, `1/N/all of selector*` and `1/all of them`
  quantifiers, scalar/list matching, flat and nested dotted JSON fields, CIDR,
  exists, numeric comparisons, `cased` matching and the safe `windash` modifier, plus
  duplicate-YAML-key rejection.
  Unsupported syntax is rejected, not approximated.
- YARA and Suricata semantic fixture scans require the explicit disposable
  worker assertion. Native rule validation is isolated in ephemeral CI.
- Automated harmless Sigma, YARA and Suricata self-tests exercise the reusable candidate workflow.
  Operator-facing workflow_dispatch submissions remain a separate manual
  verification.
- Offline lab planning with explicit expiring scopes, private/loopback/ULA and
  `.test` targets, immutable plans, scope revocation and an offline-only
  regression gate. It never resolves a target or performs network actions.
- Three analyst-reviewed ATT&CK mappings with official catalogue references;
  weaker mappings remain explicitly unverified.

**Remaining Phase 4 gates:**

1. Owner-submitted representative Sigma, YARA and Suricata candidates.
   The harmless synthetic self-test candidates passed and all three artifacts
   were downloaded and inspected; this does not replace owner-rule validation.
2. The restricted Sigma semantic subset is implemented with nested dotted
   JSON fields, selector quantifiers, `cased`, `windash`, CIDR, numeric
   comparisons and `exists`; unsupported syntax is rejected. Validate
   representative operational Sigma rules. The offline Suricata EVE parser is
   implemented; verify field coverage and event semantics against real EVE
   exports from supported engine configurations.
3. The runner enforces SHA-256 digest-pinned image references and rootless
   Podman preflight. Verify the selected image's provenance and assess isolation,
   resource limits and escape resistance on a dedicated disposable VM/host. The
   sandbox is not enabled or executed on the developer's everyday Kali machine;
   no malware sample was detonated.
4. Real lab-target simulations remain disabled. The current planner schedules
   offline regression checks only; live test execution needs an authorized,
   isolated lab and a separately reviewed harness.
5. Real Kali and Windows desktop/host validation, including native permissions
   and privileged operations.

## Verification evidence

- Verified code commit `bc61e93a2d546e7a16f6746f1841ca936183bf57`: Linux/core CI run [52322530372](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/52322530372) passed the complete unit-test suite, Python compilation and dashboard JavaScript syntax checks.
- Windows backend CI run [52322530407](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/52322530407) passed Python compilation and the cross-platform adapter suite, including the optional Windows Service Control Manager host lifecycle tests.
- Frontend validation run [52322530387](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/52322530387) passed dashboard JavaScript validation.
- These workflows use deterministic fixtures and mocked provider responses. They do not exercise live AWS accounts, native Windows service registration/event-log permissions, production EDR completeness, or privileged live firewall changes.
- Native rule-validation CI run [51750302689](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51750302689) installs the native engines in an ephemeral runner and executes parser/compiler/fixture checks.
- Offline behavioural regression run [51771174119](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51771174119) passed with 24 synthetic scenarios across 12 rule families; its downloaded report was inspected.
- Candidate workflow self-test run [51743864071](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51743864071) validates harmless Sigma, YARA and Suricata rules and uploads one report artifact per format.
- All live provider, firewall, EDR and malware-isolation claims remain subject
  to the environment gates above.

**Phase transition rule:** do not start Phase 5 while any required Phase 2–4
code-level gate is failing. Once code-level work is green, review the remaining
environment-dependent gates with the owner and record any intentionally
deferred item before moving on.
