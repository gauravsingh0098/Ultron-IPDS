# Phase 4 — Detection engineering and continuous validation

**Status: initial safe engineering slice delivered; Phase 4 remains in progress.**

## Delivered in this increment

- SQLite-backed bounded candidate registry for Sigma, YARA and Suricata rule text.
- Immutable candidate versions and audit records for creation, validation, review and rollback.
- Bounded structural lint checks for required format elements. These are not native-engine syntax validation.
- Review can approve a candidate for export only. No rule deployment operation or connection to the live detection engine exists.
- Offline labelled-fixture validation reuses the Phase 3 evaluator and reports fixture-only TP/FP/FN/TN metrics.
- Bounded in-memory artifact metadata inspection calculates SHA-256 and a basic type hint. It never writes, extracts, executes or transmits a sample.

## Safety and limitations

- Candidate rules are untrusted text. No rule is executed, compiled, loaded into Sigma/YARA/Suricata, or deployed.
- Structural lint is not a substitute for native Sigma, YARA or Suricata validation.
- Fixture evaluation tests existing behavioural detectors; it does not execute candidate rules.
- Offline fixture validation contacts no hosts, performs no scans and takes no response actions.
- Static artifact inspection is not a malware sandbox and provides no malware verdict. Sample execution and archive extraction are unavailable.
- ULTRON remains advisory-only. Review approval is not deployment authorization.

## Remaining Phase 4 gates

1. Integrate pinned native Sigma, YARA and Suricata validators/runners in a disposable isolated test environment and test candidate rules against approved positive and negative fixtures.
2. Implement a genuinely disposable malware-analysis sandbox with no production-host execution, strict resource quotas, network disabled by default, controlled egress only where explicitly approved, and immutable artifact provenance.
3. Add explicit lab-target authorization, scope validation, simulation scheduling, coverage mapping and regression gates. Do not add unrestricted network scanning or destructive simulation.
4. Add CI coverage for native validator availability, sandbox isolation and continuous regression datasets.
5. Validate on supported Kali/Linux and Windows environments.

Phase 4 is not complete. Do not deploy candidate rules or enable malware detonation until the remaining isolation and validation gates are implemented and verified.

Candidate revisions are appended as new immutable versions. Rollback also appends a new version containing the selected earlier text; it never rewrites history. Review approval is cleared after every revision or rollback.

## Verification

GitHub Actions run [51598318072](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51598318072) passed **221 tests**. Python compilation and dashboard JavaScript syntax checks also passed. This verifies the initial code increment and deterministic fixtures; it does not validate native rule engines, malware detonation isolation, lab simulation, or desktop runtime behaviour.
