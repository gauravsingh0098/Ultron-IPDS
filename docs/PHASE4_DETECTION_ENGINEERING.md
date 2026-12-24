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

## Native rule validation increment

The workbench now exposes native validation for Sigma, YARA and Suricata candidates:

- Sigma uses the installed Sigma CLI `check` command.
- YARA uses `yarac` to compile the candidate to a disposable temporary output.
- Suricata uses test mode (`-T`) with a trusted, operator-supplied configuration and the candidate as the exclusive rule file.
- Inputs are limited to 64 KiB; subprocesses use argument arrays (no shell), a bounded timeout, a temporary working directory, a minimal environment, and capped captured output. Native execution is blocked unless the explicit `ULTRON_NATIVE_VALIDATION_DISPOSABLE=1` environment gate is set.
- Candidate review/export approval now requires a successful native validation. Structural lint alone cannot pass the review gate.
- Native validation does not deploy a rule, scan a target, process live traffic, or execute a malware sample. Temporary-directory cleanup is performed after each check.

The subprocess wrapper is not an OS sandbox and does not itself enforce CPU/memory quotas. Run it only in a disposable CI worker or separately isolated validation host. Suricata configuration must be trusted because the native engine loads that configuration. The dedicated GitHub Actions workflow installs the three native validators and runs real parser/compiler smoke tests plus mocked safety-boundary tests. A green workflow is required before this increment is considered verified.

## Disabled-by-default malware-analysis runner (initial implementation)

A separate `src/altron/malware_sandbox.py` service now provides a constrained rootless-Podman execution path. It is deliberately not wired to an analyst-facing detonation button and cannot run unless both explicit gates are satisfied:

1. `ULTRON_SANDBOX_IMAGE` names a reviewed local analysis image pinned by a full SHA-256 digest.
2. `ULTRON_SANDBOX_DISPOSABLE=1` is set on a dedicated disposable analysis host, and the individual call includes explicit operator approval.

Preflight requires Podman to report rootless mode and the exact pinned image to already exist locally. Pulling images at execution time is disabled. The invocation uses no network, a read-only container root filesystem, all Linux capabilities dropped, no-new-privileges, non-root UID, a read-only single-file sample mount, bounded tmpfs, PID/memory/swap/CPU/file-size limits, and a hard host-side timeout. Sample size is capped at 10 MiB. The sample hash is returned for audit correlation; raw analyzer output is discarded in this minimal runner.

**Important security boundary:** these flags are defence-in-depth, not proof of malware containment. Rootless Podman still shares the host kernel; an analysis image or kernel vulnerability could escape. The runner does not independently verify image provenance/signatures, enforce a dedicated VM boundary, or produce a rich malware verdict. It must only be enabled on a disposable, patched, isolated VM/host with no credentials, production data, container socket, or sensitive mounts. Do not set the opt-in environment gate on a normal workstation. The current CI tests mock Podman and assert command construction/preflight/gating; they do not detonate malware and do not certify isolation. A real disposable-VM escape-resistance and resource-enforcement assessment is still a release gate.

## Verification

GitHub Actions run [51598318072](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51598318072) passed **221 tests**. Python compilation and dashboard JavaScript syntax checks also passed. This verifies the initial code increment and deterministic fixtures; it does not validate native rule engines, malware detonation isolation, lab simulation, or desktop runtime behaviour.
