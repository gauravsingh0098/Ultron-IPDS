# Phase 4 — Detection engineering and continuous validation

**Status: initial safe engineering slice delivered; Phase 4 remains in progress.**

## Delivered

- Bounded SQLite candidate registry for Sigma, YARA and Suricata.
- Immutable versions and audit history for creation, validation, review and rollback.
- Structural lint and native validation; export approval requires successful native validation.
- Offline labelled-fixture evaluation for existing behavioural detections. It does not execute candidate rules.
- Static artifact metadata inspection only; no extraction, execution or transmission.
- AI-assisted candidate drafting through configured local Ollama or NVIDIA NIM. Generated text is untrusted, structurally linted, versioned and audited.

## AI-assisted drafting

- Operator supplies a bounded detection goal, format and optional sanitized evidence context.
- Model has no tools or system-action interface. It returns one rule candidate, rationale and suggested ATT&CK technique IDs.
- Suricata is constrained to detection-only `alert`; YARA imports/includes are prohibited; Sigma requires a UUID and expected detection structure.
- Requests, evidence context and generated rules are bounded. Common credentials in evidence context are redacted.
- ATT&CK IDs are format-checked but remain **AI-suggested and unverified** until checked against an authoritative ATT&CK catalogue.
- Invalid generated output remains a draft and cannot pass the native-validation/review gate.
- Provider/model, rationale, suggested IDs and hashes of request/context are audited. Raw context and API credentials are not persisted.
- Explicit NVIDIA failures stop; automatic mode can fall back to local Ollama. NVIDIA NIM receives bounded request/context at a hosted provider; use local Ollama when evidence must remain local.

## Safety and limitations

No generated rule is loaded into a live engine, deployed or applied to traffic. Structural lint is not native validation. Existing fixture evaluation does not execute candidate rule semantics. ULTRON remains advisory-only and review approval is export-only.

## Remaining Phase 4 gates

1. Validate AI-generated candidates using native Sigma, YARA and Suricata engines in disposable CI workers; add representative generated-rule fixtures.
2. Test candidate semantics against positive and negative fixtures; the existing behavioural evaluator does not yet execute candidate rules.
3. Complete disposable malware-analysis isolation and real resource/escape assessment. Do not execute samples on an everyday workstation.
4. Add authorized lab-target scope, simulation scheduling, MITRE coverage mapping and regression gates.
5. Validate on supported Kali/Linux and Windows environments.

Phase 4 is not complete. Do not deploy candidate rules or enable malware detonation until remaining isolation and validation gates are verified.

## Native validation boundary

Sigma CLI `check`, YARA `yarac`, and Suricata test mode (`-T`) are bounded by a 64 KiB input limit, argument arrays, timeouts and temporary directories. Native validation is blocked unless `ULTRON_NATIVE_VALIDATION_DISPOSABLE=1` is set. The subprocess wrapper is not an OS sandbox; run only in a disposable CI worker/container. Suricata uses a trusted operator-supplied configuration.

## Malware sandbox boundary

The rootless-Podman runner is opt-in only, requires a digest-pinned local image, a disposable-host gate and explicit per-call approval. Network is disabled, filesystems are read-only and resource controls are bounded. Rootless Podman still shares the host kernel; these flags do not prove containment. Only a disposable patched VM/host without credentials, production data, container socket or sensitive mounts is acceptable. CI mocks Podman and does not certify real isolation.

## Verification

The previous full local suite passed 246 tests with 3 intentionally skipped native-engine smoke tests; that run predates AI drafting. GitHub Actions run [51598318072](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51598318072) passed 221 tests for an earlier increment and does not verify this change.
