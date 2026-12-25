# Phase 4 — Detection engineering and continuous validation

**Status: AI-assisted drafting and guarded managed-directory deployment are implemented; Phase 4 remains in progress.**

## Delivered

- Bounded SQLite candidate registry for Sigma, YARA and Suricata.
- Immutable versions and audit history for creation, validation, review and rollback.
- Structural lint and native validation; export approval requires successful native validation.
- Offline labelled-fixture evaluation for existing behavioural detections.
- CI semantic regression harness for a deliberately restricted Sigma subset, native YARA scans against harmless byte fixtures, and Suricata replay of synthetic offline PCAPs on an explicitly disposable worker. Positive and negative fixtures are both required; unsupported Sigma conditions are rejected. The candidate registry now accepts operator-supplied positive/negative fixtures, stores the result against the exact candidate version and SHA-256, and requires a passing semantic result for manual and AI auto-deployment. Export-only approval remains native-validation gated. The CI harness's checked-in fixtures remain separate from operator-supplied candidate fixtures. It does not deploy rules or contact live targets.
- Manually triggered GitHub Actions candidate validation for one Sigma, YARA or Suricata rule, using ephemeral GitHub-hosted runners and returning a SHA-256-bound JSON artifact without storing candidate text in that artifact.
- Static artifact metadata inspection only; no extraction, execution or transmission.
- AI-assisted candidate drafting through configured local Ollama or NVIDIA NIM. Generated text is untrusted, structurally linted, versioned and audited.
- Backend command and SOC workbench integration for AI drafting, validation, review, deployment settings and rollback.
- Opt-in managed-directory deployment for Sigma, YARA and Suricata rule files. Manual deployment requires matching native validation, passing semantic positive/negative fixtures and a distinct reviewer decision (approve_deploy) for the current immutable version.
- Optional AI auto-deployment after native and semantic validation for the current AI-generated candidate version only. This requires both deployment switches to be explicitly enabled and is disabled by default; manual candidates and revised versions without matching AI provenance are excluded.
- Atomic file publication, SHA-256 verification, retained prior-file backups, managed-root confinement and symlink rejection; rollback refuses to overwrite a target changed outside ULTRON.
- Optional Suricata reload through a configured local suricatasc binary and Unix control socket using a fixed argument array, bounded timeout and no shell.

## AI-assisted drafting

- Operator supplies a bounded detection goal, format and optional sanitized evidence context.
- Model has no tools or system-action interface. It returns one rule candidate, rationale and suggested ATT&CK technique IDs.
- Suricata is constrained to detection-only `alert`; YARA imports/includes are prohibited; Sigma requires a UUID and expected detection structure.
- Requests, evidence context and generated rules are bounded. Common credentials in evidence context are redacted.
- ATT&CK IDs are format-checked but remain **AI-suggested and unverified** until checked against an authoritative ATT&CK catalogue.
- Invalid generated output remains a draft and cannot pass the native-validation/review gate.
- Provider/model, rationale, suggested IDs and hashes of request/context are audited. Raw context and API credentials are not persisted.
- Explicit NVIDIA failures stop; automatic mode can fall back to local Ollama. NVIDIA NIM receives bounded request/context at a hosted provider; use local Ollama when evidence must remain local.

## Candidate integrity and review controls

Candidate validation records are bound to the SHA-256 digest of the exact
immutable candidate version. Structural and native validation reject a
candidate that changes while validation is running. Reviewer decisions recheck
the version and validation digest inside the database transaction, preventing
stale validation results from authorizing a revised candidate. Reviewers may
reject an unvalidated draft; export approval requires matching successful native
validation, while deployment approval additionally requires a passing semantic
fixture report for the same candidate version and content hash. Revisions and rollbacks always create a new
version and clear prior validation.

YARA and Suricata semantic fixture scans require
`ULTRON_NATIVE_VALIDATION_DISPOSABLE=1`. This environment flag is an explicit
operator assertion that the process is running on a disposable worker; it is
not itself an OS sandbox or proof of host isolation.

## Safety and limitations

AI-generated rules are never deployed directly from model output. By default, deployment is disabled and a reviewer must choose “Approve & deploy” after both native validation and passing semantic positive/negative fixtures for the exact candidate version. An explicitly enabled auto-deploy policy can skip per-rule approval only for the current AI-generated version after native and semantic validation; it remains off by default and should be restricted to controlled rules environments. Sigma/YARA are published into the configured managed directory for the consuming engine or pipeline to load; this is not proof that a downstream engine has loaded them. Suricata reload is separately opt-in and requires an operator-configured control socket. Failed reload restores the previous rule file. Deployment rollback checks the current file hash before restoring a backup. Structural lint is not native validation. Semantic fixture checks cover only the explicitly supported Sigma subset and the YARA/Suricata native engines available on the disposable CI worker. Passing fixtures now gate deployment approval and AI auto-deployment for the exact current version; they do not establish broad real-world detection efficacy.

## Deployment controls

- `rule_deployment_enabled` defaults to `false` and `rule_deployment_root` must be a dedicated absolute directory configured by the operator.
- AI drafting remains disabled unless `ai_enabled` is explicitly enabled in Sentinel settings.
- “Approve for export only” never deploys and requires native validation. “Approve & deploy” requires successful native validation plus a passing semantic fixture report for the same candidate version and content SHA-256, then publishes the approved version.
- `rule_auto_deploy_enabled` defaults to `false`. If explicitly enabled together with managed deployment, successful native validation and semantic fixture validation automatically publish only the current AI-generated version, identified by its AI-draft audit record. This bypasses per-rule reviewer approval, so it should be used only in a controlled rules environment.
- `suricata_rule_reload_enabled` defaults to `false`. When enabled, ULTRON invokes only the configured absolute `suricatasc` binary with fixed `reload-rules` arguments and a 10-second timeout. Sigma/YARA do not have a universal daemon reload interface and are published as managed artifacts.
- Rollback remains available after deployment is disabled. It refuses to overwrite a file whose hash no longer matches the last ULTRON deployment record.

## Remaining Phase 4 gates

1. Automated harmless Sigma, YARA and Suricata candidate self-tests pass. The operator-facing workflow_dispatch path still needs owner-submitted representative candidates. The reusable candidate workflow's harmless Sigma, YARA and Suricata self-test artifacts were downloaded and their JSON reports inspected: all three report native validation PASS, candidate SHA-256 and zero deployment/target-scan/malware-execution. This verifies synthetic workflow artifact retrieval, not owner-submitted production rules.
2. The restricted Sigma semantic subset is implemented with nested dotted JSON fields, selector quantifiers, `cased`, `windash`, CIDR, numeric comparisons and `exists`; it deliberately rejects unsupported syntax. Remaining: validate representative production Sigma rules and verify the bounded alert-only Suricata EVE JSONL importer against real EVE exports from supported engine configurations.
3. The runner already enforces SHA-256 digest-pinned image references and rootless Podman preflight. Remaining: verify the selected image's provenance and assess isolation, resource limits and escape resistance on a dedicated disposable VM/host. Do not execute samples on an everyday workstation.
4. The authorized private-lab scope, offline schedule planner, reviewed ATT&CK mappings and synthetic regression gate are implemented. Actual target simulation remains blocked until a disposable, explicitly authorized lab and separately reviewed harness are available.
5. Validate on supported Kali/Linux and Windows environments.

Phase 4 is not complete. Rule deployment is available only through the guarded paths above; live engine loading and candidate detection accuracy still need environment-specific verification. Malware sample execution remains disabled until disposable-host isolation is independently verified; do not enable it on an everyday workstation.

## Offline behavioural regression and coverage suite

A dedicated GitHub Actions workflow (`.github/workflows/detection-regression.yml`) now runs the synthetic suite on relevant `main` changes, on a daily UTC schedule, or manually. It uses read-only repository permissions, an ephemeral GitHub-hosted runner and a 14-day JSON report artifact. The workflow performs no live target activity. This is continuous regression of the authored behavioural fixtures, not a recurring external attack simulation.


The shared detection engine now has a deterministic regression pack in `src/altron/detection_regression.py`. It contains 24 synthetic metadata scenarios (one positive and one negative per each of twelve current behavioural rule families) and reports TP/FP/FN/TN, precision, recall and false-positive rate. It also exposes ATT&CK coverage metadata: three mappings are analyst-reviewed with official technique references; weaker suggestions remain explicitly unverified or not applicable. These are authored fixtures for existing behavioural detections, not execution of Sigma/YARA/Suricata candidate rules and not a substitute for independently labelled data.

## Isolated candidate validation workflow

- Run **Actions → ULTRON isolated candidate rule validation → Run workflow** on `main`, select Sigma/YARA/Suricata, and paste one candidate up to the 64 KiB UTF-8 validator limit.
- The workflow checks out trusted validator code, installs native parsers, and runs only syntax/configuration validation on an ephemeral GitHub-hosted Ubuntu runner. It has read-only repository permissions, disables persisted checkout credentials, and does not deploy, scan a target, or execute malware.
- Download the `ultron-candidate-validation-*` artifact. The JSON report includes the exact candidate SHA-256, byte length, native result and bounded parser output, but not the candidate body. Compare the hash with the candidate in ULTRON before using the result.
- Do not submit credentials, private incident evidence, customer data or other secrets in workflow inputs. Workflow inputs are processed by GitHub Actions and should be treated as repository workflow data. The operator-facing workflow is manually triggered and does not write validation results back into ULTRON's local candidate registry; CI separately self-tests the same reusable workflow with harmless Sigma, YARA and Suricata rules and uploads a distinct report artifact for each format. Deployment remains blocked until matching native validation and a passing candidate semantic fixture report are recorded in the registry.
- A passing result means parser/configuration acceptance only. It is not a semantic detection test, deployment approval, sensor reload, or sandbox certification.

- Offline-only lab simulation planning with explicit expiring authorization scopes, private/loopback/ULA and `.test` targets, immutable scheduled plans, ATT&CK coverage metadata and a standard regression gate. The planner never resolves a hostname, opens a socket, launches a test tool or executes against the named target.

## Offline lab schedule planning

The backend `LabSimulationPlanner` accepts an explicit ticket reference, operator
label, expiry and exact lab target list. It rejects public and link-local IP
addresses, non-`.test` hostnames, modified/forged scopes, expired authorization,
unknown scenarios and plans outside the authorization window. It produces an
offline-fixture schedule only; `execution_supported` is always false. When the
schedule window opens, `run_offline_regression_gate` runs the deterministic
24-scenario synthetic suite and returns its regression result. This does not
simulate traffic against the target or prove target protection.

Three ATT&CK mappings are analyst-reviewed with direct catalogue references:
Password Spraying (`T1110.003`), Remote Services (`T1021`) and the parent
Command and Scripting Interpreter technique (`T1059`). The parent technique
is used where the event contract cannot distinguish sub-techniques. File
activity, egress and cloud-action mappings remain explicitly unverified; posture
and vulnerability prioritization are not represented as attack techniques.
References: [T1110.003](https://attack.mitre.org/techniques/T1110/003/),
[T1021](https://attack.mitre.org/techniques/T1021/) and
[T1059](https://attack.mitre.org/techniques/T1059/).

## Candidate semantic fixture validation

After a candidate passes native validation, validate it against operator-authored
synthetic positive and negative fixtures before deployment approval:

```bash
python scripts/validate_candidate_semantics.py \
  --rule-id <candidate-uuid> \
  --fixtures /path/to/synthetic-fixtures.json
```

The fixture document is format-specific:

- Sigma: `positive_events` and `negative_events` arrays of synthetic event objects.
- YARA: base64-encoded `positive_fixture` and `negative_fixture` byte strings.
- Suricata: base64-encoded `positive_pcap` and `negative_pcap` PCAP files; a trusted configuration can be supplied with `--suricata-config`.

The CLI accepts at most a 1 MiB JSON fixture document and does not store fixture
contents. The registry stores only the bounded report, actor, timestamp, candidate
version, candidate SHA-256 and deterministic fixture-set SHA-256. A revised or rolled-back candidate must be revalidated.
A passing report is specific to the supplied fixtures; it is not proof of broad
detection accuracy. Use synthetic fixtures only, never malware samples or live
customer evidence.

The current Sigma semantic evaluator supports multiple named selector mappings,
boolean `and`, `or`, and `not` with parentheses, `1/N/all of selector*`
and `1/all of them` quantifiers, scalar/list comparisons, flat and nested dotted
JSON field paths (literal dotted keys take precedence), case-insensitive string
matching, and `endswith`, `startswith`, `contains`, `cidr`, `exists`,
numeric `gt/gte/lt/lte`, optional `all` value matching, `cased` string matching, and the `windash`
modifier for equivalent Windows argument dash characters. `windash` is rejected
with `all` and non-string modifiers. Wildcards, field references,
condition quantifiers, modifiers outside this subset, YAML aliases/tags/merge keys and
duplicate YAML mapping keys are rejected rather than approximated.

## Native validation boundary

Sigma CLI `check`, YARA `yarac`, and Suricata test mode (`-T`) are bounded by a 64 KiB input limit, argument arrays, timeouts and temporary directories. YARA `include` and `import` directives are rejected so candidate rules cannot pull external files/modules into the validation job. Native validation is blocked unless `ULTRON_NATIVE_VALIDATION_DISPOSABLE=1` is set. The subprocess wrapper is not an OS sandbox; run only in a disposable CI worker/container. Suricata uses a trusted operator-supplied configuration.

## Malware sandbox boundary

The rootless-Podman runner is opt-in only, requires a digest-pinned local image, a disposable-host gate and explicit per-call approval. Network is disabled, filesystems are read-only and resource controls are bounded. Rootless Podman still shares the host kernel; these flags do not prove containment. Only a disposable patched VM/host without credentials, production data, container socket or sensitive mounts is acceptable. CI mocks Podman and does not certify real isolation.

## Earlier verification snapshot (superseded)

GitHub Actions run [51609204341](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51609204341) passed Python compilation, dashboard JavaScript syntax checks and all 268 unit tests (3 intentionally skipped native-engine smoke tests). This verifies unit-level deployment guards and UI syntax; it does not prove a live Suricata/Sigma/YARA installation has loaded a deployed rule or certify malware sandbox isolation.


## Verification — 2026-12-25

On verified code commit `3c51d4243e3c76fc646f810017044f98d866aa63`, Linux backend run [51771945859](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51771945859) passed **399 tests** (five intentional skips), compilation and dashboard JavaScript syntax checks. Windows backend run [51771945816](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51771945816) passed **160 selected cross-platform tests across 20 test modules**, including AWS readiness preflight, Windows Security/System channel-reader, endpoint service one-shot/shutdown, auditd ruleset, Sigma semantic, Suricata EVE, regression CLI and lab planner suites. Native-rule validation workflow [51750302689](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51750302689) passed. Offline behavioural regression workflow [51771174119](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51771174119) passed; its downloaded JSON report identifies suite v3, 24 scenarios and 12 rules, with one TP and 23 TN per rule in the authored synthetic fixtures. The reusable candidate workflow self-test [51743864071](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51743864071) passed harmless Sigma, YARA and Suricata rules and uploaded one report artifact per format.

The operator-facing workflow_dispatch path still needs owner-submitted representative Sigma/YARA/Suricata candidates. The harmless synthetic artifacts were downloaded and inspected as recorded above. No malware samples were executed. YARA/Suricata semantic checks ran only in the disposable CI worker; the Podman sandbox was mocked and has not been assessed on a dedicated VM. These results are code/fixture verification, not real-world detection efficacy or production certification.
