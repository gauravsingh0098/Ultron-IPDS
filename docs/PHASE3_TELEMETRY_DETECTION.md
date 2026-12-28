# Phase 3 — Telemetry and detection intelligence

**Status: expanded implementation delivered; Phase 3 remains in progress pending authorized live AWS account verification, native EDR/platform validation and real-world efficacy measurement.**

## Delivered vertical slice

Phase 3 adds a normalized, metadata-only event contract and a bounded explainable detection engine. The engine is integrated into the ULTRON brain, Qt command bridge, status reporting and SOC command centre's Detection Intelligence workspace.

Supported normalized event families:

- Network connection metadata: destination, protocol, port and outbound byte counts.
- Authentication metadata: success/failure, remote-logon indicator and pseudonymous identity reference.
- Process metadata: process and parent-process names only.
- File activity metadata: operation type and event count only; no file paths or contents.
- Cloud audit metadata: sensitive role, privilege, access-policy and bulk-download actions.
- Vulnerability metadata: CVE, CVSS, internet-exposure and known-exploited fields with explicit source provenance.
- Cloud posture metadata: bounded posture score and failed-control count.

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

- Only allowlisted event fields are retained. Event IDs, identity references and host labels are pseudonymized before entering the detector window.
- No usernames, command lines, file paths, file contents, packet payloads, secrets or raw cloud records are accepted into the normalized event.
- Event history, host baselines, posture trends and lateral-movement candidates are bounded and process-local. Restart clears these behavioural baselines; findings disclose this limitation.
- Event source, source type, source timestamp and parser-quality score are preserved. Source coverage reports not-seen/stale sources; missing telemetry is not interpreted as clean.
- Host, asset and identity references are pseudonymized before detector retention. Linux auth-log usernames are hashed before the normalized event is emitted.
- Data-access analytics use only pseudonymous actor, resource classification, access type and aggregate byte/record counts. They do not collect document names or content.
- Vulnerability prioritization combines validated CVE syntax, CVSS, asset criticality, internet exposure and a known-exploited flag. The source scanner and patch applicability must still be validated.
- Thresholds are conservative starting points, not calibrated production thresholds. The evaluator reports TP/FP/FN/TN, precision, recall and false-positive rate only against explicitly labelled deterministic fixtures. Real-world false-positive/false-negative rates have not been measured.
- The dashboard supports single-event and bounded batch intake for already-normalized identity, cloud, vulnerability and posture records. The app now also has an operator-triggered endpoint collector that reuses the existing psutil process/socket inventory, and a bounded incremental Linux auth-log parser for standard `/var/log/auth.log` or `/var/log/secure` sources. Existing IPDS packet alerts feed destination/source/port/protocol metadata into the same behavioural engine. Configured file-integrity roots can be scanned explicitly from the dashboard; only aggregate change counts enter the detector.

These are not continuous EDR agents. The Linux auth parser is file-based, incrementally tracks file offsets, skips entries older than 15 minutes to avoid treating historical backfill as a live burst, and depends on local log availability/rotation. The optional Linux auditd adapter incrementally reads existing `/var/log/audit/audit.log` records and emits only process-start and aggregate file-operation metadata; it does not install audit rules, start auditd, retain paths or collect command arguments. Windows process/socket inventory uses the existing psutil collector. The native Windows Event Log adapter reads bounded Security 4624/4625 authentication and 4688 process-creation records plus System 7045 service-install records when pywin32 and the relevant channel permissions are available. It reserves a fixed share of its 500-record cap for System events, labels System events separately as `windows_system_log`, reports Security/System channel availability independently, and retains no command lines, account names, service names or service binary paths. Security 4688 coverage still depends on Windows process-creation auditing. AWS CloudTrail, Security Hub CVE findings, Amazon Inspector2 package-vulnerability findings and AWS Config regional posture summaries have read-only API adapters. CloudTrail has an opt-in polling worker; Security Hub, Inspector2 and Config are one-shot operator-invoked collectors. Microsoft Entra live API collection is out of scope. AWS live collection still requires an authorized account, region and read-only IAM permissions. Provider records can also enter through the normalized batch contract.
- Missing or stale telemetry is not evidence that an attack did not occur.
- Findings are advisory only. No finding authorizes firewall, process, identity, cloud or recovery actions.

## Verification

Tests cover event schema validation, field allowlisting, pseudonymization, duplicate handling, password-spray detection, source-matched lateral-movement correlation, ransomware-like metadata bursts, egress anomalies, process-chain detection, cloud audit signals, insider sensitive-data access bursts, vulnerability prioritization, posture regressions, source provenance, endpoint adapter normalization, incremental Linux auth-log and auditd parsing, bounded Windows Security Event Log 4624/4625/4688 and System 7045 service-install parsing, endpoint polling lifecycle, offline SARIF import, bounded Suricata EVE alert-only import, CloudTrail polling, mocked AWS Security Hub, Inspector2 and Config API responses, sanitized AWS readiness probes, paired positive/negative regression fixtures for twelve behavioural rule families, labelled fixture confusion metrics and incident/evidence linking. On verified code commit `8bf2f3dc10a743e8a62bdf9a5c54599cfd09b776`, Linux GitHub Actions run [51772719592](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51772719592) passed **400 tests** (five intentional skips), Python compilation and dashboard JavaScript syntax checks. Windows backend run [51772719565](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51772719565) passed **161 selected cross-platform tests across 20 test modules**, including sanitized AWS readiness, bounded Windows Security/System channel-reader and per-channel availability tests, service-install event parsing, standalone endpoint service one-shot/shutdown tests, auditd ruleset checks, Suricata EVE, Sigma semantic, regression CLI and lab planner tests, and compilation. AWS tests use fake clients and do not call AWS. The Windows adapter is still tested with deterministic mocked Event Log records; live Windows permissions and native Event Log behaviour remain unverified. These runs validate code and fixtures only.

Still outstanding for the complete Phase 3 roadmap: broader event-driven Linux/Windows EDR coverage beyond the opt-in auditd and Windows Security/System Event Log sources; live AWS Inspector2 and other AWS account verification; broader zero-day behavioural coverage; real labelled-data false-positive/false-negative measurement; and authorized live AWS account plus real platform/source validation. Live Microsoft Entra and non-AWS cloud API connectors are intentionally outside the current AWS-only provider scope. The dashboard's JSON intake is a normalized-event interface, not a live collector; endpoint collection remains off by default and requires an operator to start the in-process worker or an explicitly installed standalone OS service. The optional Windows Service Control Manager host wraps the same bounded process/socket and Security/System Event Log adapters; it does not provide kernel-level telemetry or a certified EDR capability. The native Windows Event Log adapter reads bounded Security events 4624/4625/4688 and System service-install event 7045 through optional pywin32, keeps events from the last 15 minutes, pseudonymizes host/account identifiers, labels System events separately, and emits no raw event strings, service names or binary paths. Collection requires read permissions for the relevant Windows event channels; if pywin32 is absent or access is denied, the source reports unavailable. Do not treat Phase 3 as production complete.


## Opt-in endpoint polling worker

`EndpointTelemetryWorker` adds explicitly started in-process polling of the existing bounded process/socket snapshots, platform authentication-log adapter, and optional Linux auditd log adapter. It is disabled by default, uses a 30-second app default (configurable within 5–300 seconds), serializes collection against manual snapshots, reports bounded status/error summaries, and is stopped during application shutdown. The Qt bridge exposes start, stop and status actions. The SOC dashboard shows overall worker freshness plus the last reported state for process, network, authentication and Linux audit sources. A permission or collection failure in one source is isolated: the remaining collectors still run, their health remains independently visible, and error summaries expose only exception class names rather than private exception text. Linux authentication-log read errors are also sanitized. It remains read-only and advisory.

This is not a kernel-level EDR agent, independent event-tracing sensor or tamper-protection mechanism. Auditd/Windows Event Log coverage depends on existing OS audit policy and permissions. Snapshot polling can miss short-lived processes/connections, and host permissions/log rotation affect coverage. The standalone Linux systemd unit below runs the same bounded polling worker outside the desktop process; it does not install audit rules, elevate privileges or create firewall rules. Treat it as OS-managed polling, not production EDR certification.

## Optional Linux kernel audit process telemetry

`deploy/auditd/50-ultron-exec.rules` supplies opt-in Linux Audit rules for successful and failed process-execution syscalls (`execve` and `execveat`) on supported 64-bit and 32-bit ABIs. The kernel/auditd produces the records; ULTRON's existing incremental audit-log adapter consumes only bounded process metadata and discards command arguments, user IDs, executable paths and raw records. This is an OS audit source, not a custom eBPF driver or a complete EDR agent.

After reviewing expected audit volume and local retention policy, an administrator may install the rule file and load it with:

```bash
sudo install -m 0640 deploy/auditd/50-ultron-exec.rules /etc/audit/rules.d/50-ultron-exec.rules
sudo augenrules --load
sudo auditctl -l | grep ultron_exec
```

If the local kernel does not support the 32-bit ABI rule, remove only that rule from the installed file before loading. To roll back, remove `/etc/audit/rules.d/50-ultron-exec.rules` and run `sudo augenrules --load`. Do not disable existing audit rules or change the global audit failure mode for ULTRON. The collector still requires read access to `/var/log/audit/audit.log`; grant that access only through the host's approved audit-log permission policy.

## Standalone Linux endpoint service

`scripts/run_endpoint_telemetry.py` runs the existing endpoint adapter without importing PyQt. It supports a single `--once` collection for diagnostics and a long-running mode with a bounded 5–300 second interval. It stores endpoint and incident state under a dedicated private state directory (default `logs/endpoint-service`); the service-specific policy is created with the existing safe defaults (`enabled=false`, `automation_level=assisted`). Status output contains counters only, not identities, process arguments, paths or raw events.

An optional hardened systemd unit is provided at `deploy/systemd/ultron-endpoint-telemetry.service`. It uses DynamicUser, a private state directory, a read-only system view, no Linux capabilities, no network address families and no-new-privileges. It is a template for an operator to install after adapting the repository and virtual-environment paths; it is not installed or enabled automatically. The template expects the checkout at `/opt/ultron-ipds` and its virtual environment at `/opt/ultron-ipds/.venv`; after adapting and reviewing those paths, an operator can install it with `sudo install -m 0644 deploy/systemd/ultron-endpoint-telemetry.service /etc/systemd/system/ultron-endpoint-telemetry.service`, then run `sudo systemctl daemon-reload` and explicitly `sudo systemctl enable --now ultron-endpoint-telemetry`. Inspect output with `journalctl -u ultron-endpoint-telemetry`. Do not enable it until the selected host account, audit-log permissions and retention impact have been reviewed. The service does not modify auditd configuration, install kernel probes or execute response actions. On Linux, access to standard authentication/audit logs remains subject to the service's read permissions and local audit policy.

## Optional Windows Service Control Manager host

`scripts/run_endpoint_telemetry_windows.py` wraps the same read-only endpoint worker in an opt-in Windows Service Control Manager host. It is a service lifecycle wrapper, not a kernel driver or a certified EDR sensor. It reads the existing bounded psutil process/socket inventory and the configured Windows Security/System Event Log adapter; it does not install audit policy, create listeners, contact AWS, or perform response actions. The module imports pywin32 lazily, so pywin32 is not a mandatory dependency for Linux or desktop users. The service is not installed or started automatically.

On the Windows host, install the optional dependency into the Python environment that will run the service:

```powershell
py -m pip install pywin32
py scripts\\run_endpoint_telemetry_windows.py --startup=manual install
```

Before starting it, open Services and configure a dedicated service account. Grant that account only the required read access to the Security and System event channels and Modify access to the service state directory (default `%PROGRAMDATA%\\ULTRON\\EndpointTelemetry`). Ensure the service uses the intended Python environment and that the directory ACL does not grant ordinary users access to ULTRON's state. Start and stop it explicitly with `net start ULTRONEndpointTelemetry` and `net stop ULTRONEndpointTelemetry`; uninstall with `py scripts\\run_endpoint_telemetry_windows.py remove`. Do not use LocalSystem merely to bypass event-log permissions. Service logs contain bounded counters and source-health states only; provider exception messages and raw telemetry are not written to the Windows event log.

The Windows service host is covered by mocked lifecycle tests and Windows CI compilation. Actual service registration, service-account ACLs, native event-channel permissions and shutdown behaviour still require validation on an authorized Windows test host.

## Offline identity and cloud audit export ingestion

`ProviderAuditExportAdapter` now supports bounded JSON exports for AWS CloudTrail, Microsoft Entra sign-in logs and Microsoft Entra audit logs. It maps only explicit allowlisted event names into authentication or cloud-audit metadata, hashes account identifiers before returning events, validates timestamps/IPs, and enforces 5 MiB input, 2,000 source-record and 100 normalized-event bounds. The brain integration sends these events through the existing advisory telemetry batch and detection engine.

These are offline export adapters, not live AWS/Graph API connectors. No cloud credentials, API calls, account discovery or data upload are performed. Provider-specific schemas, tenant/account permissions, export completeness and event semantics still require validation against the actual operator export. Unrecognized actions are ignored rather than guessed.

## Offline vulnerability scanner export ingestion

`SarifVulnerabilityAdapter` imports SARIF 2.1.0 JSON exports from supported scanners without executing a scanner or contacting a target. It is limited to 5 MiB, 10 runs and 100 accepted result events. It accepts only validated CVE identifiers and finite CVSS/security-severity values; artifact URIs are hashed, and raw paths, finding messages and scanner descriptions are not retained. Asset criticality and internet-exposure context must be supplied explicitly by the operator; known-exploited status is accepted only from a separate explicit enrichment list. Missing enrichment remains false/unknown rather than being inferred.

`AltronBrain.analyze_sarif_vulnerability_report()` forwards the resulting allowlisted events through the existing bounded normalized telemetry batch and advisory vulnerability-prioritization detector. The adapter does not launch a scanner, upload data, or authorize remediation. It is a file-export integration, not a live scanner connector; scanner provenance, asset mapping and patch applicability still require operator verification.

## Offline behavioural regression pack

`src/altron/detection_regression.py` provides a deterministic synthetic fixture suite with paired positive and negative scenarios for the twelve current behavioural rule families. It reports per-rule TP/FP/FN/TN, precision, recall and false-positive rate using the existing labelled-fixture evaluator. The suite is metadata-only and explicitly reports that no live target, scan, sample execution, response action or deployment occurred.

The accompanying ATT&CK technique IDs are coverage suggestions only and are marked `suggested_unverified`; mappings must be checked against the current ATT&CK catalogue before they are used in operational reporting. Some defensive prioritization rules are intentionally marked as not representing an attack technique.

A perfect score on this synthetic pack means only that the current deterministic implementation matches its own authored fixtures. It is not an independent efficacy measurement and does not establish real-world precision or recall.

## Normalized event contract extensions

All events retain `event_id`, `event_type`, `observed_at`, pseudonymized `host_id`, `source`, `source_type` and integer `parse_quality` (0–100). Batch ingestion is limited to 100 events per request.

- `data_access`: `identity_ref`, `access_type`, `resource_class`, `bytes_read`, `record_count`. Findings require repeated or high-volume access to sensitive/restricted resources.
- `vulnerability`: `cve`, `cvss`, `asset_ref`, `asset_criticality`, `internet_exposed`, `known_exploited`. Prioritization is explainable and advisory.
- `posture`: `asset_ref`, `asset_criticality`, `posture_score`, `failed_controls`. Regressions are trend indicators, not predictions.

The fixture evaluator returns TP/FP/FN/TN, precision, recall and false-positive rate per rule. Its output is explicitly labelled `labelled_fixture_scenarios_only`.


## AWS CloudTrail read-only API connector

`src/altron/aws_cloud_connector.py` adds opt-in live CloudTrail collection through boto3's standard credential provider chain. It does not accept explicit access-key parameters, and it never calls AWS write APIs. It validates timezone-aware windows (maximum 90 days), limits collection to five pages of 50 events, permits at most one allowlisted lookup attribute, and reuses the existing CloudTrail event allowlist/pseudonymization parser. Unknown event names are ignored. The `analyze()` method forwards normalized events to the existing advisory `analyze_telemetry_batch()` path; no response action is performed.

Install the optional SDK with `pip install "boto3>=1.34"`. Prefer IAM roles or short-lived AWS CLI credentials. `AWSCloudTrailPollingWorker` provides explicit start/stop lifecycle, bounded interval/window controls, an overlapping watermark and status summaries. The in-process endpoint worker now reports an explicit health state (`disabled`, `starting`, `healthy`, `degraded`, `stale`, or `stopped`), last attempt/success timestamps, successful-cycle count, consecutive failures and a bounded freshness threshold. Its collection summary includes independent process, network, authentication and Linux audit source states; one failed source does not suppress healthy sources, and partial coverage is degraded rather than healthy. Thread liveness alone is not treated as source health; stale successful data is surfaced as stale, and failures never expose exception text. The dashboard renders this source-health and last-success context. The CloudTrail polling worker now exposes the same bounded freshness/health semantics, including consecutive failures and stale/truncated collection status. The worker is not automatically started by the desktop application or system boot; an operator explicitly invokes `python scripts/run_aws_cloudtrail.py` with a region/profile. The watermark is in-memory and resets on restart. Separate read-only adapters and `python scripts/collect_aws_posture.py` provide one-shot AWS Security Hub CVE findings, Amazon Inspector2 package-vulnerability findings and AWS Config regional compliance summaries. These collectors are operator-invoked, use bounded pagination, and are not automatically scheduled. Multi-region orchestration, scanner deployment/configuration and live AWS account verification are not included.

Tests use fake CloudTrail clients and synthetic JSON only. They validate pagination bounds, time-window validation, lookup-attribute validation, identity pseudonymization, advisory brain handoff, polling windows, worker start/stop and bounded configuration. Live IAM permissions, credential resolution, service throttling and account event availability still require operator validation in an authorized AWS account. Phase 3 remains in progress.

## Suricata EVE alert import

`src/altron/suricata_eve.py` provides a bounded offline importer for local
Suricata `eve.json` JSONL exports. It accepts only `event_type=alert` records,
limits input to 5 MiB, 10,000 lines, 64 KiB per line and 500 normalized events,
validates IP addresses, ports, timestamps, signature IDs and severity, and
deduplicates stable alert identities. It discards packet payloads, signature
text, URLs, DNS/HTTP metadata and all non-alert EVE records. Only source/destination IPs, destination port, protocol, signature ID, severity
and timestamp enter the normalized event contract. Source ports are used only
inside the one-way event fingerprint and are not retained. The detector emits an advisory `ULTRON.SURICATA.EVE_ALERT`
finding with severity derived from the Suricata severity value.

Use `python scripts/import_suricata_eve.py /path/to/eve.json` to import a local
export. The command does not start Suricata or open a network interface; it
submits normalized events to the existing local brain stores. Parser tests use
synthetic JSONL and do not verify a live Suricata configuration, EVE output
version, alert rule quality or sensor delivery completeness.
