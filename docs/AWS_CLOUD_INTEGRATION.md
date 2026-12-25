# AWS cloud integrations

## Scope

The AWS connector is read-only and currently collects CloudTrail management
events through `LookupEvents`. It normalizes only the explicit event set
already supported by `ProviderAuditExportAdapter` (console login failures/
successes, selected IAM privilege changes and selected S3 access-policy
changes). Unknown event names are ignored.

Security Hub CVE-backed findings, Amazon Inspector2 package-vulnerability
findings and AWS Config rule-compliance summaries are supported as separate
read-only adapters. They normalize into the existing vulnerability and posture
event contracts. Multi-region orchestration is not included.

## Authentication

Install boto3 and use its standard credential provider chain:

- Prefer an attached IAM role (EC2 instance profile, ECS task role or
  EKS/web-identity role).
- For local development, use an AWS CLI profile or short-lived environment
  credentials.
- Never put access keys, secret keys, session tokens or credential files in
  the repository, application config, logs or issue reports.

The connectors accept a region and optional profile name, but deliberately
do not accept explicit key/secret parameters. Restrict the IAM policy to the
read operations actually enabled for the account/region:
`cloudtrail:LookupEvents`, `securityhub:GetFindings`,
`inspector2:ListFindings` and `config:GetComplianceSummaryByConfigRule`.
CloudTrail event history is regional and has AWS service retention limits.

## Security Hub findings

`AWSSecurityHubConnector` calls read-only `GetFindings` with a bounded
`UpdatedAt` time filter, at most five pages of 100 findings, and no more than
500 normalized events. It emits only CVE-backed vulnerability metadata,
pseudonymizes the resource reference and omits account/resource identifiers.
CVSS BaseScore is retained when valid. The adapter deliberately does not infer
internet exposure or known-exploited status; those fields remain false until a
separate trusted enrichment source is implemented.

## Amazon Inspector2 vulnerability findings

`AWSInspectorConnector` calls the read-only [Inspector2 ListFindings API](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListFindings.html) for
`PACKAGE_VULNERABILITY` findings with a bounded `updatedAt` window. It reads
at most five pages of 100 findings, maps CVE and CVSS base-score metadata, and
uses `exploitabilityDetails.lastKnownExploitAt` as the evidence for a
known-exploited flag. The separate `exploitAvailable` flag is not treated as
proof that an exploit is known in the wild. Resource identifiers and finding
ARNs are pseudonymized; raw provider records and account IDs are not retained.
Inspector and Security Hub findings share a stable resource-plus-CVE event
identity when both sources report the same asset/CVE pair. The one-shot
collector merges these observations before analysis, preserving the highest
CVSS score, latest observation time and any known-exploited evidence.

## AWS Config posture

`AWSConfigPostureConnector` reads the regional rule-compliance summary and
calculates a rule posture score as compliant rules divided by compliant plus
non-compliant rules. The non-compliant rule count is exposed as the bounded
failed-controls signal. If AWS reports capped counts or insufficient summary
data, the adapter withholds the score rather than treating partial counts as
complete. It emits one pseudonymous regional posture event, not per-resource
inventory.

## Bounds and data handling

- Read-only `LookupEvents`; no AWS write APIs are called.
- CloudTrail: at most five pages of 50 source events per call.
- Security Hub: at most five pages of 100 findings and 500 normalized events.
- Inspector2: at most five pages of 100 findings and 500 normalized events.
- AWS Config: one regional compliance-summary call per collection.
- Hard cap of 2,000 decoded records; at most one lookup attribute.
- Time windows must be timezone-aware and no longer than 90 days.
- Raw CloudTrail JSON, account identifiers and principal names are not returned
  or persisted by the adapter. The existing export normalizer pseudonymizes
  identities and emits only allowlisted metadata.
- Output is advisory only and explicitly reports that no response action ran.

## Use

```python
from datetime import datetime, timedelta, timezone
from src.altron.aws_cloud_connector import AWSCloudTrailConnector

connector = AWSCloudTrailConnector.from_default_credentials(
    region_name="ap-south-1",
)
result = connector.collect(
    start_time=datetime.now(timezone.utc) - timedelta(hours=1),
    end_time=datetime.now(timezone.utc),
)
# Send result["events"] to the existing brain.analyze_telemetry_batch(...)
```

Install the optional runtime dependency with `pip install "boto3>=1.34"`.

## Opt-in polling lifecycle

The backend also provides `AWSCloudTrailPollingWorker` and the explicit
operator command `python scripts/run_aws_cloudtrail.py`. The worker is inert
until started, polls bounded windows, overlaps the previous successful window
to account for event delivery delay, uses stable CloudTrail event identities
for overlap deduplication, and advances its in-memory watermark only after a
successful collection. It stops cleanly and reports bounded status
metadata without exposing credentials or raw provider records.

Examples:

```bash
# One bounded collection, then exit
python scripts/run_aws_cloudtrail.py --region ap-south-1 --profile security-readonly --once

# Start opt-in polling; Ctrl+C stops the worker
python scripts/run_aws_cloudtrail.py --region ap-south-1 --profile security-readonly \
  --interval-seconds 300 --lookback-minutes 15
```

The poller is not automatically started by the desktop application or at system
boot. Its watermark is in-memory and resets on restart; the initial lookback is
replayed after restart. Keep the worker supervised by an operator and monitor
its status output. No response actions are available from this collector.

The CloudTrail command also analyzes events through `AltronBrain`'s normal local
incident/audit/correlation stores under `logs/`; accepted findings may create
local incident and evidence metadata. Its policy file is temporary. Raw AWS
provider records and credentials are not persisted.

## Read-only AWS readiness preflight

Before collecting findings, an operator can verify the standard credential
chain and the four read-only service permissions without persisting or emitting
finding content or changing AWS configuration:

```bash
python scripts/check_aws_readiness.py --region ap-south-1 --profile security-readonly
```

The preflight calls STS `GetCallerIdentity` once, then makes at most one
minimal request each to CloudTrail, Security Hub, Inspector2 and AWS Config.
It emits only a pseudonymous account reference, principal type, service
accessibility and sanitized error codes. Account IDs, ARNs, credentials,
resource identifiers and finding payloads are never printed. A service that
is not enabled or not permitted is reported as unavailable/denied; the
preflight never enables it. Exit status is zero only when all four service
probes are accessible. Tests use fake clients and do not contact AWS.

## One-shot posture collection

Run the Security Hub, Inspector2 and Config adapters together for an explicitly
selected region:

```bash
python scripts/collect_aws_posture.py --region ap-south-1 --profile security-readonly
```

Use `--skip-security-hub`, `--skip-inspector` or `--skip-config` when only selected sources are enabled.
The command sends normalized metadata to the existing brain and prints bounded
summaries only. It uses a temporary policy file and does not change the user's
ULTRON configuration. The brain uses the normal local incident, audit,
correlation, case-memory, knowledge-graph, evidence-reference and learning-
proposal stores under `logs/`; therefore accepted findings may create local
incident/evidence metadata in those stores. Raw AWS provider records and
credentials are not persisted. No service is enabled or polled automatically.

## Verification and limitations

Unit tests use fake CloudTrail, Security Hub, Inspector2 and Config clients
with synthetic responses; they make no AWS network calls and require no account. Live account/region permissions,
CloudTrail event availability, credential-chain behaviour and AWS throttling
must be verified by the operator in an authorized AWS account. The CloudTrail adapter does not prove that CloudTrail is enabled or complete in
every region; the Inspector2 adapter only reports findings already generated
by Inspector and does not enable or configure the scanner.
