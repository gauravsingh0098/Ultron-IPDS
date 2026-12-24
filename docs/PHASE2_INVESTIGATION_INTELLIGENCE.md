# Phase 2 — Investigation intelligence

**Status: complete — code-level exit gate passed.**

## Delivery

The Phase 2 investigation workspace is integrated with the persisted incident store, evidence-reference store, ULTRON brain, Qt command bridge and SOC command centre.

## Capabilities

- **Bounded investigation workflow:** plan, collect persisted normalized context, correlate, cross-check and report.
- **Attack-chain timeline:** chronological incident metadata for the same source or correlation chain, with stable incident identifiers and evidence-reference IDs.
- **Root-cause candidates:** deterministic, evidence-linked candidates explicitly marked unconfirmed or insufficient-evidence. They are not attribution.
- **Evidence gaps and self-critique:** missing evidence, missing source coverage and bounded-history limitations are explicit. Missing telemetry is never treated as evidence of absence.
- **Read-only threat hunting:** token search over the newest 250 persisted normalized incidents. The ULTRON triage specialist can request this through its existing incident-list tool using a query argument. No arbitrary SQL, shell, external search or live host query is available.
- **Typed reports:** technical, executive and audit summaries are generated from the persisted investigation record.
- **Operator workflow:** the Investigations tab accepts an incident ID, runs an investigation, searches the bounded incident history and generates typed reports.

## Safety and limits

- Investigation uses only normalized incident records and metadata-only evidence references.
- No packet payloads, file contents, credentials or raw logs are included in the report.
- The incident search is limited to 250 newest records; it is not a general-purpose SIEM query engine.
- Root-cause candidates and correlation are advisory. They do not establish compromise, intent or attribution.
- The investigation workflow has no response adapter, shell, unrestricted network access or policy-write capability.
- ULTRON remains disabled by default and assisted mode remains the default.
- The report does not claim live endpoint, identity-provider, cloud-audit or provider reputation coverage unless those sources are separately integrated and their evidence is attached.

## Verification

The workflow is covered by unit tests for chronological reconstruction, same-source correlation context, explicit evidence gaps, bounded metadata hunting, typed report formats and rejection of unsupported report types. GitHub Actions run [51581310651](https://github.com/gauravsingh0098/Ultron-IPDS/actions/runs/51581310651) passed **196 tests**, Python compilation and dashboard JavaScript syntax checks. This is a code-level exit gate, not live-source or desktop certification. Kali/Windows runtime and live-source validation remain deployment gates.
