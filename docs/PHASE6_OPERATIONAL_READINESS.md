# Phase 6 — ULTRON operational readiness

## Purpose

Expose a truthful, read-only view of the local backend services already wired into ULTRON-IPDS. The snapshot is generated in Python and delivered through the existing `ingestAltronStatus` Qt/WebEngine bridge.

## Reported components

- ULTRON control-plane enabled state and automation level.
- Network packet-capture support and current worker state.
- GeoLite2 City and ASN database-reader availability.
- Incident-store initialization and evidence-root readability.
- Endpoint telemetry adapter availability and in-process polling state.
- Detection-engineering registry and managed-rule-deployment state.
- Pending response approvals.

## State semantics

The top-level health value is one of:

- `active`: all reported components are available and at least one collector is active.
- `idle`: all reported components are available, but no collector is active.
- `partial`: only optional enrichment components, currently GeoIP readers, are unavailable.
- `degraded`: a core component such as packet capture support, incident persistence, evidence-vault access, endpoint telemetry, or detection engineering is unavailable.

Each component separately reports `available`, `state`, and a short explanation. Disabled ULTRON and disabled managed rule deployment are intentional policy states, not service failures.

## Safety and interpretation

- The snapshot is observational; it does not execute response actions or change policy.
- It contains no synthetic event counts, invented capability percentages, or detection-efficacy claims.
- An idle collector is not evidence that its source is healthy.
- GeoIP database absence disables enrichment only; it does not imply that packet capture or detection has stopped.
- Response actions remain subject to deterministic policy checks and operator approval.
- Availability is not a security guarantee or a measure of protection effectiveness.

## Integration

The application aggregates service status in `IPDSWindow._push_altron_status`, using `src/altron/operational_status.py`. The ULTRON SOC workbench renders the returned component list and connects its incident, investigation, evidence-reference, endpoint-telemetry, integrity-scan and detection-engineering controls to existing backend command handlers.

## Verification and remaining work

Unit tests cover missing optional GeoIP readers, unavailable packet-capture support, active capture and endpoint polling, approval counts, malformed status values and missing optional status objects. GitHub Actions run 51625340453 passed Python compilation, JavaScript syntax validation and the full unit-test suite.

The CI result does not verify PyQt6/WebEngine rendering, live packet capture, local GeoLite2 database loading, Windows host telemetry, or production detection efficacy. Those remain runtime validation tasks.
