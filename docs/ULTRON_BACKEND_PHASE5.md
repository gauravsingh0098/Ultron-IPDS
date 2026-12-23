# ULTRON Backend Phase 5 — persistent correlation state

## Goal

Phase 3–4 introduced bounded cross-alert correlation, but its event window was
held only in process memory. A restart therefore discarded the context needed
to recognize a multi-stage sequence. Phase 5 adds a small SQLite-backed event
window and connects it to the existing correlation engine.

## Implementation

- `altron/correlation_store.py` stores normalized event metadata in SQLite.
- `CorrelationEngine` accepts an optional store. Existing callers and tests
  can still use process-local mode; the application brain uses persistence by
  default when its incident database is file-backed.
- The default correlation database is colocated with the incident database as
  `ultron_correlation.sqlite3`; callers can override the path explicitly.
- The window is bounded to 30–3600 seconds, with source and per-source event
  limits retained from the correlation engine.
- Duplicate category/signature fingerprints from the same source within 30
  seconds are suppressed across engine instances.
- Expired events, old per-source events, and least-recently-active sources are
  pruned transactionally.
- Signature text is capped and common credential/token/cookie values are
  redacted before persistence.
- SQLite uses parameterized statements, a busy timeout, WAL mode, and
  owner-only file permissions where supported.
- If storage becomes unavailable, ingestion falls back to bounded in-memory
  correlation and reports `persistent_degraded` instead of silently claiming
  persistence.

## Safety and data handling

Correlation remains advisory-only. Persistence does not grant a response
action, bypass approval, or alter protected-network checks. No raw packet,
request body, credential, or arbitrary telemetry payload is stored. Only source
IP, category, bounded event ID, redacted signature and timestamp are retained
for the configured correlation window.

The existing default ULTRON policy remains disabled with assisted automation.

## Validation

Run:

```bash
python -m compileall -q app.py altron tests
python -m unittest discover -s tests -v
```

The new tests cover restart recovery, cross-instance correlation, expiry,
duplicate suppression, storage bounds, clearing, and signature redaction.
Tests use temporary SQLite files and do not perform network or firewall
operations.

## Integration order

This phase was developed from `backend/phase-3-4-intelligence-forensics`,
which has now been merged into `main`. The Phase 5 PR targets `main` and is
intentionally isolated from the frontend and from the already merged
agent/approval implementation.
