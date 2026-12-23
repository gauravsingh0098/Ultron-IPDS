# ULTRON Backend Phase 2 — advanced investigation

## Relationship to Phase 1

This phase is stacked on the backend/phase-1-intelligence branch and extends its bounded
PCAP metadata analysis and read-only host inventory. The Phase 1 draft PR must
be merged before this PR can be merged into main, or the base must be
retargeted after Phase 1 is integrated.

## Bounded TCP stream reconstruction

- Reassembles contiguous TCP segments in memory for a limited number of
  directional flows.
- Handles ordinary out-of-order segments and ignores retransmitted overlap.
- Enforces per-stream byte, segment and total-stream limits.
- Stops parsing at gaps; it does not guess missing bytes. Gap and resource-limit
  truncation counts are exposed so partial analysis is not mistaken for complete
  reconstruction.
- Extracts HTTP method and validated Host only. URL paths, query strings,
  headers, cookies, authorization values and bodies are never returned.
- Parses TLS ClientHello SNI and legacy version only when the handshake record
  is complete and valid.
- Does not decrypt TLS, inspect application payloads, parse certificates or
  claim complete TCP/IP reassembly.
- Raw stream bytes are transient in-memory parsing input and are not stored in
  SQLite, logs, evidence manifests or model context.

## Endpoint process-change analysis

- Adds an explicit process-delta snapshot comparing two bounded inventories.
- Reports new, ended and status-changed processes using PID plus creation time
  to reduce PID-reuse confusion.
- Collects no command lines, usernames, environment variables, executable
  paths, open files or file contents.
- Deltas are withheld when either snapshot is truncated or its completeness
  is unknown, avoiding false process-start/exit claims.
- The baseline is held in memory only and resets when the application
  restarts. This is not a persistent EDR or continuous background monitor.
- No process termination, service control or host configuration changes are
  available.

## Agent integration

The existing ULTRON agent and safe task router can now request:
- richer PCAP analysis, including bounded HTTP/TLS metadata;
- host_process_delta, which compares the latest process snapshot with its
  previous in-memory baseline.

No new shell, arbitrary network, firewall, process-control or file-write tool
is introduced. External reputation remains explicitly opt-in through the
Phase 1 VirusTotal adapter.

## Safety and resource limits

- Existing evidence-root confinement, file-size and packet-count limits remain.
- Stream inspection is capped at 128 flows, 32 KiB per flow and 128 segments
  per flow by default.
- Output is metadata-only and intentionally omits request paths and headers.
- PCAP parsing errors are contained to the affected packet/stream; incomplete
  evidence is not presented as a complete reconstruction.
- ULTRON remains disabled by default and assisted mode remains the default.
- Protected-network enforcement, approval gates and firewall adapters are
  unchanged.

## Verification

Run:

    python -m compileall -q app.py altron tests
    python -m unittest discover -s tests -v

Tests use synthetic PCAP segments and synthetic TLS ClientHello bytes. They do
not capture live traffic, decrypt traffic, contact external providers or
perform host/firewall changes.

Kali and Windows runtime validation, large-capture profiling and real endpoint
telemetry validation remain outstanding.
