# ULTRON Backend Phase 5 — endpoint intelligence extension

This document describes the endpoint-intelligence extension. The original
Phase 5 document (ULTRON_BACKEND_PHASE5.md) covers persistent cross-alert
correlation and remains unchanged.

## Objectives

Extend ULTRON's evidence-first reasoning with persistent endpoint observations:

- Persist process start, exit and status-change events across application restarts.
- Collect bounded TCP/UDP socket metadata for analyst review.
- Add opt-in file-integrity monitoring for explicitly configured roots and
  explicitly requested relative paths.
- Give the agent read-only specialist tools for process history, socket
  inventory, file-integrity scans and endpoint event history.

This is a Mixture-of-Experts-inspired tool architecture, not a claim that the
configured language model is itself a neural MoE. Specialist collectors produce
structured observations; the configured reasoning model may synthesize them.
Deterministic collection and policy remain independent of model availability.

## Process history

EndpointEventStore stores a process baseline and bounded lifecycle events in
logs/ultron_endpoint.sqlite3.

- Process identity is (PID, creation timestamp) to reduce PID-reuse errors.
- Only PID, process name, status and creation timestamp are retained.
- A baseline scan creates no retrospective start/exit claims.
- Start, exit and status-change events are emitted only when the current
  snapshot is complete and the previous baseline is valid.
- Truncated, inaccessible or malformed snapshots do not update the baseline
  and do not create exit claims.
- History is limited to 10,000 events and 30 days.
- File-integrity baselines are capped at 20,000 files and 2,000 scan scopes;
  capacity exhaustion is reported and suppresses deletion claims.
- The database is owner-readable/writable on POSIX systems where supported.

The process scan is operator-triggered. This phase does not install a daemon or
claim continuous endpoint monitoring.

## Network connection inventory

endpoint_network_snapshot uses psutil.net_connections(kind="inet") to
return bounded TCP/UDP socket metadata:

- Address family, transport, local/remote IP and port, state and PID.
- No packet payloads, DNS history, command lines, usernames or executable
  paths.
- Permission restrictions may hide connections or make the collection
  unavailable.
- A listening or established socket is not a malware verdict.

## File-integrity monitoring

File integrity is disabled unless an operator creates
config/ultron_integrity_roots.json and explicitly enables it.

Example configuration:

\`\`\`json
{
  "enabled": false,
  "allowed_roots": []
}
\`\`\`

For an opt-in deployment, set enabled to true and add only the exact
directories the operator intends to monitor. Do not add a filesystem root or
broad home directory unless that scope is explicitly intended and understood.

The agent accepts only relative paths beneath configured roots. An explicit
request can use the form “file integrity scan paths: relative/path,other/path”.
It rejects parent traversal, symbolic links, non-regular files, oversized files
and unstable files that change while being hashed. Each scan is limited to 50
requested paths, 1,000 files, 5,000 directories, depth 32 and 50 MB per file
at the hard maximum. Total bytes hashed per scan are capped at 512 MB (100 MB
default); defaults are lower (500 files and 10 MB per file).

Only SHA-256, file size, relative opaque file key and event timestamps are
stored. File contents are never stored or returned to the model. New,
modified and deleted files are integrity signals, not proof of compromise.
Deletion events are emitted only after a complete scan of an explicitly
requested directory scope. A missing individual-file path is reported as
incomplete rather than treated as proof of deletion. Truncated or partially
rejected scans cannot claim files were deleted.

## Agent tools

The bounded ULTRON agent receives four additional tools:

- endpoint_process_scan
- endpoint_network_snapshot
- file_integrity_scan
- endpoint_history

The task router also exposes the corresponding endpoint intents. The tools
are read-only. They do not terminate processes, alter services, change file
permissions, modify network configuration or execute containment actions.

## Safety and privacy

- No shell, arbitrary code execution or unrestricted network tool is added.
- No file content, process command line, environment variable, username or
  executable path is collected by these features.
- File roots must be explicitly configured and monitoring must be enabled.
- The language model cannot create an allowlisted root or bypass path checks.
- Model output remains advisory and cannot approve or execute response actions.
- Existing protected-network enforcement, approval gates and disabled-by-default
  ULTRON policy remain unchanged.

## Verification

Run:

\`\`\`bash
python -m compileall -q app.py altron tests
python -m unittest tests.test_endpoint_intel -v
python -m unittest discover -s tests -v
\`\`\`

Tests use temporary directories and SQLite databases. They cover persistent
process baselines, PID reuse, incomplete snapshots, file additions/modifications
/deletions, deletion suppression on incomplete scans, path traversal, symlinks,
multiple roots, file-size limits, scan caps and disabled-by-default behavior.

## Known limitations

- Process scans are on demand, not continuous background monitoring.
- Socket inventory is a point-in-time snapshot and depends on OS permissions.
- File integrity does not establish whether a change is authorized or malicious.
- Windows service inventory, startup persistence monitoring, kernel telemetry,
  event-log collection and live host validation are not included.
- No live Kali/Windows validation or large-scale endpoint performance test is
  claimed by unit tests.
