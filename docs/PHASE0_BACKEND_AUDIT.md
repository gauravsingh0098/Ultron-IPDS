# Phase 0 Backend Audit — Ultron-IPDS

**Audit date:** 24 December 2026  
**Repository:** `gauravsingh0098/Ultron-IPDS`  
**Working branch:** `main` only  
**Scope:** Backend implementation, safety contracts, tests, dependencies, persistence, CI and backend documentation. Frontend source was not changed.

## Executive result

The code-level Phase 0 exit gate is met: backend foundations have been audited, high-risk defects corrected, persistence lifecycle safeguards added, and CI now compiles the complete application and runs the full regression/integration suite. The verified suite contains **164 tests across 17 Python test modules**.

This is not a certification of production readiness. CI imports the PyQt application and exercises its packet path, but does not launch the complete desktop window or perform privileged live firewall operations.

## Repository inventory

At the audit snapshot:

- **78 tracked files** at the verified snapshot.
- **17 Python test modules; 164 individual `unittest` tests**.
- The repository's domain-based source layout is under `src/`.
- The application entry point remains `app.py`.
- The existing `refactor/domain-based-structure` branch is retained from the already merged structure PR; Phase 0 created no branch.

## Existing backend foundations verified in source

| Area | Current implementation | Maturity |
|---|---|---|
| ULTRON policy | Disabled by default, assisted mode default, protected-network defaults and bounded reversible-action allowlist | Implemented foundation |
| AI providers | NVIDIA NIM and local Ollama clients with bounded timeouts; Ollama endpoint restricted to loopback | Implemented foundation |
| Agent runtime | Fixed tool registry, argument schema checks, bounded steps and bounded observations | Implemented foundation |
| Task assistant | Allowlisted intent router with deterministic local handlers and safe fallback | Implemented foundation |
| Incident store | SQLite incidents, investigations and action history | Implemented foundation |
| Correlation | Bounded cross-alert correlation with persistent SQLite store | Implemented foundation |
| Case memory | Analyst-reviewed outcomes only, bounded search and retention | Implemented foundation |
| Forensics | Evidence manifests and bounded JSONL timelines | Implemented foundation |
| Threat intelligence | Local IOC store plus explicit fixed-provider VirusTotal lookups | Implemented foundation |
| PCAP | Bounded offline metadata analysis | Implemented foundation |
| TCP stream inspector | Bounded in-memory HTTP/TLS metadata extraction wired into `PcapAnalyzer` | Integrated and covered by PCAP fixture |
| Endpoint intelligence | Process history, socket metadata and opt-in file integrity | Implemented foundation |
| Firewall response | Approval-gated temporary public-IP block path with OS adapter | Limited implementation |
| Honeypot | Loopback-only TCP listener; stores metadata and sample hash, never executes input | Implemented foundation |
| Protection planner | Proposals for database, credential, process, isolation and recovery domains | Plan-only; no adapters for most domains |

A module being present does not mean the capability is fully integrated or production-ready.

## Phase 0 fixes applied on main

### 1. Packet and HTTP data minimization

**Finding:** The packet capture pipeline was persisting raw payload snippets in the SQLite packet/alert tables and EVE JSONL output. The EVE HTTP record also included request bodies and could retain query strings.

**Fix:**
- Added `src/altron/telemetry_sanitization.py`.
- Persistent packet and alert records now retain payload byte count and SHA-256 fingerprint, not payload contents.
- EVE output no longer stores raw payload text, payload hex, or HTTP request bodies.
- Persisted HTTP paths drop query and fragment values.
- The EVE header allowlist no longer includes Referer; stored header values and host/content-type fields are bounded.
- Added unit tests for content-free payload metadata and safe HTTP path handling.

Raw payloads remain available in memory to the detection pipeline; they are not written to the packet/alert persistence paths by this change.

### 2. Firewall command safety

**Additional finding:** the legacy response path could attempt to block non-global reserved or multicast addresses that were not explicitly in the configured protected ranges.

**Fix:** added a shared public-unicast validator. ULTRON planning, approval checks and the legacy response adapter now treat every non-global, reserved, multicast, unspecified, loopback or link-local address as protected. Regression tests cover IPv4, IPv6, documentation ranges, CGNAT and multicast.


**Finding:** Firewall subprocess calls had no timeout. Linux rule matching did not distinguish ULTRON-owned rules from generic administrator-created DROP rules.

**Fix:**
- Every firewall subprocess call now has a five-second timeout.
- Linux rules carry the `AI-IPDS-ULTRON` iptables comment marker.
- Linux unblocking and rollback operate on marked rules, leaving unmarked administrator rules untouched.
- Linux timeout paths re-check rule state and restore only missing rules after partial unblocking.
- The legacy response path and approval service now reject non-global and non-unicast targets, not only explicitly configured private networks.
- Windows timed-out adds attempt cleanup; timed-out deletes are followed by a state re-check.
- Added tests for ownership markers, unowned legacy rules, timeout handling and rollback.

**Migration note:** old unmarked Linux rules from earlier versions are intentionally not deleted automatically. An operator must inspect them before manual removal.

### 3. Honeypot IPv6 correctness

**Finding:** The honeypot accepted `::1` as a valid loopback bind address but always created an IPv4 socket.

**Fix:** Socket family now matches the selected loopback address. Added an IPv6 startup regression test.

### 4. Forensic hashing resource limits

**Finding:** Evidence manifests bounded the number of paths but did not bound total bytes hashed.

**Fix:**
- Maximum 100 evidence files per manifest.
- Maximum 100 MB per file.
- Maximum 500 MB total hashing work per manifest.
- Verification uses the same per-file bound.
- Manifest and timeline processing now uses bounded `islice` iteration for the first 100 and 50 paths respectively, avoiding an additional full-list copy.
- Added tests for per-file and total-byte limits.

### 5. Local file permissions

- POSIX runtime `logs/` directory is set to owner-only (`0700`) on startup where permitted.
- The evidence workspace is set to owner-only (`0700`) where permitted.
- Existing SQLite evidence stores already attempt restrictive file permissions.

### 6. Documentation and CI alignment

- README install path and source tree now describe `Ultron-IPDS` and `src/`.
- README now describes metadata-only payload retention and the actual EVE-style field names.
- Historical phase documents are marked as historical where their branch workflow was obsolete.
- Backend CI now runs on pushes to `main` and pull requests targeting `main`; obsolete feature-branch triggers were removed.
- The roadmap now respects the owner's explicit main-only delivery instruction.


### 7. Detection engine robustness

- Packet metadata is validated before detection; malformed packets are ignored safely.
- Byte payloads are decoded consistently and inspected input is capped at 64 KiB.
- Port-scan detection counts distinct destination ports inside the configured time window; historical ports and unrelated alert timestamps no longer affect the threshold.
- Regression coverage includes SQLi, XSS, command injection, traversal, malformed input, byte payloads, bounded input, deduplication and port-scan windows.

The suite covers representative rule families and threshold behavior; it is not a one-test-per-signature certification of every rule.

### 8. GeoIP and TOR-feed reliability

- TOR refresh attempts are serialized.
- Failed downloads use retry backoff so each first-seen external IP does not trigger another synchronous network timeout.
- TOR response size is bounded and only valid globally routable IPs are retained.
- GeoIP cache capacity is validated and cache hits update LRU recency.
- GeoIP database query filters are allowlisted and result limits bounded.
- Tests cover IPv4/IPv6 local classification, invalid inputs, missing database files, cache behavior, TOR feed success/failure/oversize, and SQLite persistence.

Real MaxMind database files are not committed and were not used in CI; actual City/ASN attribution depends on operator-provided GeoLite2 databases.

### 9. Application integration

- CI installs declared Qt dependencies and headless Qt runtime libraries.
- CI imports `app.py` without constructing the desktop window.
- Integration tests exercise `CaptureWorker._handle` through Scapy packet input, detection, GeoIP tracking callback, EVE logging and Qt signals.
- Tests exercise HTTP parsing and verify EVE output does not retain raw payload content.

### 10. SQLite lifecycle and recovery

- Main application SQLite initialization accepts an explicit path, records a schema version, migrates legacy alert columns, rejects a newer unsupported schema, and closes on application shutdown.
- Incident, correlation, case-memory, endpoint, threat-intelligence and GeoIP stores record SQLite `user_version` and reject databases created by a newer unsupported schema.
- Added verified SQLite integrity-check, online backup and restore helpers. Tests verify committed data and integrity.
- Stores that open a new connection per operation reject unsupported `:memory:` mode instead of creating an initialization schema that disappears when the connection closes.

Restore is an explicit maintenance operation. Callers must stop writers and ensure no other connections use the target database before restoring.

### 11. Dependency and CI reproducibility

- Added `requirements-lock.txt` with the exact versions resolved by the passing CI environment.
- CI installs the lock file, compiles `app.py`, `src/` and `tests/`, checks existing dashboard JavaScript syntax, and runs the complete unittest suite.
- `requirements.txt` remains the compatible minimum-version install manifest; refresh the lock deliberately when upgrading dependencies.

## Duplicate and overlap assessment

No module was confirmed as safe to delete during this pass.

| Modules | Assessment |
|---|---|
| `host_intel.py` and `endpoint_intel.py` | Intentional overlap: transient process snapshots/deltas versus persistent endpoint history and file integrity. Keep both pending deeper API consolidation. |
| `pcap.py` and `pcap_streams.py` | Layered responsibilities, not duplicates. However, `TcpStreamInspector` is not wired into `PcapAnalyzer` or the assistant workflow yet. |
| `correlation.py` and `correlation_store.py` | Engine and persistence layer; not duplicates. |
| `threat_intel.py` and `threat_intel_providers.py` | Local IOC normalization/store versus external provider adapter; not duplicates. |
| `assistant.py` and `agent_runtime.py` | One-shot intent routing versus multi-step tool orchestration. Both contain provider-selection logic; a shared provider interface is a future consolidation candidate, not a deletion candidate. |

## Environment-specific validation still required

These are deployment sign-off tasks, not unverified CI claims:

1. Test actual Linux `iptables`/`ip6tables` operations in a disposable VM with the required capabilities.
2. Test Windows `netsh` firewall behavior on a supported Windows host.
3. Verify packet-capture permissions and live capture start/stop on the target Linux and Windows systems.
4. Launch the full PyQt/QWebEngine desktop window on supported desktop environments and validate shutdown.
5. If Suricata integration is enabled in a deployment, verify its service and EVE input on that host.
6. Inspect legacy unmarked Linux firewall rules before manual cleanup.

The hosted CI runner uses mocked firewall subprocesses and does not mutate its own firewall. No privileged host rules were added or removed during this audit.

## Final Phase 0 decision

**Code-level Phase 0: complete.** The repository has a passing repeatable code/test gate and documented integration, safety, persistence and dependency contracts. Deployment-specific checks above remain mandatory before production use.

The repository's `main` branch is not currently protected by GitHub branch protection. The requested main-only delivery workflow was followed; protection settings were not changed.

No destructive cleanup, file deletion, branch deletion, merge, force-push, or frontend source edit was performed.
