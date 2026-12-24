# Phase 0 Backend Audit — Ultron-IPDS

**Audit date:** 24 December 2026  
**Repository:** `gauravsingh0098/Ultron-IPDS`  
**Working branch:** `main` only  
**Scope:** Backend implementation, safety contracts, tests, dependencies, persistence, CI and backend documentation. Frontend source was not changed.

## Executive result

The clean repository already contains a useful SOC/ULTRON backend foundation. Phase 0 found several concrete safety and integration gaps. The immediate high-confidence fixes listed below have been applied directly to `main`; no new branch was created and no existing branch or file was deleted.

This audit does **not** certify production readiness. GitHub CI validates compilation and unit tests, but it does not run the PyQt desktop application, privileged packet capture, or real OS firewall operations.

## Repository inventory

At the audit snapshot:

- 68 tracked files at the initial inventory; Phase 0 has since added two telemetry-sanitization files, this audit report, a detection regression test module and a network-policy test module (73 tracked files now).
- 14 Python test modules.
- 122 individual `unittest` test methods.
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
| TCP stream inspector | Bounded in-memory HTTP/TLS metadata extraction | Standalone; integration gap |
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

## Duplicate and overlap assessment

No module was confirmed as safe to delete during this pass.

| Modules | Assessment |
|---|---|
| `host_intel.py` and `endpoint_intel.py` | Intentional overlap: transient process snapshots/deltas versus persistent endpoint history and file integrity. Keep both pending deeper API consolidation. |
| `pcap.py` and `pcap_streams.py` | Layered responsibilities, not duplicates. However, `TcpStreamInspector` is not wired into `PcapAnalyzer` or the assistant workflow yet. |
| `correlation.py` and `correlation_store.py` | Engine and persistence layer; not duplicates. |
| `threat_intel.py` and `threat_intel_providers.py` | Local IOC normalization/store versus external provider adapter; not duplicates. |
| `assistant.py` and `agent_runtime.py` | One-shot intent routing versus multi-step tool orchestration. Both contain provider-selection logic; a shared provider interface is a future consolidation candidate, not a deletion candidate. |

## Remaining Phase 0 work

These items should be completed before treating the existing foundation as fully audited:

1. **Application integration tests:** `app.py` is still a large mixed PyQt/backend module. CI compiles it but does not import or start the desktop application. Add safe smoke tests with Qt and OS integrations mocked.
2. **Detection regression suite:** Added initial positive/negative SQLi and XSS, port-context and deduplication tests in `tests/test_detection_engine.py`. `src/detection/signatures_improved.py` still needs broader positive, negative, malformed-input, threshold and false-positive fixtures; the current 118 tests are not comprehensive.
3. **GeoIP validation:** `src/network/geo_intelligence.py` has no dedicated test module. Add fixtures for missing/corrupt GeoLite databases, IPv4/IPv6, cache behaviour, TOR-list failure and database persistence.
4. **PCAP stream integration:** decide whether to connect `TcpStreamInspector` to the bounded PCAP analysis workflow or explicitly document it as a standalone utility. Current tests validate it independently, not end-to-end.
5. **Real platform validation:** run firewall and packet-capture tests in disposable Linux and Windows environments. Current firewall tests mock subprocesses; they do not execute iptables, ip6tables or netsh.
6. **Firewall migration review:** inspect any existing unmarked Linux rules from earlier releases. They are deliberately not auto-removed by the new ownership-safe adapter.
7. **Database lifecycle:** document and test schema versions/migrations, backup, restore, corruption handling and retention across the app's SQLite stores.
8. **Dependency reproducibility:** core requirements are declared; optional GeoIP/TOR/GPU packages are documented separately. There is no lockfile or tested multi-version dependency matrix yet.
9. **Agent/provider consolidation:** review duplicated provider fallback and timeout logic between the task router and multi-step runtime without changing their distinct execution models.

The separate frontend validation workflow still has an old push-branch trigger. It was not changed because this task is backend-only; pull requests targeting `main` remain covered by its PR trigger.

## Phase 0 exit decision

**Status: In progress.** The immediate privacy, firewall-timeout/ownership, honeypot IPv6 and evidence-hashing issues have been addressed and regression tests added. Phase 0 should remain open until the application integration, detection, GeoIP, PCAP end-to-end and database lifecycle gaps above are verified.

No destructive cleanup, file deletion, branch deletion, merge, or frontend source edit was performed.
