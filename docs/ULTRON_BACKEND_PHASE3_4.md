# ULTRON backend Phases 3–4: correlation, threat intelligence and forensics

## Scope

This change adds deterministic cross-alert correlation, typed offline IOC handling,
and evidence verification/timeline extraction. It is backend-only and does not
change dashboard files, firewall adapters, protected-network policy, or default
automation settings.

## Phase 3 — cross-alert correlation

The CorrelationEngine maintains a bounded, process-local window of events keyed
by normalized source IP. It expires old records, limits tracked sources and
per-source event counts, and recognizes conservative combinations:

- reconnaissance followed by web-exploitation indicators;
- authentication-attack indicators with lateral-movement indicators;
- web-exploitation indicators with data-exfiltration indicators;
- malware/beaconing indicators with data-exfiltration indicators;
- three or more distinct alert classes from one source.

A match adds an advisory correlation object to the incident snapshot, records
the rule/evidence IDs/window/confidence, and applies a capped score bonus.
Severity promotion is deterministic. The correlation object is persisted with
the incident JSON snapshot and included in investigation output.

Correlation is not attribution or proof of compromise. Its state is process-local
and resets when the application restarts. The event history is bounded to prevent
unbounded memory growth. It never authorizes a firewall or host action.

## Phase 4 — threat intelligence

ThreatIntelStore now supports IPv4/IPv6 addresses, IDNA-normalized domains,
and MD5/SHA-1/SHA-256 file hashes. It supports bounded local feed imports,
provenance labels, confidence, expiry, and batch lookups. Unknown indicators
remain unknown; they are not treated as malicious.

No external provider is called and no reputation is fabricated. A future provider
adapter should be opt-in, have explicit API-key handling, bounded timeouts,
response validation, caching, and a no-network default.

## Phase 4 — evidence and timelines

EvidenceVault.manifest() creates schema-versioned SHA-256 manifests with
collection metadata, file size and modification time. It checks file metadata
before and after hashing and rejects files outside the evidence root. Manifest
files are written atomically and receive restrictive permissions where supported.

verify_manifest() re-hashes evidence and checks recorded sizes/digests.
timeline_jsonl() extracts bounded event metadata from JSONL evidence, normalizes
timestamps to UTC, sorts events, and does not expose raw payloads. File and line
limits constrain resource use.

A hash proves only that the current bytes match the recorded digest; it does not
prove source authenticity, completeness, or maliciousness. Preserve original
evidence and maintain analyst chain-of-custody procedures.

## Assistant task routing

The bounded assistant can now request:
- recent correlated incidents;
- JSONL forensic timelines;
- IOC lookups for IPs, domains and supported file hashes.

The assistant continues to call fixed local functions only. LLM classification
is untrusted routing input and cannot create execution authority.

## Verification

Run:

    python -m compileall -q app.py altron tests
    python -m unittest discover -s tests -v

Tests cover correlation rule matching, source separation, expiry, persisted
incident context, typed IOC normalization/import/expiry, evidence hashing,
tamper detection, timeline ordering, and path confinement.

Live provider-backed reputation lookups, PCAP parsing, endpoint telemetry,
persistent correlation windows, and production-volume performance tests remain
separate future work.
