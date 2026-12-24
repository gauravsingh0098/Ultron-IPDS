# Phase 1 — Shared Intelligence Foundation

## Delivered first application slice

This slice establishes shared, reusable intelligence primitives across the backend, ULTRON agent and SOC command centre.

### Evidence-reference contract

Evidence references carry only a stable reference ID, kind, source label, collection timestamp, SHA-256 metadata and a short description. The contract explicitly excludes evidence contents. Invalid hashes and timestamps are rejected. Confidence output describes evidence coverage and integrity metadata; it is not an attack probability or proof of attribution.

### SOC knowledge graph

The bounded SQLite graph links:
- incidents to source indicators;
- incidents to detection categories;
- incidents to deterministic correlation records;
- incidents to metadata-only evidence references;
- incidents to explicit analyst-reviewed case outcomes.

Node identities are deterministic hashes. Graph node/edge counts and snapshots are bounded. Stored properties use an allowlist, and graph relationships are marked as contextual rather than attribution evidence.

### Investigation self-critique

A deterministic second-pass reviewer checks for missing evidence references, hypotheses without linked evidence, missing observed facts, undeclared evidence gaps and confidence that is unsupported by evidence coverage. The critique is advisory and does not change the investigation verdict or response plan.

### Analyst-reviewed learning proposals

ULTRON can aggregate repeated, explicitly reviewed case outcomes by analyst-supplied tag. A proposal requires at least five matching reviews across at least three incidents and a dominant verdict of at least 80%. Results are candidates for human review only. No automatic model training, rule tuning, suppression, policy update or deployment occurs.

### ULTRON and SOC integration

The bounded agent registry exposes:
- `intelligence_overview` — graph snapshot, learning proposals or foundation status;
- `critique_investigation` — independent quality review for a persisted incident.

The SOC command centre adds a Shared Intelligence section, readouts for graph nodes/relationships and reviewed cases, plus quick prompts for graph review, self-critique and learning review. Existing bridge commands and incident workflows remain compatible.

## Safety and limitations

- The graph represents observed metadata relationships; it does not identify or attribute an attacker.
- Evidence references do not prove that the referenced artifact is authentic or complete.
- Confidence bands are coverage indicators, not calibrated probability scores.
- Self-critique is deterministic structural checking, not independent ground-truth validation.
- Analyst-reviewed case memory is contextual; similar historical cases do not determine a new case's verdict.
- Learning proposals never modify detection logic or train/deploy models.
- No response execution capability was added.
- The application remains disabled by default and retains assisted-mode policy defaults.

## Validation

Run:

```bash
python -m compileall -q app.py src tests
python -m unittest discover -s tests -v
node --check src/frontend/altron_dashboard.js
node --check src/frontend/ultron_soc_command_center.js
```

The new tests cover evidence normalization, invalid hashes/timestamps, coverage-band semantics, graph links and deduplication, bounded snapshots, critique findings, learning thresholds, and end-to-end incident/review integration. CI remains the authoritative test result for the committed tree.

## Remaining Phase 1 work

1. Introduce explicit specialist-agent roles with shared strict schemas and permissions.
2. Expand graph entities for assets, identities, techniques and indicator provenance where trusted source data exists.
3. Add an operator workflow for attaching and reviewing evidence references.
4. Persist learning-proposal versions, reviewer decisions, evaluation results and rollback metadata.
5. Add prompt-injection, provider failure, concurrency and full UI-to-agent end-to-end tests.
