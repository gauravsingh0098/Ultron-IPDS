# ULTRON backend Phases 1–2: agent reasoning and approved response

## Scope and separation

This branch adds a bounded multi-step reasoning runtime and a persistent
human-approval workflow. It does not modify the existing frontend assets,
Sentinel detection engine, incident schema, or the separate
`backend/phase-3-4-intelligence-forensics` branch.

The Phase 3–4 branch contains cross-alert correlation, typed IOC enrichment,
and expanded evidence manifests/timelines. Those changes should be reviewed
and merged independently; this branch deliberately avoids editing
`altron/brain.py`, `altron/assistant.py`, `altron/correlation.py`,
`altron/forensics.py`, and `altron/threat_intel.py`.

## Phase 1 — bounded multi-step ULTRON agent

`altron/agent_runtime.py` adds a plan/tool/observe/summarize loop over an
explicit tool registry.

The current registered tools are:

- read ULTRON capabilities and incident counters;
- list recent persisted incidents;
- inspect an incident by ID;
- run deterministic investigation for an incident;
- look up an indicator in the local IOC store;
- generate a protection proposal without executing it.

The model can request one tool at a time, with a maximum of four tool calls. Investigation may persist an analysis record, but no registered tool can change host or network state.
Tool names, required arguments and optional arguments are checked in Python.
There is no shell, arbitrary Python, unrestricted network, credential access,
or host/network response-execution tool in the registry. Tool output and operator text are
treated as untrusted data. Sensitive strings are redacted before model calls.

Provider routing follows the existing settings: NVIDIA NIM, Ollama, or
automatic NVIDIA-to-Ollama fallback. If advanced reasoning is unavailable,
the existing bounded task router remains as a safe fallback. The agent returns
a concise answer, confidence, tool names and observations; it does not expose
private chain-of-thought.

This is an agentic workflow built on available language models, not a new
foundation model trained to the capability of GPT-6. Model quality, context
limits, latency and provider availability remain dependent on the selected
NVIDIA/Ollama model.

## Phase 2 — persistent approval-gated containment

`altron/action_approvals.py` adds a SQLite-backed approval queue with:

- unique approval IDs and duplicate-pending protection per incident;
- operator identity, reason, target, duration and timestamps;
- a 15-minute approval expiry;
- pending, executing, executed, rejected, expired, failed and interrupted
  lifecycle states;
- a second protected-network and incident-policy check at approval time;
- protection against duplicate execution and replaying processed approvals;
- restrictive database permissions where supported.

Only `TEMP_BLOCK` is executable in this phase. It is sent through the existing
IPDS `ResponseEngine`, which in turn uses the existing firewall adapter and
database registration path. The service requires the ResponseEngine to confirm
the address is blocked before it records the approval as executed.

The following domains remain proposal-only: process termination, credential
rotation, database read-only mode, backup restore, partial/full isolation and
emergency lockdown. They must not be represented as implemented execution
adapters until their platform-specific controls, verification and rollback
paths are complete.

ULTRON must be enabled to request or approve a block. Protected/private/local
networks are refused. Duration is limited to 60–3600 seconds. The model itself
cannot request approval or execute an action; an operator must explicitly use
the approval command.

## Backend bridge commands

The Qt backend accepts these commands through the existing ULTRON bridge:

- `request_temp_block`: requires `incident_id`, optional `actor`,
  `duration_seconds` and `reason`.
- `approve_action`: requires `approval_id` and optional `actor`.
- `reject_action`: requires `approval_id`, optional `actor` and `reason`.
- `list_approvals`: returns the current pending queue.

The bridge emits `ingestUltronApproval` / `ingestUltronApprovals` when those
frontend callbacks exist. A dedicated visual approval panel and operator
identity/session integration are still frontend follow-up work; the backend
service is usable through the command bridge but this PR does not claim that
the UI already provides approval buttons.

## Validation

Run:

```bash
python -m compileall -q app.py altron tests
python -m unittest discover -s tests -v
```

The new tests use fake model providers and fake response callbacks. They do
not call NVIDIA, invoke privileged firewall commands, or block real network
addresses. A controlled Kali validation is still required for real
ResponseEngine/firewall operation, application startup, and Qt bridge behavior.

## Safety defaults

- ULTRON remains disabled by default.
- Assisted automation remains the default.
- The new agent only receives analysis tools.
- Model output never grants approval or execution authority.
- Only explicitly approved, bounded temporary IP blocking is executable.
- Protected networks and globally routable address status are checked both when requesting and approving.
- Other host/data protection actions remain plans until separately reviewed.
