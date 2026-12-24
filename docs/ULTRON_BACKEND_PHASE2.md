# ULTRON backend: incident persistence and response policy

## Scope

This change adds durable incident/case records and makes the existing protected-network policy authoritative for the IPDS response engine. It does not change dashboard code, enable automation by default, or introduce new firewall actions.

## Persistent storage

The runtime database is logs/ultron_incidents.sqlite3.

The database is created automatically by IncidentStore when AltronBrain starts. The logs directory is runtime data and should remain excluded from Git.

Tables:

- incidents: normalized searchable incident fields plus a JSON snapshot.
- investigations: append-only investigation result snapshots linked to an incident.
- response_actions: append-only response action records linked to an incident.

The store uses SQLite foreign keys, a busy timeout, WAL journaling, parameterized statements, a thread lock, and bounded incident pagination. No existing logs/ipds.db schema is modified.

### Incident lifecycle

Supported statuses:

- open
- investigating
- contained
- resolved
- closed
- false_positive

New incidents start as open. Saving an investigation moves an open incident to investigating. Analysts or future case-management workflows can use IncidentStore.update_incident() to set a supported status and an optional decision note.

Example:

    incident = brain.ingest_incident({
        "source_ip": "203.0.113.10",
        "severity": "HIGH",
        "category": "Example",
        "signature": "Example detection",
        "threat_score": 85,
    })

    case = brain.get_incident(incident["id"])
    page = brain.list_incidents(limit=50)
    history = brain.store.list_investigations(incident["id"])
    actions = brain.store.list_actions(incident["id"])

The incident_db_path constructor argument can point tests or isolated deployments at a temporary database. The default runtime path is logs/ultron_incidents.sqlite3.

## Protected network enforcement

AltronPolicy.DEFAULT_PROTECTED remains the source of default protected ranges. Operator-configured networks are added to those defaults and are read dynamically by the application response engine.

The shared altron.network_policy.is_protected_address() helper is used by both ULTRON policy reasoning and the IPDS response engine. It:

- Checks IPv4 and IPv6 networks.
- Checks IPv4-mapped IPv6 addresses against both address families.
- Treats invalid source addresses as protected (fail closed).
- Ignores malformed network entries rather than interpreting them as permission to block.

The response engine checks protected networks before automatic response, manual blocking, strike-based blocking, and again at the final _block() boundary. The app passes a live provider backed by AltronPolicy, so policy updates are reflected without restarting the response engine.

Existing firewall rules are not automatically removed by this change. If an address was blocked by an earlier version, review the existing blocked-IP records and firewall state before changing it.

## Firewall adapter

OS firewall command execution now lives in `src/altron/firewall.py` instead of the large app module.

- Linux IPv4 uses iptables; IPv6 uses ip6tables.
- Both INPUT and OUTPUT directions are checked and installed.
- Linux rules carry the `AI-IPDS-ULTRON` comment marker; only marked rules are managed or removed. Unmarked administrator and legacy rules are left untouched.
- Existing matching ULTRON-owned rules are not duplicated.
- If a second rule cannot be installed, rules inserted by that attempt are rolled back.
- All firewall subprocess calls have a five-second timeout.
- Linux timeout handling re-checks rule state and restores only missing rules after a partial unblock.
- Windows add timeouts attempt cleanup; delete timeouts are followed by a state re-check.
- Partial unblocking attempts restore rules already removed where possible.
- Unsupported platforms, invalid addresses, missing tools, and command failures return a failure result.
- ResponseEngine only records an address as blocked after the firewall adapter reports success.
- ResponseEngine retains blocked state if firewall removal cannot be verified.
- ULTRON and the legacy response adapter accept only globally routable unicast targets; private, reserved, multicast, loopback, link-local and invalid addresses are protected.

Unit tests mock subprocess calls and validate both directions, IPv6 tool selection, invalid input rejection, ownership markers, timeout handling and rollback paths. These tests do not execute firewall commands on the CI runner. Existing unmarked rules from earlier releases require operator review; they are deliberately not deleted automatically.

## Safety defaults

- ULTRON remains disabled by default.
- The default automation level remains assisted.
- Only the existing reversible action allowlist can be considered for automation.
- Protected networks always require human review.
- The LLM remains advisory and cannot authorize or execute system actions.

## Verification

The backend test suite includes checks for:

- Private IPv4 and protected IPv6 ranges.
- IPv4-mapped IPv6 protection.
- Fail-closed handling of invalid IP values.
- Custom protected network additions.
- Human review for incidents originating from protected networks.
- Persistence of incidents, investigations, and action history across a Brain restart.
- Valid incident lifecycle states and rejection of unknown states.

Run:

    python -m compileall -q app.py altron tests
    python -m unittest discover -s tests -v

Firewall behaviour still needs platform-level validation on a controlled Linux/Windows test host with appropriate privileges. This change does not claim that the operating-system firewall state is independently verified.
