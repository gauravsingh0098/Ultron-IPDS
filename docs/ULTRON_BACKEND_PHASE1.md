# ULTRON Backend Phase 1 — intelligence and investigation

## Scope

Phase 1 adds bounded evidence analysis and opt-in enrichment to the existing
ULTRON incident, correlation, assistant and multi-step agent foundations. It
does not replace the existing incident pipeline, alter the frontend, or add
response-execution capabilities.

## PCAP/PCAPNG analysis

- Reads only regular \`.pcap\` and \`.pcapng\` files already stored under the
  configured evidence directory.
- Enforces file-size, packet-count and flow-count limits.
- Extracts protocol counts, top talkers, bounded flow metadata, TCP flags and
  DNS query names.
- Computes a SHA-256 digest for the analyzed capture.
- Never exposes or persists raw packet payloads.
- Does not perform TCP stream reconstruction, TLS SNI/certificate analysis,
  payload inspection or packet injection. Those capabilities are not claimed.

## Host inventory

- Uses \`psutil\` for a read-only, bounded process and memory snapshot.
- Collects PID, process name, status and creation time only.
- Does not collect command lines, environment variables, usernames, executable
  paths or file contents.
- Does not terminate processes, change services, modify files or alter host
  configuration.
- Permission-restricted processes may not be visible.

## Live threat intelligence

- VirusTotal is an optional provider adapter.
- Live lookups occur only when the operator explicitly invokes the live lookup
  tool; ordinary incident ingestion and local IOC lookup remain offline.
- \`VIRUSTOTAL_API_KEY\` is read from the process environment and is never saved
  to project configuration, SQLite or logs.
- Requests use a fixed provider API host, bounded timeout and response size,
  and a bounded in-memory cache.
- Private/non-global IP addresses and local URL hosts are not sent to the
  provider.
- Provider detections are signals, not proof. Zero detections are reported as
  \`no_malicious_detections\`, not as proof that an indicator is safe.
- URL lookups disclose the submitted URL to VirusTotal; avoid submitting URLs
  containing sensitive tokens or private data.

## Agent integration

The existing bounded ULTRON tool registry gains:
- \`analyze_pcap\` — offline metadata-only capture analysis;
- \`host_snapshot\` — bounded read-only process inventory;
- \`lookup_indicator_live\` — explicit VirusTotal lookup.

The existing local IOC lookup remains separate and does not make network
requests. The model has no shell, arbitrary Python, unrestricted network,
firewall or host-response tool.

## Safety and privacy

- ULTRON remains disabled by default and assisted mode remains the default.
- The new capabilities are analysis-only.
- Protected-network policy, approval queue and firewall adapters are unchanged.
- PCAP payloads, process command lines and credentials are not passed to the
  model by these new tools.
- External reputation is opt-in and requires an environment-provided API key.

## Validation

Run:

    python -m compileall -q app.py altron tests
    python -m unittest discover -s tests -v

The focused tests use synthetic PCAP data, fake provider responses and local
process inventory. They do not call VirusTotal, capture live traffic, or make
firewall/host changes.

Target-machine validation on Kali and Windows remains necessary before
production use. Provider quotas, network availability, Scapy parser support
and OS permission differences remain environment-dependent.
