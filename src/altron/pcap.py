"""Bounded, metadata-only PCAP/PCAPNG analysis for ULTRON.

Capture files must already exist inside the configured evidence directory.
The analyzer never transmits packets, executes payloads, or returns raw payloads.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from collections import Counter
from pathlib import Path


class PcapAnalyzer:
    """Read-only offline packet metadata analyzer with strict resource limits."""

    def __init__(self, evidence_root="evidence", max_file_bytes=50_000_000,
                 max_packets=100_000, max_flows=5_000):
        self.root = Path(evidence_root).expanduser().resolve()
        self.max_file_bytes = max(1024, min(500_000_000, int(max_file_bytes)))
        self.max_packets = max(1, min(1_000_000, int(max_packets)))
        self.max_flows = max(1, min(20_000, int(max_flows)))

    def _resolve(self, filename):
        raw = Path(str(filename or ""))
        candidate = raw if raw.is_absolute() else self.root / raw
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError("Capture must be a regular file inside the evidence directory.")
        resolved = candidate.resolve(strict=True)
        try:
            relative = resolved.relative_to(self.root)
        except ValueError:
            raise ValueError("Capture path is outside the evidence directory.") from None
        if resolved.suffix.lower() not in {".pcap", ".pcapng"}:
            raise ValueError("Only .pcap and .pcapng evidence files are supported.")
        size = resolved.stat().st_size
        if size <= 0 or size > self.max_file_bytes:
            raise ValueError("Capture is empty or exceeds the configured file-size limit.")
        return resolved, relative, size

    @staticmethod
    def _sha256(path):
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _safe_ip(value):
        try:
            return str(ipaddress.ip_address(str(value)))
        except ValueError:
            return None

    def analyze(self, filename):
        """Summarize a capture without retaining or exposing packet payloads."""
        path, relative, file_size = self._resolve(filename)
        try:
            from scapy.utils import PcapReader
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            from scapy.layers.inet6 import IPv6
            from scapy.layers.dns import DNS, DNSQR
        except ImportError:
            raise RuntimeError("Scapy is required for offline PCAP analysis.") from None

        from .pcap_streams import TcpStreamInspector
        stream_inspector = TcpStreamInspector()
        protocols = Counter()
        talkers = Counter()
        flows = {}
        tcp_flags = Counter()
        dns_queries = set()
        malformed = 0
        packet_count = 0
        truncated = False

        before = path.stat()
        try:
            reader = PcapReader(str(path))
        except Exception:
            raise ValueError("Capture format is invalid or unsupported.") from None

        try:
            with reader:
                while True:
                    try:
                        packet = reader.read_packet()
                    except EOFError:
                        break
                    except Exception:
                        malformed += 1
                        break
                    if packet is None:
                        break
                    if packet_count >= self.max_packets:
                        truncated = True
                        break
                    packet_count += 1
                    try:
                        network = packet[IP] if IP in packet else (
                            packet[IPv6] if IPv6 in packet else None
                        )
                        if network is None:
                            protocols["non_ip"] += 1
                            continue
                        source = self._safe_ip(network.src)
                        destination = self._safe_ip(network.dst)
                        if not source or not destination:
                            malformed += 1
                            continue
                        if TCP in packet:
                            proto, sport, dport = "tcp", int(packet[TCP].sport), int(packet[TCP].dport)
                            flags = int(packet[TCP].flags)
                            for bit, label in ((0x02, "syn"), (0x10, "ack"),
                                               (0x01, "fin"), (0x04, "rst")):
                                if flags & bit:
                                    tcp_flags[label] += 1
                            try:
                                stream_inspector.add(
                                    source, destination, sport, dport,
                                    int(packet[TCP].seq), bytes(packet[TCP].payload),
                                )
                            except Exception:
                                malformed += 1
                        elif UDP in packet:
                            proto, sport, dport = "udp", int(packet[UDP].sport), int(packet[UDP].dport)
                        elif ICMP in packet:
                            proto, sport, dport = "icmp", 0, 0
                        else:
                            proto, sport, dport = ("ipv6" if IPv6 in packet else "ip"), 0, 0
                        protocols[proto] += 1
                        talkers[source] += 1
                        talkers[destination] += 1
                        key = (source, destination, proto, sport, dport)
                        if key in flows:
                            flows[key] += 1
                        elif len(flows) < self.max_flows:
                            flows[key] = 1
                        if DNS in packet and DNSQR in packet:
                            query = packet[DNSQR].qname
                            if isinstance(query, bytes):
                                query = query.decode("ascii", errors="ignore")
                            query = str(query).rstrip(".").lower()
                            if query and len(query) <= 253 and len(dns_queries) < 100:
                                if re.fullmatch(r"[a-z0-9.-]+", query):
                                    dns_queries.add(query)
                    except Exception:
                        malformed += 1
        except (OSError, ValueError):
            raise ValueError("Capture could not be read safely.") from None

        digest = self._sha256(path)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (
            after.st_size, after.st_mtime_ns, after.st_ino
        ) or after.st_size != file_size:
            raise ValueError("Capture changed while it was being analyzed.")
        application_metadata = stream_inspector.summary()
        top_flows = [
            {"source_ip": key[0], "destination_ip": key[1], "protocol": key[2],
             "source_port": key[3], "destination_port": key[4], "packets": count}
            for key, count in sorted(flows.items(), key=lambda item: (-item[1], item[0]))[:25]
        ]
        top_talkers = [
            {"ip": address, "packets": count}
            for address, count in talkers.most_common(20)
        ]
        return {
            "schema_version": 1,
            "capture": str(relative),
            "sha256": digest,
            "file_size_bytes": file_size,
            "packet_count": packet_count,
            "truncated": truncated,
            "malformed_packets": malformed,
            "protocol_counts": dict(sorted(protocols.items())),
            "top_talkers": top_talkers,
            "top_flows": top_flows,
            "tcp_flags": dict(sorted(tcp_flags.items())),
            "dns_queries": sorted(dns_queries),
            "application_metadata": application_metadata,
            "limits": {"max_file_bytes": self.max_file_bytes,
                       "max_packets": self.max_packets, "max_flows": self.max_flows},
            "raw_payloads_exposed": False,
            "analysis_mode": "offline_metadata_only",
            "limitations": [
                "TCP reconstruction is bounded and only contiguous captured segments are inspected.",
                "HTTP extraction returns method and host only; paths, headers and bodies are omitted.",
                "TLS extraction reads ClientHello SNI only; certificates and full handshake state are not inspected.",
                "Encrypted application payloads are not decrypted or inspected.",
                "A capture truncated by configured limits is only a partial view.",
                "Packet metadata alone does not establish attribution or compromise.",
            ],
        }
