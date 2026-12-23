"""Bounded TCP stream reconstruction and safe application metadata extraction.

Only contiguous, capped bytes are retained in memory during one PCAP analysis.
No payload bytes, URLs, HTTP paths, headers or bodies are returned.
"""
from __future__ import annotations

from .threat_intel import normalize_indicator


class TcpStreamInspector:
    def __init__(self, max_streams=128, max_bytes_per_stream=32768,
                 max_segments_per_stream=128):
        self.max_streams = max(1, min(512, int(max_streams)))
        self.max_bytes_per_stream = max(1024, min(131072, int(max_bytes_per_stream)))
        self.max_segments_per_stream = max(1, min(512, int(max_segments_per_stream)))
        self._streams = {}
        self._rejected_streams = 0

    def add(self, source, destination, source_port, destination_port, sequence, payload):
        if not payload:
            return
        try:
            sequence = int(sequence) & 0xFFFFFFFF
            payload = bytes(payload)
        except (TypeError, ValueError, OverflowError):
            return
        if not payload:
            return
        key = (str(source), str(destination), int(source_port), int(destination_port))
        stream = self._streams.get(key)
        if stream is None:
            if len(self._streams) >= self.max_streams:
                self._rejected_streams += 1
                return
            stream = {"base": sequence, "segments": [], "bytes": 0, "truncated": False}
            self._streams[key] = stream
        if len(stream["segments"]) >= self.max_segments_per_stream:
            stream["truncated"] = True
            return
        remaining = self.max_bytes_per_stream - stream["bytes"]
        if remaining <= 0:
            stream["truncated"] = True
            return
        if len(payload) > remaining:
            payload = payload[:remaining]
            stream["truncated"] = True
        # Move the base backwards when an earlier out-of-order segment arrives.
        delta = (sequence - stream["base"]) & 0xFFFFFFFF
        if delta > 0x7FFFFFFF:
            stream["base"] = sequence
        stream["segments"].append((sequence, payload))
        stream["bytes"] += len(payload)

    @staticmethod
    def _reassemble(stream, limit):
        base = stream["base"]
        ordered = sorted(
            stream["segments"],
            key=lambda item: (item[0] - base) & 0xFFFFFFFF,
        )
        output = bytearray()
        has_gap = False
        for sequence, payload in ordered:
            offset = (sequence - base) & 0xFFFFFFFF
            if offset > 0x7FFFFFFF or offset > len(output):
                # A gap means later bytes cannot safely be treated as a contiguous stream.
                has_gap = True
                break
            overlap = len(output) - offset
            if overlap < len(payload):
                output.extend(payload[overlap:overlap + (limit - len(output))])
            if len(output) >= limit:
                break
        return bytes(output), has_gap

    @staticmethod
    def _http_metadata(data, flow):
        if not data or b"\r\n\r\n" not in data[:16384]:
            return None
        header = data[:16384].split(b"\r\n\r\n", 1)[0]
        lines = header.split(b"\r\n")
        if not lines:
            return None
        try:
            request = lines[0].decode("ascii", errors="strict")
        except UnicodeDecodeError:
            return None
        parts = request.split(" ")
        methods = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT"}
        if len(parts) != 3 or parts[0].upper() not in methods or not parts[2].startswith("HTTP/"):
            return None
        host = ""
        for line in lines[1:]:
            if line[:5].lower() == b"host:":
                try:
                    candidate = line[5:].decode("ascii", errors="strict").strip()
                    candidate = candidate.rsplit(":", 1)[0] if candidate.count(":") == 1 else candidate
                    host, _kind = normalize_indicator(candidate, "domain")
                except (UnicodeDecodeError, ValueError):
                    host = ""
                break
        if not host:
            return None
        return {
            **flow,
            "method": parts[0].upper(),
            "host": host,
            "header_bytes": len(header),
        }

    @staticmethod
    def _tls_sni(data):
        # Parse one complete TLS handshake record containing a ClientHello.
        if len(data) < 9 or data[0] != 0x16 or data[1] != 0x03:
            return None
        record_length = int.from_bytes(data[3:5], "big")
        if record_length > 32768 or len(data) < 5 + record_length:
            return None
        handshake = data[5:5 + record_length]
        if len(handshake) < 4 or handshake[0] != 0x01:
            return None
        hello_length = int.from_bytes(handshake[1:4], "big")
        hello = handshake[4:4 + hello_length]
        if len(hello) != hello_length or len(hello) < 34:
            return None
        legacy_version = hello[:2].hex()
        offset = 34
        if offset >= len(hello):
            return None
        session_length = hello[offset]
        offset += 1 + session_length
        if offset + 2 > len(hello):
            return None
        cipher_length = int.from_bytes(hello[offset:offset + 2], "big")
        offset += 2 + cipher_length
        if offset >= len(hello):
            return None
        compression_length = hello[offset]
        offset += 1 + compression_length
        if offset + 2 > len(hello):
            return None
        extensions_length = int.from_bytes(hello[offset:offset + 2], "big")
        offset += 2
        end = min(len(hello), offset + extensions_length)
        while offset + 4 <= end:
            extension_type = int.from_bytes(hello[offset:offset + 2], "big")
            extension_length = int.from_bytes(hello[offset + 2:offset + 4], "big")
            offset += 4
            extension = hello[offset:offset + extension_length]
            if len(extension) != extension_length:
                return None
            offset += extension_length
            if extension_type != 0 or len(extension) < 5:
                continue
            list_length = int.from_bytes(extension[:2], "big")
            cursor = 2
            list_end = min(len(extension), cursor + list_length)
            while cursor + 3 <= list_end:
                name_type = extension[cursor]
                name_length = int.from_bytes(extension[cursor + 1:cursor + 3], "big")
                cursor += 3
                raw_name = extension[cursor:cursor + name_length]
                cursor += name_length
                if name_type == 0 and len(raw_name) == name_length:
                    try:
                        name, _kind = normalize_indicator(raw_name.decode("ascii"), "domain")
                        return {"server_name": name, "legacy_version": legacy_version}
                    except (UnicodeDecodeError, ValueError):
                        return None
        return None

    def summary(self):
        http, tls = [], []
        streams_with_gaps = 0
        for key, stream in self._streams.items():
            flow = {
                "source_ip": key[0], "destination_ip": key[1],
                "source_port": key[2], "destination_port": key[3],
            }
            data, has_gap = self._reassemble(stream, self.max_bytes_per_stream)
            streams_with_gaps += int(has_gap)
            http_item = self._http_metadata(data, flow)
            if http_item and len(http) < 50:
                http.append(http_item)
            tls_item = self._tls_sni(data)
            if tls_item and len(tls) < 50:
                tls.append({**flow, **tls_item})
        return {
            "tcp_streams_seen": len(self._streams),
            "streams_rejected_by_limit": self._rejected_streams,
            "streams_truncated_by_byte_or_segment_limit": sum(
                1 for item in self._streams.values() if item["truncated"]
            ),
            "streams_with_gaps": streams_with_gaps,
            "http_requests": http,
            "tls_client_hellos": tls,
            "limits": {
                "max_streams": self.max_streams,
                "max_bytes_per_stream": self.max_bytes_per_stream,
                "max_segments_per_stream": self.max_segments_per_stream,
            },
            "raw_payloads_exposed": False,
        }
