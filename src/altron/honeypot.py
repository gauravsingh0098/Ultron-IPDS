"""Loopback-only TCP honey ports. Received bytes are never executed."""
import hashlib, json, os, socket, threading
from datetime import datetime, timezone

class HoneyPortManager:
    def __init__(self, bind="127.0.0.1", log_path="logs/altron_honeypot.jsonl"):
        if bind not in ("127.0.0.1", "::1"):
            raise ValueError("Honeypots are restricted to loopback interfaces.")
        self.bind, self.log_path = bind, log_path
        self._lock = threading.RLock()
        self._servers, self._threads = {}, {}
        self._stop = threading.Event()

    def _record(self, item):
        os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
        with self._lock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), **item}) + "\n")

    def _serve(self, port, server):
        server.settimeout(.5)
        while not self._stop.is_set():
            try: conn, addr = server.accept()
            except socket.timeout: continue
            except OSError: break
            with conn:
                conn.settimeout(1)
                try: sample = conn.recv(256)
                except (OSError, TimeoutError): sample = b""
                self._record({"event": "connection", "bind": self.bind, "port": port,
                    "source_ip": addr[0], "source_port": addr[1], "bytes_received": len(sample),
                    "payload_sha256": hashlib.sha256(sample).hexdigest() if sample else None})

    def start(self, ports):
        started, errors = [], []
        self._stop.clear()
        for port in sorted(set(ports)):
            if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
                errors.append({"port": str(port), "error": "port_not_allowed"}); continue
            with self._lock:
                if port in self._servers: started.append(port); continue
                family = socket.AF_INET6 if self.bind == "::1" else socket.AF_INET
                server = socket.socket(family, socket.SOCK_STREAM)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try: server.bind((self.bind, port)); server.listen(32)
                except OSError as exc:
                    server.close(); errors.append({"port": port, "error": str(exc)[:180]}); continue
                self._servers[port] = server
                thread = threading.Thread(target=self._serve, args=(port, server), daemon=True, name=f"ALTRON-Honey-{port}")
                self._threads[port] = thread; thread.start(); started.append(port)
        return {"started": started, "errors": errors, "bind": self.bind}

    def stop(self):
        self._stop.set()
        with self._lock:
            ports = list(self._servers)
            for server in self._servers.values():
                try: server.close()
                except OSError: pass
            self._servers.clear(); self._threads.clear()
        return {"stopped": ports}

    def status(self):
        with self._lock: return {"bind": self.bind, "ports": sorted(self._servers), "active": bool(self._servers)}
