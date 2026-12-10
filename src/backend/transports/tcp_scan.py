"""TCP port scanner using connect() with per-port timeouts.

Scans a configurable port list across live hosts using ThreadPoolExecutor
for concurrency.  Fast enough for discovery use-cases (top ~13 ports on a
/24 subnet in under 30 seconds).
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..json_types import JsonDict

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3389, 8080, 8443]
DEFAULT_TIMEOUT_S = 0.2
DEFAULT_CONCURRENCY = 128
RECV_BYTES = 256
_BANNER_TIMEOUT_S = 0.3
_MIN_TIMEOUT_S = 0.05
_MAX_WORKERS = 512


def _connect_port(ip: str, port: int, timeout_s: float) -> JsonDict:
    """Probe a single TCP port; grabs an initial banner after connect."""
    result: JsonDict = {"ip": ip, "port": port, "open": False, "banner": None, "rtt_ms": None}
    try:
        started = time.monotonic()
        with socket.create_connection((ip, port), timeout=timeout_s) as sock:
            result["open"] = True
            result["rtt_ms"] = round((time.monotonic() - started) * 1000, 1)
            sock.settimeout(_BANNER_TIMEOUT_S)
            try:
                result["banner"] = sock.recv(RECV_BYTES).decode("utf-8", errors="replace")
            except OSError:
                # Silent services (no greeting) are still open ports.
                result["banner"] = None
    except (OSError, ValueError):
        # Closed, filtered, or unresolvable: whatever was learned so far stands.
        return result
    return result


class TcpPortScanner:
    """Configurable TCP port scanner."""

    def __init__(
        self,
        ports: list[int] | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_workers: int = DEFAULT_CONCURRENCY,
    ) -> None:
        self.ports = list(ports or DEFAULT_PORTS)
        self.timeout_s = max(_MIN_TIMEOUT_S, float(timeout_s))
        self.max_workers = min(_MAX_WORKERS, max(1, int(max_workers)))

    def scan_hosts(self, ips: list[str]) -> dict[str, list[JsonDict]]:
        """Scan all configured ports on every IP.

        Returns ``{ip: [{"port": 80, "open": True, "banner": ..., "rtt_ms": 2.3}, ...]}``
        """
        results: dict[str, list[JsonDict]] = {ip: [] for ip in ips}
        tasks = [(ip, port) for ip in ips for port in self.ports]
        if not tasks:
            return results

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [
                executor.submit(_connect_port, ip, port, self.timeout_s) for ip, port in tasks
            ]
            for future in as_completed(futures):
                entry = future.result()
                results[entry["ip"]].append(entry)
        return results

    def open_ports(self, ips: list[str]) -> dict[str, list[int]]:
        """Shorthand: returns only open port numbers per IP."""
        return {
            ip: sorted(entry["port"] for entry in entries if entry["open"])
            for ip, entries in self.scan_hosts(ips).items()
        }
