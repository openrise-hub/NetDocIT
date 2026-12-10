"""Service identification from TCP port scan results.

Feeds into the existing ``service_fingerprint.resolve_service_identity``
pipeline via ``evidence_model.EvidenceRecord``-compatible dicts.
"""

from __future__ import annotations

from typing import Any

PORT_SERVICE_MAP: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    135: "msrpc",
    139: "netbios",
    443: "https",
    445: "smb",
    3389: "rdp",
    8080: "http-proxy",
    8443: "https-alt",
}

HTTP_PORTS = {80, 8080}
HTTPS_PORTS = {443, 8443}
MAIL_PORTS = {25}


def _normalize_banner(raw: str | None) -> str:
    return str(raw or "").strip().lower()


_BANNER_RULES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    # (service, prefixes, substrings) — first matching rule wins.
    ("ssh", ("ssh-",), ()),
    ("ftp", (), ("ftp",)),
    ("smtp", ("220",), ("smtp", "mail")),
    ("http", ("http/",), ("http", "<html")),
)


def _match_from_banner(banner: str) -> str | None:
    text = _normalize_banner(banner)
    if not text:
        return None
    for service, prefixes, substrings in _BANNER_RULES:
        if text.startswith(prefixes) or any(part in text for part in substrings):
            return service
    return None


def identify_service(port: int, banner: str | None, rtt_ms: float | None = None) -> dict[str, Any]:
    """Produce a single evidence item from a single port probe.

    Returns a dict with ``service_hint``, ``confidence``, ``transport`` and
    supporting metadata that the ``service_fingerprint`` pipeline can group
    and rank.
    """
    base_confidence = 0.3
    service_hint = PORT_SERVICE_MAP.get(port, "unknown")

    banner_match = _match_from_banner(banner) if banner else None
    if banner_match:
        service_hint = banner_match
        base_confidence = 0.7

    if service_hint in {"ssh", "rdp", "smb"}:
        base_confidence += 0.1

    confidence = min(0.95, base_confidence)

    return {
        "service_hint": service_hint,
        "confidence": confidence,
        "transport": "tcp",
        "port": port,
        "banner": _normalize_banner(banner),
        "rtt_ms": rtt_ms,
    }


def classify_host_services(
    host_results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Turn a TCP scan result list for one host into evidence items.

    Expected input is the output of ``TcpPortScanner.scan_hosts()[ip]``.
    """
    return [
        identify_service(port=entry["port"], banner=entry.get("banner"), rtt_ms=entry.get("rtt_ms"))
        for entry in host_results
        if entry.get("open")
    ]


def build_service_summary(
    host_results_by_ip: dict[str, list[dict[str, Any]]],
) -> dict[str, list[str]]:
    """Quick per-host summary: ``{ip: ["http", "ssh", ...]}``."""
    return {
        ip: sorted(
            {PORT_SERVICE_MAP.get(e["port"], f"port-{e['port']}") for e in entries if e.get("open")}
        )
        for ip, entries in host_results_by_ip.items()
    }
