"""Discovery step dispatch (via the platform adapter) and the ARP-first ping sweep."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import re
import socket
from collections.abc import Iterable, Sequence

from . import platforms
from .json_types import JsonDict
from .netaddr import is_scannable_network, is_special_address
from .platforms import ScriptResult
from .transports.icmp import IcmpScanner

logger = logging.getLogger(__name__)

SCAN_PROFILES: dict[str, dict[str, int]] = {
    "safe": {"script_timeout": 180},
    "balanced": {"script_timeout": 120},
    "aggressive": {"script_timeout": 35},
}

_DEFAULT_SCRIPT_TIMEOUT_SECONDS = 60
_MAX_SWEEP_ADDRESSES = 65536
_MAC_HEX_DIGITS = 12
_MAC_PATTERN = re.compile(r"[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5}")
_TCP_FALLBACK_PORTS = (80, 443, 445, 3389, 22)
_TCP_FALLBACK_MAX_HOSTS = 128
_TCP_FALLBACK_TIMEOUT_SECONDS = 0.3
_ICMP_TIMEOUT_BOUNDS_MS = (150, 1000)


def get_scan_profile(name: str | None) -> dict[str, int]:
    if name is None:
        return dict(SCAN_PROFILES["safe"])
    return dict(SCAN_PROFILES.get(str(name).lower(), SCAN_PROFILES["balanced"]))


def run_ps_script(
    script_name: str, args: list[str] | None = None, timeout_seconds: float = 60
) -> ScriptResult:
    """Run a discovery step by its script name and return its JSON output.

    ``ping_sweep.ps1`` is the portable Python sweep. The other steps go to the platform
    adapter. Failures come back as ``{"error": ...}``; a timeout returns an empty list.
    """
    if timeout_seconds <= 0:
        timeout_seconds = _DEFAULT_SCRIPT_TIMEOUT_SECONDS
    if script_name == "ping_sweep.ps1":
        return _guarded_ping_sweep(args or [], timeout_seconds)
    platform = platforms.current()
    if script_name == "env_discovery.ps1":
        return platform.collect_environment(timeout_seconds)
    if script_name == "host_enum.ps1":
        return platform.enumerate_hosts(args or [], timeout_seconds)
    return {"error": f"Script not found: {script_name}"}


def _guarded_ping_sweep(targets: list[str], timeout_seconds: float) -> ScriptResult:
    try:
        return list(_python_ping_sweep(targets, timeout_seconds))
    except Exception as exc:
        # The sweep is a script boundary: report any failure as an error payload.
        logger.debug("ping sweep failed", exc_info=True)
        return {"error": f"ping_sweep failure: {exc}"}


def _normalize_mac(raw: object) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw)
    if len(hex_only) != _MAC_HEX_DIGITS:
        return None
    return ":".join(hex_only[i : i + 2] for i in range(0, _MAC_HEX_DIGITS, 2)).upper()


def _build_subnet_networks(subnet_list: Iterable[str] | None) -> list[ipaddress.IPv4Network]:
    networks = []
    for subnet in subnet_list or []:
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
        except ValueError:
            continue
        if is_scannable_network(network):
            networks.append(network)
    return networks


def _in_any_subnet(addr: ipaddress.IPv4Address, networks: list[ipaddress.IPv4Network]) -> bool:
    return any(
        addr in net and addr not in (net.network_address, net.broadcast_address) for net in networks
    )


def _parse_arp_line(line: str, networks: list[ipaddress.IPv4Network]) -> tuple[str, str] | None:
    match = _MAC_PATTERN.search(line)
    mac = _normalize_mac(match.group(0)) if match else None
    if not mac:
        return None
    for token in line.split():
        try:
            addr = ipaddress.IPv4Address(token)
        except ValueError:
            continue
        if is_special_address(addr) or (networks and not _in_any_subnet(addr, networks)):
            continue
        return str(addr), mac
    return None


def _parse_arp_table(subnet_list: Iterable[str] | None = None) -> dict[str, str]:
    """Parse the system neighbour (ARP) table into ``{ip: MAC}``.

    MACs are normalized to ``00:11:22:33:44:55``. With ``subnet_list`` only host
    addresses inside those subnets are returned.
    """
    networks = _build_subnet_networks(subnet_list)
    lines = platforms.current().neighbor_lines()
    entries = (_parse_arp_line(line, networks) for line in lines)
    return dict(entry for entry in entries if entry)


def _tcp_connect(ip: str, port: int = 80, timeout_s: float = 1.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout_s):
            return True
    except OSError:
        return False


def _iter_ips_for_subnets(subnets: Iterable[str]) -> list[str]:
    ips: list[str] = []
    for subnet in subnets:
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
        except ValueError:
            continue
        if network.num_addresses <= _MAX_SWEEP_ADDRESSES:
            ips.extend(str(addr) for addr in network.hosts())
    return ips


def _tcp_fallback(ips: list[str], timeout_seconds: float, concurrency: int) -> list[str]:
    """Find hosts that answer on common TCP ports when ICMP found nothing new."""
    responsive: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {
            executor.submit(_tcp_connect, ip, port, _TCP_FALLBACK_TIMEOUT_SECONDS): ip
            for ip in ips[:_TCP_FALLBACK_MAX_HOSTS]
            for port in _TCP_FALLBACK_PORTS
        }
        try:
            responsive.extend(
                futures[future]
                for future in concurrent.futures.as_completed(
                    futures, timeout=max(1, timeout_seconds / 2)
                )
                if future.result()
            )
        except concurrent.futures.TimeoutError:  # distinct from builtin TimeoutError on 3.10
            logger.debug("TCP fallback sweep hit its time budget")
    return responsive


def _python_ping_sweep(
    subnets: Sequence[object] | None, timeout_seconds: float = 60, concurrency: int = 64
) -> list[JsonDict]:
    """ARP-first ping sweep; returns ``[{"ip", "mac", "hostname"}, ...]`` sorted by IP string."""
    subnet_list = [s for s in (subnets or []) if isinstance(s, str) and s]
    arp_map = _parse_arp_table(subnet_list)
    seeded = set(arp_map)
    ips_to_scan = [ip for ip in _iter_ips_for_subnets(subnet_list) if ip not in seeded]

    responsive = set(seeded)
    if ips_to_scan:
        low, high = _ICMP_TIMEOUT_BOUNDS_MS
        timeout_ms = min(high, max(low, int((timeout_seconds / 10) * 1000)))
        ping_results = IcmpScanner(timeout_ms=timeout_ms).batch_ping(ips_to_scan)
        responsive.update(ip for ip, rtt in ping_results.items() if rtt is not None)
        if len(responsive) <= len(seeded):
            responsive.update(_tcp_fallback(ips_to_scan, timeout_seconds, concurrency))
        arp_map = {**arp_map, **_parse_arp_table(subnet_list)}

    return [{"ip": ip, "mac": arp_map.get(ip), "hostname": ip} for ip in sorted(responsive)]
