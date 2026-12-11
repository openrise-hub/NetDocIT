"""Discovery script runner (PowerShell on Windows, Python elsewhere) and the ARP-first ping sweep."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
from collections.abc import Iterable, Sequence

from . import linux_net
from .host_os import host_os
from .json_types import JsonDict
from .netaddr import is_scannable_network, is_special_address
from .runtime_paths import resource_path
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

ScriptResult = JsonDict | list[object]


def get_scan_profile(name: str | None) -> dict[str, int]:
    if name is None:
        return dict(SCAN_PROFILES["safe"])
    return dict(SCAN_PROFILES.get(str(name).lower(), SCAN_PROFILES["balanced"]))


def run_ps_script(
    script_name: str, args: list[str] | None = None, timeout_seconds: float = 60
) -> ScriptResult:
    """Run a bundled discovery script and return its JSON output.

    ``ping_sweep.ps1`` is always served by the portable Python sweep. On Linux the other
    scripts are served by Python equivalents (``linux_net``). Failures come back as
    ``{"error": ...}``; a timeout returns an empty list.
    """
    if timeout_seconds <= 0:
        timeout_seconds = _DEFAULT_SCRIPT_TIMEOUT_SECONDS
    if script_name == "ping_sweep.ps1":
        return _guarded_ping_sweep(args or [], timeout_seconds)
    if host_os() != "windows":
        return _run_native_script(script_name, timeout_seconds)

    return _run_powershell(script_name, args or [], timeout_seconds)


def _run_powershell(script_name: str, args: list[str], timeout_seconds: float) -> ScriptResult:
    script_path = resource_path("src", "backend", "scripts", script_name)
    if not os.path.exists(script_path):
        return {"error": f"Script not found: {script_name}"}

    cmd = ["powershell.exe", "-ExecutionPolicy", "Bypass", "-File", str(script_path), *args]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, check=True, timeout=timeout_seconds
        )
    except subprocess.TimeoutExpired:
        return []
    except subprocess.CalledProcessError as exc:
        return {"error": f"Script failed: {exc.stderr}"}
    except OSError as exc:
        return {"error": f"Could not start PowerShell: {exc}"}
    try:
        parsed: ScriptResult = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": "Script output was not valid JSON"}
    return parsed


def _run_native_script(script_name: str, timeout_seconds: float) -> ScriptResult:
    """Python stand-ins for the PowerShell scripts on platforms without PowerShell."""
    if host_os() != "linux":
        return {"error": f"{script_name} is not supported on this platform"}
    if script_name == "env_discovery.ps1":
        return linux_net.collect_environment(timeout_seconds)
    if script_name == "host_enum.ps1":
        # No credential-free CIM equivalent yet: behave like a run where no host answered.
        return []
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


def _arp_lines() -> list[str]:
    """Neighbour table as text lines holding an IP and a MAC (``arp -a`` layout on Windows)."""
    if host_os() == "linux":
        return [f"{ip} {mac}" for ip, mac in linux_net.read_neighbors()]
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.SubprocessError):
        return []
    return str(proc.stdout).splitlines()


def _parse_arp_table(subnet_list: Iterable[str] | None = None) -> dict[str, str]:
    """Parse the system neighbour (ARP) table into ``{ip: MAC}``.

    MACs are normalized to ``00:11:22:33:44:55``. With ``subnet_list`` only host
    addresses inside those subnets are returned.
    """
    networks = _build_subnet_networks(subnet_list)
    entries = (_parse_arp_line(line, networks) for line in _arp_lines())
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
