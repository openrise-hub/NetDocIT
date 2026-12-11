"""Linux network environment from iproute2 (``ip -j``), shaped like ``env_discovery.ps1``.

Parsers are pure functions over the decoded JSON so they can be tested with captured output.
Interfaces and routes use the Windows field names and formats, so storage, topology, and
reports do not care which platform produced them.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
from pathlib import Path

from .json_types import JsonDict
from .netaddr import DEFAULT_ROUTE_NETWORK

logger = logging.getLogger(__name__)

PROC_NET_ARP = Path("/proc/net/arp")
_DEFAULT_ROUTE = ipaddress.IPv4Network((0, 0))
# Get-NetRoute reports on-link routes with an all-zero next hop.
_ON_LINK_GATEWAY = DEFAULT_ROUTE_NETWORK
# Get-NetAdapter status names for the matching iproute2 operstate values.
_STATUS_NAMES = {"UP": "Up", "DOWN": "Disconnected", "DORMANT": "Disconnected"}
_ARP_FLAG_COMPLETE = 0x2
_EMPTY_MAC = "00:00:00:00:00:00"
_MAC_SEPARATORS = 5
_PROC_ARP_MIN_FIELDS = 4  # IP address, HW type, flags, HW address


class IpCommandMissingError(RuntimeError):
    """iproute2's ``ip`` binary is not installed or not executable."""


def _windows_mac(raw: object) -> str | None:
    """``aa:bb:cc:dd:ee:ff`` → ``AA-BB-CC-DD-EE-FF`` (Get-NetAdapter's MacAddress format)."""
    if not isinstance(raw, str) or raw.count(":") != _MAC_SEPARATORS or raw == _EMPTY_MAC:
        return None
    return raw.upper().replace(":", "-")


def _is_loopback(link: JsonDict) -> bool:
    return link.get("link_type") == "loopback" or "LOOPBACK" in link.get("flags", [])


def _link_addresses(link: JsonDict) -> list[JsonDict]:
    state = str(link.get("operstate", "UNKNOWN")).upper()
    return [
        {
            "name": link.get("ifname"),
            "description": _STATUS_NAMES.get(state, state.title()),
            "ipv4": addr["local"],
            "mac": _windows_mac(link.get("address")),
        }
        for addr in link.get("addr_info", [])
        if isinstance(addr, dict) and addr.get("family") == "inet" and addr.get("local")
    ]


def parse_ip_addr(data: object) -> list[JsonDict]:
    """``ip -j addr show`` → one entry per IPv4 address on a non-loopback interface.

    ``-4`` is not used here because it drops the link (MAC) address from the output.
    """
    links = data if isinstance(data, list) else []
    return [
        entry
        for link in links
        if isinstance(link, dict) and not _is_loopback(link)
        for entry in _link_addresses(link)
    ]


def _route_network(dst: object) -> ipaddress.IPv4Network | None:
    if dst == "default":
        return _DEFAULT_ROUTE
    if not isinstance(dst, str):
        return None
    try:
        return ipaddress.IPv4Network(dst if "/" in dst else f"{dst}/32", strict=False)
    except ValueError:
        return None


def parse_ip_route(data: object, interfaces: list[JsonDict]) -> list[JsonDict]:
    """``ip -j -4 route show`` → routes; ``local_addr`` is the device's first IPv4 address."""
    first_address: dict[str, str] = {}
    for iface in interfaces:
        first_address.setdefault(str(iface["name"]), str(iface["ipv4"]))

    routes: list[JsonDict] = []
    for route in data if isinstance(data, list) else []:
        network = _route_network(route.get("dst")) if isinstance(route, dict) else None
        if network is None:
            continue
        device = route.get("dev")
        routes.append(
            {
                "network": str(network.network_address),
                "netmask": str(network.netmask),
                "prefix_len": str(network.prefixlen),
                "gateway": route.get("gateway") or _ON_LINK_GATEWAY,
                "interface": device,
                "local_addr": first_address.get(str(device), route.get("prefsrc")),
            }
        )
    return routes


def parse_ip_neigh(data: object) -> list[tuple[str, str]]:
    """``ip -j -4 neigh show`` → ``(ip, mac)`` for neighbours with a resolved link address."""
    return [
        (str(entry["dst"]), str(entry["lladdr"]))
        for entry in (data if isinstance(data, list) else [])
        if isinstance(entry, dict) and entry.get("dst") and entry.get("lladdr")
    ]


def parse_proc_net_arp(text: str) -> list[tuple[str, str]]:
    """``/proc/net/arp`` → ``(ip, mac)`` for complete entries."""
    entries: list[tuple[str, str]] = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < _PROC_ARP_MIN_FIELDS:
            continue
        try:
            complete = int(fields[2], 16) & _ARP_FLAG_COMPLETE
        except ValueError:
            continue
        if complete and fields[3] != _EMPTY_MAC:
            entries.append((fields[0], fields[3]))
    return entries


def _run_ip(args: list[str], timeout_seconds: float) -> object:
    """Run ``ip -j <args>`` and decode its JSON; raises on any failure."""
    try:
        completed = subprocess.run(
            ["ip", "-j", *args],
            capture_output=True,
            text=True,
            check=True,
            timeout=timeout_seconds,
        )
    except FileNotFoundError as exc:
        raise IpCommandMissingError("iproute2 'ip' command not found") from exc
    return json.loads(completed.stdout)


def collect_environment(timeout_seconds: float) -> JsonDict:
    """Interfaces and routes in ``env_discovery.ps1``'s output shape, or ``{"error": ...}``."""
    try:
        interfaces = parse_ip_addr(_run_ip(["addr", "show"], timeout_seconds))
        routes = parse_ip_route(_run_ip(["-4", "route", "show"], timeout_seconds), interfaces)
    except IpCommandMissingError as exc:
        return {"error": str(exc)}
    except subprocess.TimeoutExpired:
        return {"interfaces": [], "routes": []}
    except subprocess.CalledProcessError as exc:
        return {"error": f"ip command failed: {exc.stderr}"}
    except (OSError, TypeError, json.JSONDecodeError) as exc:
        return {"error": f"ip command output unusable: {exc}"}
    return {"interfaces": interfaces, "routes": routes}


def read_neighbors(timeout_seconds: float = 5.0) -> list[tuple[str, str]]:
    """Neighbour (ARP) table as ``(ip, mac)``; ``/proc/net/arp`` only when ``ip`` is missing."""
    try:
        return parse_ip_neigh(_run_ip(["-4", "neigh", "show"], timeout_seconds))
    except IpCommandMissingError:
        logger.debug("ip not found; reading %s", PROC_NET_ARP)
    except (subprocess.SubprocessError, OSError, TypeError, json.JSONDecodeError):
        logger.debug("ip neigh failed", exc_info=True)
        return []
    try:
        return parse_proc_net_arp(PROC_NET_ARP.read_text(encoding="ascii"))
    except OSError:
        logger.debug("could not read %s", PROC_NET_ARP, exc_info=True)
        return []
