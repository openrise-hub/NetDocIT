"""Single source of truth for which IPv4 networks and hosts NetDocIT may scan."""

from __future__ import annotations

import ipaddress

# The IPv4 "unspecified" address, used by route tables to mark the default route.
DEFAULT_ROUTE_NETWORK = str(ipaddress.IPv4Address(0))

_MAX_IPV4_PREFIX = 32


def _is_special(value: ipaddress.IPv4Address | ipaddress.IPv4Network) -> bool:
    return (
        value.is_loopback
        or value.is_multicast
        or value.is_unspecified
        or value.is_reserved
        or value.is_link_local
    )


def is_special_address(addr: ipaddress.IPv4Address) -> bool:
    """True for loopback, multicast, unspecified, reserved, and link-local addresses."""
    return _is_special(addr)


def is_scannable_network(network: ipaddress.IPv4Network) -> bool:
    """True for a real subnet (not a host route or the default route) outside special ranges."""
    return 0 < network.prefixlen < _MAX_IPV4_PREFIX and not _is_special(network)


def is_scannable_host(ip: object) -> bool:
    """True when ``ip`` is an IPv4 address string outside special ranges."""
    if not isinstance(ip, str) or not ip:
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not _is_special(addr)
