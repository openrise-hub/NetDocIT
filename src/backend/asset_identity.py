from __future__ import annotations

import ipaddress
import re
from typing import Any

_MAC_WEIGHT = 0.7
_VENDOR_WEIGHT = 0.2
_HOSTNAME_WEIGHT = 0.2
_MAC_HEX_DIGITS = 12
_MAC_SEPARATOR_RE = re.compile(r"[:\-.\s]")
_HEX_RE = re.compile(r"^[0-9a-f]{12}$")
_UNKNOWN_VENDORS = frozenset({"unknown", "generic", "network device", "detected-live"})


def _normalize(value: object) -> str:
    return str(value or "").strip().lower()


def known_mac(value: object) -> str:
    """Canonical lowercase colon-separated MAC, or ``""`` when missing or ``"Unknown"``."""
    mac = _normalize(value)
    if not mac or mac == "unknown":
        return ""
    hex_only = _MAC_SEPARATOR_RE.sub("", mac)
    if _HEX_RE.fullmatch(hex_only):
        return ":".join(hex_only[i : i + 2] for i in range(0, _MAC_HEX_DIGITS, 2))
    return mac


def known_vendor(value: object) -> str:
    """Normalized vendor name, or ``""`` for placeholder values."""
    vendor = _normalize(value)
    return "" if vendor in _UNKNOWN_VENDORS else vendor


def _identity_key(candidate: dict[str, Any]) -> str:
    mac = known_mac(candidate.get("primary_mac") or candidate.get("mac"))
    vendor = _normalize(candidate.get("primary_vendor") or candidate.get("vendor"))
    hostname = _normalize(candidate.get("primary_hostname") or candidate.get("hostname"))
    if not mac and not hostname:
        hostname = _normalize(candidate.get("ip"))
    return f"{mac}|{vendor}|{hostname}"


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _match_score(sighting: dict[str, Any], asset: dict[str, Any]) -> float:
    """Evidence that both are the same device; 0.0 means no match.

    A shared vendor only adds to a MAC or hostname match. The sweep uses the IP as hostname
    when it knows no name, so with different MACs that "name" is a reassigned address.
    """
    sighting_mac, asset_mac = known_mac(sighting.get("mac")), known_mac(asset.get("primary_mac"))
    hostname = _normalize(sighting.get("hostname")) or _normalize(sighting.get("ip"))
    vendor = known_vendor(sighting.get("vendor"))

    same_mac = bool(sighting_mac) and sighting_mac == asset_mac
    different_mac = bool(sighting_mac and asset_mac) and not same_mac
    same_hostname = bool(hostname) and hostname == _normalize(asset.get("primary_hostname"))
    if different_mac and _is_ip_address(hostname):
        same_hostname = False
    if not same_mac and not same_hostname:
        return 0.0

    score = _MAC_WEIGHT if same_mac else 0.0
    if vendor and vendor == known_vendor(asset.get("primary_vendor")):
        score += _VENDOR_WEIGHT
    if same_hostname:
        score += _HOSTNAME_WEIGHT
    return score


def resolve_canonical_asset(
    sighting: dict[str, Any], existing_assets: list[dict[str, Any]]
) -> dict[str, Any]:
    scored = [(_match_score(sighting, asset), asset) for asset in existing_assets]
    scored.sort(key=lambda item: (-item[0], _normalize(item[1].get("canonical_key"))))

    if not scored or scored[0][0] <= 0.0:
        return {
            "state": "new",
            "canonical_key": _identity_key(sighting),
            "confidence": 0.0,
            "aliases": [],
            "conflict_reason": None,
        }

    best_score = scored[0][0]
    tied = [item for item in scored if item[0] == best_score and item[0] > 0.0]
    if len(tied) > 1:
        return {
            "state": "conflict",
            "canonical_key": None,
            "confidence": best_score,
            "aliases": [],
            "conflict_reason": "ambiguous_match",
        }

    best_asset = scored[0][1]
    aliases = [
        str(value)
        for value, is_valid in (
            (best_asset.get("primary_mac"), bool(known_mac(best_asset.get("primary_mac")))),
            (sighting.get("mac"), bool(known_mac(sighting.get("mac")))),
            (sighting.get("hostname"), bool(_normalize(sighting.get("hostname")))),
            (sighting.get("vendor"), bool(known_vendor(sighting.get("vendor")))),
        )
        if is_valid
    ]

    return {
        "state": "merged",
        "canonical_key": best_asset.get("canonical_key"),
        "confidence": best_score,
        "aliases": aliases,
        "conflict_reason": None,
    }
