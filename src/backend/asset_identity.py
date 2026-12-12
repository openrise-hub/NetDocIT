from __future__ import annotations

import ipaddress
from typing import Any

_MAC_WEIGHT = 0.7
_VENDOR_WEIGHT = 0.2
_HOSTNAME_WEIGHT = 0.2


def _normalize(value: object) -> str:
    return str(value or "").strip().lower()


def _known_mac(value: object) -> str:
    """Normalized MAC, or ``""`` for the ``"Unknown"`` the sweep reports without an ARP entry."""
    mac = _normalize(value)
    return "" if mac == "unknown" else mac


def _identity_key(candidate: dict[str, Any]) -> str:
    mac = _normalize(candidate.get("primary_mac") or candidate.get("mac"))
    vendor = _normalize(candidate.get("primary_vendor") or candidate.get("vendor"))
    hostname = _normalize(candidate.get("primary_hostname") or candidate.get("hostname"))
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
    sighting_mac, asset_mac = _known_mac(sighting.get("mac")), _known_mac(asset.get("primary_mac"))
    hostname = _normalize(sighting.get("hostname"))
    vendor = _normalize(sighting.get("vendor"))

    same_mac = bool(sighting_mac) and sighting_mac == asset_mac
    different_mac = bool(sighting_mac and asset_mac) and not same_mac
    same_hostname = bool(hostname) and hostname == _normalize(asset.get("primary_hostname"))
    if different_mac and _is_ip_address(hostname):
        same_hostname = False
    if not same_mac and not same_hostname:
        return 0.0

    score = _MAC_WEIGHT if same_mac else 0.0
    if vendor and vendor == _normalize(asset.get("primary_vendor")):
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
    aliases = []
    for value in (
        best_asset.get("primary_mac"),
        sighting.get("mac"),
        sighting.get("hostname"),
        sighting.get("vendor"),
    ):
        normalized = _normalize(value)
        if normalized:
            aliases.append(str(value))

    return {
        "state": "merged",
        "canonical_key": best_asset.get("canonical_key"),
        "confidence": best_score,
        "aliases": aliases,
        "conflict_reason": None,
    }
