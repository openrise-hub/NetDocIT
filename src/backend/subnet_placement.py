"""Score which known subnet an asset belongs to; ambiguous unless one subnet clearly wins."""

from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any

_CONTAINMENT_SCORE = 0.7
_ROUTE_SCORE = 0.2
_INTERFACE_SCORE = 0.1
_MIN_CERTAIN_SCORE = 0.5
# A winner must beat the runner-up by more than one route bonus (float tolerance included).
_MIN_CERTAIN_MARGIN = 0.200001


def _contains(asset_ip: str | None, cidr: str) -> bool:
    """Whether the asset IP is inside ``cidr``; raises ``ValueError`` for an invalid CIDR/IP."""
    return asset_ip is not None and ip_address(asset_ip) in ip_network(cidr, strict=False)


def _has_route(cidr: str, routes: list[dict[str, Any]]) -> bool:
    return any(
        r.get("network") and r.get("prefix_len") and cidr == f"{r['network']}/{r['prefix_len']}"
        for r in routes
    )


def _score_subnet(
    asset_ip: str | None, cidr: str, context: dict[str, Any]
) -> dict[str, Any] | None:
    try:
        contained = _contains(asset_ip, cidr)
    except ValueError:
        return None
    signals = [
        (contained, _CONTAINMENT_SCORE, "ip_containment"),
        (_has_route(cidr, context.get("routes", [])), _ROUTE_SCORE, "route_affinity"),
        (
            bool(asset_ip)
            and any(i.get("ipv4") == asset_ip for i in context.get("interfaces", [])),
            _INTERFACE_SCORE,
            "interface_affinity",
        ),
    ]
    hits = [(weight, name) for matched, weight, name in signals if matched]
    score = 0.0
    for weight, _name in hits:
        score += weight
    return {
        "subnet_cidr": cidr,
        "score": round(score, 3),
        "rationale": ",".join(name for _weight, name in hits) or "low_signal",
    }


def resolve_subnet_placement(
    asset: dict[str, Any], subnets: list[dict[str, Any]], context: dict[str, Any]
) -> dict[str, Any]:
    asset_ip = asset.get("ip")
    scored = (_score_subnet(asset_ip, s["cidr"], context) for s in subnets if s.get("cidr"))
    candidates = sorted(
        (c for c in scored if c is not None), key=lambda c: (-c["score"], c["subnet_cidr"])
    )
    if not candidates:
        return {"state": "unplaced", "primary": None, "candidates": []}

    best = candidates[0]["score"]
    runner_up = candidates[1]["score"] if len(candidates) > 1 else -1.0
    tied = sum(1 for c in candidates if c["score"] == best) > 1
    if best < _MIN_CERTAIN_SCORE or tied or best - runner_up <= _MIN_CERTAIN_MARGIN:
        return {"state": "ambiguous", "primary": None, "candidates": candidates}
    return {"state": "certain", "primary": candidates[0], "candidates": candidates}
