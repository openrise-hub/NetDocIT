"""Rank service hints from mixed evidence and decide whether one identity is certain."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .evidence_model import ServiceCandidate


def _rank(evidence_items: list[dict[str, Any]]) -> list[ServiceCandidate]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in evidence_items:
        grouped[str(item.get("service_hint", "unknown"))].append(item)
    candidates = [
        ServiceCandidate(
            service_name=name,
            confidence=sum(float(item.get("confidence", 0.0)) for item in items) / len(items),
            evidence_count=len(items),
        )
        for name, items in grouped.items()
    ]
    return sorted(candidates, key=lambda c: (-c.confidence, -c.evidence_count, c.service_name))


def resolve_service_identity(evidence_items: list[dict[str, Any]]) -> dict[str, Any]:
    ranked = _rank(evidence_items)
    ranked_dicts = [candidate.as_dict() for candidate in ranked]

    if len(ranked) != 1:
        return {
            "display_name": "unknown",
            "state": "ambiguous",
            "confidence": ranked[0].confidence if ranked else 0.0,
            "candidates": [candidate.service_name for candidate in ranked],
            "ranked_candidates": ranked_dicts,
        }

    best = ranked[0]
    return {
        "display_name": best.display_name(),
        "state": "known" if best.is_promotable() else "ambiguous",
        "confidence": best.confidence,
        "candidates": [best.service_name],
        "ranked_candidates": ranked_dicts,
    }
