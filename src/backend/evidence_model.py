"""Typed evidence records and the single rule for promoting a service candidate to "known"."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

PROMOTION_MIN_CONFIDENCE = 0.8
PROMOTION_MIN_EVIDENCE = 2


@dataclass(frozen=True)
class EvidenceRecord:
    target: str
    transport: str
    service_hint: str
    payload: dict[str, Any]
    confidence: float


@dataclass(frozen=True)
class ServiceCandidate:
    service_name: str
    confidence: float
    evidence_count: int

    def is_promotable(self) -> bool:
        return (
            self.confidence >= PROMOTION_MIN_CONFIDENCE
            and self.evidence_count >= PROMOTION_MIN_EVIDENCE
        )

    def display_name(self) -> str:
        return self.service_name if self.is_promotable() else "unknown"

    def as_dict(self) -> dict[str, Any]:
        return {
            "service_name": self.service_name,
            "confidence": self.confidence,
            "evidence_count": self.evidence_count,
        }
