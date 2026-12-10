"""Subnet drift between the current scan and the previous baseline."""

from __future__ import annotations

from .clock import iso_utc_now
from .json_types import JsonDict

DRIFT_SCHEMA_VERSION = "5.3.0"


def _change(cidr: str, action: str) -> JsonDict:
    entry = {"cidr": cidr}
    added = action == "added"
    return {
        "type": "subnet",
        "action": action,
        "id": cidr,
        "details": {"before": None if added else entry, "after": entry if added else None},
        "significance": "medium" if added else "high",
    }


def make_drift_report(current_subnets: list[str], baseline_subnets: list[str]) -> JsonDict:
    """Compare current subnets (CIDR strings) against a baseline: added/removed and a summary."""
    current, baseline = set(current_subnets or []), set(baseline_subnets or [])
    added, removed = sorted(current - baseline), sorted(baseline - current)
    return {
        "drift_schema_version": DRIFT_SCHEMA_VERSION,
        "collected_at": iso_utc_now(),
        "baseline_count": len(baseline_subnets or []),
        "current_count": len(current_subnets or []),
        "changes": [_change(c, "added") for c in added] + [_change(c, "removed") for c in removed],
        "summary": {"added": len(added), "removed": len(removed), "modified": 0},
    }
