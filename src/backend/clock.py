"""Timestamp format shared by every report schema (UTC ISO-8601 with a ``Z`` suffix)."""

from __future__ import annotations

from datetime import datetime, timezone


def iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
