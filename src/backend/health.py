"""Compact, privacy-safe runtime health report attached to each discovery summary."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
from typing import TypedDict

from typing_extensions import Unpack

from .clock import iso_utc_now
from .json_types import JsonDict

HEALTH_SCHEMA_VERSION = "5.2.0"
_SENSITIVE_KEY_PARTS = ("secret", "credential", "password", "token")


class HealthInputs(TypedDict, total=False):
    config_snapshot: JsonDict | None
    credential_audit: JsonDict | None
    uptime_seconds: float | None
    dependencies: dict[str, JsonDict] | None


def _sanitize_config_snapshot(cfg: JsonDict | None) -> JsonDict:
    """Shallow copy with sensitive keys redacted and non-primitive values reduced to their type."""
    out: JsonDict = {}
    for key, value in (cfg or {}).items():
        if any(part in key.lower() for part in _SENSITIVE_KEY_PARTS):
            out[key] = "[REDACTED]"
        elif value is None or isinstance(value, (str, int, float, bool)):
            out[key] = value
        else:
            out[key] = str(type(value))
    return out


def _fingerprint_from_credential_audit(cred_audit: JsonDict | None) -> str | None:
    if not cred_audit:
        return None
    try:
        encoded = json.dumps(cred_audit, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        # Non-JSON-serializable audit payloads simply get no fingerprint.
        return None
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def make_health_report(
    collector_name: str, collector_version: str, **inputs: Unpack[HealthInputs]
) -> JsonDict:
    """Describe runtime and dependency state; callers must not pass raw secrets here."""
    return {
        "health_schema_version": HEALTH_SCHEMA_VERSION,
        "collected_at": iso_utc_now(),
        "collector": {"name": collector_name, "version": collector_version},
        "process": {
            "pid": os.getpid(),
            "python_version": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "uptime_seconds": inputs.get("uptime_seconds"),
        "metrics": {},
        "dependencies": inputs.get("dependencies") or {},
        "config_snapshot": _sanitize_config_snapshot(inputs.get("config_snapshot")),
        "credential_audit_fingerprint": _fingerprint_from_credential_audit(
            inputs.get("credential_audit")
        ),
    }
