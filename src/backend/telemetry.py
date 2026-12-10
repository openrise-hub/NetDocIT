"""Provenance records: who collected a discovery summary, how, and from what (secrets redacted)."""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Sequence
from typing import TypedDict

from typing_extensions import Unpack

from .clock import iso_utc_now
from .json_types import JsonDict

PROVENANCE_SCHEMA_VERSION = "5.1.0"
_REDACTED_KEYS = frozenset({"credentials", "communities", "secrets", "secret", "values", "raw"})


class ProvenanceDetails(TypedDict, total=False):
    task_id: str | None
    config_snapshot: JsonDict | None
    credential_audit: JsonDict | None
    evidence: Sequence[object] | None
    explainability: JsonDict | None
    schema_version: str


def _sanitize_credential_audit(cred_audit: JsonDict | None) -> JsonDict:
    safe = copy.deepcopy(cred_audit or {})
    for key in safe:
        if key.lower() in _REDACTED_KEYS:
            safe[key] = "[REDACTED]"
    return safe


def _fingerprint_for_credential_audit(cred_audit: JsonDict) -> str:
    encoded = json.dumps(
        _sanitize_credential_audit(cred_audit), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _credential_summary(cred_audit: JsonDict | None) -> JsonDict | None:
    if not cred_audit:
        return None
    safe = _sanitize_credential_audit(cred_audit)
    return {
        "source": safe.get("source"),
        "credential_count": len(cred_audit.get("credentials") or []),
        "load_error": safe.get("load_error"),
        "cred_fingerprint": _fingerprint_for_credential_audit(cred_audit),
    }


def make_provenance(
    collector_name: str,
    collector_version: str,
    module: str,
    function_name: str,
    **details: Unpack[ProvenanceDetails],
) -> JsonDict:
    """Lightweight provenance for a discovery summary; raw secrets become a fingerprint."""
    source: JsonDict = {"module": module, "function": function_name}
    if details.get("task_id"):
        source["task_id"] = details.get("task_id")
    return {
        "provenance_schema_version": details.get("schema_version", PROVENANCE_SCHEMA_VERSION),
        "collected_at": iso_utc_now(),
        "collector": {"name": collector_name, "version": collector_version},
        "source": source,
        "config_snapshot": details.get("config_snapshot") or {},
        "credential_audit_summary": _credential_summary(details.get("credential_audit")),
        "evidence": list(details.get("evidence") or []),
        "explainability": details.get("explainability") or {},
    }
