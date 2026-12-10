"""SNMP community resolution: CLI override, external secrets file, legacy config, or dev defaults."""

from __future__ import annotations

import json
import os

from .json_types import JsonDict

DEFAULT_DEV_SNMP_COMMUNITIES = ["public", "monitor", "read-only"]

Resolution = tuple[list[str], JsonDict]


def _normalize_credentials(value: object) -> list[str]:
    if isinstance(value, str):
        stripped = value.strip()
        return [stripped] if stripped else []
    if not isinstance(value, list):
        return []
    candidates = (item.strip() for item in value if isinstance(item, str))
    return list(dict.fromkeys(candidate for candidate in candidates if candidate))


def _audit(source: str, credentials: list[str] | None = None, **extra: object) -> JsonDict:
    """Audit record; ``credentials`` given means they were loaded successfully."""
    audit: JsonDict = {
        "source": source,
        "loaded": bool(credentials),
        "credential_count": len(credentials or []),
        "load_error": None,
        "rotation_due": None,
        "expires_at": None,
    }
    audit.update(extra)
    return audit


def _snmp_credentials(payload: object) -> list[str]:
    if not isinstance(payload, dict):
        return []
    return _normalize_credentials(payload.get("credentials", {}).get("snmp", []))


def _from_secrets_file(path: str) -> Resolution:
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except FileNotFoundError:
        return [], _audit("external_file", load_error="secrets_file_not_found")
    except json.JSONDecodeError:
        return [], _audit("external_file", load_error="secrets_file_invalid_json")
    except OSError:
        return [], _audit("external_file", load_error="secrets_file_unreadable")

    metadata = payload.get("metadata", {}) if isinstance(payload, dict) else {}
    dates = {
        "rotation_due": metadata.get("rotation_due"),
        "expires_at": metadata.get("expires_at"),
    }
    credentials = _snmp_credentials(payload)
    if not credentials:
        return [], _audit("external_file", load_error="secrets_snmp_credentials_missing", **dates)
    return credentials, _audit("external_file", credentials, **dates)


def resolve_snmp_credentials(override: object = None, config: object = None) -> Resolution:
    override_credentials = _normalize_credentials(override)
    if override_credentials:
        return override_credentials, _audit("cli_override", override_credentials)

    secrets_path = os.environ.get("NETDOCIT_SECRETS_FILE")
    if secrets_path:
        return _from_secrets_file(secrets_path)

    if os.environ.get("NETDOCIT_ENV", "").lower() == "production":
        return [], _audit("external_file", load_error="secrets_file_required_in_production")

    legacy = _snmp_credentials(config)
    if legacy:
        return legacy, _audit("legacy_config", legacy)
    defaults = _normalize_credentials(DEFAULT_DEV_SNMP_COMMUNITIES)
    return defaults, _audit("dev_defaults", defaults)
