"""Gather service evidence from SNMP, WMI, and TCP results and resolve one service identity."""

from __future__ import annotations

from typing import Any

from .service_fingerprint import resolve_service_identity

_SNMP_WITH_DESCR_CONFIDENCE = 0.9
_SNMP_CONFIDENCE = 0.8
_WMI_CONFIDENCE = 0.6


def build_service_identity_summary(discovery_summary: dict[str, Any]) -> dict[str, Any]:
    evidence_items: list[dict[str, Any]] = [
        {
            "service_hint": "snmp",
            "confidence": _SNMP_WITH_DESCR_CONFIDENCE if item.get("sysDescr") else _SNMP_CONFIDENCE,
            "transport": "udp",
        }
        for item in discovery_summary.get("snmp_data", [])
    ]
    evidence_items.extend(
        {"service_hint": "wmi", "confidence": _WMI_CONFIDENCE, "transport": "wmi"}
        for item in discovery_summary.get("host_data", [])
        if item.get("hostname")
    )
    evidence_items.extend(discovery_summary.get("service_data", []))
    return resolve_service_identity(evidence_items)
