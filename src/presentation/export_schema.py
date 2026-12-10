"""Versioned JSON export envelope for inventory.json."""

from __future__ import annotations

from typing import Any

from ..backend.clock import iso_utc_now

EXPORT_SCHEMA_VERSION = "5.4.0"


def build_export_package(
    *,
    discovery: dict[str, Any],
    devices: list[Any],
    device_stats: dict[str, Any],
    topology: dict[str, Any] | None = None,
    report_name: str = "NetDocIT Inventory Export",
) -> dict[str, Any]:
    return {
        "export_schema_version": EXPORT_SCHEMA_VERSION,
        "generated_at": iso_utc_now(),
        "report_name": report_name,
        "device_count": len(devices or []),
        "device_stats": device_stats,
        "subnet_count": len(discovery.get("subnets", []) or []),
        "discovery": discovery,
        "topology": topology or {},
    }
