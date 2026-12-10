"""Turn a discovery summary into persisted probe observations and canonical assets."""

from __future__ import annotations

import time

from .asset_store import (
    canonical_json,
    ingest_canonical_assets,
    update_subnet_placement,
    update_temporal_state,
)
from .database import get_db_connection
from .json_types import JsonDict, as_dict_list

ObservationRow = tuple[str, str, object, object, object, object, object, str]

_INSERT_OBSERVATION = """
INSERT INTO probe_observations (
    scan_run_id, probe_type, ip, mac, hostname, os, vendor, payload_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
"""


def _observation_rows(summary: JsonDict, scan_run_id: str) -> list[ObservationRow]:
    rows: list[ObservationRow] = []
    for probe_type, summary_key in (("icmp", "scan_data"), ("wmi", "host_data")):
        rows.extend(
            (
                scan_run_id,
                probe_type,
                item.get("ip"),
                item.get("mac"),
                item.get("hostname"),
                item.get("os"),
                item.get("vendor"),
                canonical_json(item),
            )
            for item in as_dict_list(summary.get(summary_key, []))
        )
    rows.extend(
        (
            scan_run_id,
            "snmp",
            snmp.get("ip"),
            snmp.get("mac"),
            snmp.get("sysName"),
            snmp.get("sysDescr"),
            snmp.get("vendor"),
            canonical_json(snmp),
        )
        for snmp in as_dict_list(summary.get("snmp_data", []))
    )
    rows.extend(
        (
            scan_run_id,
            str(observation.get("service_hint") or observation.get("probe_type") or "probe"),
            observation.get("target") or observation.get("ip"),
            observation.get("mac"),
            observation.get("hostname"),
            observation.get("os"),
            observation.get("vendor"),
            canonical_json(observation),
        )
        for observation in as_dict_list(summary.get("probe_observations", []))
    )
    rows.extend(
        (scan_run_id, "tcp", None, None, None, None, None, canonical_json(service))
        for service in as_dict_list(summary.get("service_data", []))
    )
    return rows


def persist_probe_observations(
    summary: JsonDict, scan_run_id: str | None = None, batch_size: int = 200
) -> tuple[str, int]:
    """Store every raw observation of a run; returns ``(scan_run_id, row_count)``."""
    effective_run_id = str(scan_run_id or summary.get("scan_run_id") or f"scan-{time.time_ns()}")
    effective_batch_size = max(1, int(batch_size))
    rows = _observation_rows(summary, effective_run_id)
    if not rows:
        return effective_run_id, 0

    with get_db_connection() as conn:
        for offset in range(0, len(rows), effective_batch_size):
            conn.executemany(_INSERT_OBSERVATION, rows[offset : offset + effective_batch_size])
        conn.commit()
    return effective_run_id, len(rows)


def ingest_live_data(summary: JsonDict) -> JsonDict:
    """Persist a discovery run; aborted runs keep their observations but skip asset resolution."""
    scan_run_id, observation_count = persist_probe_observations(summary)
    if summary.get("scan_completion_state") == "aborted":
        return {
            "scan_run_id": scan_run_id,
            "observation_count": observation_count,
            "resolved_host_count": 0,
            "resolved_state_updated": False,
        }

    return {
        "scan_run_id": scan_run_id,
        "observation_count": observation_count,
        "resolved_host_count": ingest_canonical_assets(summary),
        "resolved_state_updated": True,
        "temporal_rows_updated": update_temporal_state(summary, scan_run_id),
        "placement_rows_updated": update_subnet_placement(summary, scan_run_id),
    }
