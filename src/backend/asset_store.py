"""Persistence for canonical assets, their temporal lifecycle, and subnet placement."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .asset_identity import known_mac, known_vendor, resolve_canonical_asset
from .database import execute_write, fetch_all, get_db_connection
from .json_types import JsonDict
from .subnet_placement import resolve_subnet_placement
from .temporal_state import reduce_temporal_state

_ASSET_COLUMNS = (
    "id",
    "canonical_key",
    "preferred_label",
    "primary_mac",
    "primary_vendor",
    "primary_hostname",
    "confidence",
    "conflict_state",
)
_TEMPORAL_COLUMNS = (
    "canonical_asset_id",
    "first_seen",
    "last_seen",
    "seen_count",
    "flap_count",
    "lifecycle_state",
    "last_transition_at",
)
_LATEST_SIGHTING_COLUMNS = ("canonical_asset_id", "ip", "mac", "hostname", "vendor")
_ALIAS_FIELDS = ("mac", "hostname", "vendor")


def canonical_json(payload: object) -> str:
    """Stable compact JSON used both as sighting key and stored payload."""
    return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def _known_mac_or_none(value: object) -> str | None:
    normalized = known_mac(value)
    return normalized.upper() if normalized else None


def _known_vendor_or_none(value: object) -> str | None:
    return str(value) if known_vendor(value) else None


@dataclass(slots=True)
class Sighting:
    source: str
    ip: object
    mac: object
    hostname: object
    vendor: object
    payload: JsonDict = field(default_factory=dict)

    def as_dict(self) -> JsonDict:
        return {
            "source": self.source,
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "payload": self.payload,
        }

    def absorb(self, other: Sighting) -> None:
        """Fill missing identity fields from a later sighting of the same key."""
        if not known_mac(self.mac) and known_mac(other.mac):
            self.mac = other.mac
        if not known_vendor(self.vendor) and known_vendor(other.vendor):
            self.vendor = other.vendor
        if not self.hostname and other.hostname:
            self.hostname = other.hostname
        if not self.ip and other.ip:
            self.ip = other.ip
        self.payload = other.payload
        if self.source == "probe":
            self.source = other.source


# ---- record writes ---------------------------------------------------------


def upsert_canonical_asset(
    canonical_key: str,
    labels: JsonDict,
    confidence: float,
) -> int:
    """Insert or merge a canonical asset and return its row id.

    ``labels`` carries ``preferred_label``, ``primary_mac``, ``primary_vendor``,
    and ``primary_hostname``.
    """
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO canonical_assets (
                canonical_key, preferred_label, primary_mac, primary_vendor, primary_hostname,
                confidence, conflict_state, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'resolved', CURRENT_TIMESTAMP)
            ON CONFLICT(canonical_key) DO UPDATE SET
                preferred_label = excluded.preferred_label,
                primary_mac = COALESCE(
                    excluded.primary_mac,
                    CASE
                        WHEN LOWER(COALESCE(canonical_assets.primary_mac, '')) = 'unknown' THEN NULL
                        ELSE canonical_assets.primary_mac
                    END
                ),
                primary_vendor = COALESCE(excluded.primary_vendor, canonical_assets.primary_vendor),
                primary_hostname = COALESCE(excluded.primary_hostname, canonical_assets.primary_hostname),
                confidence = MAX(canonical_assets.confidence, excluded.confidence),
                conflict_state = excluded.conflict_state,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                canonical_key,
                labels["preferred_label"],
                labels["primary_mac"],
                labels["primary_vendor"],
                labels["primary_hostname"],
                confidence,
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id FROM canonical_assets WHERE canonical_key = ?", (canonical_key,)
        ).fetchone()
        return int(row[0])


def add_asset_sighting(canonical_asset_id: int | None, sighting: Sighting) -> None:
    payload_json = canonical_json(sighting.payload)
    execute_write(
        """
        INSERT INTO asset_sightings (
            canonical_asset_id, sighting_key, ip, mac, hostname, vendor, source, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(sighting_key) DO UPDATE SET
            canonical_asset_id = excluded.canonical_asset_id,
            ip = excluded.ip,
            mac = excluded.mac,
            hostname = excluded.hostname,
            vendor = excluded.vendor,
            source = excluded.source,
            payload_json = excluded.payload_json
        """,
        (
            canonical_asset_id,
            payload_json,
            sighting.ip,
            sighting.mac,
            sighting.hostname,
            sighting.vendor,
            sighting.source,
            payload_json,
        ),
    )


def add_asset_alias(canonical_asset_id: int, alias_type: str, alias_value: object) -> None:
    execute_write(
        "INSERT INTO asset_aliases (canonical_asset_id, alias_type, alias_value) VALUES (?, ?, ?) "
        "ON CONFLICT(canonical_asset_id, alias_type, alias_value) DO NOTHING",
        (canonical_asset_id, alias_type, alias_value),
    )


def add_identity_conflict(sighting_key: str, conflict_reason: str) -> None:
    execute_write(
        "INSERT INTO identity_conflicts (sighting_key, conflict_reason, evidence_json) "
        "VALUES (?, ?, ?) ON CONFLICT(sighting_key) DO UPDATE SET "
        "conflict_reason = excluded.conflict_reason, evidence_json = excluded.evidence_json",
        (sighting_key, conflict_reason, sighting_key),
    )


def upsert_asset_temporal_state(snapshot: JsonDict) -> None:
    execute_write(
        """
        INSERT INTO asset_temporal_state (
            canonical_asset_id, first_seen, last_seen, seen_count, flap_count, lifecycle_state,
            last_transition_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(canonical_asset_id) DO UPDATE SET
            first_seen = excluded.first_seen,
            last_seen = excluded.last_seen,
            seen_count = excluded.seen_count,
            flap_count = excluded.flap_count,
            lifecycle_state = excluded.lifecycle_state,
            last_transition_at = excluded.last_transition_at,
            updated_at = CURRENT_TIMESTAMP
        """,
        tuple(snapshot[column] for column in _TEMPORAL_COLUMNS),
    )


def add_asset_lifecycle_event(scan_run_id: str, event: JsonDict) -> None:
    payload = event.get("event_payload")
    execute_write(
        """
        INSERT INTO asset_lifecycle_events (
            canonical_asset_id, scan_run_id, event_type, previous_state, next_state,
            event_reason, event_payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event["canonical_asset_id"],
            scan_run_id,
            event["event_type"],
            event.get("previous_state"),
            event.get("next_state"),
            event.get("event_reason"),
            canonical_json(payload) if payload is not None else None,
        ),
    )


def upsert_asset_subnet_placement(
    canonical_asset_id: int, primary: JsonDict, state: str, scan_run_id: str
) -> None:
    execute_write(
        """
        INSERT INTO asset_subnet_placements (
            canonical_asset_id, subnet_cidr, placement_score, placement_state, rationale,
            scan_run_id, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(canonical_asset_id, subnet_cidr) DO UPDATE SET
            placement_score = excluded.placement_score,
            placement_state = excluded.placement_state,
            rationale = excluded.rationale,
            scan_run_id = excluded.scan_run_id,
            updated_at = CURRENT_TIMESTAMP
        """,
        (
            canonical_asset_id,
            primary["subnet_cidr"],
            primary["score"],
            state,
            primary.get("rationale"),
            scan_run_id,
        ),
    )


def replace_asset_subnet_candidates(
    canonical_asset_id: int, candidates: list[JsonDict], state: str, scan_run_id: str
) -> None:
    with get_db_connection() as conn:
        conn.execute(
            "DELETE FROM asset_subnet_candidates WHERE canonical_asset_id = ?",
            (canonical_asset_id,),
        )
        conn.executemany(
            """
            INSERT INTO asset_subnet_candidates (
                canonical_asset_id, subnet_cidr, candidate_score, candidate_rank,
                confidence_state, rationale, scan_run_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    canonical_asset_id,
                    candidate["subnet_cidr"],
                    candidate["score"],
                    rank,
                    state,
                    candidate.get("rationale"),
                    scan_run_id,
                )
                for rank, candidate in enumerate(candidates, start=1)
            ],
        )
        conn.commit()


# ---- record reads ----------------------------------------------------------


def load_canonical_assets() -> list[JsonDict]:
    rows = fetch_all(
        "SELECT id, canonical_key, preferred_label, primary_mac, primary_vendor, "
        "primary_hostname, confidence, conflict_state FROM canonical_assets"
    )
    return [dict(zip(_ASSET_COLUMNS, row, strict=True)) for row in rows]


def _load_temporal_state() -> dict[int, JsonDict]:
    rows = fetch_all(
        "SELECT canonical_asset_id, first_seen, last_seen, seen_count, flap_count, "
        "lifecycle_state, last_transition_at FROM asset_temporal_state"
    )
    state: dict[int, JsonDict] = {}
    for row in rows:
        snapshot = dict(zip(_TEMPORAL_COLUMNS, row, strict=True))
        snapshot["canonical_asset_id"] = int(row[0])
        snapshot["seen_count"] = int(row[3] or 0)
        snapshot["flap_count"] = int(row[4] or 0)
        state[int(row[0])] = snapshot
    return state


def _load_latest_asset_sightings() -> dict[int, JsonDict]:
    rows = fetch_all(
        """
        SELECT s.canonical_asset_id, s.ip, s.mac, s.hostname, s.vendor
        FROM asset_sightings s
        INNER JOIN (
            SELECT canonical_asset_id, MAX(id) AS max_id
            FROM asset_sightings
            WHERE canonical_asset_id IS NOT NULL
            GROUP BY canonical_asset_id
        ) latest ON latest.canonical_asset_id = s.canonical_asset_id AND latest.max_id = s.id
        """
    )
    latest: dict[int, JsonDict] = {}
    for row in rows:
        sighting = dict(zip(_LATEST_SIGHTING_COLUMNS, row, strict=True))
        sighting["canonical_asset_id"] = int(row[0])
        latest[int(row[0])] = sighting
    return latest


# ---- sighting extraction ---------------------------------------------------


def _probe_sighting(observation: JsonDict) -> Sighting:
    source = (
        observation.get("source")
        or observation.get("service_hint")
        or observation.get("probe_type")
        or "probe"
    )
    return Sighting(
        source=str(source),
        ip=observation.get("ip") or observation.get("target"),
        mac=observation.get("mac"),
        hostname=observation.get("hostname") or observation.get("sysName"),
        vendor=observation.get("vendor"),
        payload=observation,
    )


def _iter_sightings(summary: JsonDict) -> list[Sighting]:
    sightings: list[Sighting] = []
    for summary_key, source in (("scan_data", "icmp"), ("host_data", "wmi"), ("snmp_data", "snmp")):
        for item in summary.get(summary_key, []):
            if not isinstance(item, dict):
                continue
            hostname = item.get("hostname")
            if source == "snmp":
                hostname = item.get("sysName") or hostname
            sightings.append(
                Sighting(
                    source, item.get("ip"), item.get("mac"), hostname, item.get("vendor"), item
                )
            )
    sightings.extend(
        _probe_sighting(observation)
        for observation in summary.get("probe_observations", [])
        if isinstance(observation, dict)
    )
    return sightings


def _sighting_key(sighting: Sighting) -> str:
    payload = sighting.payload
    return str(
        sighting.ip
        or payload.get("target")
        or payload.get("hostname")
        or payload.get("sysName")
        or payload.get("mac")
        or "unknown"
    )


def canonical_sightings(summary: JsonDict) -> list[Sighting]:
    """Merge every observation in a discovery summary into one sighting per host key."""
    by_key: dict[str, Sighting] = {}
    for sighting in _iter_sightings(summary):
        key = _sighting_key(sighting)
        current = by_key.get(key)
        if current is None:
            by_key[key] = sighting
        else:
            current.absorb(sighting)
    return list(by_key.values())


# ---- ingestion steps -------------------------------------------------------


def _merged_labels(matched: JsonDict, sighting: Sighting) -> JsonDict:
    primary_mac = _known_mac_or_none(matched.get("primary_mac")) or _known_mac_or_none(sighting.mac)
    primary_vendor = (
        _known_vendor_or_none(matched.get("primary_vendor"))
        or _known_vendor_or_none(sighting.vendor)
        or matched.get("primary_vendor")
        or sighting.vendor
    )
    primary_hostname = matched.get("primary_hostname") or sighting.hostname or sighting.ip
    return {
        "preferred_label": matched.get("preferred_label") or sighting.hostname or sighting.ip,
        "primary_mac": primary_mac,
        "primary_vendor": primary_vendor,
        "primary_hostname": primary_hostname,
    }


def _record_resolved_sighting(
    sighting: Sighting, canonical_key: str, confidence: float, matched: JsonDict
) -> JsonDict:
    labels = _merged_labels(matched, sighting)
    asset_id = upsert_canonical_asset(canonical_key, labels, confidence)
    add_asset_sighting(asset_id, sighting)
    for alias_type in _ALIAS_FIELDS:
        alias_value = getattr(sighting, alias_type)
        if not alias_value:
            continue
        if alias_type == "mac" and not known_mac(alias_value):
            continue
        if alias_type == "vendor" and not known_vendor(alias_value):
            continue
        add_asset_alias(asset_id, alias_type, alias_value)
    return {
        "canonical_key": canonical_key,
        **labels,
        "confidence": confidence,
        "conflict_state": "resolved",
    }


def _rebuild_devices_table() -> None:
    with get_db_connection() as conn:
        conn.execute("DELETE FROM devices")
        assets = conn.execute(
            "SELECT id, canonical_key, preferred_label, primary_mac, primary_hostname, "
            "primary_vendor FROM canonical_assets"
        ).fetchall()
        devices = []
        for asset_id, canonical_key, preferred_label, mac, hostname, vendor in assets:
            latest = conn.execute(
                "SELECT ip FROM asset_sightings WHERE canonical_asset_id = ? AND ip IS NOT NULL "
                "ORDER BY id DESC LIMIT 1",
                (asset_id,),
            ).fetchone()
            ip = latest[0] if latest else canonical_key
            stored_mac = _known_mac_or_none(mac)
            devices.append((ip, stored_mac, preferred_label or hostname or ip, "Unknown", vendor))
        conn.executemany(
            "INSERT OR IGNORE INTO devices (ip, mac, hostname, os, vendor) VALUES (?, ?, ?, ?, ?)",
            devices,
        )
        conn.commit()


def ingest_canonical_assets(summary: JsonDict) -> int:
    """Resolve each sighting to a canonical asset, then rebuild the ``devices`` table."""
    sightings = canonical_sightings(summary)
    if not sightings:
        return 0

    existing_assets = load_canonical_assets()
    existing_by_key = {asset["canonical_key"]: asset for asset in existing_assets}

    for sighting in sightings:
        resolution = resolve_canonical_asset(sighting.as_dict(), existing_assets)
        if resolution["state"] == "conflict":
            add_identity_conflict(canonical_json(sighting.payload), resolution["conflict_reason"])
            add_asset_sighting(None, sighting)
            continue

        canonical_key = resolution["canonical_key"]
        is_new_key = canonical_key not in existing_by_key
        merged = _record_resolved_sighting(
            sighting,
            canonical_key,
            resolution["confidence"],
            existing_by_key.get(canonical_key, {}),
        )
        existing_by_key[canonical_key] = merged
        if is_new_key:
            existing_assets.append(merged)

    _rebuild_devices_table()
    return len(sightings)


def _current_canonical_sightings(summary: JsonDict) -> list[JsonDict]:
    canonical_assets = load_canonical_assets()
    existing_by_key = {asset["canonical_key"]: asset for asset in canonical_assets}
    current: list[JsonDict] = []
    for sighting in canonical_sightings(summary):
        resolution = resolve_canonical_asset(sighting.as_dict(), canonical_assets)
        if resolution["state"] != "merged":
            continue
        asset = existing_by_key.get(resolution["canonical_key"])
        if asset is None:
            continue
        current.append(
            {
                "canonical_asset_id": asset["id"],
                "canonical_key": resolution["canonical_key"],
                "sighting_key": canonical_json(sighting.payload),
                "ip": sighting.ip,
                "mac": sighting.mac,
                "hostname": sighting.hostname,
                "vendor": sighting.vendor,
                "source": sighting.source,
            }
        )
    return current


def update_temporal_state(summary: JsonDict, scan_run_id: str) -> int:
    reduced = reduce_temporal_state(
        _load_temporal_state(),
        _current_canonical_sightings(summary),
        scan_run_id=scan_run_id,
        absent_threshold=1,
    )
    state_by_asset_id: dict[int, JsonDict] = reduced["state_by_asset_id"]
    for snapshot in state_by_asset_id.values():
        upsert_asset_temporal_state(snapshot)
    for event in reduced["events"]:
        add_asset_lifecycle_event(scan_run_id, event)
    return len(state_by_asset_id)


def _placement_candidate(asset: JsonDict, sighting: JsonDict) -> JsonDict:
    return {
        "canonical_asset_id": asset["id"],
        "canonical_key": asset["canonical_key"],
        "ip": sighting.get("ip"),
        "hostname": sighting.get("hostname")
        or asset.get("preferred_label")
        or asset.get("primary_hostname"),
        "vendor": sighting.get("vendor") or asset.get("primary_vendor"),
    }


def update_subnet_placement(summary: JsonDict, scan_run_id: str) -> int:
    latest_sightings = _load_latest_asset_sightings()
    subnets = [subnet for subnet in summary.get("subnets", []) if isinstance(subnet, dict)]
    context = {
        "routes": [route for route in summary.get("routes", []) if isinstance(route, dict)],
        "interfaces": [iface for iface in summary.get("interfaces", []) if isinstance(iface, dict)],
    }

    processed_assets = 0
    for asset in load_canonical_assets():
        candidate = _placement_candidate(asset, latest_sightings.get(asset["id"], {}))
        resolution = resolve_subnet_placement(candidate, subnets, context)
        state = resolution["state"]
        if state == "unplaced":
            continue

        candidates: list[JsonDict] = resolution.get("candidates", [])
        primary = resolution.get("primary") or (candidates[0] if candidates else None)
        if primary:
            upsert_asset_subnet_placement(asset["id"], primary, state, scan_run_id)
        if candidates:
            replace_asset_subnet_candidates(asset["id"], candidates, state, scan_run_id)
        processed_assets += 1

    return processed_assets
