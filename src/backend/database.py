"""SQLite connection, schema, and record access for the core inventory tables.

Asset identity, temporal state, and placement persistence live in ``asset_store``;
probe-observation ingestion lives in ``ingestion``. Both reuse ``get_db_connection``
so that ``DB_PATH`` stays the single place that decides where the database lives.
"""

from __future__ import annotations

import ipaddress
import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from .json_types import JsonDict
from .runtime_paths import runtime_path

DB_PATH = str(runtime_path("data", "netdocit.sqlite"))

SqlRow = tuple[Any, ...]
DeviceRow = tuple[Any, ...]
"""``(ip, mac, hostname, os, vendor)`` as stored in the ``devices`` table."""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS interfaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    ipv4 TEXT,
    ipv6 TEXT,
    mac TEXT,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS canonical_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_key TEXT UNIQUE NOT NULL,
    preferred_label TEXT,
    primary_mac TEXT,
    primary_vendor TEXT,
    primary_hostname TEXT,
    confidence REAL DEFAULT 0.0,
    conflict_state TEXT DEFAULT 'resolved',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS asset_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_asset_id INTEGER NOT NULL,
    alias_type TEXT NOT NULL,
    alias_value TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (canonical_asset_id, alias_type, alias_value),
    FOREIGN KEY (canonical_asset_id) REFERENCES canonical_assets(id)
);
CREATE TABLE IF NOT EXISTS asset_sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_asset_id INTEGER,
    sighting_key TEXT UNIQUE NOT NULL,
    ip TEXT,
    mac TEXT,
    hostname TEXT,
    vendor TEXT,
    source TEXT,
    payload_json TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (canonical_asset_id) REFERENCES canonical_assets(id)
);
CREATE TABLE IF NOT EXISTS identity_conflicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sighting_key TEXT UNIQUE NOT NULL,
    conflict_reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS asset_temporal_state (
    canonical_asset_id INTEGER PRIMARY KEY,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 0,
    flap_count INTEGER NOT NULL DEFAULT 0,
    lifecycle_state TEXT NOT NULL DEFAULT 'new',
    last_transition_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (canonical_asset_id) REFERENCES canonical_assets(id)
);
CREATE TABLE IF NOT EXISTS asset_lifecycle_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_asset_id INTEGER NOT NULL,
    scan_run_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    previous_state TEXT,
    next_state TEXT,
    event_reason TEXT,
    event_payload_json TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (canonical_asset_id) REFERENCES canonical_assets(id)
);
CREATE TABLE IF NOT EXISTS asset_subnet_placements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_asset_id INTEGER NOT NULL,
    subnet_cidr TEXT NOT NULL,
    placement_score REAL NOT NULL DEFAULT 0.0,
    placement_state TEXT NOT NULL DEFAULT 'certain',
    rationale TEXT,
    scan_run_id TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (canonical_asset_id, subnet_cidr),
    FOREIGN KEY (canonical_asset_id) REFERENCES canonical_assets(id)
);
CREATE TABLE IF NOT EXISTS asset_subnet_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_asset_id INTEGER NOT NULL,
    subnet_cidr TEXT NOT NULL,
    candidate_score REAL NOT NULL DEFAULT 0.0,
    candidate_rank INTEGER NOT NULL DEFAULT 1,
    confidence_state TEXT NOT NULL DEFAULT 'candidate',
    rationale TEXT,
    scan_run_id TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (canonical_asset_id) REFERENCES canonical_assets(id)
);
CREATE TABLE IF NOT EXISTS subnets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT UNIQUE NOT NULL,
    tag TEXT DEFAULT 'Unlabeled Network',
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    mac TEXT UNIQUE,
    hostname TEXT,
    os TEXT,
    vendor TEXT,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    subnet_id INTEGER,
    devices_found INTEGER,
    FOREIGN KEY (subnet_id) REFERENCES subnets(id)
);
CREATE TABLE IF NOT EXISTS probe_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id TEXT NOT NULL,
    probe_type TEXT NOT NULL,
    ip TEXT,
    mac TEXT,
    hostname TEXT,
    os TEXT,
    vendor TEXT,
    payload_json TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_probe_observations_scan_probe
    ON probe_observations (scan_run_id, probe_type);
CREATE TABLE IF NOT EXISTS routes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network TEXT NOT NULL,
    netmask TEXT,
    prefix_len TEXT,
    gateway TEXT,
    interface TEXT,
    local_addr TEXT,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    description TEXT
);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    level TEXT,
    message TEXT,
    source TEXT
);
"""

_INTERFACE_COLUMNS = ("name", "description", "ipv4", "ipv6", "mac")
ROUTE_COLUMNS = ("network", "netmask", "prefix_len", "gateway", "interface", "local_addr")


@contextmanager
def get_db_connection() -> Iterator[sqlite3.Connection]:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        yield conn
    finally:
        conn.close()


def execute_write(sql: str, params: Sequence[object] = ()) -> None:
    """Run one write statement in its own committed transaction."""
    with get_db_connection() as conn:
        conn.execute(sql, params)
        conn.commit()


def fetch_all(sql: str, params: Sequence[object] = ()) -> list[SqlRow]:
    with get_db_connection() as conn:
        rows: list[SqlRow] = conn.execute(sql, params).fetchall()
        return rows


def init_db() -> None:
    with get_db_connection() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(_SCHEMA)
        conn.commit()


def add_log_entry(level: object, message: str, source: str = "System") -> None:
    """Add a persistent log entry; the level is stored upper-cased."""
    execute_write(
        "INSERT INTO logs (level, message, source) VALUES (?, ?, ?)",
        (str(level).upper(), message, source),
    )


def get_logs(limit: int = 50) -> list[SqlRow]:
    """Return the latest ``(timestamp, level, message, source)`` log rows."""
    return fetch_all(
        "SELECT timestamp, level, message, source FROM logs ORDER BY timestamp DESC LIMIT ?",
        (limit,),
    )


def clear_logs() -> None:
    execute_write("DELETE FROM logs")


def save_interface(iface: JsonDict) -> None:
    execute_write(
        "INSERT INTO interfaces (name, description, ipv4, ipv6, mac, last_seen) "
        "VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
        tuple(iface[column] for column in _INTERFACE_COLUMNS),
    )


def clear_interfaces() -> None:
    execute_write("DELETE FROM interfaces")


def get_all_interfaces() -> list[JsonDict]:
    rows = fetch_all("SELECT name, description, ipv4, ipv6, mac FROM interfaces")
    return [dict(zip(_INTERFACE_COLUMNS, row, strict=True)) for row in rows]


def save_route(route: JsonDict) -> None:
    execute_write(
        "INSERT INTO routes (network, netmask, prefix_len, gateway, interface, local_addr, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
        tuple(route.get(column) for column in ROUTE_COLUMNS),
    )


def clear_routes() -> None:
    execute_write("DELETE FROM routes")


def get_all_routes() -> list[JsonDict]:
    rows = fetch_all(
        "SELECT network, netmask, prefix_len, gateway, interface, local_addr FROM routes"
    )
    return [dict(zip(ROUTE_COLUMNS, row, strict=True)) for row in rows]


def save_subnet(cidr: str, tag: str) -> None:
    """Insert a subnet, or refresh its tag and timestamp when the CIDR already exists."""
    execute_write(
        "INSERT INTO subnets (cidr, tag, last_seen) VALUES (?, ?, CURRENT_TIMESTAMP) "
        "ON CONFLICT(cidr) DO UPDATE SET tag = excluded.tag, last_seen = excluded.last_seen",
        (cidr, tag),
    )


def get_all_subnets() -> list[str]:
    return [str(row[0]) for row in fetch_all("SELECT cidr FROM subnets")]


def get_last_scans() -> dict[str, str | None]:
    """Return the latest scan timestamp for each known subnet."""
    rows = fetch_all(
        "SELECT s.cidr, MAX(sc.timestamp) FROM subnets s "
        "LEFT JOIN scans sc ON s.id = sc.subnet_id GROUP BY s.cidr"
    )
    return {row[0]: row[1] for row in rows}


def _ip_sort_key(row: DeviceRow) -> tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address | str]:
    ip = row[0]
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


def get_devices_sorted_by_ip() -> list[DeviceRow]:
    """Return all devices, valid IP addresses first in numeric order."""
    rows = fetch_all(
        "SELECT ip, COALESCE(NULLIF(mac, ''), 'Unknown'), hostname, os, vendor FROM devices"
    )
    return sorted(rows, key=_ip_sort_key)


def get_device_counts_by_os() -> dict[str, int]:
    """Count Windows hosts versus everything else (network appliances)."""
    rows = fetch_all(
        "SELECT "
        "SUM(CASE WHEN os LIKE '%Windows%' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN os NOT LIKE '%Windows%' THEN 1 ELSE 0 END) "
        "FROM devices"
    )
    windows, appliances = rows[0]
    return {"windows": windows or 0, "appliances": appliances or 0}
