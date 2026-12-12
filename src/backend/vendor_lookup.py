from __future__ import annotations

import logging
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from .runtime_paths import resource_path, runtime_path
from .vendor_db_builder import ensure_vendor_database

logger = logging.getLogger(__name__)

_CONN: sqlite3.Connection | None = None
_MIN_MAC_HEX = 6
_MA_M_HEX = 7
_MA_S_HEX = 9
_HEX_RE = re.compile(r"^[0-9A-F]+$")
_LOOKUP_QUERY = (
    "SELECT name FROM vendors WHERE prefix IN (?, ?, ?) ORDER BY LENGTH(prefix) DESC LIMIT 1"
)


def _get_vendor_db_path() -> Path:
    writable = runtime_path("data", "vendors.sqlite")
    if os.path.exists(writable):
        return writable
    return resource_path("data", "vendors.sqlite")


def init_db() -> None:
    db_path = _get_vendor_db_path()
    if not os.path.exists(db_path):
        ensured = ensure_vendor_database()
        if ensured is not None:
            db_path = ensured
    if os.path.exists(db_path):
        with closing(sqlite3.connect(db_path)):
            return


def normalize_mac(mac: str | None) -> str | None:
    if not mac or mac == "Unknown":
        return None
    cleaned = re.sub(r"[:\-.\s]", "", mac).upper()
    if len(cleaned) < _MIN_MAC_HEX or not _HEX_RE.match(cleaned):
        return None
    return cleaned


def candidate_prefixes(clean_mac: str) -> tuple[str, str, str]:
    base = clean_mac[:_MIN_MAC_HEX]
    ma_m = clean_mac[:_MA_M_HEX] if len(clean_mac) >= _MA_M_HEX else base
    ma_s = clean_mac[:_MA_S_HEX] if len(clean_mac) >= _MA_S_HEX else ma_m
    return (ma_s, ma_m, base)


def resolve_vendor(mac: str | None) -> str:
    if not mac or mac == "Unknown":
        return "Generic"

    clean_mac = normalize_mac(mac)
    if clean_mac is None:
        return "Network Device"

    db_path = _get_vendor_db_path()
    if not os.path.exists(db_path):
        ensured = ensure_vendor_database()
        if ensured is None or not os.path.exists(ensured):
            return "Network Device"
        db_path = ensured

    prefixes = candidate_prefixes(clean_mac)
    try:
        with closing(sqlite3.connect(db_path)) as conn:
            row = conn.execute(_LOOKUP_QUERY, prefixes).fetchone()
    except sqlite3.Error:
        logger.debug("vendor lookup failed for prefix %s", prefixes[2], exc_info=True)
        return "Network Device"
    return str(row[0]) if row and row[0] else "Network Device"
