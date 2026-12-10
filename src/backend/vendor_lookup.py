"""MAC OUI → manufacturer lookup backed by the bundled ``data/vendors.sqlite``."""

from __future__ import annotations

import logging
import os
import sqlite3
from pathlib import Path

from .runtime_paths import resource_path

logger = logging.getLogger(__name__)

_OUI_CHARS = 6


def _get_vendor_db_path() -> Path:
    return resource_path("data", "vendors.sqlite")


def init_db() -> None:
    """Open the vendor database once so a corrupt or locked file fails early."""
    db_path = _get_vendor_db_path()
    if os.path.exists(db_path):
        with sqlite3.connect(db_path):
            return


def resolve_vendor(mac: str | None) -> str:
    """Resolve a MAC address to a manufacturer name using the local SQLite database."""
    if not mac or mac == "Unknown":
        return "Generic"

    db_path = _get_vendor_db_path()
    if not os.path.exists(db_path):
        return "Network Device"

    prefix = mac.replace("-", "").replace(":", "").upper()[:_OUI_CHARS]
    try:
        with sqlite3.connect(db_path) as conn:
            row = conn.execute("SELECT name FROM vendors WHERE prefix = ?", (prefix,)).fetchone()
    except sqlite3.Error:
        logger.debug("vendor lookup failed for prefix %s", prefix, exc_info=True)
        return "Network Device"
    return str(row[0]) if row else "Network Device"
