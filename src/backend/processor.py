"""Subnet bookkeeping: which discovered subnets are new, missing, or due for a rescan."""

from __future__ import annotations

from datetime import datetime, timedelta

from .config_parser import load_config
from .database import get_all_subnets, get_last_scans, save_subnet


def process_discovered_subnets(discovered: list[dict[str, str]]) -> list[str]:
    """Identifies new subnets and updates existing ones in the database."""
    existing = set(get_all_subnets())
    new_networks: list[str] = []

    for sn in discovered:
        cidr = sn["cidr"]
        tag = sn["tag"]

        if cidr not in existing:
            new_networks.append(cidr)

        save_subnet(cidr, tag)

    return new_networks


def get_missing_subnets(discovered: list[dict[str, str]]) -> list[str]:
    """Identifies subnets that were previously known but are not in the current scan."""
    discovered_cidrs = {sn["cidr"] for sn in discovered}
    existing_cidrs = set(get_all_subnets())

    return list(existing_cidrs - discovered_cidrs)


def get_priority_subnets(discovered: list[dict[str, str]]) -> dict[str, list[str]]:
    config = load_config()
    interval = config.get("scan_interval_hours", 24)

    last_scans = get_last_scans()
    now = datetime.now()
    threshold = now - timedelta(hours=interval)

    priorities: dict[str, list[str]] = {"high": [], "medium": [], "low": []}

    for sn in discovered:
        cidr = sn["cidr"]
        last_scan_str = last_scans.get(cidr)

        if last_scan_str is None:
            priorities["high"].append(cidr)
        else:
            try:
                last_scan_dt = datetime.fromisoformat(last_scan_str)
                if last_scan_dt < threshold:
                    priorities["medium"].append(cidr)
                else:
                    priorities["low"].append(cidr)
            except (ValueError, TypeError):
                priorities["high"].append(cidr)

    return priorities
