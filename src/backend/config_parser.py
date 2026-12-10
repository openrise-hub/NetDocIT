"""Supplemental JSON configuration (``data/config.json``) and the scope policy built from it."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from .json_types import JsonDict
from .runtime_paths import resource_path, runtime_path
from .safety_policy import ScopePolicy


@lru_cache(maxsize=1)
def load_config(config_path: str | Path | None = None) -> JsonDict:
    """Load the first existing config file; empty when missing or unreadable."""
    candidates = [] if config_path is None else [Path(config_path)]
    candidates += [runtime_path("data", "config.json"), resource_path("data", "config.json")]

    for candidate in candidates:
        if not os.path.exists(candidate):
            continue
        try:
            with open(candidate, encoding="utf-8") as handle:
                loaded = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return {}
        return loaded if isinstance(loaded, dict) else {}
    return {}


def load_scope_policy(config: object = None) -> ScopePolicy:
    policy = config.get("scope_policy", {}) if isinstance(config, dict) else {}
    return ScopePolicy(
        allow_subnets=frozenset(policy.get("allow_subnets", [])),
        deny_subnets=frozenset(policy.get("deny_subnets", [])),
        allow_hosts=frozenset(policy.get("allow_hosts", [])),
        deny_hosts=frozenset(policy.get("deny_hosts", [])),
        max_hosts=policy.get("max_hosts"),
        max_packets_per_second=policy.get("max_packets_per_second"),
        max_concurrency=policy.get("max_concurrency"),
    )
