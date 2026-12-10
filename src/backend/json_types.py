"""Shared aliases and coercions for the JSON-shaped payloads passed between modules."""

from __future__ import annotations

from typing import Any

JsonDict = dict[str, Any]


def as_dict_list(value: object) -> list[JsonDict]:
    """Return the dict items of ``value`` when it is a list, otherwise an empty list."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]
