"""Per-probe scheduler metrics: the empty shape and how two runs combine."""

from __future__ import annotations

from collections.abc import Iterable

from .json_types import JsonDict

PROBE_TYPES = ("icmp", "tcp", "snmp", "wmi")

ProbeMetrics = dict[str, JsonDict]


def empty_metrics() -> JsonDict:
    return {
        "submitted": 0,
        "completed": 0,
        "timeouts": 0,
        "backpressure_events": 0,
        "max_in_flight": 0,
        "throughput_per_second": 0.0,
        "timeout_ratio": 0.0,
        "avg_latency_seconds": 0.0,
        "latency_p95_seconds": 0.0,
        "recommended_timeout_seconds": 0.0,
        "retry_attempts": 0,
    }


def empty_probe_metrics(probes: Iterable[str] = PROBE_TYPES) -> ProbeMetrics:
    return {probe: empty_metrics() for probe in probes}


def _int(metrics: JsonDict, key: str) -> int:
    return int(metrics.get(key, 0) or 0)


def _float(metrics: JsonDict, key: str) -> float:
    return float(metrics.get(key, 0.0) or 0.0)


def _merge_one(left: JsonDict, right: JsonDict) -> JsonDict:
    completed = _int(left, "completed") + _int(right, "completed")
    timeouts = _int(left, "timeouts") + _int(right, "timeouts")
    weighted_latency = _float(left, "avg_latency_seconds") * _int(left, "completed") + _float(
        right, "avg_latency_seconds"
    ) * _int(right, "completed")
    return {
        "submitted": _int(left, "submitted") + _int(right, "submitted"),
        "completed": completed,
        "timeouts": timeouts,
        "backpressure_events": _int(left, "backpressure_events")
        + _int(right, "backpressure_events"),
        "max_in_flight": max(_int(left, "max_in_flight"), _int(right, "max_in_flight")),
        "throughput_per_second": _float(left, "throughput_per_second")
        + _float(right, "throughput_per_second"),
        "timeout_ratio": timeouts / completed if completed > 0 else 0.0,
        "avg_latency_seconds": weighted_latency / completed if completed > 0 else 0.0,
        "latency_p95_seconds": max(
            _float(left, "latency_p95_seconds"), _float(right, "latency_p95_seconds")
        ),
        "recommended_timeout_seconds": max(
            _float(left, "recommended_timeout_seconds"),
            _float(right, "recommended_timeout_seconds"),
        ),
        "retry_attempts": _int(left, "retry_attempts") + _int(right, "retry_attempts"),
    }


def merge_probe_metrics(current: ProbeMetrics, incoming: ProbeMetrics) -> ProbeMetrics:
    """Combine two scheduler runs: counts add up, peaks take the max, latency is weighted."""
    return {
        probe: _merge_one(current.get(probe, {}), incoming.get(probe, {})) for probe in PROBE_TYPES
    }
