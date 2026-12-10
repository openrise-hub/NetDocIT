"""Per-probe-type thread pools with adaptive concurrency, retries, and latency metrics."""

from __future__ import annotations

import logging
import math
import time
from collections import defaultdict, deque
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Literal, TypedDict

from typing_extensions import Unpack

from .json_types import JsonDict
from .probe_metrics import PROBE_TYPES, empty_metrics

logger = logging.getLogger(__name__)

FailureClass = Literal["timeout", "network", "error"]
RetryPolicy = dict[str, dict[str, int]]
TaskOutcome = tuple[object, bool, int]
"""``(payload, timed_out, retries_used)`` for one finished task."""

DEFAULT_RETRY_POLICY: RetryPolicy = {
    "icmp": {"timeout": 2, "network": 1, "error": 0},
    "tcp": {"timeout": 1, "network": 1, "error": 0},
    "snmp": {"timeout": 1, "network": 0, "error": 0},
    "wmi": {"timeout": 0, "network": 0, "error": 0},
}
_DEFAULT_HARD_LIMITS = {"icmp": 32, "tcp": 16, "snmp": 12, "wmi": 8}
_FAILURE_CLASSES: tuple[FailureClass, ...] = ("timeout", "network", "error")
_WAIT_SLICE_SECONDS = 0.05
_MIN_TIMEOUT_PERCENTILE = 0.5
_MIN_RECOMMENDED_TIMEOUT_SECONDS = 0.1


@dataclass(frozen=True)
class ProbeTask:
    probe_type: str
    subnet: str
    target: str
    run: Callable[[], object]


@dataclass(frozen=True, slots=True)
class SchedulerTuning:
    """Backpressure and timeout-model thresholds."""

    timeout_ratio_threshold: float = 0.3
    latency_spike_seconds: float = 0.8
    latency_variance_threshold: float = 0.02
    timeout_percentile: float = 0.95
    timeout_padding_factor: float = 1.5
    timeout_ceiling_seconds: float = 300.0

    def normalized(self) -> SchedulerTuning:
        return SchedulerTuning(
            timeout_ratio_threshold=self.timeout_ratio_threshold,
            latency_spike_seconds=self.latency_spike_seconds,
            latency_variance_threshold=max(0.0, float(self.latency_variance_threshold)),
            timeout_percentile=min(
                1.0, max(_MIN_TIMEOUT_PERCENTILE, float(self.timeout_percentile))
            ),
            timeout_padding_factor=max(1.0, float(self.timeout_padding_factor)),
            timeout_ceiling_seconds=max(
                _MIN_RECOMMENDED_TIMEOUT_SECONDS, float(self.timeout_ceiling_seconds)
            ),
        )


def _classify_text(text: str) -> FailureClass:
    lowered = text.lower()
    if "timeout" in lowered or "timed out" in lowered:
        return "timeout"
    if "connection" in lowered or "unreachable" in lowered or "refused" in lowered:
        return "network"
    return "error"


def classify_failure(payload: object, error: BaseException | None) -> FailureClass | None:
    """Classify a raised error or an error-shaped payload; ``None`` means success."""
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, OSError):
        return "network"
    if error is not None:
        return _classify_text(str(error))
    if isinstance(payload, dict):
        if payload.get("timeout") is True:
            return "timeout"
        if "error" in payload:
            return _classify_text(str(payload.get("error", "")))
    return None


def percentile(values: list[float], fraction: float) -> float:
    """Linear-interpolated percentile of ``values`` (``fraction`` in ``[0, 1]``)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = min(1.0, max(0.0, fraction)) * (len(ordered) - 1)
    lower, upper = math.floor(rank), math.ceil(rank)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (rank - lower)


class _ProbeQueue:
    """Round-robin over subnets so one large subnet cannot starve the others."""

    def __init__(self, tasks: list[ProbeTask]) -> None:
        self._queues: dict[str, deque[ProbeTask]] = defaultdict(deque)
        for task in tasks:
            self._queues[task.subnet].append(task)
        self._order: deque[str] = deque(self._queues)

    def has_pending(self) -> bool:
        return any(self._queues.values())

    def pop(self) -> ProbeTask | None:
        while self._order:
            subnet = self._order[0]
            queue = self._queues[subnet]
            if not queue:
                self._order.popleft()
                continue
            task = queue.popleft()
            self._order.rotate(-1)
            if not queue:
                self._order.remove(subnet)
            return task
        return None


@dataclass(slots=True)
class _RunState:
    soft_limits: dict[str, int]
    metrics: dict[str, JsonDict]
    results: dict[str, list[object]]
    in_flight: dict[str, int]
    probe_start: dict[str, float]
    probe_end: dict[str, float]
    latencies: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    futures: dict[Future[TaskOutcome], tuple[str, float]] = field(default_factory=dict)
    dispatch_order: list[tuple[str, str, str]] = field(default_factory=list)
    global_in_flight: int = 0
    max_global_in_flight: int = 0
    cpu_backpressure_events: int = 0


class TuningOptions(TypedDict, total=False):
    timeout_ratio_threshold: float
    latency_spike_seconds: float
    latency_variance_threshold: float
    timeout_percentile: float
    timeout_padding_factor: float
    timeout_ceiling_seconds: float


class AdaptiveProbeScheduler:
    def __init__(
        self,
        hard_limits: dict[str, int] | None = None,
        retry_policy: RetryPolicy | None = None,
        global_worker_ceiling: int | None = None,
        **tuning: Unpack[TuningOptions],
    ) -> None:
        self.hard_limits = dict(_DEFAULT_HARD_LIMITS)
        self.hard_limits.update({k: max(1, int(v)) for k, v in (hard_limits or {}).items()})
        self.tuning = SchedulerTuning(**tuning).normalized()
        self.retry_policy = {probe: dict(policy) for probe, policy in DEFAULT_RETRY_POLICY.items()}
        for probe, policy in (retry_policy or {}).items():
            current = self.retry_policy.setdefault(probe, dict.fromkeys(_FAILURE_CLASSES, 0))
            for key in _FAILURE_CLASSES:
                if key in policy:
                    current[key] = max(0, int(policy[key]))
        self.global_worker_ceiling = (
            sum(self.hard_limits.values())
            if global_worker_ceiling is None
            else max(1, int(global_worker_ceiling))
        )

    def run(self, tasks: list[ProbeTask]) -> JsonDict:
        """Execute every task and return results, per-probe metrics, and scheduling stats."""
        grouped: dict[str, list[ProbeTask]] = defaultdict(list)
        for task in tasks:
            grouped[task.probe_type.lower()].append(task)
        queues = {probe: _ProbeQueue(probe_tasks) for probe, probe_tasks in grouped.items()}

        probe_order = deque(p for p in PROBE_TYPES if p in queues or p in self.hard_limits)
        state = _RunState(
            soft_limits=dict(self.hard_limits),
            metrics={probe: empty_metrics() for probe in self.hard_limits},
            results={probe: [] for probe in self.hard_limits},
            in_flight=dict.fromkeys(self.hard_limits, 0),
            probe_start=dict.fromkeys(self.hard_limits, 0.0),
            probe_end=dict.fromkeys(self.hard_limits, 0.0),
        )
        executors = {
            probe: ThreadPoolExecutor(max_workers=limit, thread_name_prefix=f"probe-{probe}")
            for probe, limit in self.hard_limits.items()
        }
        try:
            while any(q.has_pending() for q in queues.values()) or state.futures:
                self._dispatch_round(state, probe_order, queues, executors)
                self._collect_finished(state)
            self._finalize_metrics(state)
        finally:
            for executor in executors.values():
                executor.shutdown(wait=True)

        return {
            "results": state.results,
            "metrics": state.metrics,
            "dispatch_order": state.dispatch_order,
            "soft_limits": state.soft_limits,
            "max_global_in_flight": state.max_global_in_flight,
            "cpu_backpressure_events": state.cpu_backpressure_events,
        }

    def _dispatch_round(
        self,
        state: _RunState,
        probe_order: deque[str],
        queues: dict[str, _ProbeQueue],
        executors: dict[str, ThreadPoolExecutor],
    ) -> None:
        for _ in range(len(probe_order)):
            probe = probe_order[0]
            probe_order.rotate(-1)
            if state.global_in_flight >= self.global_worker_ceiling:
                state.cpu_backpressure_events += 1
                continue
            if state.in_flight.get(probe, 0) >= state.soft_limits.get(probe, 1):
                continue
            queue = queues.get(probe)
            task = queue.pop() if queue else None
            if task is None:
                continue
            if state.probe_start[probe] == 0.0:
                state.probe_start[probe] = time.perf_counter()
            future = executors[probe].submit(self._run_with_retries, task)
            state.futures[future] = (probe, time.perf_counter())
            state.dispatch_order.append((probe, task.subnet, task.target))
            state.in_flight[probe] += 1
            state.global_in_flight += 1
            metrics = state.metrics[probe]
            metrics["submitted"] += 1
            metrics["max_in_flight"] = max(metrics["max_in_flight"], state.in_flight[probe])
            state.max_global_in_flight = max(state.max_global_in_flight, state.global_in_flight)

    def _collect_finished(self, state: _RunState) -> None:
        if not state.futures:
            return
        done, _ = wait(
            list(state.futures), timeout=_WAIT_SLICE_SECONDS, return_when=FIRST_COMPLETED
        )
        for future in done:
            probe, started_at = state.futures.pop(future)
            state.in_flight[probe] -= 1
            state.global_in_flight = max(0, state.global_in_flight - 1)
            latency = time.perf_counter() - started_at
            state.latencies[probe].append(latency)
            state.probe_end[probe] = time.perf_counter()

            payload, timed_out, retries_used = future.result()
            state.results[probe].append(payload)
            metrics = state.metrics[probe]
            metrics["completed"] += 1
            metrics["retry_attempts"] += retries_used
            if timed_out:
                metrics["timeouts"] += 1
            self._adapt_limit(probe, state, latency, timed_out=timed_out)

    def _finalize_metrics(self, state: _RunState) -> None:
        for probe, metrics in state.metrics.items():
            completed = metrics["completed"]
            if completed <= 0:
                continue
            elapsed = state.probe_end[probe] - state.probe_start[probe]
            if state.probe_start[probe] > 0 and elapsed > 0:
                metrics["throughput_per_second"] = completed / elapsed
            samples = state.latencies[probe]
            p95 = percentile(samples, self.tuning.timeout_percentile)
            metrics["timeout_ratio"] = metrics["timeouts"] / completed
            metrics["avg_latency_seconds"] = sum(samples) / len(samples)
            metrics["latency_p95_seconds"] = p95
            metrics["recommended_timeout_seconds"] = min(
                self.tuning.timeout_ceiling_seconds,
                max(_MIN_RECOMMENDED_TIMEOUT_SECONDS, p95 * self.tuning.timeout_padding_factor),
            )

    def _adapt_limit(
        self, probe: str, state: _RunState, latency_seconds: float, *, timed_out: bool
    ) -> None:
        metrics = state.metrics[probe]
        samples = state.latencies[probe]
        completed = metrics["completed"]
        timeout_ratio = metrics["timeouts"] / completed if completed > 0 else 0.0
        variance = 0.0
        if len(samples) > 1:
            mean = sum(samples) / len(samples)
            variance = sum((value - mean) ** 2 for value in samples) / len(samples)

        tuning = self.tuning
        if (
            timed_out
            or latency_seconds >= tuning.latency_spike_seconds
            or timeout_ratio >= tuning.timeout_ratio_threshold
            or variance >= tuning.latency_variance_threshold
        ):
            lowered = max(1, state.soft_limits[probe] - 1)
            if lowered != state.soft_limits[probe]:
                metrics["backpressure_events"] += 1
            state.soft_limits[probe] = lowered
        elif state.soft_limits[probe] < self.hard_limits[probe]:
            state.soft_limits[probe] += 1

    def _allowed_retries(self, probe: str, failure_class: FailureClass) -> int:
        policy = self.retry_policy.get(probe, {})
        return int(policy.get(failure_class, 0) or 0)

    def _run_with_retries(self, task: ProbeTask) -> TaskOutcome:
        """Run a probe, retrying per policy; probe errors become ``{"error": ...}`` payloads."""
        probe = task.probe_type.lower()
        retries_used = 0
        while True:
            try:
                payload = task.run()
            except Exception as exc:
                logger.debug("probe task %s failed", task.target, exc_info=True)
                raised = classify_failure(None, exc) or "error"
                if retries_used < self._allowed_retries(probe, raised):
                    retries_used += 1
                    continue
                if raised == "timeout":
                    return None, True, retries_used
                return {"error": str(exc)}, False, retries_used

            reported = classify_failure(payload, None)
            if reported is None:
                return payload, False, retries_used
            if retries_used < self._allowed_retries(probe, reported):
                retries_used += 1
                continue
            return payload, reported == "timeout", retries_used
