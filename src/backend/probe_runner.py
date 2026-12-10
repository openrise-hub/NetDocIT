"""Run one probe function per target with a per-call timeout and bounded retries."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

from .json_types import JsonDict, as_dict_list

logger = logging.getLogger(__name__)

ProbeFn = Callable[[object, object], object]


class ProbeTaskRunner:
    def __init__(self, max_workers: int = 4, timeout: int = 5, retries: int = 1) -> None:
        self.max_workers = max_workers
        self.timeout = timeout
        self.retries = retries

    def _attempt(self, probe_fn: ProbeFn, target: object, context: object) -> list[JsonDict]:
        with ThreadPoolExecutor(max_workers=1) as single:
            result = single.submit(probe_fn, target, context).result(timeout=self.timeout)
        return as_dict_list(result) if isinstance(result, list) else []

    def _run_target(self, probe_fn: ProbeFn, target: object, context: object) -> list[JsonDict]:
        """Probe one target; after the last failed attempt return an error placeholder."""
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                results = self._attempt(probe_fn, target, context)
            except Exception as exc:
                logger.debug("probe attempt %d for %r failed", attempt + 1, target, exc_info=True)
                last_error = exc
                continue
            if attempt > 0:
                for result in results:
                    result.setdefault("retry_attempts", attempt)
            return results
        return [
            {
                "target": target,
                "error": str(last_error) if last_error is not None else "unknown",
                "retry_attempts": self.retries,
            }
        ]

    def run(
        self, targets: Iterable[object], probe_fn: ProbeFn, context: object = None
    ) -> list[JsonDict]:
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [
                executor.submit(self._run_target, probe_fn, target, context) for target in targets
            ]
            return [result for future in as_completed(futures) for result in future.result()]
