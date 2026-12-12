"""Fallback for other systems (macOS, BSD): sweep, report and map work; discovery does not."""

from __future__ import annotations

from contextlib import AbstractContextManager
from pathlib import Path

from ..host_os import HostOS
from .base import KeyReader, SchedulerResult, ScriptResult
from .keys import terminal_keys
from .windows import arp_a_lines


class UnsupportedPlatform:
    name: HostOS = "other"
    unprivileged_icmp_sockets = False
    clipboard_command: tuple[str, ...] | None = None

    def collect_environment(self, timeout_seconds: float) -> ScriptResult:
        return {"error": "env_discovery is not supported on this platform"}

    def enumerate_hosts(self, ips: list[str], timeout_seconds: float) -> ScriptResult:
        return {"error": "host_enum is not supported on this platform"}

    def neighbor_lines(self) -> list[str]:
        return arp_a_lines()

    def ping_command(self, ip: str, timeout_ms: int) -> list[str]:
        """``-W`` units differ between ``ping`` implementations; the caller's timeout bounds it."""
        return ["ping", "-c", "1", ip]

    def install_daily_scan(
        self, time_str: str, working_dir: Path, scan_args: list[str]
    ) -> SchedulerResult:
        return "failed"

    def key_input(self) -> AbstractContextManager[KeyReader]:
        return terminal_keys()
