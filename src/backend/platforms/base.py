"""What NetDocIT needs from the host OS, as one interface every platform adapter implements."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Literal, Protocol

from ..host_os import HostOS
from ..json_types import JsonDict

ScriptResult = JsonDict | list[object]

SchedulerResult = Literal[
    "task-scheduler", "systemd", "systemd-session", "cron", "E_ADMIN", "failed"
]

KeyReader = Callable[[], str | None]


class Platform(Protocol):
    @property
    def name(self) -> HostOS: ...

    @property
    def unprivileged_icmp_sockets(self) -> bool:
        """Whether to try ``SOCK_DGRAM`` ICMP sockets before falling back to ``ping``."""
        ...

    @property
    def clipboard_command(self) -> tuple[str, ...] | None:
        """Command that copies its stdin to the clipboard, when ``pyperclip`` is missing."""
        ...

    def collect_environment(self, timeout_seconds: float) -> ScriptResult:
        """``{"interfaces": [...], "routes": [...]}`` in the ``env_discovery.ps1`` shape."""
        ...

    def enumerate_hosts(self, ips: list[str], timeout_seconds: float) -> ScriptResult:
        """``[{"ip", "hostname", "os", "build", "vendor"}, ...]`` for hosts that answered."""
        ...

    def neighbor_lines(self) -> list[str]:
        """Neighbour (ARP) table as text lines that each hold an IPv4 address and a MAC."""
        ...

    def ping_command(self, ip: str, timeout_ms: int) -> list[str]:
        """One-echo ``ping`` invocation in the local ``ping``'s syntax."""
        ...

    def install_daily_scan(
        self, time_str: str, working_dir: Path, scan_args: list[str]
    ) -> SchedulerResult:
        """Run ``uv <scan_args>`` from *working_dir* every day at ``HH:mm``."""
        ...

    def key_input(self) -> AbstractContextManager[KeyReader]:
        """Prepare the terminal for single-key polling and restore it on exit."""
        ...
