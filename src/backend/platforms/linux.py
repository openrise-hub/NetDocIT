"""Linux adapter: iproute2, ``ping -c``, systemd/cron and credential-free Windows host probes."""

from __future__ import annotations

import math
import shutil
from contextlib import AbstractContextManager
from pathlib import Path, PurePosixPath

from .. import remote_windows
from ..host_os import HostOS
from . import linux_net, linux_scheduler
from .base import KeyReader, SchedulerResult, ScriptResult
from .keys import terminal_keys


class LinuxPlatform:
    name: HostOS = "linux"
    unprivileged_icmp_sockets = True
    clipboard_command: tuple[str, ...] | None = ("xclip", "-selection", "clipboard")

    def collect_environment(self, timeout_seconds: float) -> ScriptResult:
        return linux_net.collect_environment(timeout_seconds)

    def enumerate_hosts(self, ips: list[str], timeout_seconds: float) -> ScriptResult:
        return list(remote_windows.identify_hosts(ips, timeout_seconds))

    def neighbor_lines(self) -> list[str]:
        return [f"{ip} {mac}" for ip, mac in linux_net.read_neighbors()]

    def ping_command(self, ip: str, timeout_ms: int) -> list[str]:
        """iputils and busybox ``ping`` take ``-W`` in whole seconds."""
        return ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout_ms / 1000))), ip]

    def install_daily_scan(
        self, time_str: str, working_dir: Path, scan_args: list[str]
    ) -> SchedulerResult:
        """``"systemd-session"`` means the timer only fires while the user is logged in.

        systemd timers and cron run with a minimal ``PATH``, so the ``uv`` found now is pinned.
        """
        uv = shutil.which("uv")
        if uv is None:
            return "failed"
        if not PurePosixPath(uv).is_absolute():
            uv = str(Path(uv).resolve())
        result = linux_scheduler.install(time_str, working_dir, [uv, *scan_args])
        if result == "systemd" and not linux_scheduler.linger_enabled():
            return "systemd-session"
        return result

    def key_input(self) -> AbstractContextManager[KeyReader]:
        return terminal_keys()
