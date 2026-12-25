"""Windows adapter: bundled PowerShell scripts, ``arp -a``, ``ping -n`` and Task Scheduler."""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
from contextlib import AbstractContextManager
from pathlib import Path

from ..host_os import HostOS
from ..runtime_paths import resource_path
from .base import KeyReader, SchedulerResult, ScriptResult
from .keys import terminal_keys

SCHEDULED_TASK_NAME = "NetDocIT-DailyDiscovery"


def run_powershell(script_name: str, args: list[str], timeout_seconds: float) -> ScriptResult:
    """Run a bundled ``.ps1`` and parse its JSON; a timeout counts as "no results"."""
    script_path = resource_path("src", "backend", "scripts", script_name)
    if not os.path.exists(script_path):
        return {"error": f"Script not found: {script_name}"}

    cmd = ["powershell.exe", "-ExecutionPolicy", "Bypass", "-File", str(script_path), *args]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, check=True, timeout=timeout_seconds
        )
    except subprocess.TimeoutExpired:
        return []
    except subprocess.CalledProcessError as exc:
        return {"error": f"Script failed: {exc.stderr}"}
    except OSError as exc:
        return {"error": f"Could not start PowerShell: {exc}"}
    try:
        parsed: ScriptResult = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": "Script output was not valid JSON"}
    return parsed


def arp_a_lines() -> list[str]:
    """``arp -a`` output lines (Windows and BSD-style ``arp``)."""
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.SubprocessError):
        return []
    return str(proc.stdout).splitlines()


def is_admin() -> bool:
    """Elevated Windows session; always ``False`` where ``ctypes.windll`` does not exist."""
    windll = getattr(ctypes, "windll", None)
    return windll is not None and bool(windll.shell32.IsUserAnAdmin())


class WindowsPlatform:
    name: HostOS = "windows"
    unprivileged_icmp_sockets = False
    clipboard_command: tuple[str, ...] | None = ("clip",)

    def collect_environment(self, timeout_seconds: float) -> ScriptResult:
        return run_powershell("env_discovery.ps1", [], timeout_seconds)

    def enumerate_hosts(self, ips: list[str], timeout_seconds: float) -> ScriptResult:
        return run_powershell("host_enum.ps1", ips, timeout_seconds)

    def neighbor_lines(self) -> list[str]:
        return arp_a_lines()

    def ping_command(self, ip: str, timeout_ms: int) -> list[str]:
        return ["ping", "-n", "1", "-w", str(int(timeout_ms)), ip]

    def install_daily_scan(
        self, time_str: str, working_dir: Path, scan_args: list[str]
    ) -> SchedulerResult:
        """Daily Task Scheduler job; ``"E_ADMIN"`` when the session is not elevated."""
        if not is_admin():
            return "E_ADMIN"
        command = " ".join(["uv", *scan_args])
        task = f'cmd /c "cd /d {working_dir} && {command}"'
        try:
            subprocess.run(
                [
                    "schtasks",
                    "/create",
                    "/tn",
                    SCHEDULED_TASK_NAME,
                    "/tr",
                    task,
                    "/sc",
                    "daily",
                    "/st",
                    time_str,
                    "/f",
                ],
                check=True,
                capture_output=True,
            )
        except (subprocess.CalledProcessError, FileNotFoundError):
            return "failed"
        return "task-scheduler"

    def key_input(self) -> AbstractContextManager[KeyReader]:
        return terminal_keys()
