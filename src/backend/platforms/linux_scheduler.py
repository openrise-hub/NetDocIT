"""Daily scan scheduling on Linux: a systemd user timer, or a crontab entry without systemd.

Both run as the current user, so no root is needed. The unit/crontab text is built by pure
functions; only ``install`` and ``linger_enabled`` touch the system.
"""

from __future__ import annotations

import getpass
import os
import re
import shlex
import shutil
import subprocess
from contextlib import suppress
from pathlib import Path, PurePath, PurePosixPath
from typing import Literal

UNIT_NAME = "netdocit-scan"
CRON_MARKER = "# netdocit-scan"

_TIME = re.compile(r"(?P<hour>[01]?\d|2[0-3]):(?P<minute>[0-5]\d)")
_COMMAND_TIMEOUT_S = 15
_CRON_ESCAPED_PERCENT = "\\%"

InstallResult = Literal["systemd", "cron", "failed"]


class CrontabUnreadableError(RuntimeError):
    """``crontab -l`` failed for a reason other than "no crontab yet"."""


def parse_time(time_str: str) -> tuple[int, int] | None:
    """``(hour, minute)`` for ``HH:mm`` (24 h), else ``None``."""
    match = _TIME.fullmatch(time_str.strip())
    if match is None:
        return None
    return int(match["hour"]), int(match["minute"])


def _systemd_escape(value: str) -> str:
    """Neutralise systemd specifiers (``%``) and variable expansion (``$``)."""
    return value.replace("%", "%%").replace("$", "$$")


def _systemd_quote(arg: str) -> str:
    escaped = _systemd_escape(arg.replace("\\", "\\\\").replace('"', '\\"'))
    return f'"{escaped}"'


def service_unit(working_dir: PurePath, argv: list[str]) -> str:
    exec_start = " ".join(_systemd_quote(arg) for arg in argv)
    return (
        "[Unit]\n"
        "Description=NetDocIT daily network discovery\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"WorkingDirectory={_systemd_escape(str(working_dir))}\n"
        f"ExecStart={exec_start}\n"
    )


def timer_unit(hour: int, minute: int) -> str:
    return (
        "[Unit]\n"
        "Description=Run NetDocIT discovery daily\n"
        "\n"
        "[Timer]\n"
        f"OnCalendar=*-*-* {hour:02d}:{minute:02d}:00\n"
        f"Unit={UNIT_NAME}.service\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def cron_line(hour: int, minute: int, working_dir: PurePath, argv: list[str]) -> str:
    command = f"cd {shlex.quote(str(working_dir))} && {shlex.join(argv)}"
    escaped = command.replace("%", _CRON_ESCAPED_PERCENT)
    return f"{minute} {hour} * * * {escaped} {CRON_MARKER}"


def merge_crontab(existing: str, line: str) -> str:
    """Replace any previous NetDocIT entry with *line*, keeping the user's other jobs."""
    kept = [entry for entry in existing.splitlines() if not entry.endswith(CRON_MARKER)]
    return "\n".join([*kept, line]) + "\n"


def _config_home() -> Path:
    configured = os.environ.get("XDG_CONFIG_HOME", "")
    return Path(configured) if os.path.isabs(configured) else Path.home() / ".config"


def _run(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        timeout=_COMMAND_TIMEOUT_S,
    )


def _systemd_user_available() -> bool:
    if shutil.which("systemctl") is None:
        return False
    try:
        return _run(["systemctl", "--user", "show-environment"]).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _systemd_unit_dir() -> Path:
    return _config_home() / "systemd" / "user"


def _read_optional_text(path: Path) -> str | None:
    return path.read_text() if path.exists() else None


def _restore_unit_file(path: Path, previous: str | None) -> None:
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        path.write_text(previous)


def _rollback_systemd(unit_dir: Path, prev_service: str | None, prev_timer: str | None) -> None:
    timer = f"{UNIT_NAME}.timer"
    if prev_timer is None:
        with suppress(OSError, subprocess.SubprocessError):
            _run(["systemctl", "--user", "disable", "--now", timer])
        with suppress(OSError):
            (unit_dir / "timers.target.wants" / timer).unlink(missing_ok=True)
    with suppress(OSError):
        _restore_unit_file(unit_dir / f"{UNIT_NAME}.service", prev_service)
    with suppress(OSError):
        _restore_unit_file(unit_dir / timer, prev_timer)
    with suppress(OSError, subprocess.SubprocessError):
        _run(["systemctl", "--user", "daemon-reload"])


def _install_systemd(hour: int, minute: int, working_dir: PurePath, argv: list[str]) -> bool:
    unit_dir = _systemd_unit_dir()
    service_path = unit_dir / f"{UNIT_NAME}.service"
    timer = f"{UNIT_NAME}.timer"
    timer_path = unit_dir / timer
    try:
        unit_dir.mkdir(parents=True, exist_ok=True)
        prev_service = _read_optional_text(service_path)
        prev_timer = _read_optional_text(timer_path)
    except OSError:
        return False
    try:
        service_path.write_text(service_unit(working_dir, argv))
        timer_path.write_text(timer_unit(hour, minute))
        steps = (["daemon-reload"], ["enable", timer], ["restart", timer])
        installed = all(_run(["systemctl", "--user", *step]).returncode == 0 for step in steps)
    except (OSError, subprocess.SubprocessError):
        installed = False
    if installed:
        return True
    _rollback_systemd(unit_dir, prev_service, prev_timer)
    return False


def _read_crontab() -> str:
    listed = _run(["crontab", "-l"])
    if listed.returncode == 0:
        return listed.stdout
    if "no crontab" in listed.stderr.lower():
        return ""
    raise CrontabUnreadableError(listed.stderr.strip())


def _install_cron(hour: int, minute: int, working_dir: PurePath, argv: list[str]) -> bool:
    if shutil.which("crontab") is None:
        return False
    try:
        merged = merge_crontab(_read_crontab(), cron_line(hour, minute, working_dir, argv))
        return _run(["crontab", "-"], stdin=merged).returncode == 0
    except (OSError, subprocess.SubprocessError, CrontabUnreadableError):
        return False


def install(time_str: str, working_dir: PurePath, argv: list[str]) -> InstallResult:
    """Register a daily run of *argv*; prefers systemd, falls back to the user's crontab."""
    parsed = parse_time(time_str)
    if parsed is None:
        return "failed"
    if not argv or not argv[0].strip() or not PurePosixPath(argv[0]).is_absolute():
        return "failed"
    hour, minute = parsed
    if _systemd_user_available():
        return "systemd" if _install_systemd(hour, minute, working_dir, argv) else "failed"
    if _install_cron(hour, minute, working_dir, argv):
        return "cron"
    return "failed"


def linger_enabled() -> bool:
    """Whether systemd keeps this user's timers running while they are logged out."""
    try:
        shown = _run(["loginctl", "show-user", getpass.getuser(), "--property=Linger", "--value"])
    except (OSError, subprocess.SubprocessError):
        return False
    return shown.returncode == 0 and shown.stdout.strip() == "yes"
