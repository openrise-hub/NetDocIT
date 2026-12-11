"""NetDocIT command line: parse the command, then run discovery, reports, or the dashboard."""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import shutil
import sqlite3
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import rich.live
from rich.console import Console
from rich.table import Table
from typing_extensions import assert_never

from .backend import database, linux_scheduler
from .backend.database import (
    add_log_entry,
    clear_logs,
    get_all_interfaces,
    get_all_routes,
    get_all_subnets,
    get_device_counts_by_os,
    get_devices_sorted_by_ip,
    get_logs,
)
from .backend.discovery import discover_all
from .backend.host_os import host_os
from .backend.ingestion import ingest_live_data
from .backend.json_types import JsonDict
from .backend.runtime_paths import runtime_path
from .presentation.exporter import MarkdownGenerator, RunMetadata
from .presentation.interactive import DashboardActions, run_dashboard
from .presentation.topology import TopologyManager
from .presentation.tui import DashboardApp
from .presentation.web.server import start_server

__version__ = "0.1.0"

logger = logging.getLogger(__name__)

# Where the daily job was registered, or why it was not.
SchedulerResult = Literal["task-scheduler", "systemd", "cron", "E_ADMIN", "failed"]

_SCHEDULED_TASK_NAME = "NetDocIT-DailyDiscovery"
_DEFAULT_SCHEDULE_TIME = "08:00"
_LOG_TABLE_ROWS = 50
_DASHBOARD_LOG_ROWS = 20


@dataclass(slots=True)
class _CliSettings:
    quiet: bool = False


_settings = _CliSettings()


def _say(message: str = "") -> None:
    if not _settings.quiet:
        print(message)


# ---- commands --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Interactive:
    pass


@dataclass(frozen=True, slots=True)
class Scan:
    pass


@dataclass(frozen=True, slots=True)
class Map:
    pass


@dataclass(frozen=True, slots=True)
class Report:
    pass


@dataclass(frozen=True, slots=True)
class Logs:
    clear: bool


@dataclass(frozen=True, slots=True)
class Web:
    pass


@dataclass(frozen=True, slots=True)
class Schedule:
    time: str


Command = Interactive | Scan | Map | Report | Logs | Web | Schedule

_SIMPLE_COMMANDS: dict[str, Command] = {
    **dict.fromkeys(("d", "discover", "scan", "all", "1"), Scan()),
    **dict.fromkeys(("m", "map"), Map()),
    **dict.fromkeys(("r", "report", "2"), Report()),
    **dict.fromkeys(("w", "web", "serve"), Web()),
}


def parse_command(cmd_list: list[str], default_time: str | None) -> Command | None:
    """Map positional arguments to a command; unknown commands return ``None``."""
    if not cmd_list:
        return Interactive()
    choice = cmd_list[0].lower()
    if choice in ("l", "logs", "3"):
        return Logs(clear="clear" in cmd_list[1:])
    if choice in ("s", "schedule"):
        return Schedule(
            cmd_list[1] if len(cmd_list) > 1 else default_time or _DEFAULT_SCHEDULE_TIME
        )
    return _SIMPLE_COMMANDS.get(choice)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="NetDocIT: Automated Network Inventory & Topology Discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "command",
        nargs="*",
        help="Action: (D)iscover/scan, (M)ap, (R)eport, (L)ogs, (W)eb, (S)chedule",
    )
    parser.add_argument("-v", "--version", action="version", version=f"NetDocIT v{__version__}")
    parser.add_argument(
        "-q", "--quiet", "--silent", action="store_true", dest="quiet", help="Background mode"
    )
    parser.add_argument(
        "-t", "--time", default=_DEFAULT_SCHEDULE_TIME, help="Time for daily schedule (HH:mm)"
    )
    parser.add_argument("--timeout", type=float, help="Script timeout override in seconds")
    parser.add_argument("-c", "--community", help="SNMP community string override")
    parser.add_argument(
        "-p",
        "--profile",
        choices=["safe", "balanced", "aggressive"],
        default="balanced",
        help="Scan profile",
    )
    return parser


# ---- workflows ---------------------------------------------------------------------


def _safe_log(level: str, message: str) -> None:
    try:
        add_log_entry(level, message, "Scanner")
    except sqlite3.Error:
        logger.debug("could not persist scanner log entry", exc_info=True)


def _stored_discovery() -> JsonDict:
    return {
        "interfaces": get_all_interfaces(),
        "routes": get_all_routes(),
        "subnets": [{"cidr": cidr, "tag": "Stored Database"} for cidr in get_all_subnets()],
        "scan_data": [],
        "host_data": [],
        "snmp_data": [],
    }


def _write_reports(discovery: JsonDict, subnet_count: int, *, with_run_metadata: bool) -> int:
    """Write REPORT.md, inventory.html, and inventory.json; returns the device count."""
    devices = get_devices_sorted_by_ip()
    dev_stats = get_device_counts_by_os()
    drift = discovery.get("drift_report") if with_run_metadata else None

    report = MarkdownGenerator()
    report.add_summary_section(subnet_count, dev_stats)
    report.add_device_table(devices)
    report.add_drift_section(drift)
    report.save(str(runtime_path("REPORT.md")))
    metadata: RunMetadata = (
        {
            "provenance": discovery.get("provenance"),
            "health_report": discovery.get("health_report"),
            "drift_report": drift,
        }
        if with_run_metadata
        else {}
    )
    report.save_html(
        subnet_count, dev_stats, devices, str(runtime_path("inventory.html")), **metadata
    )
    report.save_json(
        discovery,
        devices,
        dev_stats,
        str(runtime_path("inventory.json")),
        topology={"nodes": [], "edges": []},
    )
    return len(devices)


def _draw_topology(discovery: JsonDict) -> None:
    topology = TopologyManager()
    topology.build_from_discovery(discovery)
    if not _settings.quiet:
        topology.display_tui()
    topology.save_html_map(str(runtime_path("topology.html")))


def run_discovery(
    app: DashboardApp | None = None,
    community: str | None = None,
    scan_profile: str = "safe",
    script_timeout_seconds: float | None = None,
) -> JsonDict:
    _safe_log("INFO", "Starting automated network discovery")
    if app:
        app.state = "SCANNING"

    discovery = discover_all(
        community_override=community,
        log_fn=app.add_log if app else None,
        progress_fn=app.apply_scan_event if app else None,
        scan_profile=scan_profile,
        script_timeout_seconds=script_timeout_seconds,
    )

    safety_profile = discovery.get("safety_profile", {})
    if safety_profile:
        _safe_log(
            "INFO",
            f"Active safety profile: {safety_profile.get('name', 'unknown')} ({safety_profile.get('time_window', 'unknown')})",
        )
    if discovery.get("scan_completion_state") == "blocked":
        reason = discovery.get("scan_completion_reason")
        _safe_log("WARN", f"Discovery blocked: {reason}")
        if app:
            app.add_log(f"[bold yellow]Discovery blocked: {reason}")

    ingest_live_data(discovery)
    _draw_topology(discovery)
    device_count = _write_reports(discovery, len(discovery["subnets"]), with_run_metadata=True)
    _safe_log("INFO", f"Discovery finished. Found {device_count} devices.")

    if app:
        app.last_discovery_summary = discovery
        app.devices = list(
            discovery.get("snmp_data")
            or discovery.get("host_data")
            or discovery.get("scan_data")
            or app.live_scan_devices
        )
        if discovery.get("scan_timeout_exceeded"):
            app.add_log(
                f"[bold yellow]Discovery exceeded its timeout budget after {discovery.get('run_duration_seconds', 0):.1f}s."
            )
    return discovery


def run_mapping(discovery_data: JsonDict | None = None) -> None:
    _draw_topology(discovery_data if discovery_data is not None else _stored_discovery())


def run_reporting() -> None:
    discovery = _stored_discovery()
    _write_reports(discovery, len(discovery["subnets"]), with_run_metadata=False)


# ---- scheduling ---------------------------------------------------------------------


def is_admin() -> bool:
    """Elevated Windows session; always ``False`` where ``ctypes.windll`` does not exist."""
    windll = getattr(ctypes, "windll", None)
    return windll is not None and bool(windll.shell32.IsUserAnAdmin())


def install_scheduler(
    time_str: str = _DEFAULT_SCHEDULE_TIME,
    profile: str = "safe",
    timeout_seconds: float | None = None,
) -> SchedulerResult:
    """Register a daily scan: Task Scheduler on Windows, systemd timer or cron on Linux."""
    arguments = ["run", "netdocit", "scan", "--quiet", "--profile", profile]
    if timeout_seconds is not None:
        arguments += ["--timeout", f"{timeout_seconds:g}"]
    platform = host_os()
    if platform == "linux":
        # Scheduled jobs get a minimal PATH, so pin the uv binary found now.
        uv = shutil.which("uv") or "uv"
        return linux_scheduler.install(time_str, Path.cwd(), [uv, *arguments])
    if platform == "windows":
        return _install_windows_task(time_str, " ".join(["uv", *arguments]))
    return "failed"


def _install_windows_task(time_str: str, command: str) -> SchedulerResult:
    """Daily Windows Task Scheduler job; ``"E_ADMIN"`` when not elevated."""
    if not is_admin():
        return "E_ADMIN"
    task = f'cmd /c "cd /d {os.getcwd()} && {command}"'
    try:
        subprocess.run(
            [
                "schtasks",
                "/create",
                "/tn",
                _SCHEDULED_TASK_NAME,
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


# ---- command handlers ---------------------------------------------------------------


def _scan_worker(app: DashboardApp, args: argparse.Namespace) -> None:
    """Dashboard background scan; failures are reported in the audit log and the UI."""
    try:
        discovery = run_discovery(
            app=app,
            community=args.community,
            scan_profile=args.profile,
            script_timeout_seconds=args.timeout,
        )
        run_mapping(discovery)
        run_reporting()
    except Exception as exc:
        logger.debug("dashboard discovery workflow failed", exc_info=True)
        add_log_entry("ERROR", f"Discovery workflow failed: {exc}", "Scanner")
        app.add_log(f"[ERROR] Discovery workflow failed: {exc}")


def _run_interactive(args: argparse.Namespace) -> None:
    app = DashboardApp()
    run_dashboard(
        app,
        DashboardActions(
            start_scan=lambda: threading.Thread(
                target=_scan_worker, args=(app, args), daemon=True
            ).start(),
            load_devices=get_devices_sorted_by_ip,
            load_logs=lambda: get_logs(_DASHBOARD_LOG_ROWS),
        ),
    )


def _run_scan(args: argparse.Namespace) -> None:
    app = DashboardApp()
    try:
        with rich.live.Live(app.render(), console=app.console, screen=True) as live:
            discovery = run_discovery(
                app=app,
                community=args.community,
                scan_profile=args.profile,
                script_timeout_seconds=args.timeout,
            )
            live.update(app.render())
            run_mapping(discovery)
            run_reporting()
    except KeyboardInterrupt:
        _say("\n[bold yellow]Scan cancelled by user.[/bold yellow]")
        return
    _say("\nScan and Reports successfully updated.")


def _show_logs(*, clear: bool) -> None:
    if clear:
        clear_logs()
        _say("\nLogs cleared.")
        return
    logs = get_logs(_LOG_TABLE_ROWS)
    if not logs:
        _say("\nNo logs found.")
        return
    table = Table(title=f"System Logs (Last {_LOG_TABLE_ROWS})")
    table.add_column("Timestamp", style="dim")
    table.add_column("Level")
    table.add_column("Message")
    table.add_column("Source")
    for timestamp, level, message, source in logs:
        table.add_row(timestamp, level, message, source)
    Console().print(table)


def _run_schedule(schedule_time: str, args: argparse.Namespace) -> None:
    if args.timeout is None:
        result = install_scheduler(schedule_time, profile=args.profile)
    else:
        result = install_scheduler(
            schedule_time, profile=args.profile, timeout_seconds=args.timeout
        )
    if result == "task-scheduler":
        _say(f"\nSuccess: Daily {schedule_time} scan registered in Windows Task Scheduler.")
    elif result == "systemd":
        _say(
            f"\nSuccess: Daily {schedule_time} scan registered as systemd user timer "
            f"{linux_scheduler.UNIT_NAME}.timer."
        )
        if not linux_scheduler.linger_enabled():
            _say(
                "Note: it only runs while you are logged in. "
                "Run `loginctl enable-linger` to run it without a session."
            )
    elif result == "cron":
        _say(f"\nSuccess: Daily {schedule_time} scan registered in your crontab.")
    elif result == "E_ADMIN":
        _say(
            "\n[BOLD RED]ACCESS DENIED:[/BOLD RED] You must run this command from an Administrator terminal (Elevated) to register a background task."
        )
    elif result == "failed":
        _say("\nError: Failed to register task. Check your permissions or system configuration.")
    else:
        assert_never(result)


def _dispatch(command: Command, args: argparse.Namespace) -> None:
    match command:
        case Interactive():
            _run_interactive(args)
        case Scan():
            _run_scan(args)
        case Map():
            run_mapping()
            _say("\nMap updated: topology.html")
        case Report():
            run_reporting()
            _say("\nReports successfully updated: REPORT.md / inventory.html")
        case Logs(clear=clear):
            _show_logs(clear=clear)
        case Web():
            _say("\nLaunching web dashboard...")
            start_server(open_browser=True)
        case Schedule(time=schedule_time):
            _run_schedule(schedule_time, args)
        case _:
            assert_never(command)


def main() -> None:
    database.init_db()
    args = _build_parser().parse_args()
    _settings.quiet = args.quiet
    command = parse_command(args.command, args.time)
    if command is not None:
        _dispatch(command, args)


if __name__ == "__main__":
    main()
