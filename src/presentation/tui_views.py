"""Stateless Rich renderables for the NetDocIT interactive dashboard."""

from __future__ import annotations

import ipaddress
import re
import time
from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from rich import box
from rich.console import Group, RenderableType
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from ..backend.json_types import JsonDict
from .live_scan import (
    ip_sort_key,
    live_confidence,
    phase_percent,
    update_count,
)
from .tui_theme import (
    ACCENT,
    AMBER,
    BORDER_ACTIVE,
    BORDER_INACTIVE,
    CORAL,
    EMERALD,
    PANEL_BOX,
    SURFACE_HEADER,
    SURFACE_PILL,
    SURFACE_SELECTED,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    VIOLET,
    confidence_badge,
    keycap_bar,
    normalize_severity,
    os_category,
    os_style,
    progress_bar,
    ratio_bar,
    severity_badge,
)

ViewState = Literal["MENU", "SCANNING", "INVENTORY", "LOGS", "TOPOLOGY", "HELP"]

INVENTORY_PAGE_ROWS = 20
_LOG_PAGE_ROWS = 22
_MIN_LOG_MESSAGE_LEN = 3
_MIN_LOG_SOURCE_LEN = 4
_SECONDS_PER_MINUTE = 60
_IPV4_VERSION = 4
_MARKUP_TAG_RE = re.compile(r"\[/?[a-z0-9_# ]+\]")
_TIME_PREFIX_RE = re.compile(r"^(\d{2}:\d{2}:\d{2})\s+(.*)$")
_BRACKET_HEAD_RE = re.compile(r"^\[([^\]]+)\]\s*(.*)$")

_STATUS_BADGES: dict[str, tuple[str, str]] = {
    "MENU": ("IDLE", f"bold {EMERALD} on #0d2818"),
    "SCANNING": ("SCANNING", f"bold {AMBER} on #271f0e"),
    "INVENTORY": ("INVENTORY", f"bold {ACCENT} on #0c2233"),
    "LOGS": ("AUDIT", f"bold {VIOLET} on #1e1836"),
    "TOPOLOGY": ("TOPOLOGY", f"bold {EMERALD} on #0d2818"),
    "HELP": ("HELP", f"bold {TEXT_PRIMARY} on {SURFACE_PILL}"),
}

_FOOTER_BINDINGS: dict[str, tuple[tuple[str, str], ...]] = {
    "MENU": (
        ("1", "Scan"),
        ("2", "Inventory"),
        ("3", "Logs"),
        ("4", "Topology"),
        ("?", "Shortcuts"),
        ("Q", "Quit"),
    ),
    "SCANNING": (
        ("W/S", "Select"),
        ("N", "Sort"),
        ("F", "Filter"),
        ("[/]", "Page"),
        ("C", "Copy IP"),
        ("M", "Copy MAC"),
        ("I", "Inspect"),
        ("Esc", "Menu"),
        ("Q", "Quit"),
    ),
    "INVENTORY": (
        ("W/S", "Select"),
        ("N", "Sort"),
        ("F", "Filter"),
        ("[/]", "Page"),
        ("C", "Copy IP"),
        ("M", "Copy MAC"),
        ("Esc", "Menu"),
        ("Q", "Quit"),
    ),
    "LOGS": (
        ("W/S", "Scroll"),
        ("F", "Severity"),
        ("Esc", "Menu"),
        ("Q", "Quit"),
    ),
    "TOPOLOGY": (
        ("2", "Inventory"),
        ("3", "Logs"),
        ("1", "Rescan"),
        ("Esc", "Menu"),
        ("Q", "Quit"),
    ),
    "HELP": (
        ("?", "Close"),
        ("Esc", "Menu"),
        ("Q", "Quit"),
    ),
}

_PIPELINE_STEPS: tuple[tuple[str, int], ...] = (
    ("Sweep", 30),
    ("Ports", 60),
    ("Enrich", 85),
    ("Map", 100),
)

_BANNER_LINES: tuple[str, ...] = (
    " █████   NetDocIT",
    " ██  ██  Automated network discovery & topology",
    " ██  ██  Offline-first fleet inventory console",
)


def is_over_budget(summary: JsonDict | None) -> bool:
    return isinstance(summary, dict) and summary.get("scan_completion_state") == "budget_exceeded"


def make_frame() -> Layout:
    frame = Layout()
    frame.split_column(
        Layout(name="header", size=3),
        Layout(name="body", ratio=1),
        Layout(name="footer", size=1),
    )
    frame["body"].split_row(
        Layout(name="sidebar", size=24),
        Layout(name="main", ratio=1),
    )
    return frame


def make_header(
    state: ViewState,
    summary: JsonDict | None,
    device_count: int = 0,
    windows_count: int = 0,
) -> Panel:
    label, style = _STATUS_BADGES.get(state, _STATUS_BADGES["MENU"])
    if state == "MENU" and is_over_budget(summary):
        label, style = "OVER BUDGET", f"bold {CORAL} on #2a1215"

    grid = Table.grid(expand=True)
    grid.add_column(ratio=2)
    grid.add_column(ratio=2, justify="center")
    grid.add_column(ratio=1, justify="right")

    left = Text()
    left.append(" ■ ", style=f"bold {ACCENT}")
    left.append("NetDocIT", style=f"bold {TEXT_PRIMARY}")
    left.append("  ")
    left.append(f" {label} ", style=style)

    middle = Text()
    if device_count > 0:
        middle.append(f"{device_count}", style=f"bold {TEXT_PRIMARY}")
        middle.append(" hosts", style=TEXT_SECONDARY)
        if windows_count > 0:
            middle.append(" · ", style=TEXT_MUTED)
            middle.append(f"{windows_count}", style=f"bold {ACCENT}")
            middle.append(" windows", style=TEXT_SECONDARY)

    clock = Text(datetime.now().strftime("%H:%M:%S "), style=TEXT_SECONDARY)
    grid.add_row(left, middle, clock)
    return Panel(
        grid,
        box=PANEL_BOX,
        style=f"on {SURFACE_HEADER}",
        border_style=BORDER_INACTIVE,
        padding=(0, 1),
    )


def _nav_line(
    active: bool,
    key: str,
    label: str,
    badge: tuple[str, str] | None = None,
) -> Text:
    row = Text()
    bg = f" on {SURFACE_SELECTED}" if active else ""
    if active:
        row.append("▌ ", style=f"bold {ACCENT}{bg}")
    else:
        row.append("  ", style=bg)
    row.append(key, style=f"bold {ACCENT if active else TEXT_MUTED}{bg}")
    row.append(
        f" {label}",
        style=f"{'bold ' if active else ''}{TEXT_PRIMARY if active else TEXT_SECONDARY}{bg}",
    )
    if badge is not None:
        badge_text, badge_style = badge
        row.append("  ", style=bg)
        row.append(badge_text, style=f"{badge_style}{bg}")
    row.pad_right(max(0, 20 - row.cell_len), " ")
    if active:
        row.stylize(f"on {SURFACE_SELECTED}")
    return row


def make_sidebar(
    state: ViewState,
    device_count: int = 0,
    error_count: int = 0,
    platform_name: str = "",
    profile: str = "",
) -> Panel:
    inv_badge = (str(device_count), f"bold {ACCENT}") if device_count > 0 else None
    err_badge = (f"{error_count}!", f"bold {CORAL}") if error_count > 0 else None

    nav = Table.grid(expand=True, padding=(0, 0))
    nav.add_column()
    nav.add_row(_nav_line(state in {"MENU", "SCANNING"}, "1", "Start Discovery"))
    nav.add_row(_nav_line(state == "INVENTORY", "2", "Inventory", inv_badge))
    nav.add_row(_nav_line(state == "LOGS", "3", "Audit Logs", err_badge))
    nav.add_row(_nav_line(state == "TOPOLOGY", "4", "Topology"))
    nav.add_row(Text(""))
    nav.add_row(_nav_line(state == "HELP", "?", "Shortcuts"))
    nav.add_row(_nav_line(False, "Q", "Quit"))

    session_lines: list[RenderableType] = [Text("─" * 18, style=BORDER_INACTIVE)]
    session_lines.append(Text("SESSION", style=f"bold {TEXT_MUTED}"))
    if platform_name:
        line = Text()
        line.append("Host    ", style=TEXT_MUTED)
        line.append(platform_name, style=TEXT_PRIMARY)
        session_lines.append(line)
    if profile:
        line = Text()
        line.append("Profile ", style=TEXT_MUTED)
        line.append(profile, style=ACCENT)
        session_lines.append(line)
    if not platform_name and not profile:
        session_lines.append(Text("Ready", style=TEXT_SECONDARY))

    body = Group(nav, Text(""), *session_lines)
    return Panel(
        body,
        title=f"[bold {TEXT_SECONDARY}]NAV[/bold {TEXT_SECONDARY}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_INACTIVE,
        padding=(1, 1),
    )


def footer_hints(state: ViewState) -> Text:
    bindings = _FOOTER_BINDINGS.get(state, _FOOTER_BINDINGS["MENU"])
    return keycap_bar(bindings)


def _cell(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def normalize_device(device: object) -> dict[str, str]:
    if isinstance(device, dict):
        return {
            "ip": _cell(device.get("ip")) or "?.?.?.?",
            "mac": _cell(device.get("mac") or device.get("hwaddr") or device.get("mac_address"))
            or "N/A",
            "hostname": _cell(device.get("hostname") or device.get("sysName")) or "unknown",
            "os": _cell(device.get("os")) or "Unknown",
            "vendor": _cell(device.get("vendor")) or "Unknown",
            "type": _cell(device.get("type")),
        }
    row = tuple(device) if isinstance(device, (tuple, list)) else ()

    def at(index: int, default: str) -> str:
        return _cell(row[index]) if len(row) > index and row[index] is not None else default

    return {
        "ip": at(0, "?.?.?.?") or "?.?.?.?",
        "mac": at(1, "N/A") or "N/A",
        "hostname": at(2, "unknown") or "unknown",
        "os": at(3, "Unknown") or "Unknown",
        "vendor": at(4, "Unknown") or "Unknown",
        "type": "",
    }


def _inventory_row(device: object) -> tuple[str | None, ...]:
    record = normalize_device(device)
    return (
        record["ip"],
        record["hostname"],
        record["mac"],
        record["vendor"],
        record["os"],
    )


def _parse_log_line(line: str) -> tuple[str, str, str, str]:
    clean = _MARKUP_TAG_RE.sub("", line).strip()
    time_text = ""
    rest = clean
    time_match = _TIME_PREFIX_RE.match(clean)
    if time_match is not None:
        time_text, rest = time_match.group(1), time_match.group(2)
    head_match = _BRACKET_HEAD_RE.match(rest)
    if head_match is not None:
        return (time_text, head_match.group(1).strip(), "", head_match.group(2).strip())
    return (time_text, "INFO", "", rest)


def _log_entry_tuple(row: object) -> tuple[str, str, str, str]:
    if isinstance(row, (tuple, list)):
        raw_time = _cell(row[0]) if len(row) > 0 else ""
        if " " in raw_time:
            raw_time = raw_time.split(" ", 1)[1]
        raw_level = _cell(row[1]) if len(row) > 1 else "INFO"
        raw_message = _cell(row[2]) if len(row) >= _MIN_LOG_MESSAGE_LEN else ""
        raw_source = _cell(row[3]) if len(row) >= _MIN_LOG_SOURCE_LEN else ""
        return (raw_time[:8], raw_level, raw_source, raw_message)
    return _parse_log_line(str(row))


def _fleet_kpis(devices: Sequence[object]) -> tuple[int, int, int, int]:
    total = len(devices)
    windows = 0
    net_or_app = 0
    vendors: set[str] = set()
    for device in devices:
        record = normalize_device(device)
        category = os_category(record["os"])
        if category == "Windows":
            windows += 1
        elif category in {"Network", "Appliance"}:
            net_or_app += 1
        vendor = record["vendor"].strip()
        if vendor and vendor.lower() != "unknown":
            vendors.add(vendor)
    return total, windows, net_or_app, len(vendors)


def _kpi_card(label: str, value: int, color: str) -> Panel:
    body = Text(justify="center")
    body.append(f"{value}\n", style=f"bold {color}")
    body.append(label, style=TEXT_MUTED)
    return Panel(body, box=PANEL_BOX, border_style=BORDER_INACTIVE, padding=(0, 1))


def _make_distribution_panel(devices: Sequence[object]) -> Panel:
    if not devices:
        return Panel(
            Text("No inventory yet. Press 1 to run discovery.", style=TEXT_MUTED),
            title=f"[bold {TEXT_SECONDARY}]Fleet Breakdown[/bold {TEXT_SECONDARY}]",
            title_align="left",
            box=PANEL_BOX,
            border_style=BORDER_INACTIVE,
            padding=(1, 2),
        )
    vendor_counts: Counter[str] = Counter()
    os_counts: Counter[str] = Counter()
    for device in devices:
        record = normalize_device(device)
        vendor_counts[record["vendor"] or "Unknown"] += 1
        os_counts[os_category(record["os"])] += 1

    total = max(1, len(devices))
    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(width=14, no_wrap=True)
    table.add_column(width=14, no_wrap=True)
    table.add_column(justify="right", width=4)

    table.add_row(Text("TOP VENDORS", style=f"bold {TEXT_MUTED}"), Text(""), Text(""))
    for vendor, count in vendor_counts.most_common(4):
        table.add_row(
            Text(vendor[:14], style=TEXT_PRIMARY, overflow="ellipsis"),
            ratio_bar(count / total, width=12, color=ACCENT),
            Text(str(count), style=f"bold {TEXT_SECONDARY}"),
        )
    table.add_row(Text(""), Text(""), Text(""))
    table.add_row(Text("OS MIX", style=f"bold {TEXT_MUTED}"), Text(""), Text(""))
    cat_colors = {
        "Windows": ACCENT,
        "Linux": EMERALD,
        "Network": VIOLET,
        "Appliance": AMBER,
        "Other": TEXT_SECONDARY,
    }
    for cat, count in os_counts.most_common(4):
        table.add_row(
            Text(cat, style=TEXT_PRIMARY),
            ratio_bar(count / total, width=12, color=cat_colors.get(cat, TEXT_SECONDARY)),
            Text(str(count), style=f"bold {TEXT_SECONDARY}"),
        )

    return Panel(
        table,
        title=f"[bold {TEXT_SECONDARY}]Fleet Breakdown[/bold {TEXT_SECONDARY}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_INACTIVE,
        padding=(0, 1),
    )


def _make_recent_activity_panel(logs: Sequence[object]) -> Panel:
    if not logs:
        return Panel(
            Text("No audit entries recorded yet.", style=TEXT_MUTED),
            title=f"[bold {TEXT_SECONDARY}]Recent Activity[/bold {TEXT_SECONDARY}]",
            title_align="left",
            box=PANEL_BOX,
            border_style=BORDER_INACTIVE,
            padding=(1, 2),
        )
    table = Table(box=None, expand=True, show_header=False, pad_edge=False)
    table.add_column(width=8, min_width=8, no_wrap=True)
    table.add_column(width=6, min_width=6, no_wrap=True)
    table.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
    for row in list(logs)[:6]:
        time_text, level, _source, message = _log_entry_tuple(row)
        table.add_row(
            Text(time_text or "--:--:--", style=TEXT_MUTED),
            severity_badge(level),
            Text(message, style=TEXT_PRIMARY, overflow="ellipsis"),
        )
    return Panel(
        table,
        title=f"[bold {TEXT_SECONDARY}]Recent Activity[/bold {TEXT_SECONDARY}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_INACTIVE,
        padding=(0, 1),
    )


class _MenuBody:
    def __init__(
        self,
        summary: JsonDict | None,
        devices: Sequence[object],
        logs: Sequence[object],
    ) -> None:
        self._summary = summary
        self._devices = devices
        self._logs = logs
        self._warning_text = ""
        if summary is not None and is_over_budget(summary):
            duration = summary.get("run_duration_seconds", 0)
            limit = summary.get("script_timeout_seconds", 0)
            self._warning_text = (
                f"Last discovery exceeded its timeout budget. "
                f"{duration:.1f}s ran against a {limit}s limit."
            )

    def __str__(self) -> str:
        if self._warning_text:
            return f"{self._warning_text}\nSelect an option to begin."
        return "Select an option to begin. Press 1 to start discovery."

    def __rich__(self) -> RenderableType:
        banner = Text()
        banner.append(f"{_BANNER_LINES[0]}\n", style=f"bold {ACCENT}")
        banner.append(f"{_BANNER_LINES[1]}\n", style=TEXT_SECONDARY)
        banner.append(_BANNER_LINES[2], style=TEXT_MUTED)

        items: list[RenderableType] = [banner, Text("")]

        if self._warning_text:
            items.append(
                Panel(
                    Text(f"⚠  {self._warning_text}", style=f"bold {AMBER}"),
                    box=PANEL_BOX,
                    border_style=AMBER,
                    style="on #271f0e",
                    padding=(0, 1),
                )
            )
            items.append(Text(""))

        total, windows, net_or_app, vendor_count = _fleet_kpis(self._devices)
        kpi_grid = Table.grid(expand=True, padding=(0, 1))
        for _ in range(4):
            kpi_grid.add_column(ratio=1)
        kpi_grid.add_row(
            _kpi_card("TOTAL HOSTS", total, TEXT_PRIMARY),
            _kpi_card("WINDOWS", windows, ACCENT),
            _kpi_card("NET / APP", net_or_app, VIOLET),
            _kpi_card("VENDORS", vendor_count, EMERALD),
        )
        items.append(kpi_grid)
        items.append(Text(""))

        lower = Table.grid(expand=True, padding=(0, 1))
        lower.add_column(ratio=2)
        lower.add_column(ratio=3)
        lower.add_row(
            _make_distribution_panel(self._devices),
            _make_recent_activity_panel(self._logs),
        )
        items.append(lower)

        if not self._devices:
            cta = Text("\n")
            cta.append("  Press ", style=TEXT_SECONDARY)
            cta.append(" 1 ", style=f"bold {ACCENT} on {SURFACE_PILL}")
            cta.append(" to map your network, or ", style=TEXT_SECONDARY)
            cta.append(" ? ", style=f"bold {ACCENT} on {SURFACE_PILL}")
            cta.append(" to view shortcuts.", style=TEXT_SECONDARY)
            items.append(cta)

        return Group(*items)


def make_menu_panel(
    summary: JsonDict | None,
    devices: Sequence[object] = (),
    logs: Sequence[object] = (),
) -> Panel:
    return Panel(
        _MenuBody(summary, devices, logs),
        title=f"[bold {ACCENT}]Command Center[/bold {ACCENT}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_INACTIVE,
        padding=(1, 2),
    )


def make_scan_status_panel(
    phase: str,
    counts: dict[str, int],
    modes: tuple[str, str],
    start_time: float | None,
    summary: JsonDict | None,
) -> Panel:
    pct = phase_percent(phase)
    sort_mode, filter_mode = modes

    stepper = Text()
    for index, (label, threshold) in enumerate(_PIPELINE_STEPS):
        if index > 0:
            stepper.append("  ──  ", style=BORDER_INACTIVE)
        if pct >= threshold:
            stepper.append(f"● {label}", style=f"bold {EMERALD}")
        elif pct >= (threshold - 30) and phase != "idle":
            stepper.append(f"■ {label}", style=f"bold {ACCENT}")
        else:
            stepper.append(f"○ {label}", style=TEXT_MUTED)

    bar_row = Text()
    bar_row.append_text(progress_bar(pct, width=28))
    bar_row.append(f"  {pct:3d}%", style=f"bold {TEXT_PRIMARY}")
    if start_time:
        elapsed = max(0.0, time.monotonic() - start_time)
        elapsed_label = (
            f"{elapsed:.0f}s elapsed"
            if elapsed < _SECONDS_PER_MINUTE
            else f"{elapsed / _SECONDS_PER_MINUTE:.1f}m elapsed"
        )
        bar_row.append(f"   {elapsed_label}", style=TEXT_MUTED)

    budget_text = "live"
    budget_style = f"bold {EMERALD}"
    if isinstance(summary, dict):
        state = summary.get("scan_completion_state")
        if state == "budget_exceeded":
            budget_text = f"exceeded ({summary.get('script_timeout_seconds')}s)"
            budget_style = f"bold {CORAL}"
        elif state in {"aborted", "scan_error"}:
            budget_text = str(state).replace("_", " ")
            budget_style = f"bold {CORAL}"
        elif state == "completed":
            budget_text = "completed"

    metrics = Text()
    metrics.append("Found ", style=TEXT_MUTED)
    metrics.append(str(counts["found"]), style=f"bold {EMERALD}")
    metrics.append("   Enriched ", style=TEXT_MUTED)
    metrics.append(str(counts["enriched"]), style=f"bold {VIOLET}")
    metrics.append("   Sort ", style=TEXT_MUTED)
    metrics.append(sort_mode, style=f"bold {ACCENT}")
    metrics.append("   Filter ", style=TEXT_MUTED)
    metrics.append(filter_mode, style=f"bold {ACCENT}")
    metrics.append("   Budget ", style=TEXT_MUTED)
    metrics.append(budget_text, style=budget_style)

    return Panel(
        Group(stepper, bar_row, metrics),
        title=f"[bold {AMBER}]Live Discovery Pipeline[/bold {AMBER}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_ACTIVE,
        padding=(0, 1),
    )


def _make_inspector_panel(device: object | None) -> Panel:
    if device is None:
        return Panel(
            Text("No host selected.", style=TEXT_MUTED),
            title=f"[bold {TEXT_SECONDARY}]Selected Host[/bold {TEXT_SECONDARY}]",
            title_align="left",
            box=PANEL_BOX,
            border_style=BORDER_INACTIVE,
            padding=(0, 1),
        )
    record = normalize_device(device)
    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(ratio=1, no_wrap=True)
    grid.add_column(ratio=1, no_wrap=True)
    grid.add_column(ratio=1, no_wrap=True)

    c_ip = Text()
    c_ip.append("IP    ", style=TEXT_MUTED)
    c_ip.append(record["ip"], style=f"bold {ACCENT}")
    c_host = Text()
    c_host.append("HOST  ", style=TEXT_MUTED)
    c_host.append(record["hostname"], style=f"bold {TEXT_PRIMARY}")
    c_mac = Text()
    c_mac.append("MAC   ", style=TEXT_MUTED)
    c_mac.append(record["mac"], style=TEXT_SECONDARY)

    c_vendor = Text()
    c_vendor.append("VEND  ", style=TEXT_MUTED)
    c_vendor.append(record["vendor"], style=TEXT_PRIMARY)
    c_os = Text()
    c_os.append("OS    ", style=TEXT_MUTED)
    c_os.append(record["os"], style=os_style(record["os"]))
    c_hint = Text()
    c_hint.append("C", style=f"bold {ACCENT}")
    c_hint.append(" copy IP  ", style=TEXT_MUTED)
    c_hint.append("M", style=f"bold {ACCENT}")
    c_hint.append(" copy MAC", style=TEXT_MUTED)

    grid.add_row(c_ip, c_host, c_mac)
    grid.add_row(c_vendor, c_os, c_hint)
    return Panel(
        grid,
        title=f"[bold {ACCENT}]Selected Host[/bold {ACCENT}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_INACTIVE,
        padding=(0, 1),
    )


def _filter_inventory(devices: Sequence[object], filter_mode: str, sort_mode: str) -> list[object]:
    filtered = list(devices)
    if filter_mode != "all":
        filtered = [
            device
            for device in filtered
            if os_category(normalize_device(device)["os"]).lower() == filter_mode.lower()
        ]
    if sort_mode == "hostname":
        filtered.sort(key=lambda device: normalize_device(device)["hostname"].lower())
    elif sort_mode == "vendor":
        filtered.sort(key=lambda device: normalize_device(device)["vendor"].lower())
    elif sort_mode == "os":
        filtered.sort(key=lambda device: normalize_device(device)["os"].lower())
    else:
        filtered.sort(key=lambda device: ip_sort_key(normalize_device(device)["ip"]))
    return filtered


def make_inventory_panel(
    devices: Sequence[object],
    scroll_index: int,
    selected_index: int = 0,
    filter_mode: str = "all",
    sort_mode: str = "ip",
) -> Panel:
    visible = _filter_inventory(devices, filter_mode, sort_mode)
    title_meta = f"filter: {filter_mode} · sort: {sort_mode}"
    if not visible:
        empty = Text()
        empty.append("No assets match the current view.\n", style=TEXT_SECONDARY)
        empty.append("Press ", style=TEXT_MUTED)
        empty.append("1", style=f"bold {ACCENT}")
        empty.append(" to start discovery or ", style=TEXT_MUTED)
        empty.append("F", style=f"bold {ACCENT}")
        empty.append(" to reset filter.", style=TEXT_MUTED)
        return Panel(
            empty,
            title=f"[bold {ACCENT}]Inventory[/bold {ACCENT}] [{TEXT_MUTED}]· 0 hosts · {title_meta}[/{TEXT_MUTED}]",
            title_align="left",
            box=PANEL_BOX,
            border_style=BORDER_ACTIVE,
            padding=(2, 3),
        )

    safe_selected = max(0, min(selected_index, len(visible) - 1))
    safe_scroll = max(0, min(scroll_index, max(0, len(visible) - 1)))
    page = visible[safe_scroll : safe_scroll + INVENTORY_PAGE_ROWS]

    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_edge=False,
        pad_edge=False,
        header_style=f"bold {TEXT_SECONDARY}",
        border_style=BORDER_INACTIVE,
    )
    table.add_column("", width=2, no_wrap=True)
    table.add_column("IP Address", width=15, no_wrap=True)
    table.add_column("Hostname", ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column("MAC", width=17, no_wrap=True)
    table.add_column("Vendor", ratio=1, no_wrap=True, overflow="ellipsis")
    table.add_column("System / OS", ratio=3, no_wrap=True, overflow="ellipsis")

    for offset, device in enumerate(page):
        row_index = safe_scroll + offset
        is_sel = row_index == safe_selected
        record = normalize_device(device)
        row_bg = f"on {SURFACE_SELECTED}" if is_sel else ""
        table.add_row(
            Text("▸" if is_sel else " ", style=f"bold {ACCENT}"),
            Text(record["ip"], style=f"bold {ACCENT}"),
            Text(record["hostname"], style=TEXT_PRIMARY, overflow="ellipsis"),
            Text(record["mac"], style=TEXT_SECONDARY),
            Text(record["vendor"], style=TEXT_SECONDARY, overflow="ellipsis"),
            Text(record["os"], style=os_style(record["os"]), overflow="ellipsis"),
            style=row_bg,
        )

    start_num = safe_scroll + 1
    end_num = safe_scroll + len(page)
    title = (
        f"[bold {ACCENT}]Inventory[/bold {ACCENT}] "
        f"[{TEXT_MUTED}]· {start_num}-{end_num} of {len(visible)} · {title_meta}[/{TEXT_MUTED}]"
    )
    selected_device = visible[safe_selected]
    return Panel(
        Group(table, Text(""), _make_inspector_panel(selected_device)),
        title=title,
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_ACTIVE,
        padding=(0, 1),
    )


def _matches_log_filter(level: str, filter_mode: str) -> bool:
    norm = normalize_severity(level)
    if filter_mode == "error":
        return norm == "ERROR"
    if filter_mode == "warn":
        return norm in {"WARN", "ERROR"}
    return True


def make_logs_panel(
    log_buffer: Sequence[str],
    scroll_index: int = 0,
    filter_mode: str = "all",
    entries: Sequence[object] = (),
) -> Panel:
    source_rows: list[object] = list(entries) if entries else list(log_buffer)
    parsed = [_log_entry_tuple(row) for row in source_rows]
    filtered = [item for item in parsed if _matches_log_filter(item[1], filter_mode)]
    has_source = any(item[2] for item in filtered)

    filter_label = filter_mode.upper()
    if filter_mode == "warn":
        filter_label = "WARN+"
    title = (
        f"[bold {VIOLET}]Audit Logs[/bold {VIOLET}] "
        f"[{TEXT_MUTED}]· {len(filtered)} entries · filter: {filter_label}[/{TEXT_MUTED}]"
    )

    if not filtered:
        return Panel(
            Text("No matching log entries.", style=TEXT_MUTED),
            title=title,
            title_align="left",
            box=PANEL_BOX,
            border_style=VIOLET,
            padding=(2, 3),
        )

    safe_scroll = max(0, min(scroll_index, max(0, len(filtered) - 1)))
    page = filtered[safe_scroll : safe_scroll + _LOG_PAGE_ROWS]

    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_edge=False,
        pad_edge=False,
        header_style=f"bold {TEXT_SECONDARY}",
        border_style=BORDER_INACTIVE,
    )
    table.add_column("Time", width=9, no_wrap=True)
    table.add_column("Level", width=7, no_wrap=True)
    if has_source:
        table.add_column("Source", width=12, no_wrap=True, overflow="ellipsis")
    table.add_column("Message", ratio=1, no_wrap=True, overflow="ellipsis")

    for time_text, level, source, message in page:
        cells: list[Text] = [
            Text(time_text or "--:--:--", style=TEXT_MUTED),
            severity_badge(level),
        ]
        if has_source:
            cells.append(Text(source or "System", style=TEXT_SECONDARY, overflow="ellipsis"))
        cells.append(Text(message, style=TEXT_PRIMARY, overflow="ellipsis"))
        table.add_row(*cells)

    return Panel(
        table,
        title=title,
        title_align="left",
        box=PANEL_BOX,
        border_style=VIOLET,
        padding=(0, 1),
    )


def _subnet_key(ip_text: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_text)
        if addr.version == _IPV4_VERSION:
            network = ipaddress.ip_network(f"{ip_text}/24", strict=False)
            return str(network)
        return str(ipaddress.ip_network(f"{ip_text}/64", strict=False))
    except ValueError:
        return "unassigned"


def make_topology_panel(devices: Sequence[object], summary: JsonDict | None) -> Panel:
    if not devices:
        return Panel(
            Text("No discovered topology yet. Press 1 to map your network.", style=TEXT_MUTED),
            title=f"[bold {EMERALD}]Topology[/bold {EMERALD}]",
            title_align="left",
            box=PANEL_BOX,
            border_style=EMERALD,
            padding=(2, 3),
        )

    tcp_data = summary.get("tcp_port_scan_data", {}) if isinstance(summary, dict) else {}
    groups: dict[str, list[dict[str, str]]] = {}
    for device in devices:
        record = normalize_device(device)
        key = _subnet_key(record["ip"])
        groups.setdefault(key, []).append(record)

    root = Tree(Text("■ NetDocIT Host", style=f"bold {ACCENT}"), guide_style=BORDER_INACTIVE)
    for subnet in sorted(groups):
        hosts = sorted(groups[subnet], key=lambda rec: ip_sort_key(rec["ip"]))
        branch_label = Text()
        branch_label.append(subnet, style=f"bold {EMERALD}")
        branch_label.append(f"  ({len(hosts)} hosts)", style=TEXT_MUTED)
        branch = root.add(branch_label, guide_style=BORDER_INACTIVE)
        for record in hosts:
            node = Text()
            node.append(record["ip"], style=f"bold {os_style(record['os'])}")
            node.append(f"  {record['hostname']}", style=TEXT_PRIMARY)
            if record["vendor"] and record["vendor"] != "Unknown":
                node.append(f"  · {record['vendor']}", style=TEXT_SECONDARY)
            node.append(f"  ({record['os']})", style=TEXT_MUTED)
            host_ports = tcp_data.get(record["ip"], []) if isinstance(tcp_data, dict) else []
            open_count = sum(
                1 for entry in host_ports if isinstance(entry, dict) and entry.get("open")
            )
            if open_count > 0:
                node.append(f"  [{open_count} open]", style=AMBER)
            branch.add(node)

    return Panel(
        root,
        title=f"[bold {EMERALD}]Topology[/bold {EMERALD}] [{TEXT_MUTED}]· {len(groups)} subnets · {len(devices)} hosts[/{TEXT_MUTED}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=EMERALD,
        padding=(1, 2),
    )


def _shortcut_table(title: str, bindings: Sequence[tuple[str, str]]) -> Panel:
    table = Table.grid(expand=True, padding=(0, 2))
    table.add_column(width=8, no_wrap=True)
    table.add_column(ratio=1)
    for key, desc in bindings:
        pill = Text()
        pill.append(f" {key} ", style=f"bold {ACCENT} on {SURFACE_PILL}")
        table.add_row(pill, Text(desc, style=TEXT_PRIMARY))
    return Panel(
        table,
        title=f"[bold {TEXT_SECONDARY}]{title}[/bold {TEXT_SECONDARY}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_INACTIVE,
        padding=(1, 2),
    )


def make_help_panel() -> Panel:
    grid = Table.grid(expand=True, padding=(1, 2))
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)

    global_card = _shortcut_table(
        "GLOBAL",
        (
            ("1", "Start discovery scan"),
            ("2", "Open asset inventory"),
            ("3", "Open audit logs"),
            ("4", "Open topology tree"),
            ("?", "Toggle shortcuts overlay"),
            ("Esc", "Return to command center"),
            ("Q", "Quit NetDocIT"),
        ),
    )
    scan_card = _shortcut_table(
        "LIVE SCAN",
        (
            ("W / S", "Move host selection"),
            ("N", "Cycle sort mode"),
            ("F", "Toggle fresh-only filter"),
            ("[ / ]", "Previous / next page"),
            ("C", "Copy selected IP"),
            ("M", "Copy selected MAC"),
            ("I", "Jump host to inventory"),
        ),
    )
    inv_card = _shortcut_table(
        "INVENTORY",
        (
            ("W / S", "Move host selection"),
            ("N", "Cycle sort mode"),
            ("F", "Cycle OS category filter"),
            ("[ / ]", "Previous / next page"),
            ("C", "Copy selected IP"),
            ("M", "Copy selected MAC"),
        ),
    )
    logs_card = _shortcut_table(
        "AUDIT LOGS",
        (
            ("W / S", "Scroll log entries"),
            ("F", "Cycle severity (All/Warn+/Err)"),
            ("Esc", "Return to command center"),
        ),
    )
    grid.add_row(global_card, scan_card)
    grid.add_row(inv_card, logs_card)
    return Panel(
        grid,
        title=f"[bold {ACCENT}]Keyboard Shortcuts[/bold {ACCENT}]",
        title_align="left",
        box=PANEL_BOX,
        border_style=BORDER_ACTIVE,
        padding=(1, 2),
    )


def make_live_scan_list(
    page_devices: list[JsonDict],
    selected_in_page: int,
    summary_line: str,
    page_label: str,
) -> Group:
    del summary_line
    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_edge=False,
        pad_edge=False,
        header_style=f"bold {TEXT_SECONDARY}",
        border_style=BORDER_INACTIVE,
    )
    table.add_column("", width=2, no_wrap=True)
    table.add_column("IP", width=15, no_wrap=True)
    table.add_column("Hostname", ratio=3, no_wrap=True, overflow="ellipsis")
    table.add_column("Vendor", ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column("Conf", width=8, no_wrap=True, justify="right")

    for index, device in enumerate(page_devices):
        selected = index == selected_in_page
        confidence = live_confidence(device)
        enriched = update_count(device) > 1 or bool(device.get("os"))
        hostname = str(device.get("hostname") or device.get("sysName") or "unknown")
        vendor = str(device.get("vendor") or "unknown")
        row_bg = f"on {SURFACE_SELECTED}" if selected else ""
        table.add_row(
            Text("▸" if selected else " ", style=f"bold {ACCENT}"),
            Text(str(device.get("ip", "?.?.?.?")), style=f"bold {ACCENT}"),
            Text(hostname, style=TEXT_PRIMARY, overflow="ellipsis"),
            Text(vendor, style=TEXT_SECONDARY, overflow="ellipsis"),
            confidence_badge(confidence, enriched=enriched),
            style=row_bg,
        )

    return Group(Text(page_label, style=TEXT_MUTED), table)


def make_empty_live_list(summary_line: str) -> Group:
    return Group(
        Text("No live findings yet.", style=TEXT_SECONDARY),
        Text(summary_line, style=TEXT_MUTED),
    )
