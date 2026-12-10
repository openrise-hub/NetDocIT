"""Stateless Rich renderables for the dashboard frame, menu, inventory, and logs views."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from rich.console import Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..backend.json_types import JsonDict
from .live_scan import live_confidence, live_device_label, update_count

ViewState = Literal["MENU", "SCANNING", "INVENTORY", "LOGS"]

INVENTORY_PAGE_ROWS = 20
_HIGH_CONFIDENCE = 0.80
_MEDIUM_CONFIDENCE = 0.50
_STATUS_LABELS: dict[str, str] = {
    "SCANNING": "[bold blink yellow]SCANNING[/bold blink yellow]",
    "INVENTORY": "[bold cyan]INVENTORY[/bold cyan]",
    "LOGS": "[bold blue]AUDIT[/bold blue]",
}
_FOOTER_HINTS: dict[str, str] = {
    "INVENTORY": "[W/S] Scroll | [ : PgUp | ] : PgDn | Esc: Back | Q: Quit",
    "SCANNING": "[W/S] Select | N: Sort | F: Filter | [ : PgUp | ] : PgDn | C: Copy IP | M: Copy MAC | I: Inventory | Esc: Back | Q: Quit",
    "LOGS": "Esc: Back | Q: Quit",
}


def is_over_budget(summary: JsonDict | None) -> bool:
    return isinstance(summary, dict) and summary.get("scan_completion_state") == "budget_exceeded"


def make_frame() -> Layout:
    frame = Layout()
    frame.split_column(
        Layout(name="header", size=3), Layout(name="body"), Layout(name="footer", size=1)
    )
    frame["body"].split_row(Layout(name="sidebar", size=25), Layout(name="main", ratio=1))
    return frame


def make_header(state: ViewState, summary: JsonDict | None) -> Panel:
    status = _STATUS_LABELS.get(state, "[bold green]IDLE[/bold green]")
    if state == "MENU" and is_over_budget(summary):
        status = "[bold red]OVER BUDGET[/bold red]"
    return Panel(
        Layout(f" [bold cyan]NetDocIT[/bold cyan] | {status} "),
        title=f"[dim]{datetime.now().strftime('%H:%M:%S')}[/dim]",
        title_align="right",
        style="white on blue",
    )


def make_sidebar(state: ViewState) -> Panel:
    def item(view: ViewState, label: str) -> str:
        return f"{'[reverse]' if state == view else ''}{label}\n"

    menu = (
        item("MENU", "[bold green]1.[/bold green] Start Discovery")
        + item("INVENTORY", "[bold cyan]2.[/bold cyan] Device List")
        + item("LOGS", "[bold blue]3.[/bold blue] Audit Logs")
        + "\n[bold red]Q.[/bold red] Quit"
    )
    return Panel(menu, title="[bold]Menu[/bold]", border_style="blue")


def footer_hints(state: ViewState) -> str:
    return f"[dim] {_FOOTER_HINTS.get(state, '1-3: Select View | Q: Quit')} [/dim]"


def make_menu_panel(summary: JsonDict | None) -> Panel:
    warning = ""
    if summary is not None and is_over_budget(summary):  # narrows summary for the reads below
        duration = summary.get("run_duration_seconds", 0)
        limit = summary.get("script_timeout_seconds", 0)
        warning = (
            "[bold yellow]Last discovery exceeded its timeout budget.[/bold yellow]\n"
            f"[dim]{duration:.1f}s ran against a {limit}s limit.[/dim]\n\n"
        )
    return Panel(
        f"\n\n{warning}[dim]Select an option to begin. Your environment will be mapped in real-time.[/dim]",
        title="Dashboard",
        border_style="dim",
    )


def _cell(value: object) -> str | None:
    return value if value is None or isinstance(value, str) else str(value)


def _inventory_row(device: object) -> tuple[str | None, ...]:
    """Inventory cells for a live-scan dict or a stored ``(ip, mac, host, os, vendor)`` row."""
    if isinstance(device, dict):
        return (
            _cell(device.get("ip", "?.?.?.?")),
            _cell(device.get("mac", "N/A")),
            _cell(device.get("vendor", "Unknown")),
            f"{device.get('type', 'Device')} ({device.get('os', 'Unknown')})",
        )
    row = tuple(device) if isinstance(device, (tuple, list)) else ()

    def at(index: int, default: str) -> object:
        return row[index] if len(row) > index else default

    return (
        _cell(at(0, "?.?.?.?")),
        _cell(at(1, "N/A")),
        _cell(at(4, "Unknown")),
        f"Device ({at(3, 'Unknown')})",
    )


def make_inventory_panel(devices: list[object], scroll_index: int) -> Panel:
    table = Table(box=None, expand=True)
    table.add_column("IP Address", style="bold cyan")
    table.add_column("MAC")
    table.add_column("Vendor", style="dim")
    table.add_column("System / OS", style="green")
    page = devices[scroll_index : scroll_index + INVENTORY_PAGE_ROWS]
    for device in page:
        table.add_row(*_inventory_row(device))
    title = f"[bold cyan]Inventory ({scroll_index + 1}-{scroll_index + len(page)} of {len(devices)})[/bold cyan]"
    return Panel(table, title=title, border_style="cyan")


def make_logs_panel(log_buffer: list[str]) -> Panel:
    table = Table(box=None, expand=True)
    table.add_column("Level", style="dim", width=10)
    table.add_column("Message")
    for line in log_buffer:
        level, message = "info", line
        if "]" in line:
            head, tail = line.split("]", 1)
            level, message = head.replace("[", "").strip().lower(), tail.strip()
        table.add_row(f"[{level}]", message)
    return Panel(table, title="audit logs", border_style="blue")


def _row_style(confidence: float, *, selected: bool) -> str:
    if confidence >= _HIGH_CONFIDENCE:
        color = "green"
    elif confidence >= _MEDIUM_CONFIDENCE:
        color = "yellow"
    else:
        color = "red"
    return f"reverse {color}" if selected else color


def make_live_scan_list(
    page_devices: list[JsonDict], selected_in_page: int, summary_line: str, page_label: str
) -> Group:
    table = Table(box=None, expand=True)
    table.add_column("#", width=3)
    table.add_column("IP", style="bold cyan")
    table.add_column("Host / Vendor", overflow="fold")
    table.add_column("State", width=12)
    for index, device in enumerate(page_devices):
        selected = index == selected_in_page
        confidence = live_confidence(device)
        state = f"{confidence:.2f}" + (" +" if update_count(device) > 1 else "")
        table.add_row(
            ">" if selected else " ",
            str(device.get("ip", "?.?.?.?")),
            live_device_label(device),
            state,
            style=_row_style(confidence, selected=selected),
        )
    return Group(
        Text.from_markup(f"[bold]{summary_line}[/bold]"),
        Text.from_markup(f"[dim]{page_label}[/dim]"),
        Text(),
        table,
    )


def make_empty_live_list(summary_line: str) -> Group:
    return Group(
        Text.from_markup("[dim]No live findings yet.[/dim]"),
        Text.from_markup(f"[dim]{summary_line}[/dim]"),
    )
