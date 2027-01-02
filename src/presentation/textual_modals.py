"""Modal dialogs and command palette provider for the NetDocIT Textual app."""

from __future__ import annotations

import math
from collections.abc import Callable
from functools import partial
from typing import ClassVar, Protocol, runtime_checkable

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import BindingType
from textual.command import DiscoveryHit, Hit, Hits, Provider
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static

from .textual_models import PROFILES, ScanConfig
from .tui_theme import ACCENT, SURFACE_PILL, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY
from .tui_views import normalize_device


@runtime_checkable
class CommandHostApp(Protocol):
    devices: list[object]

    def switch_view(self, view_id: str) -> None: ...
    def action_start_scan(self) -> None: ...
    def action_open_config(self) -> None: ...
    def action_export_reports(self) -> None: ...
    def action_build_topology(self) -> None: ...
    def action_update_vendors(self) -> None: ...
    def action_refresh_data(self) -> None: ...
    def action_clear_logs(self) -> None: ...
    def action_copy_ip(self) -> None: ...
    def action_copy_mac(self) -> None: ...
    def jump_to_host_ip(self, ip: str) -> None: ...


def _parse_optional_timeout(raw: str) -> tuple[float | None, str | None]:
    if not raw:
        return None, None
    try:
        parsed = float(raw)
    except ValueError:
        return None, "Timeout must be a positive number of seconds."
    if not math.isfinite(parsed) or parsed <= 0:
        return None, "Timeout must be a positive number of seconds."
    return parsed, None


class ScanConfigModal(ModalScreen[tuple[ScanConfig, bool] | None]):
    BINDINGS: ClassVar[list[BindingType]] = [("escape", "cancel", "Cancel")]

    def __init__(self, current: ScanConfig) -> None:
        super().__init__()
        self._current = current

    def compose(self) -> ComposeResult:
        timeout_value = (
            f"{self._current.timeout_seconds:g}"
            if self._current.timeout_seconds is not None
            else ""
        )
        with Vertical(id="modal-card"):
            yield Label("Scan Configuration", classes="modal-title")
            yield Label("Discovery Profile", classes="field-label")
            yield Select(
                [(name.capitalize(), name) for name in PROFILES],
                value=self._current.profile if self._current.profile in PROFILES else "balanced",
                allow_blank=False,
                id="cfg-profile",
            )
            yield Label("Timeout Budget (seconds, optional)", classes="field-label")
            yield Input(
                value=timeout_value,
                placeholder="Leave blank for profile default",
                id="cfg-timeout",
            )
            yield Label("SNMP Community Override (optional)", classes="field-label")
            yield Input(
                value=self._current.community or "",
                placeholder="Leave blank to use configured community",
                password=True,
                id="cfg-community",
            )
            yield Static("", id="modal-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="cfg-cancel", classes="ghost-btn")
                yield Button("Save", id="cfg-save", classes="ghost-btn")
                yield Button("Start Scan", id="cfg-start", classes="primary-btn")

    def action_cancel(self) -> None:
        self.dismiss(None)

    def _build_config(self) -> ScanConfig | None:
        profile_val = self.query_one("#cfg-profile", Select).value
        profile = str(profile_val) if profile_val in PROFILES else "balanced"
        timeout_val, error_msg = _parse_optional_timeout(
            self.query_one("#cfg-timeout", Input).value.strip()
        )
        err = self.query_one("#modal-error", Static)
        if error_msg is not None:
            err.update(error_msg)
            err.add_class("visible")
            return None
        err.remove_class("visible")
        community_raw = self.query_one("#cfg-community", Input).value.strip()
        return ScanConfig(
            profile=profile,
            timeout_seconds=timeout_val,
            community=community_raw or None,
        )

    def on_input_submitted(self, _event: Input.Submitted) -> None:
        config = self._build_config()
        if config is not None:
            self.dismiss((config, False))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cfg-cancel":
            self.dismiss(None)
            return
        config = self._build_config()
        if config is None:
            return
        self.dismiss((config, event.button.id == "cfg-start"))


class ShortcutsModal(ModalScreen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [
        ("escape", "close", "Close"),
        ("question_mark", "close", "Close"),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(id="shortcuts-card"):
            yield Label("Keyboard & Mouse Shortcuts", classes="modal-title")
            yield Static(self._render_grid())
            with Horizontal(classes="modal-buttons"):
                yield Button("Close", id="shortcuts-close", classes="primary-btn")

    def action_close(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "shortcuts-close":
            self.dismiss(None)

    @staticmethod
    def _section(title: str, rows: tuple[tuple[str, str], ...]) -> Table:
        table = Table.grid(expand=True, padding=(0, 1))
        table.add_column(width=10, no_wrap=True)
        table.add_column(ratio=1)
        table.add_row(Text(title, style=f"bold {TEXT_SECONDARY}"), Text(""))
        for key, label in rows:
            pill = Text()
            pill.append(f" {key} ", style=f"bold {ACCENT} on {SURFACE_PILL}")
            table.add_row(pill, Text(label, style=TEXT_PRIMARY))
        return table

    def _render_grid(self) -> Table:
        grid = Table.grid(expand=True, padding=(1, 2))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)
        grid.add_row(
            self._section(
                "NAVIGATION",
                (
                    ("1 - 5", "Switch workspace view"),
                    ("↑/↓ j/k", "Move row or tree selection"),
                    ("PgUp/Dn", "Page through tables"),
                    ("Ctrl+P", "Open fuzzy Command Palette"),
                    ("?", "Toggle shortcuts overlay"),
                    ("Q", "Quit NetDocIT"),
                ),
            ),
            self._section(
                "ASSETS & SEARCH",
                (
                    ("/", "Focus live search input"),
                    ("Esc", "Blur search / clear filter"),
                    ("F", "Cycle OS or log severity filter"),
                    ("N", "Cycle sort order"),
                    ("C / M", "Copy selected IP or MAC"),
                    ("T", "Jump to host in Topology"),
                ),
            ),
        )
        grid.add_row(
            self._section(
                "DISCOVERY & ACTIONS",
                (
                    ("Shift+R", "Start or re-run discovery"),
                    ("P", "Open Scan Config modal"),
                    ("E", "Export MD, HTML, and JSON"),
                    ("Click", "Select rows, tabs, or buttons"),
                ),
            ),
            self._section(
                "TOPOLOGY & LOGS",
                (
                    ("Enter", "Expand/collapse subnet node"),
                    ("← / →", "Collapse / expand tree node"),
                    ("X", "Clear audit logs (in Logs)"),
                    ("Mouse", "Scroll any table or inspector"),
                ),
            ),
        )
        grid.add_row(
            Text(
                "Tip: Press Ctrl+P and type any IP or hostname to jump directly to it.",
                style=TEXT_MUTED,
            ),
            Text(""),
        )
        return grid


class NetDocITCommandProvider(Provider):
    def _static_commands(
        self, host: CommandHostApp
    ) -> tuple[tuple[str, str, Callable[[], None]], ...]:
        return (
            (
                "Scan: Start Discovery Scan",
                "Run network discovery with active profile",
                host.action_start_scan,
            ),
            (
                "Scan: Configure Profile, Timeout & SNMP",
                "Change scan profile or timeout budget",
                host.action_open_config,
            ),
            (
                "Export: Write Reports (MD, HTML, JSON)",
                "Generate REPORT.md, inventory.html, inventory.json",
                host.action_export_reports,
            ),
            (
                "Topology: Build HTML Map",
                "Regenerate interactive topology.html",
                host.action_build_topology,
            ),
            (
                "Vendors: Update OUI Database",
                "Refresh vendor lookup database",
                host.action_update_vendors,
            ),
            (
                "Data: Refresh from SQLite Database",
                "Reload devices, subnets, routes, and logs",
                host.action_refresh_data,
            ),
            (
                "Copy: Selected Host IP",
                "Copy highlighted IP address to clipboard",
                host.action_copy_ip,
            ),
            (
                "Copy: Selected Host MAC",
                "Copy highlighted MAC address to clipboard",
                host.action_copy_mac,
            ),
            ("Logs: Clear Audit Logs", "Remove stored audit log rows", host.action_clear_logs),
            (
                "View: Assets Inventory",
                "Switch to Assets table and inspector",
                partial(host.switch_view, "assets"),
            ),
            (
                "View: Live Discovery",
                "Switch to Live Scan pipeline",
                partial(host.switch_view, "scan"),
            ),
            (
                "View: Topology Tree",
                "Switch to interactive Subnet Topology",
                partial(host.switch_view, "topology"),
            ),
            (
                "View: Audit Logs",
                "Switch to filterable Audit Logs",
                partial(host.switch_view, "logs"),
            ),
            (
                "View: Reports & Ops",
                "Switch to Reports, Fleet Breakdown & Network Context",
                partial(host.switch_view, "ops"),
            ),
        )

    async def discover(self) -> Hits:
        if not isinstance(self.app, CommandHostApp):
            return
        for title, help_text, callback in self._static_commands(self.app)[:6]:
            yield DiscoveryHit(title, callback, help=help_text)

    async def search(self, query: str) -> Hits:
        if not isinstance(self.app, CommandHostApp):
            return
        matcher = self.matcher(query)
        for title, help_text, callback in self._static_commands(self.app):
            score = matcher.match(title)
            if score > 0:
                yield Hit(score, matcher.highlight(title), callback, help=help_text)
        for item in self.app.devices:
            record = normalize_device(item)
            label = f"Host: {record['ip']}  {record['hostname']}  ({record['vendor']})"
            score = matcher.match(label)
            if score > 0:
                yield Hit(
                    score,
                    matcher.highlight(label),
                    partial(self.app.jump_to_host_ip, record["ip"]),
                    help=f"Inspect {record['os']} host in Assets",
                )
