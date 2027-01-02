"""Interactive full-screen Textual TUI workspace for NetDocIT."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from typing import ClassVar

from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.command import Provider
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    ContentSwitcher,
    DataTable,
    Footer,
    Input,
    ProgressBar,
    Static,
    Tree,
)

from ..backend.json_types import JsonDict
from ..backend.netaddr import is_scannable_host
from .clipboard import copy_to_clipboard
from .live_scan import (
    SORT_MODES,
    live_confidence,
    merge_live_device,
    phase_percent,
    update_count,
    visible_devices,
)
from .textual_modals import NetDocITCommandProvider, ScanConfigModal, ShortcutsModal
from .textual_models import (
    ASSET_FILTERS,
    ASSET_SORTS,
    LOG_FILTERS,
    ScanConfig,
    TuiServices,
    count_asset_categories,
    count_log_errors,
    filter_and_sort_assets,
    group_devices_by_subnet,
    open_ports_for_ip,
    parse_and_filter_logs,
    render_fleet_breakdown,
    render_host_inspector,
    render_log_detail,
    render_network_context,
    render_scan_stepper,
    render_subnet_inspector,
)
from .textual_styles import APP_CSS
from .tui_theme import (
    ACCENT,
    AMBER,
    CORAL,
    EMERALD,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    VIOLET,
    confidence_badge,
    os_style,
    severity_badge,
)
from .tui_views import is_over_budget, normalize_device

_SERVICE_ERRORS = (sqlite3.Error, OSError, RuntimeError, ValueError)
_COMPACT_WIDTH = 100
_SECONDS_PER_MINUTE = 60
_NAV_IDS: dict[str, str] = {
    "assets": "nav-assets",
    "scan": "nav-scan",
    "topology": "nav-topology",
    "logs": "nav-logs",
    "ops": "nav-ops",
}
_ASSET_HEADER_TO_SORT: dict[str, str] = {
    "ip": "ip",
    "hostname": "hostname",
    "vendor": "vendor",
    "os": "os",
}


class NetDocITApp(App[None]):
    TITLE = "NetDocIT"
    CSS = APP_CSS
    COMMANDS: ClassVar[set[type[Provider] | Callable[[], type[Provider]]]] = {
        NetDocITCommandProvider
    }
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("1", "view_assets", "Assets", show=True),
        Binding("2", "view_scan", "Scan", show=True),
        Binding("3", "view_topology", "Topology", show=True),
        Binding("4", "view_logs", "Logs", show=True),
        Binding("5", "view_ops", "Ops", show=True),
        Binding("slash", "focus_search", "Search", show=True),
        Binding("R", "start_scan", "Run Scan", show=True),
        Binding("p", "open_config", "Config", show=True),
        Binding("c", "copy_ip", "Copy IP", show=True),
        Binding("m", "copy_mac", "Copy MAC", show=True),
        Binding("e", "export_reports", "Export", show=False),
        Binding("f", "cycle_filter", "Filter", show=False),
        Binding("n", "cycle_sort", "Sort", show=False),
        Binding("t", "jump_topology", "Topology", show=False),
        Binding("x", "clear_logs", "Clear Logs", show=False),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("s", "cursor_down", "Down", show=False),
        Binding("w", "cursor_up", "Up", show=False),
        Binding("question_mark", "show_shortcuts", "Help", show=True),
        Binding("escape", "handle_escape", "Back", show=False),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(self, services: TuiServices) -> None:
        super().__init__()
        self._services = services
        self.scan_config: ScanConfig = services.initial_config
        self.active_view: str = "assets"
        self.devices: list[object] = []
        self.logs: list[object] = []
        self.subnets: list[str] = []
        self.interfaces: list[JsonDict] = []
        self.routes: list[JsonDict] = []
        self.last_discovery_summary: JsonDict | None = None

        self.asset_query: str = ""
        self.asset_filter: str = "all"
        self.asset_sort: str = "ip"
        self._displayed_assets: list[dict[str, str]] = []

        self.scan_running: bool = False
        self.live_scan_phase: str = "idle"
        self.live_scan_devices: list[JsonDict] = []
        self.live_scan_counts: dict[str, int] = {"found": 0, "enriched": 0}
        self.live_scan_sort: str = "newest"
        self.live_scan_filter: str = "all"
        self._live_scan_seq: int = 0
        self.live_scan_start: float | None = None
        self._displayed_scan: list[JsonDict] = []

        self.log_query: str = ""
        self.log_filter: str = "all"
        self._displayed_logs: list[tuple[str, str, str, str]] = []
        self._selected_topology_record: dict[str, str] | None = None

    def compose(self) -> ComposeResult:
        yield from self._compose_topbar()
        with Horizontal(id="workspace"):
            yield from self._compose_nav()
            with ContentSwitcher(initial="assets", id="main-switcher"):
                yield from self._compose_assets_view()
                yield from self._compose_scan_view()
                yield from self._compose_topology_view()
                yield from self._compose_logs_view()
                yield from self._compose_ops_view()
        yield Footer()

    def _compose_topbar(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            brand = Text()
            brand.append("■ ", style=f"bold {ACCENT}")
            brand.append("NetDocIT", style=f"bold {TEXT_PRIMARY}")
            yield Static(brand, id="brand-box")
            yield Static("IDLE", id="status-pill")
            yield Static("", id="topbar-spacer")
            yield Button("/ Search or Ctrl+P Commands", id="topbar-search-hint")
            yield Button(f"Profile: {self.scan_config.profile}", id="btn-profile")
            yield Button("Start Scan", id="btn-scan-primary")

    def _compose_nav(self) -> ComposeResult:
        with Vertical(id="nav-rail"):
            yield Button("1 Assets", id="nav-assets", classes="nav-item active")
            yield Button("2 Live Scan", id="nav-scan", classes="nav-item")
            yield Button("3 Topology", id="nav-topology", classes="nav-item")
            yield Button("4 Audit Logs", id="nav-logs", classes="nav-item")
            yield Button("5 Reports & Ops", id="nav-ops", classes="nav-item")
            yield Static("", id="nav-spacer")
            yield Button("? Shortcuts", id="nav-help", classes="nav-item")
            yield Static("", id="nav-meta")

    def _compose_assets_view(self) -> ComposeResult:
        with Vertical(id="assets", classes="view-root"):
            with Horizontal(classes="telemetry-strip"):
                yield Static("", id="assets-telemetry", classes="telemetry-text")
                yield Button("Export", id="btn-quick-export", classes="ghost-btn")
            yield Static("", id="budget-warning", classes="budget-banner")
            with Vertical(id="empty-assets-box"):
                yield Static(
                    "No hosts discovered yet. Run a discovery scan to map local subnets.",
                    id="empty-assets-text",
                )
                with Horizontal(id="empty-assets-actions"):
                    yield Button("Start Discovery Scan", id="btn-empty-scan", classes="primary-btn")
                    yield Button("Configure Profile", id="btn-empty-config", classes="ghost-btn")
            with Horizontal(classes="toolbar"):
                yield Input(
                    placeholder="Search hosts... (/)",
                    id="asset-search",
                    classes="search-input",
                )
                yield Button("All", id="chip-all", classes="chip-btn active")
                yield Button("Win", id="chip-windows", classes="chip-btn")
                yield Button("Linux", id="chip-linux", classes="chip-btn")
                yield Button("Net", id="chip-network", classes="chip-btn")
                yield Button("App", id="chip-appliance", classes="chip-btn")
                yield Button("Sort: IP", id="btn-asset-sort", classes="chip-btn")
            with Horizontal(classes="split-pane"):
                with Vertical(classes="table-pane"):
                    yield DataTable(id="assets-table", cursor_type="row", zebra_stripes=True)
                with Vertical(classes="inspector-pane"):
                    with VerticalScroll(classes="inspector-scroll"):
                        yield Static("", id="asset-inspector")
                    with Horizontal(classes="inspector-actions"):
                        yield Button("Copy IP", id="btn-asset-copy-ip", classes="ghost-btn")
                        yield Button("Copy MAC", id="btn-asset-copy-mac", classes="ghost-btn")
                        yield Button("Topology", id="btn-asset-topo", classes="ghost-btn")

    def _compose_scan_view(self) -> ComposeResult:
        with Vertical(id="scan", classes="view-root"):
            with Vertical(id="scan-pipeline-card"):
                with Horizontal(id="scan-top-row"):
                    yield Static(render_scan_stepper("idle"), id="scan-stepper")
                    yield Button("Run Scan", id="btn-scan-run", classes="primary-btn")
                    yield Button("Config", id="btn-scan-cfg", classes="ghost-btn")
                    yield Button("Filter: all", id="btn-scan-filter", classes="ghost-btn")
                    yield Button("Sort: newest", id="btn-scan-sort", classes="ghost-btn")
                with Horizontal(id="scan-progress-row"):
                    yield ProgressBar(total=100, show_eta=False, id="scan-progress")
                yield Static("", id="scan-metrics")
            with Horizontal(classes="split-pane"):
                with Vertical(classes="table-pane"):
                    yield DataTable(id="scan-table", cursor_type="row", zebra_stripes=True)
                with Vertical(classes="inspector-pane"):
                    with VerticalScroll(classes="inspector-scroll"):
                        yield Static("", id="scan-inspector")
                    with Horizontal(classes="inspector-actions"):
                        yield Button("Copy IP", id="btn-scan-copy-ip", classes="ghost-btn")
                        yield Button("Copy MAC", id="btn-scan-copy-mac", classes="ghost-btn")
                        yield Button("Inspect", id="btn-scan-open", classes="ghost-btn")

    def _compose_topology_view(self) -> ComposeResult:
        with Vertical(id="topology", classes="view-root"):
            with Horizontal(classes="telemetry-strip"):
                yield Static("", id="topology-telemetry", classes="telemetry-text")
                yield Button("Expand All", id="btn-topo-expand", classes="ghost-btn")
                yield Button("Collapse All", id="btn-topo-collapse", classes="ghost-btn")
                yield Button("Build HTML", id="btn-topo-html", classes="ghost-btn")
            with Horizontal(classes="split-pane"):
                with Vertical(classes="table-pane"):
                    yield Tree("NetDocIT Host", id="topology-tree")
                with Vertical(classes="inspector-pane"):
                    with VerticalScroll(classes="inspector-scroll"):
                        yield Static("", id="topology-inspector")
                    with Horizontal(classes="inspector-actions"):
                        yield Button("Copy IP", id="btn-topo-copy-ip", classes="ghost-btn")
                        yield Button("Copy MAC", id="btn-topo-copy-mac", classes="ghost-btn")
                        yield Button("Inspect", id="btn-topo-open", classes="ghost-btn")

    def _compose_logs_view(self) -> ComposeResult:
        with Vertical(id="logs", classes="view-root"):
            with Horizontal(classes="toolbar"):
                yield Input(
                    placeholder="Filter logs by message or source... (/)",
                    id="log-search",
                    classes="search-input",
                )
                yield Button("All", id="log-chip-all", classes="chip-btn active")
                yield Button("Warn+", id="log-chip-warn", classes="chip-btn")
                yield Button("Errors", id="log-chip-error", classes="chip-btn")
                yield Button("Clear Logs", id="btn-logs-clear", classes="danger-btn")
            with Vertical(classes="table-pane"):
                yield DataTable(id="logs-table", cursor_type="row", zebra_stripes=True)
            with VerticalScroll(id="log-detail-box"):
                yield Static("", id="log-detail")

    def _compose_ops_view(self) -> ComposeResult:
        with Vertical(id="ops", classes="view-root"):
            with Horizontal(id="ops-actions-bar"):
                yield Button("Export Reports", id="btn-ops-export", classes="primary-btn")
                yield Button("Build Topology HTML", id="btn-ops-topo", classes="ghost-btn")
                yield Button("Update Vendor DB", id="btn-ops-vendors", classes="ghost-btn")
                yield Button("Configure Scan", id="btn-ops-config", classes="ghost-btn")
                yield Button("Refresh DB", id="btn-ops-refresh", classes="ghost-btn")
            with Horizontal(classes="split-pane"):
                with VerticalScroll(classes="ops-panel"):
                    yield Static("", id="ops-fleet")
                with VerticalScroll(classes="ops-panel", id="ops-right-panel"):
                    yield Static("", id="ops-network")

    def on_mount(self) -> None:
        self._init_tables()
        self.load_all_data()
        self._apply_responsive_class(self.size.width)
        self.query_one("#assets-table", DataTable).focus()

    def on_resize(self, event: events.Resize) -> None:
        self._apply_responsive_class(event.size.width)

    def _apply_responsive_class(self, width: int) -> None:
        compact = width < _COMPACT_WIDTH
        self.screen.set_class(compact, "compact")
        if compact:
            self.query_one("#nav-assets", Button).label = "1 Assets"
            self.query_one("#nav-scan", Button).label = "2 Scan"
            self.query_one("#nav-topology", Button).label = "3 Topo"
            self.query_one("#nav-logs", Button).label = "4 Logs"
            self.query_one("#nav-ops", Button).label = "5 Ops"
            self.query_one("#nav-help", Button).label = "? Help"
        else:
            err_count = count_log_errors(self.logs)
            self.query_one("#nav-assets", Button).label = f"1 Assets ({len(self.devices)})"
            self.query_one("#nav-scan", Button).label = (
                "2 Live Scan ●" if self.scan_running else "2 Live Scan"
            )
            self.query_one("#nav-topology", Button).label = "3 Topology"
            self.query_one("#nav-logs", Button).label = (
                f"4 Logs ({err_count}!)" if err_count > 0 else "4 Audit Logs"
            )
            self.query_one("#nav-ops", Button).label = "5 Reports & Ops"
            self.query_one("#nav-help", Button).label = "? Shortcuts"

    def _init_tables(self) -> None:
        assets = self.query_one("#assets-table", DataTable)
        assets.add_column("IP Address", key="ip", width=15)
        assets.add_column("Hostname", key="hostname")
        assets.add_column("Vendor", key="vendor")
        assets.add_column("System / OS", key="os")

        scan = self.query_one("#scan-table", DataTable)
        scan.add_column("IP Address", key="ip", width=15)
        scan.add_column("Hostname", key="hostname")
        scan.add_column("Vendor", key="vendor")
        scan.add_column("Conf", key="conf", width=8)

        logs = self.query_one("#logs-table", DataTable)
        logs.add_column("Time", key="time", width=9)
        logs.add_column("Level", key="level", width=7)
        logs.add_column("Source", key="source", width=12)
        logs.add_column("Message", key="message")

    def load_all_data(self) -> None:
        try:
            self.devices = list(self._services.load_devices())
            self.logs = list(self._services.load_logs())
            self.subnets = list(self._services.load_subnets())
            self.interfaces = list(self._services.load_interfaces())
            self.routes = list(self._services.load_routes())
        except _SERVICE_ERRORS as exc:
            self.notify(f"Could not read local database: {exc}", title="Database", severity="error")
        self._refresh_all_views()

    def _refresh_all_views(self) -> None:
        self._refresh_chrome()
        self._refresh_assets_view()
        self._refresh_scan_view()
        self._refresh_topology_view()
        self._refresh_logs_view()
        self._refresh_ops_view()

    def _refresh_chrome(self) -> None:
        self._apply_responsive_class(self.size.width)
        self.query_one("#btn-profile", Button).label = f"Profile: {self.scan_config.profile}"

        scan_btn = self.query_one("#btn-scan-primary", Button)
        scan_btn.label = "Scanning..." if self.scan_running else "Start Scan"
        scan_btn.set_class(self.scan_running, "running")

        pill = self.query_one("#status-pill", Static)
        pill.remove_class("scanning", "warning")
        if self.scan_running:
            pct = phase_percent(self.live_scan_phase)
            pill.update(f"SCANNING {pct}%")
            pill.add_class("scanning")
        elif is_over_budget(self.last_discovery_summary):
            pill.update("OVER BUDGET")
            pill.add_class("warning")
        else:
            pill.update("IDLE")

        meta = Text()
        if self._services.platform_name:
            meta.append(f"Host    {self._services.platform_name}\n", style=TEXT_MUTED)
        meta.append(f"Profile {self.scan_config.profile}", style=ACCENT)
        self.query_one("#nav-meta", Static).update(meta)

        for view_id, btn_id in _NAV_IDS.items():
            self.query_one(f"#{btn_id}", Button).set_class(view_id == self.active_view, "active")

    def _refresh_assets_view(self) -> None:
        counts = count_asset_categories(self.devices)
        err_count = count_log_errors(self.logs)
        subnet_count = len(group_devices_by_subnet(self.devices))
        summary_line = Text()
        summary_line.append(f"{counts['all']}", style=f"bold {TEXT_PRIMARY}")
        summary_line.append(" hosts  ", style=TEXT_SECONDARY)
        summary_line.append(f"{subnet_count}", style=f"bold {EMERALD}")
        summary_line.append(" subnets  ", style=TEXT_SECONDARY)
        summary_line.append(f"{counts['windows']}", style=f"bold {ACCENT}")
        summary_line.append(" windows  ", style=TEXT_SECONDARY)
        summary_line.append(f"{counts['network']}", style=f"bold {VIOLET}")
        summary_line.append(" network", style=TEXT_SECONDARY)
        if err_count > 0:
            summary_line.append(
                f"   {err_count} error{'s' if err_count != 1 else ''}", style=f"bold {CORAL}"
            )
        self.query_one("#assets-telemetry", Static).update(summary_line)

        budget_banner = self.query_one("#budget-warning", Static)
        if isinstance(self.last_discovery_summary, dict) and is_over_budget(
            self.last_discovery_summary
        ):
            dur = self.last_discovery_summary.get("run_duration_seconds", 0)
            limit = self.last_discovery_summary.get("script_timeout_seconds", 0)
            budget_banner.update(
                f"Last discovery exceeded its {limit}s timeout budget ({dur:.1f}s elapsed). Press P to adjust timeout."
            )
            budget_banner.add_class("visible")
        else:
            budget_banner.remove_class("visible")

        self.query_one("#empty-assets-box", Vertical).set_class(len(self.devices) == 0, "visible")

        chip_labels = {
            "all": f"All ({counts['all']})",
            "windows": f"Win ({counts['windows']})",
            "linux": f"Linux ({counts['linux']})",
            "network": f"Net ({counts['network']})",
            "appliance": f"App ({counts['appliance']})",
        }
        for key, text in chip_labels.items():
            btn = self.query_one(f"#chip-{key}", Button)
            btn.label = text
            btn.set_class(self.asset_filter == key, "active")

        self.query_one("#btn-asset-sort", Button).label = f"Sort: {self.asset_sort.upper()}"

        self._displayed_assets = filter_and_sort_assets(
            self.devices, self.asset_query, self.asset_filter, self.asset_sort
        )
        table = self.query_one("#assets-table", DataTable)
        prev_row = table.cursor_row if table.row_count > 0 else 0
        table.clear(columns=False)
        for index, rec in enumerate(self._displayed_assets):
            table.add_row(
                Text(rec["ip"], style=f"bold {ACCENT}"),
                Text(rec["hostname"], style=TEXT_PRIMARY),
                Text(rec["vendor"], style=TEXT_SECONDARY),
                Text(rec["os"], style=os_style(rec["os"])),
                key=f"{index}:{rec['ip']}",
            )
        if self._displayed_assets:
            target = min(max(prev_row, 0), len(self._displayed_assets) - 1)
            table.move_cursor(row=target, animate=False)
            self._update_asset_inspector(target)
        else:
            self._update_asset_inspector(-1)

    def _live_device_for_ip(self, ip: str) -> JsonDict | None:
        return next((item for item in self.live_scan_devices if str(item.get("ip")) == ip), None)

    def _update_asset_inspector(self, row_index: int) -> None:
        inspector = self.query_one("#asset-inspector", Static)
        if not 0 <= row_index < len(self._displayed_assets):
            inspector.update(render_host_inspector(None, self.last_discovery_summary))
            return
        record = self._displayed_assets[row_index]
        inspector.update(
            render_host_inspector(
                record,
                self.last_discovery_summary,
                live_device=self._live_device_for_ip(record["ip"]),
            )
        )

    def _refresh_scan_view(self) -> None:
        pct = phase_percent(self.live_scan_phase)
        self.query_one("#scan-stepper", Static).update(render_scan_stepper(self.live_scan_phase))
        self.query_one("#scan-progress", ProgressBar).update(progress=pct)

        elapsed_str = ""
        if self.live_scan_start is not None:
            secs = max(0.0, time.monotonic() - self.live_scan_start)
            elapsed_str = (
                f"{secs:.0f}s elapsed"
                if secs < _SECONDS_PER_MINUTE
                else f"{secs / _SECONDS_PER_MINUTE:.1f}m elapsed"
            )
        metrics = Text()
        metrics.append("Found ", style=TEXT_MUTED)
        metrics.append(str(self.live_scan_counts["found"]), style=f"bold {EMERALD}")
        metrics.append("   Enriched ", style=TEXT_MUTED)
        metrics.append(str(self.live_scan_counts["enriched"]), style=f"bold {VIOLET}")
        metrics.append("   Profile ", style=TEXT_MUTED)
        metrics.append(self.scan_config.profile, style=f"bold {ACCENT}")
        if elapsed_str:
            metrics.append(f"   {elapsed_str}", style=TEXT_MUTED)
        self.query_one("#scan-metrics", Static).update(metrics)
        self.query_one("#btn-scan-filter", Button).label = f"Filter: {self.live_scan_filter}"
        self.query_one("#btn-scan-sort", Button).label = f"Sort: {self.live_scan_sort}"

        self._displayed_scan = visible_devices(
            self.live_scan_devices, self.live_scan_filter, self.live_scan_sort
        )
        table = self.query_one("#scan-table", DataTable)
        prev_row = table.cursor_row if table.row_count > 0 else 0
        table.clear(columns=False)
        for index, device in enumerate(self._displayed_scan):
            conf = live_confidence(device)
            enriched = update_count(device) > 1 or bool(device.get("os"))
            host = str(device.get("hostname") or device.get("sysName") or "unknown")
            vendor = str(device.get("vendor") or "unknown")
            table.add_row(
                Text(str(device.get("ip", "?.?.?.?")), style=f"bold {ACCENT}"),
                Text(host, style=TEXT_PRIMARY),
                Text(vendor, style=TEXT_SECONDARY),
                confidence_badge(conf, enriched=enriched),
                key=f"{index}:{device.get('ip', index)}",
            )
        if self._displayed_scan:
            target = min(max(prev_row, 0), len(self._displayed_scan) - 1)
            table.move_cursor(row=target, animate=False)
            self._update_scan_inspector(target)
        else:
            self.query_one("#scan-inspector", Static).update(
                Text(
                    "Press R or click Run Scan to stream live discovery findings.", style=TEXT_MUTED
                )
            )

    def _update_scan_inspector(self, row_index: int) -> None:
        inspector = self.query_one("#scan-inspector", Static)
        if not 0 <= row_index < len(self._displayed_scan):
            inspector.update(render_host_inspector(None, self.last_discovery_summary))
            return
        device = self._displayed_scan[row_index]
        inspector.update(
            render_host_inspector(
                normalize_device(device), self.last_discovery_summary, live_device=device
            )
        )

    def _refresh_topology_view(self) -> None:
        groups = group_devices_by_subnet(self.devices)
        summary = Text()
        summary.append(f"{len(groups)}", style=f"bold {EMERALD}")
        summary.append(" subnets  ", style=TEXT_SECONDARY)
        summary.append(f"{len(self.devices)}", style=f"bold {TEXT_PRIMARY}")
        summary.append(" hosts  ", style=TEXT_SECONDARY)
        summary.append("Use ↑/↓ and Enter to expand subnets or inspect hosts", style=TEXT_MUTED)
        self.query_one("#topology-telemetry", Static).update(summary)

        tree = self.query_one("#topology-tree", Tree)
        tree.clear()
        tree.root.label = Text("■ NetDocIT Host", style=f"bold {ACCENT}")
        tree.root.expand()

        first_record: dict[str, str] | None = None
        for cidr, hosts in groups.items():
            branch_label = Text()
            branch_label.append(cidr, style=f"bold {EMERALD}")
            branch_label.append(f"  ({len(hosts)} hosts)", style=TEXT_MUTED)
            branch = tree.root.add(
                branch_label,
                data={"kind": "subnet", "cidr": cidr, "hosts": hosts},
                expand=True,
            )
            for rec in hosts:
                if first_record is None:
                    first_record = rec
                leaf = Text()
                leaf.append(rec["ip"], style=f"bold {os_style(rec['os'])}")
                leaf.append(f"  {rec['hostname']}", style=TEXT_PRIMARY)
                if rec["vendor"] != "Unknown":
                    leaf.append(f"  · {rec['vendor']}", style=TEXT_SECONDARY)
                ports = open_ports_for_ip(rec["ip"], self.last_discovery_summary)
                if ports:
                    leaf.append(f"  [{len(ports)} open]", style=AMBER)
                branch.add_leaf(leaf, data={"kind": "host", "record": rec})

        self._selected_topology_record = first_record
        if first_record is not None:
            self.query_one("#topology-inspector", Static).update(
                render_host_inspector(first_record, self.last_discovery_summary)
            )
        else:
            self.query_one("#topology-inspector", Static).update(
                Text("No topology mapped yet. Press R to run discovery.", style=TEXT_MUTED)
            )

    def _refresh_logs_view(self) -> None:
        for key in LOG_FILTERS:
            self.query_one(f"#log-chip-{key}", Button).set_class(self.log_filter == key, "active")

        self._displayed_logs = parse_and_filter_logs(self.logs, self.log_query, self.log_filter)
        table = self.query_one("#logs-table", DataTable)
        prev_row = table.cursor_row if table.row_count > 0 else 0
        table.clear(columns=False)
        for index, (ts, level, source, message) in enumerate(self._displayed_logs):
            table.add_row(
                Text(ts or "--:--:--", style=TEXT_MUTED),
                severity_badge(level),
                Text(source or "System", style=TEXT_SECONDARY),
                Text(message, style=TEXT_PRIMARY),
                key=f"log:{index}",
            )
        if self._displayed_logs:
            target = min(max(prev_row, 0), len(self._displayed_logs) - 1)
            table.move_cursor(row=target, animate=False)
            self.query_one("#log-detail", Static).update(
                render_log_detail(self._displayed_logs[target])
            )
        else:
            self.query_one("#log-detail", Static).update(render_log_detail(None))

    def _refresh_ops_view(self) -> None:
        self.query_one("#ops-fleet", Static).update(
            render_fleet_breakdown(self.devices, self.subnets)
        )
        self.query_one("#ops-network", Static).update(
            render_network_context(self.interfaces, self.routes, self.scan_config)
        )

    def switch_view(self, view_id: str) -> None:
        if view_id not in _NAV_IDS:
            return
        self.active_view = view_id
        self.query_one("#main-switcher", ContentSwitcher).current = view_id
        self._refresh_chrome()
        focus_targets = {
            "assets": "#assets-table",
            "scan": "#scan-table",
            "topology": "#topology-tree",
            "logs": "#logs-table",
            "ops": "#btn-ops-export",
        }
        target_id = focus_targets.get(view_id)
        if target_id:
            self.query_one(target_id).focus()

    def action_view_assets(self) -> None:
        self.switch_view("assets")

    def action_view_scan(self) -> None:
        self.switch_view("scan")

    def action_view_topology(self) -> None:
        self.switch_view("topology")

    def action_view_logs(self) -> None:
        self.switch_view("logs")

    def action_view_ops(self) -> None:
        self.switch_view("ops")

    def action_show_shortcuts(self) -> None:
        self.push_screen(ShortcutsModal())

    def action_focus_search(self) -> None:
        if self.active_view == "logs":
            self.query_one("#log-search", Input).focus()
            return
        if self.active_view != "assets":
            self.switch_view("assets")
        self.query_one("#asset-search", Input).focus()

    def action_handle_escape(self) -> None:
        focused = self.focused
        if isinstance(focused, Input):
            if focused.id == "asset-search":
                self.query_one("#assets-table", DataTable).focus()
                return
            if focused.id == "log-search":
                self.query_one("#logs-table", DataTable).focus()
                return
        if self.active_view == "assets" and (self.asset_query or self.asset_filter != "all"):
            self.asset_query = ""
            self.asset_filter = "all"
            self.query_one("#asset-search", Input).value = ""
            self._refresh_assets_view()
            return
        if self.active_view == "logs" and (self.log_query or self.log_filter != "all"):
            self.log_query = ""
            self.log_filter = "all"
            self.query_one("#log-search", Input).value = ""
            self._refresh_logs_view()
            return
        if self.active_view != "assets":
            self.switch_view("assets")

    def action_cursor_down(self) -> None:
        if self.active_view == "assets":
            self.query_one("#assets-table", DataTable).action_cursor_down()
        elif self.active_view == "scan":
            self.query_one("#scan-table", DataTable).action_cursor_down()
        elif self.active_view == "logs":
            self.query_one("#logs-table", DataTable).action_cursor_down()
        elif self.active_view == "topology":
            self.query_one("#topology-tree", Tree).action_cursor_down()

    def action_cursor_up(self) -> None:
        if self.active_view == "assets":
            self.query_one("#assets-table", DataTable).action_cursor_up()
        elif self.active_view == "scan":
            self.query_one("#scan-table", DataTable).action_cursor_up()
        elif self.active_view == "logs":
            self.query_one("#logs-table", DataTable).action_cursor_up()
        elif self.active_view == "topology":
            self.query_one("#topology-tree", Tree).action_cursor_up()

    def _active_selected_record(self) -> dict[str, str] | None:
        if self.active_view == "assets":
            idx = self.query_one("#assets-table", DataTable).cursor_row
            if 0 <= idx < len(self._displayed_assets):
                return self._displayed_assets[idx]
        elif self.active_view == "scan":
            idx = self.query_one("#scan-table", DataTable).cursor_row
            if 0 <= idx < len(self._displayed_scan):
                return normalize_device(self._displayed_scan[idx])
        elif self.active_view == "topology":
            return self._selected_topology_record
        return None

    def _copy_field(self, field: str, label: str) -> None:
        record = self._active_selected_record()
        if record is None:
            self.notify(f"No host selected to copy {label}.", severity="warning")
            return
        value = record.get(field, "")
        if not value or value == "N/A":
            self.notify(f"{record['ip']} has no {label} recorded.", severity="warning")
            return
        if copy_to_clipboard(value):
            self.notify(f"Copied {label}: {value}", title="Clipboard")
        else:
            self.notify(f"Clipboard unavailable ({label}: {value})", severity="warning")

    def action_copy_ip(self) -> None:
        self._copy_field("ip", "IP")

    def action_copy_mac(self) -> None:
        self._copy_field("mac", "MAC")

    def action_cycle_filter(self) -> None:
        if self.active_view == "assets":
            idx = (
                ASSET_FILTERS.index(self.asset_filter) if self.asset_filter in ASSET_FILTERS else 0
            )
            self.asset_filter = ASSET_FILTERS[(idx + 1) % len(ASSET_FILTERS)]
            self._refresh_assets_view()
        elif self.active_view == "scan":
            self.live_scan_filter = "fresh" if self.live_scan_filter == "all" else "all"
            self._refresh_scan_view()
        elif self.active_view == "logs":
            idx = LOG_FILTERS.index(self.log_filter) if self.log_filter in LOG_FILTERS else 0
            self.log_filter = LOG_FILTERS[(idx + 1) % len(LOG_FILTERS)]
            self._refresh_logs_view()

    def action_cycle_sort(self) -> None:
        if self.active_view == "assets":
            idx = ASSET_SORTS.index(self.asset_sort) if self.asset_sort in ASSET_SORTS else 0
            self.asset_sort = ASSET_SORTS[(idx + 1) % len(ASSET_SORTS)]
            self._refresh_assets_view()
        elif self.active_view == "scan":
            idx = SORT_MODES.index(self.live_scan_sort) if self.live_scan_sort in SORT_MODES else 0
            self.live_scan_sort = SORT_MODES[(idx + 1) % len(SORT_MODES)]
            self._refresh_scan_view()

    def jump_to_host_ip(self, ip: str) -> None:
        self.asset_query = ""
        self.asset_filter = "all"
        self.query_one("#asset-search", Input).value = ""
        self.switch_view("assets")
        self._refresh_assets_view()
        table = self.query_one("#assets-table", DataTable)
        for idx, rec in enumerate(self._displayed_assets):
            if rec["ip"] == ip:
                table.move_cursor(row=idx, animate=False)
                self._update_asset_inspector(idx)
                return

    def action_jump_topology(self) -> None:
        record = self._active_selected_record()
        self.switch_view("topology")
        if record is not None:
            self._selected_topology_record = record
            self.query_one("#topology-inspector", Static).update(
                render_host_inspector(record, self.last_discovery_summary)
            )

    def action_open_config(self) -> None:
        def _on_dismiss(result: tuple[ScanConfig, bool] | None) -> None:
            if result is None:
                return
            new_config, should_start = result
            self.scan_config = new_config
            self._refresh_chrome()
            self._refresh_ops_view()
            self.notify(f"Scan profile set to {new_config.profile}.", title="Configuration")
            if should_start:
                self.action_start_scan()

        self.push_screen(ScanConfigModal(self.scan_config), _on_dismiss)

    def action_start_scan(self) -> None:
        if self.scan_running:
            self.switch_view("scan")
            self.notify("Discovery scan is already running.", severity="warning")
            return
        self.scan_running = True
        self.live_scan_phase = "starting"
        self.live_scan_devices = []
        self.live_scan_counts = {"found": 0, "enriched": 0}
        self._live_scan_seq = 0
        self.live_scan_start = time.monotonic()
        self.switch_view("scan")
        self._refresh_chrome()
        self._refresh_scan_view()
        self._run_scan_worker(self.scan_config)

    def _merge_live_items(self, items: object, source_tag: str) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if isinstance(item, dict) and is_scannable_host(item.get("ip")):
                self._live_scan_seq += 1
                merge_live_device(self.live_scan_devices, item, source_tag, self._live_scan_seq)

    def _apply_live_event(self, event: str, payload: JsonDict) -> None:
        if event == "phase":
            self.live_scan_phase = str(payload.get("state", "running"))
        elif event == "scan_targets_found":
            self._merge_live_items(payload.get("targets"), "icmp")
            self.live_scan_counts["found"] = len(self.live_scan_devices)
        elif event == "host_details_ready":
            self._merge_live_items(payload.get("host_data"), "wmi")
            self._merge_live_items(payload.get("snmp_data"), "snmp")
            self.live_scan_counts["enriched"] = len(self.live_scan_devices)
        elif event == "scan_completed":
            summary = payload.get("summary")
            if isinstance(summary, dict):
                self.last_discovery_summary = summary
            self.live_scan_phase = "completed"
        self._refresh_chrome()
        self._refresh_scan_view()

    def _finish_scan(self, summary: JsonDict | None, error: str | None) -> None:
        self.scan_running = False
        self.live_scan_start = None
        if error is not None:
            self.live_scan_phase = "idle"
            self.load_all_data()
            self.notify(f"Discovery failed: {error}", title="Scan Error", severity="error")
            return
        if isinstance(summary, dict):
            self.last_discovery_summary = summary
        self.live_scan_phase = "completed"
        self.load_all_data()
        if is_over_budget(self.last_discovery_summary):
            self.notify(
                "Discovery finished after exceeding its timeout budget.",
                title="Budget Exceeded",
                severity="warning",
            )
        else:
            self.notify(
                f"Discovery complete. {len(self.devices)} hosts in inventory.",
                title="Scan Complete",
            )

    @work(thread=True, exclusive=True)
    def _run_scan_worker(self, config: ScanConfig) -> None:
        def _on_event(event_name: str, payload: JsonDict) -> None:
            self.call_from_thread(self._apply_live_event, event_name, payload)

        def _on_log(_message: str) -> None:
            return

        try:
            summary = self._services.run_scan(config, _on_event, _on_log)
        except _SERVICE_ERRORS as exc:
            self.call_from_thread(self._finish_scan, None, str(exc))
            return
        self.call_from_thread(self._finish_scan, summary, None)

    @work(thread=True)
    def _run_ops_task(self, title: str, task: Callable[[], str]) -> None:
        try:
            message = task()
        except _SERVICE_ERRORS as exc:
            self.call_from_thread(self.notify, str(exc), title=title, severity="error")
            return
        self.call_from_thread(self.load_all_data)
        self.call_from_thread(self.notify, message, title=title)

    def action_export_reports(self) -> None:
        def _task() -> str:
            count = self._services.export_reports()
            return f"Wrote REPORT.md, inventory.html, and inventory.json ({count} hosts)."

        self._run_ops_task("Reports Exported", _task)

    def action_build_topology(self) -> None:
        def _task() -> str:
            path = self._services.build_topology()
            return f"Updated topology map at {path}."

        self._run_ops_task("Topology Updated", _task)

    def action_update_vendors(self) -> None:
        self._run_ops_task("Vendor Database", self._services.update_vendors)

    def action_refresh_data(self) -> None:
        self.load_all_data()
        self.notify(
            f"Reloaded {len(self.devices)} hosts and {len(self.logs)} logs.", title="Refreshed"
        )

    def action_clear_logs(self) -> None:
        try:
            self._services.clear_logs()
        except _SERVICE_ERRORS as exc:
            self.notify(f"Could not clear logs: {exc}", severity="error")
            return
        self.load_all_data()
        self.notify("Cleared stored audit logs.", title="Audit Logs")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "asset-search":
            self.asset_query = event.value
            self._refresh_assets_view()
        elif event.input.id == "log-search":
            self.log_query = event.value
            self._refresh_logs_view()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        table_id = event.data_table.id
        if table_id == "assets-table":
            self._update_asset_inspector(event.cursor_row)
        elif table_id == "scan-table":
            self._update_scan_inspector(event.cursor_row)
        elif table_id == "logs-table" and 0 <= event.cursor_row < len(self._displayed_logs):
            self.query_one("#log-detail", Static).update(
                render_log_detail(self._displayed_logs[event.cursor_row])
            )

    def on_data_table_header_selected(self, event: DataTable.HeaderSelected) -> None:
        if event.data_table.id != "assets-table":
            return
        col_key = str(event.column_key.value or "")
        sort_key = _ASSET_HEADER_TO_SORT.get(col_key)
        if sort_key:
            self.asset_sort = sort_key
            self._refresh_assets_view()

    def on_tree_node_highlighted(self, event: Tree.NodeHighlighted[object]) -> None:
        data = event.node.data
        inspector = self.query_one("#topology-inspector", Static)
        if not isinstance(data, dict):
            self._selected_topology_record = None
            return
        if data.get("kind") == "host" and isinstance(data.get("record"), dict):
            rec = data["record"]
            self._selected_topology_record = rec
            inspector.update(render_host_inspector(rec, self.last_discovery_summary))
        elif data.get("kind") == "subnet":
            self._selected_topology_record = None
            cidr = str(data.get("cidr") or "")
            hosts = data.get("hosts")
            host_list = hosts if isinstance(hosts, list) else []
            inspector.update(render_subnet_inspector(cidr, host_list, self.routes))

    def _expand_topology(self, *, expand: bool) -> None:
        tree = self.query_one("#topology-tree", Tree)
        for child in tree.root.children:
            if expand:
                child.expand()
            else:
                child.collapse()

    def _handle_nav_button(self, button_id: str) -> bool:
        nav_map = {
            "nav-assets": "assets",
            "nav-scan": "scan",
            "nav-topology": "topology",
            "nav-logs": "logs",
            "nav-ops": "ops",
        }
        if button_id in nav_map:
            self.switch_view(nav_map[button_id])
            return True
        if button_id.startswith("chip-"):
            self.asset_filter = button_id.removeprefix("chip-")
            self._refresh_assets_view()
            return True
        if button_id.startswith("log-chip-"):
            self.log_filter = button_id.removeprefix("log-chip-")
            self._refresh_logs_view()
            return True
        return False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if self._handle_nav_button(bid):
            return
        actions: dict[str, Callable[[], None]] = {
            "nav-help": self.action_show_shortcuts,
            "topbar-search-hint": self.action_focus_search,
            "btn-profile": self.action_open_config,
            "btn-scan-primary": self.action_start_scan,
            "btn-empty-scan": self.action_start_scan,
            "btn-empty-config": self.action_open_config,
            "btn-quick-export": self.action_export_reports,
            "btn-asset-sort": self.action_cycle_sort,
            "btn-asset-copy-ip": self.action_copy_ip,
            "btn-asset-copy-mac": self.action_copy_mac,
            "btn-asset-topo": self.action_jump_topology,
            "btn-scan-run": self.action_start_scan,
            "btn-scan-cfg": self.action_open_config,
            "btn-scan-filter": self.action_cycle_filter,
            "btn-scan-sort": self.action_cycle_sort,
            "btn-scan-copy-ip": self.action_copy_ip,
            "btn-scan-copy-mac": self.action_copy_mac,
            "btn-scan-open": self._open_selected_scan_in_assets,
            "btn-topo-expand": lambda: self._expand_topology(expand=True),
            "btn-topo-collapse": lambda: self._expand_topology(expand=False),
            "btn-topo-html": self.action_build_topology,
            "btn-topo-copy-ip": self.action_copy_ip,
            "btn-topo-copy-mac": self.action_copy_mac,
            "btn-topo-open": self._open_selected_topology_in_assets,
            "btn-logs-clear": self.action_clear_logs,
            "btn-ops-export": self.action_export_reports,
            "btn-ops-topo": self.action_build_topology,
            "btn-ops-vendors": self.action_update_vendors,
            "btn-ops-config": self.action_open_config,
            "btn-ops-refresh": self.action_refresh_data,
        }
        handler = actions.get(bid)
        if handler is not None:
            handler()

    def _open_selected_scan_in_assets(self) -> None:
        record = self._active_selected_record()
        if record is not None:
            self.jump_to_host_ip(record["ip"])

    def _open_selected_topology_in_assets(self) -> None:
        if self._selected_topology_record is not None:
            self.jump_to_host_ip(self._selected_topology_record["ip"])


def run_textual_dashboard(services: TuiServices) -> None:
    NetDocITApp(services).run()
