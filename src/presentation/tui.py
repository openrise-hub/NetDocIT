"""Interactive dashboard state: view switching, live-scan selection, and key handling."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from datetime import datetime

from rich.console import Console, Group
from rich.layout import Layout
from rich.panel import Panel

from ..backend.json_types import JsonDict
from ..backend.netaddr import is_scannable_host
from .clipboard import copy_to_clipboard
from .live_scan import (
    SORT_MODES,
    device_detail_text,
    merge_live_device,
    scan_status_text,
    visible_devices,
)
from .tui_views import (
    INVENTORY_PAGE_ROWS,
    ViewState,
    footer_hints,
    make_empty_live_list,
    make_frame,
    make_header,
    make_inventory_panel,
    make_live_scan_list,
    make_logs_panel,
    make_menu_panel,
    make_sidebar,
)

_LOG_BUFFER_LIMIT = 100
_INVENTORY_STEP = 5
_INVENTORY_CONTEXT_ROWS = 2


class DashboardApp:
    def __init__(self) -> None:
        self.console = Console()
        self.state: ViewState = "MENU"
        self.log_buffer: list[str] = []
        self.devices: list[object] = []
        self.live_scan_devices: list[JsonDict] = []
        self.live_scan_phase = "idle"
        self.live_scan_counts = {"found": 0, "enriched": 0}
        self.live_scan_selected_index = 0
        self.live_scan_page = 0
        self.live_scan_page_size = 20
        self.live_scan_sort_mode: str = "newest"
        self.live_scan_filter_mode: str = "all"
        self._live_scan_sequence = 0
        self.live_scan_start_time: float | None = None
        self.last_discovery_summary: JsonDict | None = None
        self.scroll_index = 0

    def add_log(self, message: str) -> None:
        self.log_buffer.append(f"[dim]{datetime.now().strftime('%H:%M:%S')}[/dim] {message}")
        if len(self.log_buffer) > _LOG_BUFFER_LIMIT:
            self.log_buffer.pop(0)

    # ---- live scan state ----------------------------------------------------

    def _merge_live_device(self, item: object, source_tag: str) -> None:
        if not isinstance(item, dict) or not is_scannable_host(item.get("ip")):
            return
        self._live_scan_sequence += 1
        merge_live_device(self.live_scan_devices, item, source_tag, self._live_scan_sequence)

    def _live_visible_devices(self) -> list[JsonDict]:
        return visible_devices(
            self.live_scan_devices, self.live_scan_filter_mode, self.live_scan_sort_mode
        )

    def _selected_live_device(self) -> tuple[JsonDict | None, list[JsonDict]]:
        visible = self._live_visible_devices()
        if not visible:
            return None, visible
        self.live_scan_selected_index = min(max(self.live_scan_selected_index, 0), len(visible) - 1)
        return visible[self.live_scan_selected_index], visible

    def move_live_selection(self, delta: int) -> None:
        visible = self._live_visible_devices()
        if not visible:
            self.live_scan_selected_index = 0
            return
        self.live_scan_selected_index = min(
            max(self.live_scan_selected_index + delta, 0), len(visible) - 1
        )
        self.live_scan_page = self.live_scan_selected_index // max(1, self.live_scan_page_size)

    def cycle_live_sort_mode(self) -> None:
        mode = self.live_scan_sort_mode
        current = SORT_MODES.index(mode) if mode in SORT_MODES else 0
        self.live_scan_sort_mode = SORT_MODES[(current + 1) % len(SORT_MODES)]
        self.live_scan_selected_index = 0

    def toggle_live_filter_mode(self) -> None:
        self.live_scan_filter_mode = "fresh" if self.live_scan_filter_mode == "all" else "all"
        self.live_scan_selected_index = 0

    def _live_summary_line(self) -> str:
        return (
            f"phase: {self.live_scan_phase} | {self.live_scan_counts['found']} found | "
            f"{self.live_scan_counts['enriched']} enriched | "
            f"sort: {self.live_scan_sort_mode} | filter: {self.live_scan_filter_mode}"
        )

    def _scan_status_text(self) -> str:
        return scan_status_text(
            self.live_scan_phase,
            self.live_scan_counts,
            (self.live_scan_sort_mode, self.live_scan_filter_mode),
            self.live_scan_start_time,
            self.last_discovery_summary,
        )

    def _selected_device_detail_text(self, device: JsonDict | None) -> str:
        return device_detail_text(device, self.last_discovery_summary)

    # ---- progress events ------------------------------------------------------

    def _on_phase(self, payload: JsonDict) -> None:
        if self.live_scan_start_time is None:
            self.live_scan_start_time = time.monotonic()
        self.live_scan_phase = str(payload.get("state", "running"))
        self.add_log(f"[bold cyan]{self.live_scan_phase.replace('_', ' ')}[/bold cyan]")

    def _on_targets_found(self, payload: JsonDict) -> None:
        targets = payload.get("targets", [])
        for target in targets if isinstance(targets, list) else []:
            self._merge_live_device(target, "icmp")
        self.live_scan_counts["found"] = len(self._live_visible_devices())
        self.scroll_index = 0
        self.live_scan_selected_index = 0
        self.add_log(
            f"[bold green]found {self.live_scan_counts['found']} responsive endpoints[/bold green]"
        )

    def _on_host_details(self, payload: JsonDict) -> None:
        for key, source in (("host_data", "wmi"), ("snmp_data", "snmp")):
            items = payload.get(key, [])
            for item in items if isinstance(items, list) else []:
                self._merge_live_device(item, source)
        self.live_scan_counts["enriched"] = len(self._live_visible_devices())
        self.add_log(
            f"[bold magenta]enriched {self.live_scan_counts['enriched']} assets[/bold magenta]"
        )

    def _on_completed(self, payload: JsonDict) -> None:
        self.live_scan_start_time = None
        summary = payload.get("summary")
        if isinstance(summary, dict):
            self.last_discovery_summary = summary
            self.devices = list(
                summary.get("snmp_data") or summary.get("host_data") or self.live_scan_devices
            )
        self.live_scan_phase = "completed"
        self.add_log("[bold green]scan completed[/bold green]")

    def apply_scan_event(self, event: str, payload: JsonDict | None = None) -> None:
        handlers: dict[str, Callable[[JsonDict], None]] = {
            "phase": self._on_phase,
            "scan_targets_found": self._on_targets_found,
            "host_details_ready": self._on_host_details,
            "scan_completed": self._on_completed,
        }
        handler = handlers.get(event)
        if handler is not None:
            handler(payload or {})

    # ---- key handling -----------------------------------------------------------

    def _total_live_pages(self) -> int:
        page_size = max(1, self.live_scan_page_size)
        return max(1, (len(self._live_visible_devices()) + page_size - 1) // page_size)

    def _change_live_page(self, delta: int) -> None:
        self.live_scan_page = min(max(self.live_scan_page + delta, 0), self._total_live_pages() - 1)
        start = self.live_scan_page * self.live_scan_page_size
        end = start + self.live_scan_page_size
        if not start <= self.live_scan_selected_index < end:
            self.live_scan_selected_index = min(start, len(self._live_visible_devices()) - 1)

    def handle_scanning_key(self, key: str) -> None:
        actions: dict[str, Callable[[], None]] = {
            "w": lambda: self.move_live_selection(-1),
            "up": lambda: self.move_live_selection(-1),
            "s": lambda: self.move_live_selection(1),
            "down": lambda: self.move_live_selection(1),
            "n": self.cycle_live_sort_mode,
            "f": self.toggle_live_filter_mode,
            "c": self.copy_ip_of_selected,
            "i": self.jump_selected_to_inventory,
            "m": self.copy_mac_of_selected,
            "[": lambda: self._change_live_page(-1),
            "]": lambda: self._change_live_page(1),
        }
        action = actions.get(key)
        if action is not None:
            action()

    def handle_inventory_key(self, key: str) -> bool:
        """Scroll the inventory view; returns whether ``key`` was an inventory key."""
        can_advance = self.scroll_index + INVENTORY_PAGE_ROWS < len(self.devices)
        if key in ("w", "["):
            step = _INVENTORY_STEP if key == "w" else INVENTORY_PAGE_ROWS
            self.scroll_index = max(0, self.scroll_index - step)
        elif key in ("s", "]"):
            if can_advance:
                self.scroll_index += _INVENTORY_STEP if key == "s" else INVENTORY_PAGE_ROWS
        else:
            return False
        return True

    def show_inventory(self, devices: Sequence[object]) -> None:
        self.state = "INVENTORY"
        self.devices = list(devices)
        self.scroll_index = 0

    def show_logs(self, logs: Sequence[Sequence[object]]) -> None:
        self.state = "LOGS"
        self.log_buffer = [f"[{row[1]}] {row[2]}" for row in reversed(logs)]

    def _copy_selected(self, field_names: tuple[str, ...], label: str) -> None:
        device, _ = self._selected_live_device()
        if not device:
            suffix = "" if label == "IP" else f" {label}"
            self.add_log(f"[dim]No device selected to copy{suffix}[/dim]")
            return
        value = next((device.get(name) for name in field_names if device.get(name)), None)
        if not value:
            self.add_log(f"[dim]Selected device has no {label}[/dim]")
            return
        text = str(value)
        if copy_to_clipboard(text):
            self.add_log(f"[bold]copied {text} to clipboard[/bold]")
        else:
            self.add_log(f"[dim]unable to copy to clipboard: {text}[/dim]")

    def copy_ip_of_selected(self) -> None:
        self._copy_selected(("ip",), "IP")

    def copy_mac_of_selected(self) -> None:
        self._copy_selected(("mac", "hwaddr", "mac_address"), "MAC")

    def jump_selected_to_inventory(self) -> None:
        """Switch to the inventory view focused on the selected device."""
        device, _ = self._selected_live_device()
        if not device:
            self.add_log("[dim]No device selected to jump to inventory[/dim]")
            return
        ip = device.get("ip")
        if not ip:
            self.add_log("[dim]Selected device has no IP[/dim]")
            return
        self.state = "INVENTORY"
        for index, known in enumerate(self.devices):
            if isinstance(known, dict) and known.get("ip") == ip:
                self.scroll_index = max(0, index - _INVENTORY_CONTEXT_ROWS)
                self.add_log(f"[bold cyan]jumped to inventory: {ip}[/bold cyan]")
                return
        self.devices.insert(0, device)
        self.scroll_index = 0
        self.add_log(f"[bold cyan]added and jumped to inventory: {ip}[/bold cyan]")

    # ---- rendering ----------------------------------------------------------------

    def _make_live_scan_list(self) -> Group:
        visible = self._live_visible_devices()
        if not visible:
            return make_empty_live_list(self._live_summary_line())
        page_size = max(1, self.live_scan_page_size)
        total_pages = self._total_live_pages()
        self.live_scan_page = min(self.live_scan_page, total_pages - 1)
        start = self.live_scan_page * page_size
        page_devices = visible[start : start + page_size]
        self.live_scan_selected_index = min(self.live_scan_selected_index, len(visible) - 1)
        selected_in_page = self.live_scan_selected_index - start
        if not 0 <= selected_in_page < len(page_devices):
            selected_in_page = 0
        page_label = f"Page {self.live_scan_page + 1}/{total_pages} — {len(visible)} devices"
        return make_live_scan_list(
            page_devices, selected_in_page, self._live_summary_line(), page_label
        )

    def make_live_scan_view(self) -> Layout:
        selected_device, _ = self._selected_live_device()
        layout = Layout()
        layout.split_column(Layout(name="status", size=3), Layout(name="content", ratio=1))
        layout["content"].split_row(
            Layout(name="findings", ratio=3), Layout(name="details", ratio=2)
        )
        layout["status"].update(
            Panel(self._scan_status_text(), title="Scan Status", border_style="magenta")
        )
        layout["findings"].update(
            Panel(self._make_live_scan_list(), title="Findings", border_style="yellow")
        )
        layout["details"].update(
            Panel(
                self._selected_device_detail_text(selected_device),
                title="Host Details",
                border_style="cyan",
            )
        )
        return layout

    def make_main_view(self) -> Panel | Layout:
        if self.state == "SCANNING":
            return self.make_live_scan_view()
        if self.state == "INVENTORY":
            return make_inventory_panel(self.devices, self.scroll_index)
        if self.state == "LOGS":
            return make_logs_panel(self.log_buffer)
        return make_menu_panel(self.last_discovery_summary)

    def __rich__(self) -> Layout:
        frame = make_frame()
        frame["header"].update(make_header(self.state, self.last_discovery_summary))
        frame["sidebar"].update(make_sidebar(self.state))
        frame["main"].update(self.make_main_view())
        frame["footer"].update(footer_hints(self.state))
        return frame

    def render(self) -> Layout:
        return self.__rich__()
