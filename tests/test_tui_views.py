"""Regression tests for the NetDocIT interactive TUI views and navigation."""

from __future__ import annotations

import io
import unittest
from unittest.mock import MagicMock, patch

from rich.console import Console

from src.presentation import interactive
from src.presentation.live_scan import visible_devices
from src.presentation.tui import DashboardApp
from src.presentation.tui_views import (
    make_header,
    make_help_panel,
    make_inventory_panel,
    make_logs_panel,
    make_sidebar,
    make_topology_panel,
)


def _render_plain(renderable: object, width: int = 124, height: int = 38) -> str:
    buffer = io.StringIO()
    console = Console(file=buffer, width=width, height=height, force_terminal=False, no_color=True)
    console.print(renderable)
    return buffer.getvalue()


def _render_ansi(renderable: object, width: int = 124, height: int = 38) -> str:
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        width=width,
        height=height,
        force_terminal=True,
        color_system="truecolor",
    )
    console.print(renderable)
    return buffer.getvalue()


class TestTuiViews(unittest.TestCase):
    def test_sidebar_has_no_unclosed_reverse_bleed(self):
        panel = make_sidebar(
            "MENU", device_count=4, error_count=2, platform_name="Windows", profile="safe"
        )
        ansi = _render_ansi(panel, width=26, height=20)
        plain = _render_plain(panel, width=26, height=20)
        self.assertNotIn("[reverse]", plain)
        self.assertNotIn("\x1b[7m", ansi)
        self.assertIn("Start Discovery", plain)
        self.assertIn("Inventory", plain)
        self.assertIn("Audit Logs", plain)
        self.assertIn("Topology", plain)
        self.assertIn("Shortcuts", plain)
        self.assertIn("Quit", plain)
        self.assertIn("2!", plain)

    def test_header_badges_are_visible_and_high_contrast(self):
        logs_plain = _render_plain(make_header("LOGS", None, device_count=3, windows_count=1))
        self.assertIn("AUDIT", logs_plain)
        self.assertIn("3 hosts", logs_plain)
        self.assertIn("1 windows", logs_plain)

        budget_plain = _render_plain(
            make_header("MENU", {"scan_completion_state": "budget_exceeded"})
        )
        self.assertIn("OVER BUDGET", budget_plain)

    def test_logs_panel_renders_literal_levels_and_escapes_brackets(self):
        entries = [
            ("2026-12-29 10:11:12", "INFO", "Discovery started for [10.0.0.0/24]", "Scanner"),
            ("2026-12-29 10:11:15", "WARN", "Timeout waiting on [switch-a]", "SNMP"),
            ("2026-12-29 10:11:20", "ERROR", "Auth failure [0x80070005]", "WMI"),
        ]
        plain = _render_plain(make_logs_panel([], entries=entries))
        self.assertIn("INFO", plain)
        self.assertIn("WARN", plain)
        self.assertIn("ERR", plain)
        self.assertIn("[10.0.0.0/24]", plain)
        self.assertIn("[switch-a]", plain)
        self.assertIn("[0x80070005]", plain)

        fallback_plain = _render_plain(make_logs_panel(["[ERROR] Disk full on [C:]"]))
        self.assertIn("ERR", fallback_plain)
        self.assertIn("[C:]", fallback_plain)

    def test_inventory_panel_displays_hostname_without_device_wrapper(self):
        rows = [
            ("192.168.1.10", "AA-BB-CC-DD-EE-01", "dc-01", "Windows Server 2022", "Dell"),
            ("192.168.1.2", "AA-BB-CC-DD-EE-02", "fw-core", "FortiOS 7.4", "Fortinet"),
        ]
        plain = _render_plain(make_inventory_panel(rows, 0, selected_index=0))
        self.assertIn("dc-01", plain)
        self.assertIn("fw-core", plain)
        self.assertIn("Windows Server 2022", plain)
        self.assertNotIn("Device (", plain)
        self.assertLess(plain.index("192.168.1.2"), plain.index("192.168.1.10"))

    def test_inventory_panel_empty_state_has_no_inverted_range(self):
        plain = _render_plain(make_inventory_panel([], 0))
        self.assertNotIn("1-0 of 0", plain)
        self.assertIn("0 hosts", plain)
        self.assertIn("No assets match", plain)

    def test_inventory_panel_filters_by_os_category(self):
        rows = [
            ("10.0.0.10", "AA-01", "win-box", "Windows 11", "Lenovo"),
            ("10.0.0.11", "AA-02", "app-srv", "Ubuntu 24.04", "Supermicro"),
        ]
        win_only = _render_plain(make_inventory_panel(rows, 0, filter_mode="windows"))
        self.assertIn("win-box", win_only)
        self.assertNotIn("app-srv", win_only)

    def test_topology_and_help_panels_render_content(self):
        devices = [
            ("192.168.10.5", "AA-01", "core-sw", "Cisco IOS", "Cisco"),
            ("192.168.20.9", "AA-02", "srv-db", "Ubuntu 24.04", "Dell"),
        ]
        summary = {"tcp_port_scan_data": {"192.168.20.9": [{"port": 5432, "open": True}]}}
        topo_plain = _render_plain(make_topology_panel(devices, summary))
        self.assertIn("NetDocIT Host", topo_plain)
        self.assertIn("192.168.10.0/24", topo_plain)
        self.assertIn("192.168.20.0/24", topo_plain)
        self.assertIn("[1 open]", topo_plain)

        help_plain = _render_plain(make_help_panel())
        self.assertIn("Keyboard Shortcuts", help_plain)
        self.assertIn("GLOBAL", help_plain)
        self.assertIn("LIVE SCAN", help_plain)
        self.assertIn("INVENTORY", help_plain)
        self.assertIn("AUDIT LOGS", help_plain)

    def test_live_scan_ip_sort_is_numeric(self):
        devices = [
            {"ip": "192.168.1.10"},
            {"ip": "192.168.1.2"},
            {"ip": "192.168.1.100"},
        ]
        ordered = [item["ip"] for item in visible_devices(devices, "all", "ip")]
        self.assertEqual(ordered, ["192.168.1.2", "192.168.1.10", "192.168.1.100"])

    def test_dashboard_key_navigation_for_new_views_and_filters(self):
        app = DashboardApp()
        devices = [
            ("10.0.0.2", "AA-BB-CC-00-00-02", "ws-01", "Windows 11", "Dell"),
            ("10.0.0.10", "AA-BB-CC-00-00-10", "srv-01", "Ubuntu 24.04", "HP"),
        ]
        logs = [
            ("2026-12-29 09:00:00", "INFO", "Started", "Core"),
            ("2026-12-29 09:00:05", "WARN", "Slow host", "ICMP"),
            ("2026-12-29 09:00:10", "ERROR", "SNMP denied", "SNMP"),
        ]
        actions = interactive.DashboardActions(
            start_scan=MagicMock(),
            load_devices=lambda: devices,
            load_logs=lambda: logs,
        )

        interactive.handle_key(app, "4", actions)
        self.assertEqual(app.state, "TOPOLOGY")

        interactive.handle_key(app, "?", actions)
        self.assertEqual(app.state, "HELP")
        interactive.handle_key(app, "\x1b", actions)
        self.assertEqual(app.state, "TOPOLOGY")

        interactive.handle_key(app, "2", actions)
        self.assertEqual(app.state, "INVENTORY")
        interactive.handle_key(app, "s", actions)
        self.assertEqual(app.inventory_selected_index, 1)
        interactive.handle_key(app, "n", actions)
        self.assertEqual(app.inventory_sort_mode, "hostname")
        interactive.handle_key(app, "f", actions)
        self.assertEqual(app.inventory_filter_mode, "windows")
        with patch("src.presentation.tui.copy_to_clipboard", return_value=True) as copy_mock:
            interactive.handle_key(app, "c", actions)
            interactive.handle_key(app, "m", actions)
        self.assertEqual(copy_mock.call_count, 2)

        interactive.handle_key(app, "3", actions)
        self.assertEqual(app.state, "LOGS")
        interactive.handle_key(app, "f", actions)
        self.assertEqual(app.log_filter_mode, "warn")
        interactive.handle_key(app, "f", actions)
        self.assertEqual(app.log_filter_mode, "error")
        filtered_plain = _render_plain(app.make_main_view())
        self.assertIn("SNMP denied", filtered_plain)
        self.assertNotIn("Started", filtered_plain)

    def test_show_logs_preserves_source_and_message_columns(self):
        app = DashboardApp()
        app.show_logs(
            [("2026-12-29 10:00:00", "ERROR", "Timeout waiting on 192.168.10.14", "SNMP")]
        )
        rendered = _render_plain(app.make_main_view())
        header_line = next(line for line in rendered.splitlines() if "Message" in line)
        data_line = next(line for line in rendered.splitlines() if "Timeout waiting" in line)
        self.assertLess(header_line.index("Source"), header_line.index("Message"))
        self.assertLess(data_line.index("SNMP"), data_line.index("Timeout waiting"))


if __name__ == "__main__":
    unittest.main()
