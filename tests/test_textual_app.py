"""End-to-end Textual Pilot UX tests for the NetDocIT interactive workspace."""

from __future__ import annotations

import asyncio
import sys
import unittest
from unittest.mock import MagicMock, patch

from textual.widgets import DataTable, Input, Static, Tree

from src.backend.json_types import JsonDict
from src.presentation.textual_app import NetDocITApp
from src.presentation.textual_modals import NetDocITCommandProvider, ScanConfigModal, ShortcutsModal
from src.presentation.textual_models import (
    ScanConfig,
    ScanEventCallback,
    ScanLogCallback,
    TuiServices,
)

SAMPLE_DEVICES = [
    ("10.0.20.10", "00:15:5D:20:00:10", "dc01.corp.local", "Windows Server 2022", "Microsoft"),
    ("10.0.20.25", "00:11:32:AA:BB:25", "nas01.corp.local", "DSM 7.2 (Linux)", "Synology"),
    ("192.168.10.2", "A4:6C:2A:55:10:02", "sw-access-01", "Cisco IOS XE 17.9", "Cisco"),
    ("192.168.10.1", "00:1B:44:11:3A:01", "gw-core-01", "RouterOS 7.16", "MikroTik"),
    ("192.168.10.42", "3C:52:82:9F:12:42", "ws-eng-042", "Windows 11 Pro", "HP"),
]

SAMPLE_LOGS = [
    ("2026-12-29 01:36:12", "ERROR", "SNMP timeout on [192.168.10.14] after 35s budget", "SNMP"),
    ("2026-12-29 01:35:50", "WARN", "Host 10.0.20.25 returned partial SMB2 banner", "Probe"),
    ("2026-12-29 01:35:31", "INFO", "Enriched 5 assets via host and SNMP probes", "Scanner"),
]


def _make_services(
    *,
    devices: list[object] | None = None,
    logs: list[tuple[str, str, str, str]] | None = None,
) -> tuple[TuiServices, dict[str, MagicMock]]:
    stored_devices = list(SAMPLE_DEVICES if devices is None else devices)
    stored_logs = list(SAMPLE_LOGS if logs is None else logs)
    mocks = {
        "export_reports": MagicMock(return_value=len(stored_devices)),
        "build_topology": MagicMock(return_value="topology.html"),
        "update_vendors": MagicMock(return_value="Updated 42000 OUI entries (bundled)."),
        "clear_logs": MagicMock(side_effect=stored_logs.clear),
        "scan_calls": MagicMock(),
    }

    def _run_scan(
        config: ScanConfig,
        on_event: ScanEventCallback,
        on_log: ScanLogCallback,
    ) -> JsonDict:
        mocks["scan_calls"](config)
        on_log("starting scan")
        on_event("phase", {"state": "icmp_ping_sweep"})
        on_event(
            "scan_targets_found",
            {
                "targets": [
                    {
                        "ip": "10.0.20.10",
                        "mac": "00:15:5D:20:00:10",
                        "hostname": "dc01.corp.local",
                        "os": "Windows Server 2022",
                        "vendor": "Microsoft",
                    }
                ]
            },
        )
        on_event("phase", {"state": "host_enrichment"})
        on_event(
            "host_details_ready",
            {
                "host_data": [
                    {
                        "ip": "10.0.20.10",
                        "hostname": "dc01.corp.local",
                        "os": "Windows Server 2022",
                        "vendor": "Microsoft",
                        "confidence": 0.94,
                    }
                ],
                "snmp_data": [],
            },
        )
        summary: JsonDict = {
            "scan_completion_state": "completed",
            "tcp_port_scan_data": {"10.0.20.10": [{"port": 445, "open": True, "rtt_ms": 1.1}]},
        }
        on_event("scan_completed", {"summary": summary})
        return summary

    services = TuiServices(
        load_devices=lambda: list(stored_devices),
        load_logs=lambda: list(stored_logs),
        load_subnets=lambda: ["10.0.20.0/24", "192.168.10.0/24"],
        load_interfaces=lambda: [
            {"name": "Ethernet", "ipv4": "10.0.20.5", "mac": "AA:BB:CC:DD:EE:05"}
        ],
        load_routes=lambda: [
            {
                "network": "10.0.20.0",
                "prefix_len": "24",
                "gateway": "10.0.20.1",
                "interface": "Ethernet",
            }
        ],
        run_scan=_run_scan,
        export_reports=mocks["export_reports"],
        build_topology=mocks["build_topology"],
        update_vendors=mocks["update_vendors"],
        clear_logs=mocks["clear_logs"],
        platform_name="Windows",
        initial_config=ScanConfig(profile="balanced"),
    )
    return services, mocks


class TestTextualApp(unittest.TestCase):
    def test_assets_search_filters_safely_and_never_quits_on_q_in_input(self):
        async def _scenario() -> None:
            services, _ = _make_services()
            app = NetDocITApp(services)
            async with app.run_test(size=(124, 36)) as pilot:
                table = app.query_one("#assets-table", DataTable)
                self.assertEqual(table.row_count, 5)
                self.assertEqual(app._displayed_assets[0]["ip"], "10.0.20.10")
                self.assertEqual(app._displayed_assets[2]["ip"], "192.168.10.1")

                await pilot.press("/")
                self.assertIs(app.focused, app.query_one("#asset-search", Input))
                await pilot.press("m", "i", "k", "r", "o")
                await pilot.pause()
                self.assertEqual(table.row_count, 1)
                self.assertEqual(app._displayed_assets[0]["hostname"], "gw-core-01")

                await pilot.press("q")
                await pilot.pause()
                self.assertTrue(app.is_running)

                await pilot.press("escape")
                await pilot.pause()
                self.assertIs(app.focused, table)

                await pilot.press("escape")
                await pilot.pause()
                self.assertEqual(table.row_count, 5)

        asyncio.run(_scenario())

    def test_filter_chips_sort_and_clipboard_copy(self):
        async def _scenario() -> None:
            services, _ = _make_services()
            app = NetDocITApp(services)
            async with app.run_test(size=(124, 36)) as pilot:
                table = app.query_one("#assets-table", DataTable)
                await pilot.click("#chip-windows")
                await pilot.pause()
                self.assertEqual(table.row_count, 2)

                await pilot.click("#chip-all")
                await pilot.pause()
                self.assertEqual(table.row_count, 5)

                await pilot.press("n")
                await pilot.pause()
                self.assertEqual(app.asset_sort, "hostname")

                with patch(
                    "src.presentation.textual_app.copy_to_clipboard", return_value=True
                ) as copy_mock:
                    await pilot.press("c")
                    await pilot.press("m")
                    await pilot.pause()
                self.assertEqual(copy_mock.call_count, 2)

        asyncio.run(_scenario())

    def test_live_scan_completes_and_allows_rescan(self):
        async def _scenario() -> None:
            services, mocks = _make_services()
            app = NetDocITApp(services)
            async with app.run_test(size=(124, 36)) as pilot:
                await pilot.click("#btn-scan-primary")
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertEqual(app.active_view, "scan")
                self.assertFalse(app.scan_running)
                self.assertEqual(app.live_scan_phase, "completed")
                self.assertEqual(mocks["scan_calls"].call_count, 1)

                await pilot.click("#btn-scan-run")
                await app.workers.wait_for_complete()
                await pilot.pause()
                self.assertEqual(mocks["scan_calls"].call_count, 2)

        asyncio.run(_scenario())

    def test_config_modal_validates_timeout_and_updates_profile(self):
        async def _scenario() -> None:
            services, _ = _make_services()
            app = NetDocITApp(services)
            async with app.run_test(size=(124, 36)) as pilot:
                await pilot.press("p")
                await pilot.pause()
                self.assertIsInstance(app.screen, ScanConfigModal)

                timeout_input = app.screen.query_one("#cfg-timeout", Input)
                timeout_input.value = "-5"
                await pilot.click("#cfg-save")
                await pilot.pause(0.25)
                self.assertIsInstance(app.screen, ScanConfigModal)
                self.assertTrue(app.screen.query_one("#modal-error", Static).has_class("visible"))

                timeout_input.value = "45"
                await pilot.click("#cfg-save")
                await pilot.pause(0.25)
                self.assertNotIsInstance(app.screen, ScanConfigModal)
                self.assertEqual(app.scan_config.timeout_seconds, 45.0)

        asyncio.run(_scenario())

    def test_topology_logs_ops_shortcuts_and_compact_layout(self):
        async def _scenario() -> None:
            services, mocks = _make_services()
            app = NetDocITApp(services)
            async with app.run_test(size=(80, 24)) as pilot:
                self.assertTrue(app.screen.has_class("compact"))

                await pilot.press("3")
                await pilot.pause()
                tree = app.query_one("#topology-tree", Tree)
                self.assertEqual(len(tree.root.children), 2)
                await pilot.click("#btn-topo-collapse")
                await pilot.click("#btn-topo-expand")

                await pilot.press("4")
                await pilot.pause()
                logs_table = app.query_one("#logs-table", DataTable)
                self.assertEqual(logs_table.row_count, 3)
                await pilot.click("#log-chip-error")
                await pilot.pause()
                self.assertEqual(logs_table.row_count, 1)
                await pilot.click("#btn-logs-clear")
                await pilot.pause()
                mocks["clear_logs"].assert_called_once()

                await pilot.press("5")
                await pilot.pause()
                await pilot.click("#btn-ops-export")
                await pilot.click("#btn-ops-topo")
                await pilot.click("#btn-ops-vendors")
                await app.workers.wait_for_complete()
                await pilot.pause()
                mocks["export_reports"].assert_called_once()
                mocks["build_topology"].assert_called_once()
                mocks["update_vendors"].assert_called_once()

                await pilot.press("?")
                await pilot.pause()
                self.assertIsInstance(app.screen, ShortcutsModal)
                await pilot.press("escape")
                await pilot.pause()
                self.assertNotIsInstance(app.screen, ShortcutsModal)

        asyncio.run(_scenario())

    def test_command_palette_provider_finds_hosts_and_jumps(self):
        async def _scenario() -> None:
            services, _ = _make_services()
            app = NetDocITApp(services)
            async with app.run_test(size=(124, 36)) as pilot:
                provider = NetDocITCommandProvider(app.screen)
                hits = [hit async for hit in provider.search("gw-core-01")]
                self.assertTrue(any("192.168.10.1" in str(hit.text) for hit in hits))
                app.jump_to_host_ip("192.168.10.1")
                await pilot.pause()
                self.assertEqual(app.active_view, "assets")
                table = app.query_one("#assets-table", DataTable)
                self.assertEqual(app._displayed_assets[table.cursor_row]["ip"], "192.168.10.1")

        asyncio.run(_scenario())

    @unittest.skipIf(sys.platform != "win32", "Windows msvcrt scan codes only")
    def test_windows_extended_keys_do_not_trigger_quit_or_copy(self):
        from src.backend.platforms import keys

        seq = iter([b"\xe0", b"Q", b"\xe0", b"M", b"\xe0", b"H", b"\xe0", b"P"])
        with (
            patch.object(keys.msvcrt, "kbhit", return_value=True),
            patch.object(keys.msvcrt, "getch", side_effect=lambda: next(seq)),
        ):
            self.assertEqual(keys._read_console_key(), "]")
            self.assertEqual(keys._read_console_key(), "right")
            self.assertEqual(keys._read_console_key(), "up")
            self.assertEqual(keys._read_console_key(), "down")


if __name__ == "__main__":
    unittest.main()
