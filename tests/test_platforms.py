"""Platform adapter selection and the Windows adapter's unchanged behaviour."""

import unittest
from pathlib import PureWindowsPath
from unittest.mock import MagicMock, patch

from src.backend import platforms, scanner
from src.backend.platforms.linux import LinuxPlatform
from src.backend.platforms.unsupported import UnsupportedPlatform
from src.backend.platforms.windows import WindowsPlatform
from src.presentation import clipboard

SCAN_ARGS = ["run", "netdocit", "scan", "--quiet", "--profile", "safe"]


class TestSelection(unittest.TestCase):
    def test_each_os_gets_its_adapter(self):
        for name, adapter in (
            ("windows", WindowsPlatform),
            ("linux", LinuxPlatform),
            ("other", UnsupportedPlatform),
        ):
            with self.subTest(name=name), patch.object(platforms, "host_os", return_value=name):
                self.assertIsInstance(platforms.current(), adapter)
                self.assertEqual(platforms.current().name, name)


@patch.object(platforms, "host_os", return_value="windows")
class TestWindowsDiscoverySteps(unittest.TestCase):
    @patch("src.backend.platforms.windows.run_powershell", return_value=[])
    def test_steps_run_the_bundled_scripts(self, mock_ps, _os):
        scanner.run_ps_script("env_discovery.ps1", timeout_seconds=30)
        scanner.run_ps_script("host_enum.ps1", args=["192.0.2.5"], timeout_seconds=30)
        self.assertEqual(
            [call.args for call in mock_ps.call_args_list],
            [("env_discovery.ps1", [], 30), ("host_enum.ps1", ["192.0.2.5"], 30)],
        )

    def test_unknown_step_is_an_error(self, _os):
        self.assertEqual(scanner.run_ps_script("nope.ps1"), {"error": "Script not found: nope.ps1"})


class TestWindowsScheduler(unittest.TestCase):
    @patch("src.backend.platforms.windows.subprocess.run")
    @patch("src.backend.platforms.windows.is_admin", return_value=True)
    def test_registers_the_same_schtasks_job(self, _admin, mock_run):
        result = WindowsPlatform().install_daily_scan(
            "08:30", PureWindowsPath(r"C:\NetDocIT"), SCAN_ARGS
        )

        self.assertEqual(result, "task-scheduler")
        self.assertEqual(
            mock_run.call_args.args[0],
            [
                "schtasks",
                "/create",
                "/tn",
                "NetDocIT-DailyDiscovery",
                "/tr",
                'cmd /c "cd /d C:\\NetDocIT && uv run netdocit scan --quiet --profile safe"',
                "/sc",
                "daily",
                "/st",
                "08:30",
                "/f",
            ],
        )

    @patch("src.backend.platforms.windows.subprocess.run")
    @patch("src.backend.platforms.windows.is_admin", return_value=False)
    def test_requires_an_elevated_session(self, _admin, mock_run):
        self.assertEqual(
            WindowsPlatform().install_daily_scan("08:30", PureWindowsPath("C:/x"), SCAN_ARGS),
            "E_ADMIN",
        )
        mock_run.assert_not_called()


class TestClipboardFallback(unittest.TestCase):
    def test_uses_the_platform_command(self):
        platform = MagicMock(clipboard_command=("xclip", "-selection", "clipboard"))
        with (
            patch.object(clipboard, "pyperclip", None),
            patch.object(clipboard.platforms, "current", return_value=platform),
            patch.object(clipboard.subprocess, "run") as mock_run,
        ):
            self.assertTrue(clipboard.copy_to_clipboard("10.0.0.1"))
        mock_run.assert_called_once_with(
            ["xclip", "-selection", "clipboard"], input=b"10.0.0.1", check=False
        )

    def test_no_command_means_no_copy(self):
        platform = MagicMock(clipboard_command=None)
        with (
            patch.object(clipboard, "pyperclip", None),
            patch.object(clipboard.platforms, "current", return_value=platform),
        ):
            self.assertFalse(clipboard.copy_to_clipboard("10.0.0.1"))


if __name__ == "__main__":
    unittest.main()
