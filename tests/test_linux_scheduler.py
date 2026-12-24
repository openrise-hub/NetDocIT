"""Linux daily-scan scheduling: unit/crontab generation and the install flow."""

import subprocess
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from src.backend.platforms import linux_scheduler as ls

ARGV = ["/home/user/.local/bin/uv", "run", "netdocit", "scan", "--quiet", "--profile", "safe"]
WORKDIR = PurePosixPath("/home/user/NetDocIT")


def _done(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class TestParseTime(unittest.TestCase):
    def test_accepts_24_hour_times(self):
        self.assertEqual(ls.parse_time("08:00"), (8, 0))
        self.assertEqual(ls.parse_time("9:05"), (9, 5))
        self.assertEqual(ls.parse_time(" 23:59 "), (23, 59))

    def test_rejects_invalid_times(self):
        for value in ("24:00", "12:60", "8", "08:00:00", "ab:cd", ""):
            with self.subTest(value=value):
                self.assertIsNone(ls.parse_time(value))


class TestSystemdUnits(unittest.TestCase):
    def test_service_runs_the_scan_once_from_the_project(self):
        unit = ls.service_unit(WORKDIR, ARGV)
        self.assertIn("Type=oneshot\n", unit)
        self.assertIn("WorkingDirectory=/home/user/NetDocIT\n", unit)
        self.assertIn(
            'ExecStart="/home/user/.local/bin/uv" "run" "netdocit" "scan" "--quiet" '
            '"--profile" "safe"\n',
            unit,
        )

    def test_service_quotes_spaces_and_escapes_specifiers(self):
        unit = ls.service_unit(PurePosixPath("/srv/my 100% dir"), ["/opt/u v/uv", 'say "$HOME"'])
        self.assertIn("WorkingDirectory=/srv/my 100%% dir\n", unit)
        self.assertIn('ExecStart="/opt/u v/uv" "say \\"$$HOME\\""\n', unit)

    def test_timer_fires_daily_at_the_requested_time(self):
        timer = ls.timer_unit(7, 5)
        self.assertIn("OnCalendar=*-*-* 07:05:00\n", timer)
        self.assertIn("Unit=netdocit-scan.service\n", timer)
        self.assertIn("WantedBy=timers.target\n", timer)


class TestCrontab(unittest.TestCase):
    def test_line_runs_from_the_project_and_carries_the_marker(self):
        self.assertEqual(
            ls.cron_line(8, 30, WORKDIR, ARGV),
            "30 8 * * * cd /home/user/NetDocIT && /home/user/.local/bin/uv run netdocit scan "
            "--quiet --profile safe # netdocit-scan",
        )

    def test_line_quotes_paths_and_escapes_percent(self):
        line = ls.cron_line(0, 0, PurePosixPath("/srv/my 100% dir"), ["uv"])
        self.assertIn("cd '/srv/my 100\\% dir' && uv", line)

    def test_merge_replaces_previous_entry_and_keeps_other_jobs(self):
        existing = "MAILTO=me\n0 1 * * * backup.sh\n5 5 * * * old netdocit # netdocit-scan\n"
        merged = ls.merge_crontab(existing, "30 8 * * * new # netdocit-scan")
        self.assertEqual(merged, "MAILTO=me\n0 1 * * * backup.sh\n30 8 * * * new # netdocit-scan\n")

    def test_merge_into_empty_crontab(self):
        self.assertEqual(ls.merge_crontab("", "x # netdocit-scan"), "x # netdocit-scan\n")

    def test_merge_replaces_managed_entry_with_trailing_whitespace(self):
        existing = "0 1 * * * backup.sh\n5 5 * * * old # netdocit-scan   \t\n"
        merged = ls.merge_crontab(existing, "30 8 * * * new # netdocit-scan")
        self.assertEqual(merged, "0 1 * * * backup.sh\n30 8 * * * new # netdocit-scan\n")

    def test_strip_crontab_handles_unchanged_partial_and_complete_removal(self):
        unchanged = "0 1 * * * backup.sh\n"
        self.assertEqual(ls.strip_crontab(unchanged), (unchanged, False))

        partial = "0 1 * * * backup.sh\n5 5 * * * old # netdocit-scan  \n"
        self.assertEqual(ls.strip_crontab(partial), ("0 1 * * * backup.sh\n", True))

        complete = "5 5 * * * old # netdocit-scan\n6 6 * * * older # netdocit-scan\n"
        self.assertEqual(ls.strip_crontab(complete), ("", True))


class _InstallCase(unittest.TestCase):
    """Runs install() against a temporary config home with every command mocked."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config = Path(tmp.name)
        self.which = self._start(patch.object(ls.shutil, "which"))
        self.which.side_effect = lambda name: f"/usr/bin/{name}"
        self.run = self._start(patch.object(ls.subprocess, "run"))
        self.run.return_value = _done()
        self._start(patch.dict("os.environ", {"XDG_CONFIG_HOME": str(self.config)}))

    def _start(self, patcher):
        started = patcher.start()
        self.addCleanup(patcher.stop)
        return started

    def commands(self):
        return [call.args[0] for call in self.run.call_args_list]


class TestInstallSystemd(_InstallCase):
    def test_writes_units_and_enables_the_timer(self):
        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "systemd")

        unit_dir = self.config / "systemd" / "user"
        self.assertIn("ExecStart=", (unit_dir / "netdocit-scan.service").read_text())
        self.assertIn("08:30:00", (unit_dir / "netdocit-scan.timer").read_text())
        self.assertEqual(
            self.commands(),
            [
                ["systemctl", "--user", "show-environment"],
                ["systemctl", "--user", "daemon-reload"],
                ["systemctl", "--user", "enable", "netdocit-scan.timer"],
                ["systemctl", "--user", "restart", "netdocit-scan.timer"],
                ["crontab", "-l"],
            ],
        )

    def test_invalid_time_changes_nothing(self):
        self.assertEqual(ls.install("25:00", WORKDIR, ARGV), "failed")
        self.run.assert_not_called()
        self.assertFalse((self.config / "systemd").exists())

    def test_invalid_executable_changes_nothing(self):
        for bad_argv in ([], ["", "run"], ["uv", "run", "netdocit", "scan"]):
            with self.subTest(argv=bad_argv):
                self.assertEqual(ls.install("08:30", WORKDIR, bad_argv), "failed")
        self.run.assert_not_called()
        self.assertFalse((self.config / "systemd").exists())

    def test_restart_failure_rolls_back_fresh_install_without_cron_fallback(self):
        unit_dir = self.config / "systemd" / "user"
        wants_link = unit_dir / "timers.target.wants" / "netdocit-scan.timer"
        wants_link.parent.mkdir(parents=True)
        wants_link.write_text("enabled")
        self.run.side_effect = [
            _done(),
            _done(),
            _done(),
            _done(1, stderr="restart failed"),
            _done(),
            _done(),
        ]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

        self.assertEqual(
            self.commands(),
            [
                ["systemctl", "--user", "show-environment"],
                ["systemctl", "--user", "daemon-reload"],
                ["systemctl", "--user", "enable", "netdocit-scan.timer"],
                ["systemctl", "--user", "restart", "netdocit-scan.timer"],
                ["systemctl", "--user", "disable", "--now", "netdocit-scan.timer"],
                ["systemctl", "--user", "daemon-reload"],
            ],
        )
        self.assertFalse((unit_dir / "netdocit-scan.service").exists())
        self.assertFalse((unit_dir / "netdocit-scan.timer").exists())
        self.assertFalse(wants_link.exists())

    def test_daemon_reload_or_enable_failure_fails_closed_and_cleans_units(self):
        unit_dir = self.config / "systemd" / "user"
        for failing_step, responses in (
            ("daemon-reload", [_done(), _done(1), _done(), _done()]),
            ("enable", [_done(), _done(), _done(1), _done(), _done()]),
        ):
            with self.subTest(step=failing_step):
                self.run.reset_mock()
                self.run.side_effect = responses

                self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

                self.assertFalse(any(cmd[0] == "crontab" for cmd in self.commands()))
                self.assertFalse((unit_dir / "netdocit-scan.service").exists())
                self.assertFalse((unit_dir / "netdocit-scan.timer").exists())

    def test_restart_failure_restores_previous_units_without_disabling(self):
        unit_dir = self.config / "systemd" / "user"
        unit_dir.mkdir(parents=True)
        service_path = unit_dir / "netdocit-scan.service"
        timer_path = unit_dir / "netdocit-scan.timer"
        service_path.write_text("old service")
        timer_path.write_text("old timer")
        self.run.side_effect = [
            _done(),
            _done(),
            _done(),
            _done(1, stderr="restart failed"),
            _done(),
        ]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

        self.assertEqual(
            self.commands(),
            [
                ["systemctl", "--user", "show-environment"],
                ["systemctl", "--user", "daemon-reload"],
                ["systemctl", "--user", "enable", "netdocit-scan.timer"],
                ["systemctl", "--user", "restart", "netdocit-scan.timer"],
                ["systemctl", "--user", "daemon-reload"],
            ],
        )
        self.assertEqual(service_path.read_text(), "old service")
        self.assertEqual(timer_path.read_text(), "old timer")

    def test_removes_existing_cron_entry_while_keeping_other_jobs(self):
        self.run.side_effect = [
            _done(),
            _done(),
            _done(),
            _done(),
            _done(stdout="0 1 * * * backup.sh\n5 5 * * * old # netdocit-scan\n"),
            _done(),
        ]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "systemd")

        self.assertEqual(self.commands()[-2:], [["crontab", "-l"], ["crontab", "-"]])
        self.assertEqual(self.run.call_args.kwargs["input"], "0 1 * * * backup.sh\n")

    def test_removes_empty_crontab_when_netdocit_was_only_entry(self):
        self.run.side_effect = [
            _done(),
            _done(),
            _done(),
            _done(),
            _done(stdout="5 5 * * * old # netdocit-scan\n"),
            _done(),
        ]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "systemd")

        self.assertEqual(self.commands()[-2:], [["crontab", "-l"], ["crontab", "-r"]])

    def test_succeeds_without_crontab_binary(self):
        self.which.side_effect = lambda name: None if name == "crontab" else f"/usr/bin/{name}"

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "systemd")

        self.assertFalse(any(cmd[0] == "crontab" for cmd in self.commands()))

    def test_succeeds_when_user_is_not_allowed_to_use_crontab(self):
        self.run.side_effect = [
            _done(),
            _done(),
            _done(),
            _done(),
            _done(1, stderr="You (user) are not allowed to use this program (crontab)"),
        ]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "systemd")

    def test_rolls_back_systemd_when_cron_cleanup_fails(self):
        unit_dir = self.config / "systemd" / "user"
        cases = (
            (
                "write-fails",
                [
                    _done(),
                    _done(),
                    _done(),
                    _done(),
                    _done(stdout="5 5 * * * old # netdocit-scan\n"),
                    _done(1, stderr="write failed"),
                    _done(),
                    _done(),
                ],
            ),
            (
                "read-fails",
                [
                    _done(),
                    _done(),
                    _done(),
                    _done(),
                    _done(1, stderr="crontab: permission denied"),
                    _done(),
                    _done(),
                ],
            ),
        )
        for label, responses in cases:
            with self.subTest(case=label):
                self.run.reset_mock()
                self.run.side_effect = responses

                self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

                self.assertEqual(
                    self.commands()[-2:],
                    [
                        ["systemctl", "--user", "disable", "--now", "netdocit-scan.timer"],
                        ["systemctl", "--user", "daemon-reload"],
                    ],
                )
                self.assertFalse((unit_dir / "netdocit-scan.service").exists())
                self.assertFalse((unit_dir / "netdocit-scan.timer").exists())


class TestInstallCronFallback(_InstallCase):
    def setUp(self):
        super().setUp()
        self.which.side_effect = lambda name: None if name == "systemctl" else f"/usr/bin/{name}"

    def test_appends_entry_to_existing_crontab(self):
        self.run.side_effect = [_done(stdout="0 1 * * * backup.sh\n"), _done()]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "cron")

        self.assertEqual(self.commands(), [["crontab", "-l"], ["crontab", "-"]])
        written = self.run.call_args.kwargs["input"]
        self.assertTrue(written.startswith("0 1 * * * backup.sh\n30 8 * * * cd "))

    def test_user_without_crontab_gets_a_new_one(self):
        self.run.side_effect = [_done(1, stderr="no crontab for user"), _done()]
        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "cron")

    def test_unreadable_crontab_is_never_overwritten(self):
        self.run.side_effect = [_done(1, stderr="crontab: permission denied")]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

        self.assertEqual(self.commands(), [["crontab", "-l"]])

    def test_systemd_without_user_session_falls_back_to_cron(self):
        self.which.side_effect = lambda name: f"/usr/bin/{name}"
        self.run.side_effect = [_done(1), _done(stdout=""), _done()]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "cron")

    def test_no_scheduler_available(self):
        self.which.side_effect = lambda _name: None
        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")
        self.run.assert_not_called()

    def test_removes_stale_systemd_files_after_installing_cron(self):
        unit_dir = self.config / "systemd" / "user"
        wants_link = unit_dir / "timers.target.wants" / "netdocit-scan.timer"
        wants_link.parent.mkdir(parents=True)
        wants_link.write_text("enabled")
        service_path = unit_dir / "netdocit-scan.service"
        timer_path = unit_dir / "netdocit-scan.timer"
        service_path.write_text("old service")
        timer_path.write_text("old timer")
        self.run.side_effect = [_done(stdout=""), _done()]

        self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "cron")

        self.assertFalse(wants_link.exists())
        self.assertFalse(service_path.exists())
        self.assertFalse(timer_path.exists())

    def test_restores_previous_crontab_when_systemd_cleanup_fails(self):
        previous = "0 1 * * * backup.sh\n"
        self.run.side_effect = [_done(stdout=previous), _done(), _done()]

        with patch.object(ls, "_remove_systemd_files", return_value=False):
            self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

        self.assertEqual(
            self.commands(),
            [["crontab", "-l"], ["crontab", "-"], ["crontab", "-"]],
        )
        self.assertEqual(self.run.call_args.kwargs["input"], previous)

    def test_removes_new_crontab_when_systemd_cleanup_fails(self):
        self.run.side_effect = [_done(1, stderr="no crontab for user"), _done(), _done()]

        with patch.object(ls, "_remove_systemd_files", return_value=False):
            self.assertEqual(ls.install("08:30", WORKDIR, ARGV), "failed")

        self.assertEqual(
            self.commands(),
            [["crontab", "-l"], ["crontab", "-"], ["crontab", "-r"]],
        )


class TestLinger(unittest.TestCase):
    @patch.object(ls.subprocess, "run", return_value=_done(stdout="yes\n"))
    def test_linger_enabled(self, _run):
        self.assertTrue(ls.linger_enabled())

    @patch.object(ls.subprocess, "run", return_value=_done(returncode=1, stdout="yes\n"))
    def test_nonzero_loginctl_reports_no_linger(self, _run):
        self.assertFalse(ls.linger_enabled())

    @patch.object(ls.subprocess, "run", side_effect=FileNotFoundError("loginctl"))
    def test_missing_loginctl_reports_no_linger(self, _run):
        self.assertFalse(ls.linger_enabled())


class TestInstallSchedulerOnLinux(unittest.TestCase):
    def test_main_registers_the_uv_scan_command(self):
        from src import main as app_main

        with (
            patch("src.backend.platforms.host_os", return_value="linux"),
            patch("src.backend.platforms.linux.shutil.which", return_value="/opt/uv"),
            patch.object(ls, "install", return_value="systemd") as install,
            patch.object(ls, "linger_enabled", return_value=True),
        ):
            result = app_main.install_scheduler("09:15", profile="aggressive", timeout_seconds=30)

        self.assertEqual(result, "systemd")
        _time, _workdir, argv = install.call_args.args
        self.assertEqual(
            argv,
            [
                "/opt/uv",
                "run",
                "netdocit",
                "scan",
                "--quiet",
                "--profile",
                "aggressive",
                "--timeout",
                "30",
            ],
        )

    def test_timer_without_linger_is_reported_as_session_only(self):
        from src import main as app_main

        with (
            patch("src.backend.platforms.host_os", return_value="linux"),
            patch("src.backend.platforms.linux.shutil.which", return_value="/opt/uv"),
            patch.object(ls, "install", return_value="systemd"),
            patch.object(ls, "linger_enabled", return_value=False),
        ):
            self.assertEqual(app_main.install_scheduler("09:15"), "systemd-session")

    def test_missing_uv_fails_without_calling_scheduler(self):
        from src import main as app_main

        with (
            patch("src.backend.platforms.host_os", return_value="linux"),
            patch("src.backend.platforms.linux.shutil.which", return_value=None),
            patch.object(ls, "install") as install,
        ):
            self.assertEqual(app_main.install_scheduler("09:15"), "failed")
        install.assert_not_called()

    def test_unsupported_platform_fails_without_admin_prompt(self):
        from src import main as app_main

        with patch("src.backend.platforms.host_os", return_value="other"):
            self.assertEqual(app_main.install_scheduler("09:15"), "failed")


if __name__ == "__main__":
    unittest.main()
