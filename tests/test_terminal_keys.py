"""Single-key polling for the dashboard on POSIX terminals."""

import os
import sys
import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from src.presentation import interactive

if sys.platform != "win32":
    import pty
    import termios

    from src.backend.platforms.keys import terminal_keys


@unittest.skipIf(sys.platform == "win32", "POSIX terminals only")
class TestPosixTerminalKeys(unittest.TestCase):
    def setUp(self):
        self.master, slave = pty.openpty()
        self.terminal = os.fdopen(slave, "r")
        self.addCleanup(os.close, self.master)
        self.addCleanup(self.terminal.close)
        stdin = patch.object(sys, "stdin", self.terminal)
        stdin.start()
        self.addCleanup(stdin.stop)

    def _type(self, data):
        os.write(self.master, data)

    def test_reports_keys_without_waiting_for_enter(self):
        with terminal_keys() as read_key:
            self.assertIsNone(read_key())
            self._type(b"Q")
            self.assertEqual(read_key(), "q")
            self.assertIsNone(read_key())

    def test_lone_escape_is_a_key_but_arrow_sequences_are_dropped(self):
        with terminal_keys() as read_key:
            self._type(b"\x1b[A")
            self.assertIsNone(read_key())
            self.assertIsNone(read_key())
            self._type(b"\x1b")
            self.assertEqual(read_key(), "\x1b")

    def test_shortcut_after_escape_sequence_is_preserved(self):
        with terminal_keys() as read_key:
            for sequence in (b"\x1b[A", b"\x1b[1;5C", b"\x1bOP"):
                with self.subTest(sequence=sequence):
                    self._type(sequence + b"Q")
                    self.assertIsNone(read_key())
                    self.assertEqual(read_key(), "q")

    def test_terminal_mode_is_restored_on_exit(self):
        before = termios.tcgetattr(self.terminal.fileno())
        with terminal_keys():
            during = termios.tcgetattr(self.terminal.fileno())
            self.assertFalse(during[3] & termios.ICANON)
            self.assertFalse(during[3] & termios.ECHO)
        self.assertEqual(termios.tcgetattr(self.terminal.fileno()), before)

    def test_without_a_terminal_no_key_is_reported(self):
        with patch.object(sys, "stdin", MagicMock(isatty=lambda: False)), terminal_keys() as read:
            self.assertIsNone(read())


class TestDashboardUsesPlatformKeys(unittest.TestCase):
    def test_dispatches_keys_until_q(self):
        keys = iter(["2", None, "q"])

        @contextmanager
        def key_input():
            yield lambda: next(keys)

        app = MagicMock()
        actions = interactive.DashboardActions(MagicMock(), MagicMock(return_value=[]), MagicMock())
        platform = MagicMock(key_input=key_input)
        with (
            patch.object(interactive.platforms, "current", return_value=platform),
            patch.object(interactive, "Live"),
            patch.object(interactive.time, "sleep"),
        ):
            interactive.run_dashboard(app, actions)

        app.show_inventory.assert_called_once_with([])


if __name__ == "__main__":
    unittest.main()
