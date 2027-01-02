"""Non-blocking single-key reads for the interactive dashboard.

The console APIs differ per OS (``msvcrt`` on Windows, ``termios`` elsewhere), so the
implementation is chosen when the module is imported.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager

from .base import KeyReader


def _no_key() -> str | None:
    return None


if sys.platform == "win32":
    import msvcrt

    _WIN_EXTENDED_KEYS: dict[bytes, str] = {
        b"H": "up",
        b"P": "down",
        b"K": "left",
        b"M": "right",
        b"I": "[",
        b"Q": "]",
    }

    def _read_console_key() -> str | None:
        if not msvcrt.kbhit():
            return None
        first = msvcrt.getch()
        if first in (b"\x00", b"\xe0"):
            second = msvcrt.getch()
            return _WIN_EXTENDED_KEYS.get(second)
        try:
            return first.decode("utf-8").lower()
        except UnicodeDecodeError:
            return None

    @contextmanager
    def terminal_keys() -> Iterator[KeyReader]:
        yield _read_console_key

else:
    import os
    import select
    import termios
    import tty

    _ESCAPE_SEQUENCE_WAIT_S = 0.02
    _MAX_SEQUENCE_BYTES = 32

    def _ready(fd: int, wait_s: float) -> bool:
        readable, _, _ = select.select([fd], [], [], wait_s)
        return bool(readable)

    def _read_tty_key(fd: int) -> str | None:
        if not _ready(fd, 0):
            return None
        data = os.read(fd, 1)
        if data == b"\x1b" and _ready(fd, _ESCAPE_SEQUENCE_WAIT_S):
            # Stop at the CSI or SS3 final byte so the next shortcut stays queued.
            if os.read(fd, 1) in (b"[", b"O"):
                for _ in range(_MAX_SEQUENCE_BYTES):
                    if not _ready(fd, _ESCAPE_SEQUENCE_WAIT_S):
                        break
                    byte = os.read(fd, 1)
                    if not byte or b"@" <= byte <= b"~":
                        break
            return None
        try:
            return data.decode("utf-8").lower()
        except UnicodeDecodeError:
            return None

    @contextmanager
    def terminal_keys() -> Iterator[KeyReader]:
        """Switch the terminal to cbreak mode (no echo, no line buffering) while polling.

        ``TCSANOW`` keeps keys typed while the dashboard was starting.

        Ctrl+C still raises ``KeyboardInterrupt``. Without a terminal on stdin (pipes,
        tests, cron) no key is ever reported.
        """
        if not sys.stdin.isatty():
            yield _no_key
            return
        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd, termios.TCSANOW)
            yield lambda: _read_tty_key(fd)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
