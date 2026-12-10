"""Full-screen interactive dashboard loop (no-argument ``netdocit``)."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from rich.live import Live

from .tui import DashboardApp

_SCANNING_KEYS = frozenset({"w", "s", "n", "f", "c", "i", "m", "[", "]"})
_POLL_INTERVAL_SECONDS = 0.05
_REFRESH_PER_SECOND = 10

if sys.platform == "win32":
    import msvcrt

    def read_key() -> str | None:
        """Return the pressed key in lower case, or ``None`` when no key is waiting."""
        if not msvcrt.kbhit():
            return None
        try:
            return msvcrt.getch().decode("utf-8").lower()
        except UnicodeDecodeError:
            return None

else:

    def read_key() -> str | None:
        """Keyboard polling relies on ``msvcrt``; other platforms report no key presses."""
        return None


@dataclass(frozen=True, slots=True)
class DashboardActions:
    start_scan: Callable[[], None]
    load_devices: Callable[[], Sequence[object]]
    load_logs: Callable[[], Sequence[Sequence[object]]]


def handle_key(app: DashboardApp, key: str, actions: DashboardActions) -> None:
    if key == "1" and app.state != "SCANNING":
        app.state = "SCANNING"
        actions.start_scan()
    elif app.state == "SCANNING" and key in _SCANNING_KEYS:
        app.handle_scanning_key(key)
    elif key == "2":
        app.show_inventory(actions.load_devices())
    elif app.state == "INVENTORY" and app.handle_inventory_key(key):
        return
    elif key == "3":
        app.show_logs(actions.load_logs())
    elif key == "\x1b":
        app.state = "MENU"


def run_dashboard(app: DashboardApp, actions: DashboardActions) -> None:
    """Render ``app`` full screen and dispatch key presses until ``q`` or Ctrl+C."""
    try:
        with Live(
            app,
            console=app.console,
            screen=True,
            auto_refresh=True,
            refresh_per_second=_REFRESH_PER_SECOND,
        ):
            while (key := read_key()) != "q":
                if key is not None:
                    handle_key(app, key, actions)
                time.sleep(_POLL_INTERVAL_SECONDS)
    except KeyboardInterrupt:
        return
