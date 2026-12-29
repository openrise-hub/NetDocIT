"""Full-screen interactive dashboard loop (no-argument ``netdocit``)."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from rich.live import Live

from ..backend import platforms
from .tui import DashboardApp

_SCANNING_KEYS = frozenset({"w", "s", "up", "down", "n", "f", "c", "i", "m", "[", "]"})
_POLL_INTERVAL_SECONDS = 0.05
_REFRESH_PER_SECOND = 10


@dataclass(frozen=True, slots=True)
class DashboardActions:
    start_scan: Callable[[], None]
    load_devices: Callable[[], Sequence[object]]
    load_logs: Callable[[], Sequence[Sequence[object]]]


def _handle_view_key(app: DashboardApp, key: str) -> bool:
    if app.state == "SCANNING" and key in _SCANNING_KEYS:
        app.handle_scanning_key(key)
        return True
    if app.state == "INVENTORY" and app.handle_inventory_key(key):
        return True
    return app.state == "LOGS" and app.handle_logs_key(key)


def handle_key(app: DashboardApp, key: str, actions: DashboardActions) -> None:
    if key == "?":
        app.toggle_help()
    elif _handle_view_key(app, key):
        return
    elif key == "1" and app.state != "SCANNING":
        app.state = "SCANNING"
        actions.start_scan()
    elif key == "2":
        app.show_inventory(actions.load_devices())
    elif key == "3":
        app.show_logs(actions.load_logs())
    elif key == "4":
        app.show_topology(actions.load_devices())
    elif key == "\x1b":
        if app.state == "HELP":
            app.toggle_help()
        else:
            app.state = "MENU"


def run_dashboard(app: DashboardApp, actions: DashboardActions) -> None:
    """Render ``app`` full screen and dispatch key presses until ``q`` or Ctrl+C."""
    try:
        with (
            platforms.current().key_input() as read_key,
            Live(
                app,
                console=app.console,
                screen=True,
                auto_refresh=True,
                refresh_per_second=_REFRESH_PER_SECOND,
            ),
        ):
            while (key := read_key()) != "q":
                if key is not None:
                    handle_key(app, key, actions)
                time.sleep(_POLL_INTERVAL_SECONDS)
    except KeyboardInterrupt:
        return
