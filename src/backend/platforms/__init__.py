"""Per-OS adapters for everything NetDocIT asks of the host system.

Callers use ``current()`` and never branch on the platform themselves.
"""

from __future__ import annotations

from typing_extensions import assert_never

from ..host_os import host_os
from .base import KeyReader, Platform, SchedulerResult, ScriptResult
from .linux import LinuxPlatform
from .unsupported import UnsupportedPlatform
from .windows import WindowsPlatform

__all__ = ["KeyReader", "Platform", "SchedulerResult", "ScriptResult", "current"]

_WINDOWS = WindowsPlatform()
_LINUX = LinuxPlatform()
_UNSUPPORTED = UnsupportedPlatform()


def current() -> Platform:
    platform = host_os()
    if platform == "windows":
        return _WINDOWS
    if platform == "linux":
        return _LINUX
    if platform == "other":
        return _UNSUPPORTED
    assert_never(platform)
