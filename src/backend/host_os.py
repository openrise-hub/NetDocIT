"""The one place that decides which operating system NetDocIT is running on.

Code branches on ``host_os()`` instead of ``sys.platform`` so tests can pin a platform and
mypy checks every branch on every platform.
"""

from __future__ import annotations

import sys
from typing import Literal

HostOS = Literal["windows", "linux", "other"]


def host_os() -> HostOS:
    name: str = sys.platform
    if name.startswith("win"):
        return "windows"
    if name.startswith("linux"):
        return "linux"
    return "other"
