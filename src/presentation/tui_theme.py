"""NetOps TrueColor theme tokens and safe Rich text primitives for the TUI."""

from __future__ import annotations

from collections.abc import Sequence

from rich import box
from rich.text import Text

ACCENT = "#38bdf8"
ACCENT_SOFT = "#0ea5e9"
EMERALD = "#4ade80"
AMBER = "#fbbf24"
CORAL = "#f87171"
VIOLET = "#a78bfa"

TEXT_PRIMARY = "#e2e8f0"
TEXT_SECONDARY = "#94a3b8"
TEXT_MUTED = "#64748b"

BORDER_INACTIVE = "#3b4a5e"
BORDER_ACTIVE = "#38bdf8"

SURFACE_HEADER = "#0f172a"
SURFACE_SELECTED = "#1e293b"
SURFACE_PILL = "#1e293b"

PANEL_BOX = box.ROUNDED

_HIGH_CONFIDENCE = 0.80
_MEDIUM_CONFIDENCE = 0.50
_COMPLETE_PERCENT = 100.0

_WINDOWS_TOKENS = ("windows", "win32", "win10", "win11", "server 20")
_LINUX_TOKENS = ("linux", "ubuntu", "debian", "centos", "rhel", "fedora", "arch", "alpine")
_NETWORK_TOKENS = (
    "cisco",
    "ios",
    "nx-os",
    "junos",
    "mikrotik",
    "routeros",
    "unifi",
    "ubiquiti",
    "fortinet",
    "fortios",
    "aruba",
    "switch",
    "router",
    "firewall",
    "gateway",
    "edgeos",
)
_APPLIANCE_TOKENS = (
    "printer",
    "laserjet",
    "officejet",
    "brother",
    "canon",
    "epson",
    "xerox",
    "nas",
    "synology",
    "qnap",
    "camera",
    "ipcam",
    "ups",
    "apc",
    "pdu",
)


def progress_bar(percent: float, width: int = 22) -> Text:
    clamped = max(0.0, min(_COMPLETE_PERCENT, percent))
    filled = round(width * clamped / _COMPLETE_PERCENT)
    bar_color = EMERALD if clamped >= _COMPLETE_PERCENT else ACCENT
    bar = Text()
    if filled > 0:
        bar.append("█" * filled, style=bar_color)
    if filled < width:
        bar.append("─" * (width - filled), style=BORDER_INACTIVE)
    return bar


def ratio_bar(ratio: float, width: int = 12, color: str = ACCENT) -> Text:
    clamped = max(0.0, min(1.0, ratio))
    filled = round(width * clamped)
    if clamped > 0.0 and filled == 0:
        filled = 1
    bar = Text()
    if filled > 0:
        bar.append("█" * filled, style=color)
    if filled < width:
        bar.append("░" * (width - filled), style=BORDER_INACTIVE)
    return bar


def keycap_bar(bindings: Sequence[tuple[str, str]]) -> Text:
    bar = Text(" ")
    for index, (key, label) in enumerate(bindings):
        if index > 0:
            bar.append("  ", style=TEXT_MUTED)
        bar.append(f" {key} ", style=f"bold {ACCENT} on {SURFACE_PILL}")
        bar.append(f" {label}", style=TEXT_SECONDARY)
    bar.append(" ")
    return bar


def severity_badge(level: object) -> Text:
    raw = str(level or "INFO").strip().strip("[]").upper()
    if raw in {"ERROR", "ERR", "CRITICAL", "CRIT", "FATAL"}:
        return Text(" ERR  ", style=f"bold {CORAL} on #2a1215")
    if raw in {"WARN", "WARNING"}:
        return Text(" WARN ", style=f"bold {AMBER} on #271f0e")
    if raw in {"DEBUG", "TRACE"}:
        return Text(" DBG  ", style=f"bold {TEXT_MUTED} on {SURFACE_PILL}")
    if raw == "INFO":
        return Text(" INFO ", style=f"bold {ACCENT} on #0c2233")
    label = (raw[:4] or "INFO").center(6)
    return Text(label, style=f"bold {TEXT_SECONDARY} on {SURFACE_PILL}")


def normalize_severity(level: object) -> str:
    raw = str(level or "INFO").strip().strip("[]").upper()
    if raw in {"ERROR", "ERR", "CRITICAL", "CRIT", "FATAL"}:
        return "ERROR"
    if raw in {"WARN", "WARNING"}:
        return "WARN"
    if raw in {"DEBUG", "TRACE"}:
        return "DEBUG"
    return "INFO"


def os_category(os_name: object) -> str:
    text = str(os_name or "").lower()
    if any(token in text for token in _WINDOWS_TOKENS):
        return "Windows"
    if any(token in text for token in _NETWORK_TOKENS):
        return "Network"
    if any(token in text for token in _APPLIANCE_TOKENS):
        return "Appliance"
    if any(token in text for token in _LINUX_TOKENS):
        return "Linux"
    return "Other"


def os_style(os_name: object) -> str:
    category = os_category(os_name)
    if category == "Windows":
        return ACCENT
    if category == "Linux":
        return EMERALD
    if category == "Network":
        return VIOLET
    if category == "Appliance":
        return AMBER
    text = str(os_name or "").lower()
    if "mac" in text or "darwin" in text or "ios" in text:
        return TEXT_PRIMARY
    return TEXT_SECONDARY


def confidence_badge(confidence: float, *, enriched: bool) -> Text:
    if confidence >= _HIGH_CONFIDENCE:
        return Text(f"● {confidence:.2f}", style=f"bold {EMERALD}")
    if confidence >= _MEDIUM_CONFIDENCE:
        return Text(f"■ {confidence:.2f}", style=f"bold {AMBER}")
    if confidence > 0.0:
        return Text(f"○ {confidence:.2f}", style=f"bold {CORAL}")
    return Text("· enr" if enriched else "· live", style=TEXT_MUTED)
