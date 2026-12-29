"""Pure helpers for the TUI live-scan view: device merging, ordering, and detail text."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Sequence
from typing import Literal

from rich.markup import escape

from ..backend.json_types import JsonDict
from ..backend.transports.fingerprint import PORT_SERVICE_MAP
from .tui_theme import ACCENT, AMBER, CORAL, EMERALD, TEXT_MUTED, VIOLET

SortMode = Literal["newest", "ip", "hostname", "confidence"]
FilterMode = Literal["all", "fresh"]

SORT_MODES: tuple[SortMode, ...] = ("newest", "ip", "hostname", "confidence")
_PHASE_PROGRESS = {
    "idle": 0,
    "starting": 5,
    "icmp_ping_sweep": 30,
    "tcp_port_scan": 60,
    "host_enrichment": 85,
    "completed": 100,
}
_BUDGET_LABELS = {
    "aborted": "budget: aborted",
    "scan_error": "budget: scan error",
    "completed": "budget: completed",
}
_PROGRESS_BAR_WIDTH = 20
_SECONDS_PER_MINUTE = 60
_COMPLETE_PERCENT = 100
_IPV4_VERSION = 4
_BANNER_PREVIEW_CHARS = 56
_FINGERPRINT_PREVIEW_CHARS = 12


def phase_percent(phase: str) -> int:
    return _PHASE_PROGRESS.get(phase, 10)


def ip_sort_key(value: object) -> tuple[int, int, str]:
    raw = str(value or "")
    try:
        parsed = ipaddress.ip_address(raw)
        return (0 if parsed.version == _IPV4_VERSION else 1, int(parsed), raw)
    except ValueError:
        return (2, 0, raw)


def live_confidence(device: object) -> float:
    if not isinstance(device, dict):
        return 0.0
    explainability = device.get("explainability")
    if isinstance(explainability, dict):
        confidence = explainability.get("confidence")
        if isinstance(confidence, (int, float)):
            return float(confidence)
    confidence = device.get("confidence")
    return float(confidence) if isinstance(confidence, (int, float)) else 0.0


def live_device_label(device: JsonDict) -> str:
    hostname = device.get("hostname") or device.get("sysName") or "unknown"
    return f"{hostname} · {device.get('vendor') or 'unknown'}"


def live_device_sources(device: JsonDict) -> list[str]:
    sources = device.get("_live_sources")
    return sources if isinstance(sources, list) else []


def update_count(device: JsonDict) -> int:
    return int(device.get("_live_update_count", 1) or 1)


def merge_live_device(
    devices: list[JsonDict], item: JsonDict, source_tag: str, sequence: int
) -> None:
    """Insert ``item`` or fold it into the existing device with the same IP."""
    existing = next((device for device in devices if device.get("ip") == item.get("ip")), None)
    if existing is None:
        merged = dict(item)
        merged["_live_first_seen"] = sequence
        merged["_live_last_seen"] = sequence
        merged["_live_update_count"] = 1
        merged["_live_sources"] = [source_tag]
        devices.append(merged)
        return
    existing.update(item)
    existing["_live_last_seen"] = sequence
    existing["_live_update_count"] = update_count(existing) + 1
    sources = live_device_sources(existing)
    if source_tag not in sources:
        sources.append(source_tag)
    existing["_live_sources"] = sources


def visible_devices(devices: Sequence[object], filter_mode: str, sort_mode: str) -> list[JsonDict]:
    visible = [device for device in devices if isinstance(device, dict)]
    if filter_mode == "fresh":
        visible = [device for device in visible if update_count(device) == 1]
    if sort_mode == "ip":
        visible.sort(key=lambda device: ip_sort_key(device.get("ip")))
    elif sort_mode == "hostname":
        visible.sort(
            key=lambda device: str(device.get("hostname") or device.get("sysName") or "").lower()
        )
    elif sort_mode == "confidence":
        visible.sort(key=live_confidence, reverse=True)
    else:
        visible.sort(key=lambda device: int(device.get("_live_first_seen", 0) or 0), reverse=True)
    return visible


def _elapsed_label(start_time: float | None) -> str:
    if not start_time:
        return ""
    seconds = max(0.0, time.monotonic() - start_time)
    if seconds < _SECONDS_PER_MINUTE:
        return f"{seconds:.0f}s elapsed"
    return f"{seconds / _SECONDS_PER_MINUTE:.1f}m elapsed"


def _budget_label(summary: JsonDict | None) -> str:
    if not isinstance(summary, dict):
        return "budget: live"
    state = summary.get("scan_completion_state")
    if state == "budget_exceeded":
        return f"budget: exceeded ({summary.get('script_timeout_seconds')}s limit)"
    return _BUDGET_LABELS.get(str(state), "budget: live")


def scan_status_text(
    phase: str,
    counts: dict[str, int],
    modes: tuple[str, str],
    start_time: float | None,
    summary: JsonDict | None,
) -> str:
    """Rich markup for the scan status panel; ``modes`` is ``(sort_mode, filter_mode)``."""
    sort_mode, filter_mode = modes
    pct = phase_percent(phase)
    filled = round(_PROGRESS_BAR_WIDTH * pct / _COMPLETE_PERCENT)
    bar_color = EMERALD if pct >= _COMPLETE_PERCENT else ACCENT
    bar = (
        f"[{bar_color}]{'█' * filled}[/{bar_color}]"
        f"[{TEXT_MUTED}]{'─' * (_PROGRESS_BAR_WIDTH - filled)}[/{TEXT_MUTED}]"
    )
    budget = _budget_label(summary)
    budget_color = CORAL if "exceeded" in budget or "error" in budget else EMERALD
    elapsed = _elapsed_label(start_time)
    elapsed_part = f"  [{TEXT_MUTED}]{elapsed}[/{TEXT_MUTED}]" if elapsed else ""
    return (
        f"[bold {AMBER}]Phase:[/bold {AMBER}] {escape(phase)}  {bar}  {pct}%{elapsed_part}\n"
        f"[bold {EMERALD}]Found:[/bold {EMERALD}] {counts['found']}   "
        f"[bold {VIOLET}]Enriched:[/bold {VIOLET}] {counts['enriched']}   "
        f"[bold {ACCENT}]Sort:[/bold {ACCENT}] {escape(sort_mode)}   "
        f"[bold {ACCENT}]Filter:[/bold {ACCENT}] {escape(filter_mode)}   "
        f"[bold {budget_color}]{escape(budget)}[/bold {budget_color}]"
    )


def _mac_value(device: JsonDict) -> str | None:
    for key in ("mac", "hwaddr", "mac_address"):
        value = device.get(key)
        if value:
            return str(value)
    return None


def _identity_lines(device: JsonDict) -> list[str]:
    ip = escape(str(device.get("ip", "unknown")))
    hostname = escape(str(device.get("hostname") or device.get("sysName") or "unknown"))
    vendor = escape(str(device.get("vendor") or "unknown"))
    os_name = escape(str(device.get("os") or "unknown"))
    sources = escape(", ".join(live_device_sources(device)) or "scan")
    lines = [
        f"[bold {ACCENT}]IP:[/bold {ACCENT}] {ip}",
        f"[bold]Hostname:[/bold] {hostname}",
    ]
    mac = _mac_value(device)
    if mac:
        lines.append(f"[bold]MAC:[/bold] {escape(mac)}")
    lines.extend(
        [
            f"[bold]Vendor:[/bold] {vendor}",
            f"[bold]OS:[/bold] {os_name}",
            f"[bold]Confidence:[/bold] {live_confidence(device):.2f}",
            f"[bold]Seen:[/bold] first {device.get('_live_first_seen', 0)} / updates {device.get('_live_update_count', 0)}",
            f"[bold]Sources:[/bold] {sources}",
        ]
    )
    return lines


def _evidence_lines(device: JsonDict) -> list[str]:
    explainability = device.get("explainability")
    if not isinstance(explainability, dict) or not explainability:
        return []
    why = escape(str(explainability.get("why") or "unknown"))
    how = escape(str(explainability.get("how") or "unknown"))
    return [
        "",
        f"[bold {ACCENT}]Device Evidence[/bold {ACCENT}]",
        f"[{TEXT_MUTED}]Why:[/{TEXT_MUTED}] {why}",
        f"[{TEXT_MUTED}]How:[/{TEXT_MUTED}] {how}",
    ]


def _port_line(entry: JsonDict) -> str:
    port = entry.get("port")
    service = PORT_SERVICE_MAP.get(port, "") if isinstance(port, int) else ""
    svc_label = f"/{escape(service)}" if service else ""
    banner = entry.get("banner")
    if banner:
        first_line = escape(str(banner).split("\n")[0].strip()[:_BANNER_PREVIEW_CHARS])
        return f"[bold {EMERALD}]{port}[/bold {EMERALD}]{svc_label}  {first_line}"
    rtt = entry.get("rtt_ms")
    rtt_part = f" [{TEXT_MUTED}]{escape(str(rtt))}ms[/{TEXT_MUTED}]" if rtt else ""
    return f"[bold {EMERALD}]{port}[/bold {EMERALD}]{svc_label}{rtt_part}"


def _port_lines(device: JsonDict, summary: JsonDict) -> list[str]:
    tcp_scan = summary.get("tcp_port_scan_data") or {}
    ip = device.get("ip")
    host_ports = tcp_scan.get(ip, []) if ip else []
    open_entries = [entry for entry in host_ports if isinstance(entry, dict) and entry.get("open")]
    if not open_entries:
        return []
    ordered = sorted(open_entries, key=lambda entry: entry.get("port", 0))
    return [
        "",
        f"[bold {ACCENT}]Open TCP Ports[/bold {ACCENT}]",
        *(_port_line(entry) for entry in ordered),
    ]


def _provenance_lines(summary: JsonDict) -> list[str]:
    provenance = summary.get("provenance") or {}
    if not isinstance(provenance, dict) or not provenance:
        return []
    collector = provenance.get("collector", {})
    source = provenance.get("source", {})
    collector_text = escape(
        f"{collector.get('name', 'unknown')} {collector.get('version', '')}".rstrip()
    )
    source_text = escape(f"{source.get('module', 'unknown')}.{source.get('function', 'unknown')}")
    lines = [
        "",
        f"[bold {ACCENT}]Run Provenance[/bold {ACCENT}]",
        f"[{TEXT_MUTED}]Collector:[/{TEXT_MUTED}] {collector_text}",
        f"[{TEXT_MUTED}]Source:[/{TEXT_MUTED}] {source_text}",
    ]
    fingerprint = (provenance.get("credential_audit_summary") or {}).get("cred_fingerprint")
    if fingerprint:
        preview = escape(str(fingerprint)[:_FINGERPRINT_PREVIEW_CHARS])
        lines.append(f"[{TEXT_MUTED}]Credential fingerprint:[/{TEXT_MUTED}] {preview}...")
    return lines


def device_detail_text(device: JsonDict | None, summary: JsonDict | None) -> str:
    if not device:
        return f"[{TEXT_MUTED}]Waiting for devices...[/{TEXT_MUTED}]"
    context = summary if isinstance(summary, dict) else {}
    lines = [
        *_identity_lines(device),
        *_evidence_lines(device),
        *_port_lines(device, context),
        *_provenance_lines(context),
    ]
    return "\n".join(lines)
