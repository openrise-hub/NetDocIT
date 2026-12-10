"""Pure helpers for the TUI live-scan view: device merging, ordering, and detail text."""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Literal

from ..backend.json_types import JsonDict
from ..backend.transports.fingerprint import PORT_SERVICE_MAP

SortMode = Literal["newest", "ip", "hostname", "confidence"]
FilterMode = Literal["all", "fresh"]

SORT_MODES: tuple[SortMode, ...] = ("newest", "ip", "hostname", "confidence")
_PHASE_PROGRESS = {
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
_BANNER_PREVIEW_CHARS = 60
_FINGERPRINT_PREVIEW_CHARS = 12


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
        visible.sort(key=lambda device: str(device.get("ip") or ""))
    elif sort_mode == "hostname":
        visible.sort(key=lambda device: str(device.get("hostname") or device.get("sysName") or ""))
    elif sort_mode == "confidence":
        visible.sort(key=live_confidence, reverse=True)
    else:
        visible.sort(key=lambda device: int(device.get("_live_first_seen", 0) or 0), reverse=True)
    return visible


def _elapsed_label(start_time: float | None) -> str:
    if not start_time:
        return ""
    seconds = time.monotonic() - start_time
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
    pct = _PHASE_PROGRESS.get(phase, 10)
    filled = int(_PROGRESS_BAR_WIDTH * pct / 100)
    bar = f"[{'#' * filled}{'.' * (_PROGRESS_BAR_WIDTH - filled)}]"
    return (
        f"[bold yellow]Phase:[/bold yellow] {phase}    {bar} {pct}% {_elapsed_label(start_time)}\n"
        f"[bold green]Found:[/bold green] {counts['found']}    "
        f"[bold magenta]Enriched:[/bold magenta] {counts['enriched']}    "
        f"[bold cyan]Sort:[/bold cyan] {sort_mode}    "
        f"[bold cyan]Filter:[/bold cyan] {filter_mode}    "
        f"[bold red]{_budget_label(summary)}[/bold red]"
    )


def _identity_lines(device: JsonDict) -> list[str]:
    return [
        f"[bold]IP:[/bold] {device.get('ip', 'unknown')}",
        f"[bold]Hostname:[/bold] {device.get('hostname') or device.get('sysName') or 'unknown'}",
        f"[bold]Vendor:[/bold] {device.get('vendor') or 'unknown'}",
        f"[bold]OS:[/bold] {device.get('os') or 'unknown'}",
        f"[bold]Confidence:[/bold] {live_confidence(device):.2f}",
        f"[bold]Seen:[/bold] first {device.get('_live_first_seen', 0)} / updates {device.get('_live_update_count', 0)}",
        f"[bold]Sources:[/bold] {', '.join(live_device_sources(device)) or 'scan'}",
    ]


def _evidence_lines(device: JsonDict) -> list[str]:
    explainability = device.get("explainability")
    if not isinstance(explainability, dict) or not explainability:
        return []
    return [
        "",
        "[bold]Device Evidence[/bold]",
        f"[dim]Why:[/dim] {explainability.get('why') or 'unknown'}",
        f"[dim]How:[/dim] {explainability.get('how') or 'unknown'}",
    ]


def _port_line(entry: JsonDict) -> str:
    port = entry.get("port")
    service = PORT_SERVICE_MAP.get(port, "") if isinstance(port, int) else ""
    banner = entry.get("banner")
    if banner:
        first_line = banner.split("\n")[0].strip()[:_BANNER_PREVIEW_CHARS]
        return f"[dim]{port}[/dim]/{service}  {first_line}"
    rtt = entry.get("rtt_ms")
    return f"[dim]{port}[/dim]/{service}{f' {rtt}ms' if rtt else ''}"


def _port_lines(device: JsonDict, summary: JsonDict) -> list[str]:
    tcp_scan = summary.get("tcp_port_scan_data") or {}
    ip = device.get("ip")
    host_ports = tcp_scan.get(ip, []) if ip else []
    open_entries = [entry for entry in host_ports if isinstance(entry, dict) and entry.get("open")]
    if not open_entries:
        return []
    ordered = sorted(open_entries, key=lambda entry: entry.get("port", 0))
    return ["", "[bold]Open TCP Ports[/bold]", *(_port_line(entry) for entry in ordered)]


def _provenance_lines(summary: JsonDict) -> list[str]:
    provenance = summary.get("provenance") or {}
    if not isinstance(provenance, dict) or not provenance:
        return []
    collector = provenance.get("collector", {})
    source = provenance.get("source", {})
    lines = [
        "",
        "[bold]Run Provenance[/bold]",
        f"[dim]Collector:[/dim] {collector.get('name', 'unknown')} {collector.get('version', '')}".rstrip(),
        f"[dim]Source:[/dim] {source.get('module', 'unknown')}.{source.get('function', 'unknown')}",
    ]
    fingerprint = (provenance.get("credential_audit_summary") or {}).get("cred_fingerprint")
    if fingerprint:
        lines.append(
            f"[dim]Credential fingerprint:[/dim] {fingerprint[:_FINGERPRINT_PREVIEW_CHARS]}..."
        )
    return lines


def device_detail_text(device: JsonDict | None, summary: JsonDict | None) -> str:
    if not device:
        return "Waiting for devices..."
    context = summary if isinstance(summary, dict) else {}
    lines = [
        *_identity_lines(device),
        *_evidence_lines(device),
        *_port_lines(device, context),
        *_provenance_lines(context),
    ]
    return "\n".join(lines)
