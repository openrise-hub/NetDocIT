"""Pure state models and Rich renderables for the NetDocIT Textual workspace."""

from __future__ import annotations

import ipaddress
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from ..backend.json_types import JsonDict
from ..backend.transports.fingerprint import PORT_SERVICE_MAP
from .live_scan import ip_sort_key, live_confidence, live_device_sources, phase_percent
from .tui_theme import (
    ACCENT,
    AMBER,
    BORDER_INACTIVE,
    EMERALD,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    VIOLET,
    confidence_badge,
    normalize_severity,
    os_category,
    os_style,
    ratio_bar,
    severity_badge,
)
from .tui_views import _log_entry_tuple, normalize_device

PROFILES: tuple[str, ...] = ("safe", "balanced", "aggressive")
ASSET_FILTERS: tuple[str, ...] = ("all", "windows", "linux", "network", "appliance")
ASSET_SORTS: tuple[str, ...] = ("ip", "hostname", "vendor", "os")
LOG_FILTERS: tuple[str, ...] = ("all", "warn", "error")

_PIPELINE_STEPS: tuple[tuple[str, int], ...] = (
    ("Sweep", 30),
    ("Ports", 60),
    ("Enrich", 85),
    ("Map", 100),
)
_IPV4_VERSION = 4
_BANNER_LIMIT = 56
_MAX_ROUTES_PREVIEW = 8
_MAX_INTERFACES_PREVIEW = 6


@dataclass(frozen=True, slots=True)
class ScanConfig:
    profile: str = "balanced"
    timeout_seconds: float | None = None
    community: str | None = None


ScanEventCallback = Callable[[str, JsonDict], None]
ScanLogCallback = Callable[[str], None]
ScanRunner = Callable[[ScanConfig, ScanEventCallback, ScanLogCallback], JsonDict]


@dataclass(frozen=True, slots=True)
class TuiServices:
    load_devices: Callable[[], Sequence[object]]
    load_logs: Callable[[], Sequence[Sequence[object]]]
    load_subnets: Callable[[], Sequence[str]]
    load_interfaces: Callable[[], Sequence[JsonDict]]
    load_routes: Callable[[], Sequence[JsonDict]]
    run_scan: ScanRunner
    export_reports: Callable[[], int]
    build_topology: Callable[[], str]
    update_vendors: Callable[[], str]
    clear_logs: Callable[[], None]
    platform_name: str = ""
    initial_config: ScanConfig = ScanConfig()


def subnet_for_ip(ip_text: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_text)
        if addr.version == _IPV4_VERSION:
            return str(ipaddress.ip_network(f"{ip_text}/24", strict=False))
        return str(ipaddress.ip_network(f"{ip_text}/64", strict=False))
    except ValueError:
        return "unassigned"


def filter_and_sort_assets(
    devices: Sequence[object],
    query: str,
    category: str,
    sort_mode: str,
) -> list[dict[str, str]]:
    needle = query.strip().lower()
    records = [normalize_device(item) for item in devices]
    if category != "all":
        records = [rec for rec in records if os_category(rec["os"]).lower() == category.lower()]
    if needle:
        records = [
            rec
            for rec in records
            if needle in rec["ip"].lower()
            or needle in rec["hostname"].lower()
            or needle in rec["mac"].lower()
            or needle in rec["vendor"].lower()
            or needle in rec["os"].lower()
        ]
    if sort_mode == "hostname":
        records.sort(key=lambda rec: rec["hostname"].lower())
    elif sort_mode == "vendor":
        records.sort(key=lambda rec: rec["vendor"].lower())
    elif sort_mode == "os":
        records.sort(key=lambda rec: rec["os"].lower())
    else:
        records.sort(key=lambda rec: ip_sort_key(rec["ip"]))
    return records


def count_asset_categories(devices: Sequence[object]) -> dict[str, int]:
    counts = dict.fromkeys(ASSET_FILTERS, 0)
    counts["all"] = len(devices)
    for item in devices:
        cat = os_category(normalize_device(item)["os"]).lower()
        if cat in counts:
            counts[cat] += 1
    return counts


def parse_and_filter_logs(
    logs: Sequence[object],
    query: str,
    level_filter: str,
) -> list[tuple[str, str, str, str]]:
    needle = query.strip().lower()
    parsed = [_log_entry_tuple(row) for row in logs]
    results: list[tuple[str, str, str, str]] = []
    for entry in parsed:
        _ts, level, source, message = entry
        norm = normalize_severity(level)
        if level_filter == "error" and norm != "ERROR":
            continue
        if level_filter == "warn" and norm not in {"WARN", "ERROR"}:
            continue
        if (
            needle
            and needle not in message.lower()
            and needle not in source.lower()
            and needle not in norm.lower()
        ):
            continue
        results.append(entry)
    return results


def count_log_errors(logs: Sequence[object]) -> int:
    return sum(1 for row in logs if normalize_severity(_log_entry_tuple(row)[1]) == "ERROR")


def group_devices_by_subnet(
    devices: Sequence[object],
) -> dict[str, list[dict[str, str]]]:
    groups: dict[str, list[dict[str, str]]] = {}
    for item in devices:
        record = normalize_device(item)
        groups.setdefault(subnet_for_ip(record["ip"]), []).append(record)
    for hosts in groups.values():
        hosts.sort(key=lambda rec: ip_sort_key(rec["ip"]))
    return dict(sorted(groups.items()))


def open_ports_for_ip(ip: str, summary: JsonDict | None) -> list[JsonDict]:
    if not isinstance(summary, dict):
        return []
    tcp_data = summary.get("tcp_port_scan_data")
    if not isinstance(tcp_data, dict):
        return []
    entries = tcp_data.get(ip, [])
    if not isinstance(entries, list):
        return []
    open_list = [entry for entry in entries if isinstance(entry, dict) and entry.get("open")]
    open_list.sort(key=lambda entry: int(entry.get("port", 0) or 0))
    return open_list


def _kv_table(rows: Sequence[tuple[str, Text | str]]) -> Table:
    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(width=11, no_wrap=True)
    table.add_column(ratio=1)
    for label, value in rows:
        val_text = value if isinstance(value, Text) else Text(value, style=TEXT_PRIMARY)
        table.add_row(Text(label, style=TEXT_MUTED), val_text)
    return table


def _port_rows(ports: Sequence[JsonDict]) -> list[RenderableType]:
    if not ports:
        return []
    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(width=12, no_wrap=True)
    table.add_column(ratio=1)
    for entry in ports:
        port_num = entry.get("port")
        service = PORT_SERVICE_MAP.get(port_num, "") if isinstance(port_num, int) else ""
        label = Text()
        label.append(str(port_num), style=f"bold {EMERALD}")
        if service:
            label.append(f"/{service}", style=TEXT_SECONDARY)
        banner = entry.get("banner")
        if banner:
            detail = Text(str(banner).splitlines()[0].strip()[:_BANNER_LIMIT], style=TEXT_PRIMARY)
        else:
            rtt = entry.get("rtt_ms")
            detail = Text(f"{rtt}ms" if rtt else "open", style=TEXT_MUTED)
        table.add_row(label, detail)
    return [Text(""), Text("OPEN TCP PORTS", style=f"bold {ACCENT}"), table]


def render_host_inspector(
    record: dict[str, str] | None,
    summary: JsonDict | None,
    live_device: JsonDict | None = None,
) -> RenderableType:
    if record is None:
        return Text("Select a host to inspect details, open ports, and evidence.", style=TEXT_MUTED)

    header = Text()
    header.append(record["ip"], style=f"bold {ACCENT}")
    header.append(f"\n{record['hostname']}", style=f"bold {TEXT_PRIMARY}")

    cat = os_category(record["os"])
    meta_rows: list[tuple[str, Text | str]] = [
        ("MAC", Text(record["mac"], style=TEXT_SECONDARY if record["mac"] != "N/A" else AMBER)),
        ("Vendor", record["vendor"]),
        ("OS", Text(record["os"], style=os_style(record["os"]))),
        ("Category", Text(cat, style=TEXT_SECONDARY)),
        ("Subnet", Text(subnet_for_ip(record["ip"]), style=EMERALD)),
    ]

    blocks: list[RenderableType] = [header, Text(""), _kv_table(meta_rows)]

    if isinstance(live_device, dict):
        conf = live_confidence(live_device)
        enriched = (
            bool(live_device.get("os")) or int(live_device.get("_live_update_count", 1) or 1) > 1
        )
        sources = ", ".join(live_device_sources(live_device)) or "scan"
        live_rows: list[tuple[str, Text | str]] = [
            ("Confidence", confidence_badge(conf, enriched=enriched)),
            ("Sources", Text(sources, style=TEXT_SECONDARY)),
        ]
        explain = live_device.get("explainability")
        if isinstance(explain, dict) and explain:
            live_rows.append(
                ("Why", Text(str(explain.get("why") or "unknown"), style=TEXT_PRIMARY))
            )
            live_rows.append(
                ("How", Text(str(explain.get("how") or "unknown"), style=TEXT_SECONDARY))
            )
        blocks.extend(
            [Text(""), Text("DISCOVERY EVIDENCE", style=f"bold {ACCENT}"), _kv_table(live_rows)]
        )

    ports = open_ports_for_ip(record["ip"], summary)
    blocks.extend(_port_rows(ports))

    if isinstance(summary, dict) and isinstance(summary.get("provenance"), dict):
        prov = summary["provenance"]
        collector = prov.get("collector") if isinstance(prov.get("collector"), dict) else {}
        source = prov.get("source") if isinstance(prov.get("source"), dict) else {}
        prov_rows: list[tuple[str, Text | str]] = [
            (
                "Collector",
                f"{collector.get('name', 'netdocit')} {collector.get('version', '')}".strip(),
            ),
            ("Source", f"{source.get('module', 'discovery')}.{source.get('function', 'run')}"),
        ]
        blocks.extend(
            [Text(""), Text("RUN PROVENANCE", style=f"bold {TEXT_MUTED}"), _kv_table(prov_rows)]
        )

    return Group(*blocks)


def render_subnet_inspector(
    cidr: str,
    hosts: Sequence[dict[str, str]],
    routes: Sequence[JsonDict],
) -> RenderableType:
    header = Text()
    header.append(cidr, style=f"bold {EMERALD}")
    header.append(
        f"\n{len(hosts)} discovered host{'s' if len(hosts) != 1 else ''}", style=TEXT_SECONDARY
    )

    os_counts = Counter(os_category(host["os"]) for host in hosts)
    vendor_counts = Counter(host["vendor"] for host in hosts if host["vendor"] != "Unknown")

    breakdown = Table.grid(expand=True, padding=(0, 1))
    breakdown.add_column(width=12, no_wrap=True)
    breakdown.add_column(width=14, no_wrap=True)
    breakdown.add_column(justify="right", width=4)
    total = max(1, len(hosts))
    for label, count in os_counts.most_common(5):
        breakdown.add_row(
            Text(label, style=TEXT_PRIMARY),
            ratio_bar(count / total, width=12, color=ACCENT),
            Text(str(count), style=f"bold {TEXT_SECONDARY}"),
        )

    blocks: list[RenderableType] = [
        header,
        Text(""),
        Text("OS BREAKDOWN", style=f"bold {TEXT_MUTED}"),
        breakdown,
    ]

    if vendor_counts:
        top_vendors = ", ".join(f"{name} ({cnt})" for name, cnt in vendor_counts.most_common(4))
        blocks.extend(
            [
                Text(""),
                Text("TOP VENDORS", style=f"bold {TEXT_MUTED}"),
                Text(top_vendors, style=TEXT_PRIMARY),
            ]
        )

    matching = [
        route
        for route in routes
        if str(route.get("network") or "") and str(route.get("network")) in cidr
    ]
    if matching:
        route_lines = [
            f"gw {route.get('gateway') or 'direct'} via {route.get('interface') or 'local'}"
            for route in matching[:3]
        ]
        blocks.extend(
            [
                Text(""),
                Text("ROUTES", style=f"bold {TEXT_MUTED}"),
                Text("\n".join(route_lines), style=TEXT_SECONDARY),
            ]
        )

    return Group(*blocks)


def render_log_detail(entry: tuple[str, str, str, str] | None) -> RenderableType:
    if entry is None:
        return Text("Select a log entry to inspect the full message.", style=TEXT_MUTED)
    ts, level, source, message = entry
    top = Text()
    top.append(ts or "--:--:--", style=TEXT_MUTED)
    top.append("  ")
    top.append_text(severity_badge(level))
    if source:
        top.append(f"  {source}", style=f"bold {TEXT_SECONDARY}")
    body = Text(message, style=TEXT_PRIMARY)
    return Group(top, body)


def render_scan_stepper(phase: str) -> Text:
    pct = phase_percent(phase)
    stepper = Text()
    for index, (label, threshold) in enumerate(_PIPELINE_STEPS):
        if index > 0:
            stepper.append(" ─ ", style=BORDER_INACTIVE)
        if pct >= threshold:
            stepper.append(f"● {label}", style=f"bold {EMERALD}")
        elif pct >= (threshold - 30) and phase != "idle":
            stepper.append(f"■ {label}", style=f"bold {ACCENT}")
        else:
            stepper.append(f"○ {label}", style=TEXT_MUTED)
    return stepper


def render_fleet_breakdown(devices: Sequence[object], subnets: Sequence[str]) -> RenderableType:
    if not devices:
        return Text(
            "No discovered hosts yet. Run a discovery scan to populate fleet analytics.",
            style=TEXT_MUTED,
        )

    records = [normalize_device(item) for item in devices]
    vendor_counts = Counter(rec["vendor"] for rec in records)
    os_counts = Counter(os_category(rec["os"]) for rec in records)
    total = max(1, len(records))

    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(width=15, no_wrap=True)
    table.add_column(width=14, no_wrap=True)
    table.add_column(justify="right", width=4)

    table.add_row(Text("TOP VENDORS", style=f"bold {TEXT_MUTED}"), Text(""), Text(""))
    for vendor, count in vendor_counts.most_common(5):
        table.add_row(
            Text(vendor[:15], style=TEXT_PRIMARY),
            ratio_bar(count / total, width=12, color=ACCENT),
            Text(str(count), style=f"bold {TEXT_SECONDARY}"),
        )

    table.add_row(Text(""), Text(""), Text(""))
    table.add_row(Text("OS MIX", style=f"bold {TEXT_MUTED}"), Text(""), Text(""))
    cat_colors = {
        "Windows": ACCENT,
        "Linux": EMERALD,
        "Network": VIOLET,
        "Appliance": AMBER,
        "Other": TEXT_SECONDARY,
    }
    for cat, count in os_counts.most_common(5):
        table.add_row(
            Text(cat, style=TEXT_PRIMARY),
            ratio_bar(count / total, width=12, color=cat_colors.get(cat, TEXT_SECONDARY)),
            Text(str(count), style=f"bold {TEXT_SECONDARY}"),
        )

    blocks: list[RenderableType] = [
        Text(f"FLEET ANALYTICS  ({len(records)} hosts)", style=f"bold {ACCENT}"),
        Text(""),
        table,
    ]
    if subnets:
        blocks.extend(
            [
                Text(""),
                Text(f"KNOWN SUBNETS ({len(subnets)})", style=f"bold {TEXT_MUTED}"),
                Text(", ".join(subnets[:8]), style=EMERALD),
            ]
        )
    return Group(*blocks)


def render_network_context(
    interfaces: Sequence[JsonDict],
    routes: Sequence[JsonDict],
    config: ScanConfig,
) -> RenderableType:
    blocks: list[RenderableType] = [
        Text("SCAN CONFIGURATION", style=f"bold {ACCENT}"),
        _kv_table(
            [
                ("Profile", Text(config.profile, style=f"bold {ACCENT}")),
                (
                    "Timeout",
                    f"{config.timeout_seconds:g}s" if config.timeout_seconds else "Profile default",
                ),
                ("SNMP", "Custom override" if config.community else "Configured / default"),
            ]
        ),
        Text(""),
        Text(f"LOCAL INTERFACES ({len(interfaces)})", style=f"bold {TEXT_MUTED}"),
    ]

    if interfaces:
        iface_table = Table.grid(expand=True, padding=(0, 1))
        iface_table.add_column(width=14, no_wrap=True)
        iface_table.add_column(width=16, no_wrap=True)
        iface_table.add_column(ratio=1)
        for iface in interfaces[:_MAX_INTERFACES_PREVIEW]:
            iface_table.add_row(
                Text(str(iface.get("name") or "nic")[:14], style=TEXT_PRIMARY),
                Text(str(iface.get("ipv4") or "-"), style=ACCENT),
                Text(str(iface.get("mac") or "-"), style=TEXT_MUTED),
            )
        blocks.append(iface_table)
    else:
        blocks.append(Text("No local interfaces recorded yet.", style=TEXT_MUTED))

    blocks.extend([Text(""), Text(f"ROUTING TABLE ({len(routes)})", style=f"bold {TEXT_MUTED}")])
    if routes:
        route_table = Table.grid(expand=True, padding=(0, 1))
        route_table.add_column(width=18, no_wrap=True)
        route_table.add_column(width=16, no_wrap=True)
        route_table.add_column(ratio=1)
        for route in routes[:_MAX_ROUTES_PREVIEW]:
            net = f"{route.get('network', '')}/{route.get('prefix_len', '')}".rstrip("/")
            route_table.add_row(
                Text(net, style=EMERALD),
                Text(str(route.get("gateway") or "direct"), style=TEXT_SECONDARY),
                Text(str(route.get("interface") or ""), style=TEXT_MUTED),
            )
        blocks.append(route_table)
    else:
        blocks.append(Text("No routes stored yet.", style=TEXT_MUTED))

    return Group(*blocks)
