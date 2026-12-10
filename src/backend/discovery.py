"""Discovery pipeline: environment, ping sweep, TCP scan, policy gates, host enrichment.

``discover_all`` runs the phases in order and stops at the first gate that refuses to
continue. Each phase reads and writes a ``ScanRecord``; the ending is expressed as a
``ScanOutcome`` and rendered by ``scan_outcome.build_summary``.
"""

from __future__ import annotations

import importlib.metadata
import ipaddress
import logging
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypedDict

from typing_extensions import Unpack

from .adaptive_scheduler import AdaptiveProbeScheduler, ProbeTask
from .config_parser import load_config, load_scope_policy
from .database import (
    ROUTE_COLUMNS,
    add_log_entry,
    clear_interfaces,
    clear_routes,
    get_all_subnets,
    save_interface,
    save_route,
)
from .incremental import get_cached_host_data, split_targets
from .json_types import JsonDict, as_dict_list
from .netaddr import DEFAULT_ROUTE_NETWORK, is_scannable_network
from .probe_metrics import merge_probe_metrics
from .probe_runner import ProbeFn, ProbeTaskRunner
from .processor import get_missing_subnets, get_priority_subnets, process_discovered_subnets
from .safety_policy import evaluate_scope_policy
from .safety_profiles import evaluate_safety_abort, resolve_safety_profile
from .scan_outcome import (
    COLLECTOR_NAME,
    Finished,
    PolicyBlocked,
    RunContext,
    SafetyStopped,
    ScanOutcome,
    ScanRecord,
    build_summary,
    normalize_scan_profile,
    resolve_script_timeout,
)
from .scanner import run_ps_script
from .secrets import resolve_snmp_credentials
from .snmp_engine import scan_appliances
from .transports.fingerprint import classify_host_services
from .transports.tcp_scan import TcpPortScanner
from .vendor_lookup import resolve_vendor

logger = logging.getLogger(__name__)

ProgressFn = Callable[[str, JsonDict], object]

try:
    _COLLECTOR_VERSION = importlib.metadata.version(COLLECTOR_NAME)
except importlib.metadata.PackageNotFoundError:
    _COLLECTOR_VERSION = "dev"

_TCP_SCAN_TIMEOUT_SECONDS = 0.2
_GATEWAY_FALLBACK_CONFIDENCE = 0.35


class DiscoveryOptions(TypedDict, total=False):
    community_override: str | list[str] | None
    log_fn: Callable[[str], object] | None
    progress_fn: ProgressFn | None
    script_timeout_seconds: float | None
    scan_profile: str | None
    abort_signal: Callable[[], object] | None


# ---- environment helpers (patched individually by tests) -------------------


def get_active_interfaces(timeout_seconds: float = 60) -> list[JsonDict]:
    result = run_ps_script("env_discovery.ps1", timeout_seconds=timeout_seconds)
    return as_dict_list(result.get("interfaces", [])) if isinstance(result, dict) else []


def get_routing_table(timeout_seconds: float = 60) -> list[JsonDict]:
    result = run_ps_script("env_discovery.ps1", timeout_seconds=timeout_seconds)
    return as_dict_list(result.get("routes", [])) if isinstance(result, dict) else []


def get_subnets(routes: list[JsonDict], max_addresses: int = 1024) -> list[str]:
    """Return the scannable IPv4 subnets named by the routing table, smallest first."""
    subnets: set[str] = set()
    for route in routes:
        if "prefix_len" not in route:
            continue
        try:
            network = ipaddress.IPv4Network(
                f"{route['network']}/{route['prefix_len']}", strict=False
            )
        except ValueError:
            continue
        if is_scannable_network(network) and network.num_addresses <= int(max_addresses or 0):
            subnets.add(str(network))
    return sorted(subnets)


def report_readiness(
    interfaces: list[JsonDict], routes: list[JsonDict], subnets: list[str]
) -> JsonDict:
    """Tag the mapped subnets, persist them, and classify new, missing, and stale networks."""
    tags = load_config().get("subnet_tags", {})
    raw_subnets = [{"cidr": cidr, "tag": tags.get(cidr, "unlabeled network")} for cidr in subnets]
    return {
        "interfaces": interfaces,
        "routes": routes,
        "subnets": raw_subnets,
        "new": process_discovered_subnets(raw_subnets),
        "missing": get_missing_subnets(raw_subnets),
        "priorities": get_priority_subnets(raw_subnets),
        "gateways": [r["gateway"] for r in routes if r["network"] == DEFAULT_ROUTE_NETWORK],
    }


def run_scan_with_probes(
    targets: list[object], probe_impl: ProbeFn, max_workers: int = 4
) -> list[JsonDict]:
    return ProbeTaskRunner(max_workers=max_workers).run(targets, probe_impl)


# ---- run plumbing ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Hooks:
    """Caller-supplied callbacks; a failing callback never stops the scan."""

    log_fn: Callable[[str], object] | None
    progress_fn: ProgressFn | None
    abort_signal: Callable[[], object] | None

    def log(self, message: str) -> None:
        if self.log_fn:
            self.log_fn(message)

    def emit(self, event: str, **payload: object) -> None:
        if not callable(self.progress_fn):
            return
        try:
            self.progress_fn(event, payload)
        except Exception:
            logger.debug("progress callback failed for %s", event, exc_info=True)

    def should_abort(self) -> bool:
        if not callable(self.abort_signal):
            return False
        try:
            return bool(self.abort_signal())
        except Exception:
            logger.debug("abort signal callback failed", exc_info=True)
            return False


def _persist_log(level: str, message: str) -> None:
    try:
        add_log_entry(level, message, "Scanner")
    except sqlite3.Error:
        logger.debug("could not persist scanner log entry", exc_info=True)


def _first_result(results: JsonDict, probe: str) -> object:
    payloads = results.get(probe, [])
    return payloads[0] if payloads else []


def _build_context(started: float, options: DiscoveryOptions) -> RunContext:
    profile = normalize_scan_profile(options.get("scan_profile", "safe"))
    timeout = resolve_script_timeout(options.get("script_timeout_seconds"), profile)
    config = load_config()
    _, credential_audit = resolve_snmp_credentials(
        override=options.get("community_override"), config=config
    )
    if credential_audit.get("load_error"):
        _persist_log("WARNING", f"SNMP credential loading issue: {credential_audit['load_error']}")
    return RunContext(
        profile=profile,
        timeout=timeout,
        config=config,
        scope_policy=load_scope_policy(config),
        safety_profile=resolve_safety_profile(profile, current_hour=time.localtime().tm_hour),
        credential_audit=credential_audit,
        collector_version=_COLLECTOR_VERSION,
        started=started,
        community_override=options.get("community_override"),
    )


def _finish(ctx: RunContext, record: ScanRecord, outcome: ScanOutcome, hooks: _Hooks) -> JsonDict:
    summary = build_summary(ctx, record, outcome, finished=time.monotonic())
    hooks.emit("scan_completed", summary=summary)
    return summary


# ---- phases --------------------------------------------------------------------


def _collect_environment(timeout: int, hooks: _Hooks) -> tuple[list[JsonDict], list[JsonDict]]:
    hooks.log("Initializing local interface database...")
    clear_interfaces()

    hooks.log("identifying active network adapters...")
    interfaces = get_active_interfaces(timeout_seconds=timeout)
    for iface in interfaces:
        save_interface(
            {
                "name": iface.get("name", "Unknown"),
                "description": iface.get("description"),
                "ipv4": iface.get("ipv4"),
                "ipv6": iface.get("ipv6"),
                "mac": iface.get("mac"),
            }
        )
    if interfaces:
        hooks.log(
            f"found {len(interfaces)} adapters: {', '.join([i.get('name', '') for i in interfaces])}"
        )

    hooks.log("parsing os routing table...")
    clear_routes()
    routes = get_routing_table(timeout_seconds=timeout)
    for route in routes:
        save_route({column: route.get(column) for column in ROUTE_COLUMNS})
    return interfaces, routes


def _default_gateways(routes: list[JsonDict]) -> list[str]:
    return sorted(
        {
            str(route.get("gateway"))
            for route in routes
            if route.get("network") == DEFAULT_ROUTE_NETWORK
            and route.get("gateway")
            and route.get("gateway") != DEFAULT_ROUTE_NETWORK
        }
    )


def _gateway_fallback_devices(gateways: list[str]) -> list[JsonDict]:
    return [
        {
            "ip": gateway,
            "mac": "Unknown",
            "os": "Unknown",
            "vendor": "Gateway",
            "hostname": gateway,
            "explainability": {
                "why": "Default gateway fallback after no ICMP responders",
                "how": "route-table default gateway fallback",
                "confidence": _GATEWAY_FALLBACK_CONFIDENCE,
            },
        }
        for gateway in gateways
    ]


def _ping_sweep(
    ctx: RunContext,
    record: ScanRecord,
    scheduler: AdaptiveProbeScheduler,
    subnets: list[str],
    hooks: _Hooks,
) -> object:
    if hooks.should_abort():
        record.sentinel_triggered = True
        hooks.log("Discovery aborted by sentinel signal before ping sweep.")
        hooks.emit("phase", state="aborted_before_ping_sweep")
        return []

    hooks.emit("phase", state="icmp_ping_sweep")
    icmp_run = scheduler.run(
        [
            ProbeTask(
                "icmp",
                "global",
                "subnet-batch",
                lambda: run_ps_script(
                    "ping_sweep.ps1", args=subnets, timeout_seconds=ctx.timeout.seconds
                ),
            )
        ]
    )
    record.probe_metrics = merge_probe_metrics(record.probe_metrics, icmp_run["metrics"])
    return _first_result(icmp_run["results"], "icmp")


def _record_sweep(
    record: ScanRecord, scan_results: object, gateways: list[str], hooks: _Hooks
) -> list[str]:
    """Store sweep results (or the gateway fallback) and return the IPs to probe further."""
    if isinstance(scan_results, dict) and "error" in scan_results:
        record.scan_error_message = str(scan_results.get("error"))
        hooks.log(f"scanner error: {scan_results['error']}")
        scan_results = []
    if not isinstance(scan_results, list):
        return []

    icmp_devices = as_dict_list(scan_results)
    devices, record.scan_data = icmp_devices, icmp_devices
    if not icmp_devices and gateways:
        devices = _gateway_fallback_devices(gateways)
        record.scan_data = [dict(device) for device in devices]
        hooks.log(
            f"ping sweep found no ICMP responders; using {len(devices)} "
            "default gateway fallback target(s)."
        )

    record.responsive_endpoint_count = len(devices)
    for device in devices:
        if "mac" in device:
            device["vendor"] = resolve_vendor(device["mac"])
    if icmp_devices:
        hooks.log(f"ping sweep found {len(devices)} responsive endpoints.")
    if devices:
        hooks.emit(
            "scan_targets_found",
            targets=[dict(device) for device in devices],
            count=record.responsive_endpoint_count,
        )
    return [str(device["ip"]) for device in devices if "ip" in device]


def _tcp_scan(record: ScanRecord, found_ips: list[str], hooks: _Hooks) -> None:
    if not found_ips or record.scan_error:
        return
    record.tcp_port_scan_target_count = len(found_ips)
    hooks.log(f"scanning {len(found_ips)} hosts for open TCP ports...")
    hooks.emit("phase", state="tcp_port_scan")
    record.tcp_port_scan_data = TcpPortScanner(timeout_s=_TCP_SCAN_TIMEOUT_SECONDS).scan_hosts(
        found_ips
    )
    for entries in record.tcp_port_scan_data.values():
        record.service_data.extend(classify_host_services(entries))
        record.tcp_port_scan_result_count += sum(1 for entry in entries if entry.get("open"))
    hooks.log(
        f"TCP scan complete: {record.tcp_port_scan_result_count} open ports "
        f"across {record.tcp_port_scan_target_count} hosts"
    )


def _safety_stop_reason(ctx: RunContext, record: ScanRecord, gateways: list[str]) -> str | None:
    if record.scan_error:
        return None
    icmp_metrics = record.probe_metrics.get("icmp", {})
    timeout_ratio = float(icmp_metrics.get("timeout_ratio", 0.0) or 0.0)
    if record.responsive_endpoint_count == 0 and gateways:
        timeout_ratio = 0.0
    return evaluate_safety_abort(
        ctx.safety_profile,
        run_duration_seconds=time.monotonic() - ctx.started,
        timeout_ratio=timeout_ratio,
        backpressure_events=int(icmp_metrics.get("backpressure_events", 0) or 0),
        scan_error=False,
    )


def _run_enrichment_probes(
    ctx: RunContext,
    record: ScanRecord,
    scheduler: AdaptiveProbeScheduler,
    fresh_ips: list[str],
    hooks: _Hooks,
) -> tuple[list[JsonDict], list[JsonDict]]:
    hooks.log(f"Running WMI/CIM enumeration on {len(fresh_ips)} hosts...")
    hooks.emit("phase", state="host_enrichment")
    enrichment_run = scheduler.run(
        [
            ProbeTask(
                "wmi",
                "global",
                "host-enum-batch",
                lambda: run_ps_script(
                    "host_enum.ps1", args=fresh_ips, timeout_seconds=ctx.timeout.seconds
                ),
            ),
            ProbeTask(
                "snmp",
                "global",
                "snmp-batch",
                lambda: scan_appliances(fresh_ips, communities=ctx.community_override),
            ),
        ]
    )
    record.probe_metrics = merge_probe_metrics(record.probe_metrics, enrichment_run["metrics"])
    host_details = as_dict_list(_first_result(enrichment_run["results"], "wmi"))
    hooks.log("Attempting SNMP credential rotation on detected hardware...")
    snmp_details = as_dict_list(_first_result(enrichment_run["results"], "snmp"))
    record.host_enum_result_count = len(host_details)
    record.snmp_result_count = len(snmp_details)
    return host_details, snmp_details


def _enrich_hosts(
    ctx: RunContext,
    record: ScanRecord,
    scheduler: AdaptiveProbeScheduler,
    found_ips: list[str],
    hooks: _Hooks,
) -> None:
    if not found_ips or record.sentinel_triggered or record.scan_error:
        return
    cached_ips, fresh_ips = split_targets(found_ips)
    record.host_enum_target_count = record.snmp_target_count = len(fresh_ips)
    cached_host_data = get_cached_host_data(cached_ips)
    if cached_ips:
        hooks.log(
            f"incremental: reusing {len(cached_ips)} cached hosts, scanning {len(fresh_ips)} fresh"
        )
    if hooks.should_abort():
        record.sentinel_triggered = True
        hooks.log("Discovery aborted by sentinel signal before host enrichment.")
        return

    host_details: list[JsonDict] = []
    snmp_details: list[JsonDict] = []
    if fresh_ips:
        host_details, snmp_details = _run_enrichment_probes(
            ctx, record, scheduler, fresh_ips, hooks
        )
    record.host_data = host_details + cached_host_data
    record.snmp_data = snmp_details
    record.host_enum_result_count += len(cached_host_data)
    hooks.emit(
        "host_details_ready",
        host_data=[dict(item) for item in record.host_data],
        snmp_data=[dict(item) for item in record.snmp_data],
    )


def _drift_baseline() -> list[str] | None:
    try:
        return get_all_subnets()
    except sqlite3.Error:
        logger.debug("drift baseline unavailable", exc_info=True)
        return None


def _complete(
    ctx: RunContext,
    record: ScanRecord,
    environment: tuple[list[JsonDict], list[JsonDict], list[str]],
    hooks: _Hooks,
) -> JsonDict:
    hooks.log("Generating final audit report...")
    record.readiness = report_readiness(*environment)
    finished = time.monotonic()
    timeout_exceeded = finished - ctx.started > ctx.timeout.seconds
    record.drift_baseline = _drift_baseline()
    summary = build_summary(ctx, record, Finished(timeout_exceeded), finished)

    if timeout_exceeded:
        message = (
            f"Discovery exceeded its timeout budget after {finished - ctx.started:.1f}s "
            f"(limit {ctx.timeout.seconds}s)"
        )
        hooks.log(message)
        _persist_log("WARNING", message)
    if record.sentinel_triggered:
        _persist_log("WARNING", "Discovery aborted by sentinel signal.")
    hooks.emit("scan_completed", summary=summary)
    return summary


def discover_all(**options: Unpack[DiscoveryOptions]) -> JsonDict:
    """Run the full discovery pipeline and return its summary.

    Every ending (policy block, safety stop, abort, error, timeout, success) returns the
    same summary contract and emits a ``scan_completed`` progress event.
    """
    started = time.monotonic()
    hooks = _Hooks(options.get("log_fn"), options.get("progress_fn"), options.get("abort_signal"))
    ctx = _build_context(started, options)

    interfaces, routes = _collect_environment(ctx.timeout.seconds, hooks)
    subnets = get_subnets(routes)
    hooks.log(f"mapping {len(subnets)} subnets: {', '.join(subnets)}")
    gateways = _default_gateways(routes)

    record = ScanRecord(
        interfaces=interfaces,
        routes=routes,
        preflight_decision=evaluate_scope_policy(
            candidate_subnets=subnets, candidate_hosts=[], policy=ctx.scope_policy
        ),
        scan_subnet_count=len(subnets),
    )
    if not record.preflight_decision.allowed:
        return _finish(ctx, record, PolicyBlocked(record.preflight_decision, "preflight"), hooks)

    hooks.log("starting icmp ping sweep across subnets...")
    scheduler = AdaptiveProbeScheduler()
    record.probe_metrics = scheduler.run([])["metrics"]
    scan_results = _ping_sweep(ctx, record, scheduler, subnets, hooks)
    found_ips = _record_sweep(record, scan_results, gateways, hooks)
    _tcp_scan(record, found_ips, hooks)

    safety_reason = _safety_stop_reason(ctx, record, gateways)
    if safety_reason is not None:
        record.readiness = report_readiness(interfaces, routes, subnets)
        _persist_log("WARNING", f"Discovery stopped by safety profile: {safety_reason}")
        return _finish(ctx, record, SafetyStopped(safety_reason), hooks)

    if not record.scan_error:
        host_decision = evaluate_scope_policy(
            candidate_subnets=subnets,
            candidate_hosts=[str(device["ip"]) for device in record.scan_data if "ip" in device],
            policy=ctx.scope_policy,
        )
        if not host_decision.allowed:
            record.readiness = report_readiness(interfaces, routes, subnets)
            _persist_log(
                "WARNING", f"Discovery stopped by scope policy: {host_decision.reason_code}"
            )
            return _finish(ctx, record, PolicyBlocked(host_decision, "host"), hooks)

    _enrich_hosts(ctx, record, scheduler, found_ips, hooks)
    return _complete(ctx, record, (interfaces, routes, subnets), hooks)
