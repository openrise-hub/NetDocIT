"""Typed discovery outcomes and the one place that turns a run into its summary dict.

``discover_all`` can end four ways: blocked by scope policy before or after the ping
sweep, stopped by the safety profile, or finished (normally, aborted, with a scan error,
or over budget). Each ending is a variant of ``ScanOutcome``; ``build_summary`` maps any
variant to the summary contract consumed by ingestion, exports, the TUI, and the web API.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from typing_extensions import assert_never

from .drift import make_drift_report
from .health import make_health_report
from .json_types import JsonDict, as_dict_list
from .netaddr import DEFAULT_ROUTE_NETWORK
from .probe_metrics import ProbeMetrics, empty_probe_metrics
from .protocol_depth import build_service_identity_summary
from .safety_policy import (
    ScopePolicy,
    ScopePolicyDecision,
    decision_to_summary,
    policy_to_summary,
)
from .safety_profiles import SafetyProfile, safety_profile_to_summary
from .scanner import get_scan_profile
from .telemetry import make_provenance

COLLECTOR_NAME = "netdocit"
SUPPORTED_SCAN_PROFILES = frozenset({"safe", "balanced", "aggressive"})
DEFAULT_SCRIPT_TIMEOUT_SECONDS = 60
MAX_SCRIPT_TIMEOUT_SECONDS = 300

CompletionState = Literal["completed", "blocked", "aborted", "budget_exceeded", "scan_error"]
TimeoutSource = Literal["override", "profile", "fallback"]


# ---- inputs ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScriptTimeout:
    seconds: int
    source: TimeoutSource
    was_sanitized: bool


def normalize_scan_profile(scan_profile: object) -> str:
    profile = str(scan_profile or "balanced").lower()
    return profile if profile in SUPPORTED_SCAN_PROFILES else "balanced"


def resolve_script_timeout(requested: object, profile: str) -> ScriptTimeout:
    """Clamp a requested per-script timeout into ``[1, MAX]`` and record how it was chosen.

    ``None`` uses the profile default. Any value that has to be replaced or clamped turns
    an ``override`` source into ``fallback``; truncating a fractional value only marks it
    as sanitized.
    """
    source: TimeoutSource = "profile" if requested is None else "override"
    value = get_scan_profile(profile)["script_timeout"] if requested is None else requested

    if not isinstance(value, (int, float)) or value <= 0:
        seconds, clamped = DEFAULT_SCRIPT_TIMEOUT_SECONDS, True
    elif value > MAX_SCRIPT_TIMEOUT_SECONDS:
        seconds, clamped = MAX_SCRIPT_TIMEOUT_SECONDS, True
    else:
        seconds = max(1, int(value))
        clamped = int(value) < 1

    fractional = isinstance(value, float) and not value.is_integer()
    if clamped and source == "override":
        source = "fallback"
    return ScriptTimeout(seconds=seconds, source=source, was_sanitized=clamped or fractional)


@dataclass(frozen=True, slots=True)
class RunContext:
    """Settings fixed for the whole run before any network activity starts."""

    profile: str
    timeout: ScriptTimeout
    config: JsonDict
    scope_policy: ScopePolicy
    safety_profile: SafetyProfile
    credential_audit: JsonDict
    collector_version: str
    started: float
    community_override: str | list[str] | None = None


@dataclass(slots=True)
class ScanRecord:
    """Everything observed so far; phases fill it in as the run progresses."""

    interfaces: list[JsonDict]
    routes: list[JsonDict]
    preflight_decision: ScopePolicyDecision
    scan_subnet_count: int = 0
    readiness: JsonDict | None = None
    scan_data: list[JsonDict] = field(default_factory=list)
    scan_error_message: str | None = None
    responsive_endpoint_count: int = 0
    host_enum_target_count: int = 0
    snmp_target_count: int = 0
    host_enum_result_count: int = 0
    snmp_result_count: int = 0
    host_data: list[JsonDict] = field(default_factory=list)
    snmp_data: list[JsonDict] = field(default_factory=list)
    tcp_port_scan_data: dict[str, list[JsonDict]] = field(default_factory=dict)
    tcp_port_scan_target_count: int = 0
    tcp_port_scan_result_count: int = 0
    service_data: list[JsonDict] = field(default_factory=list)
    probe_metrics: ProbeMetrics = field(default_factory=empty_probe_metrics)
    sentinel_triggered: bool = False
    drift_baseline: list[str] | None = None

    @property
    def scan_error(self) -> bool:
        return self.scan_error_message is not None


# ---- outcomes ----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PolicyBlocked:
    decision: ScopePolicyDecision
    stage: Literal["preflight", "host"]


@dataclass(frozen=True, slots=True)
class SafetyStopped:
    reason: str


@dataclass(frozen=True, slots=True)
class Finished:
    timeout_exceeded: bool


ScanOutcome = PolicyBlocked | SafetyStopped | Finished


def completion(outcome: ScanOutcome, record: ScanRecord) -> tuple[CompletionState, str | None]:
    match outcome:
        case PolicyBlocked(decision=decision):
            return "blocked", decision.reason_code
        case SafetyStopped(reason=reason):
            state: CompletionState = (
                "budget_exceeded" if reason == "safety_runtime_budget_exceeded" else "aborted"
            )
            return state, reason
        case Finished(timeout_exceeded=timeout_exceeded):
            if record.sentinel_triggered:
                return "aborted", "sentinel_triggered"
            if record.scan_error:
                return "scan_error", "scan_script_error"
            if timeout_exceeded:
                return "budget_exceeded", "runtime_budget_exceeded"
            return "completed", "completed_normally"
        case _:
            assert_never(outcome)


def _explainability(outcome: ScanOutcome) -> str:
    match outcome:
        case PolicyBlocked(stage="preflight"):
            return "preflight blocked by scope policy"
        case PolicyBlocked():
            return "stopped by host scope policy"
        case SafetyStopped():
            return "stopped by safety profile"
        case Finished():
            return "completed"
        case _:
            assert_never(outcome)


# ---- summary -----------------------------------------------------------------


def _preflight_readiness(routes: list[JsonDict]) -> JsonDict:
    return {
        "subnets": [],
        "new": [],
        "missing": [],
        "priorities": {"high": [], "medium": [], "low": []},
        "gateways": [r.get("gateway") for r in routes if r.get("network") == DEFAULT_ROUTE_NETWORK],
    }


def _subnet_cidrs(subnets: list[object]) -> list[str]:
    cidrs: list[str] = []
    for subnet in subnets:
        cidr = subnet.get("cidr") if isinstance(subnet, dict) else subnet
        if isinstance(cidr, str):
            cidrs.append(cidr)
    return cidrs


def _core_fields(
    ctx: RunContext, record: ScanRecord, outcome: ScanOutcome, finished: float
) -> JsonDict:
    readiness = record.readiness or _preflight_readiness(record.routes)
    state, reason = completion(outcome, record)
    decision = outcome.decision if isinstance(outcome, PolicyBlocked) else record.preflight_decision
    return {
        "interfaces": record.interfaces,
        "routes": record.routes,
        "subnets": readiness["subnets"],
        "new": readiness["new"],
        "missing": readiness["missing"],
        "priorities": readiness["priorities"],
        "gateways": readiness["gateways"],
        "scan_data": record.scan_data,
        "scan_error": record.scan_error,
        "scan_error_message": record.scan_error_message,
        "scan_subnet_count": record.scan_subnet_count,
        "responsive_endpoint_count": record.responsive_endpoint_count,
        "host_enum_target_count": record.host_enum_target_count,
        "snmp_target_count": record.snmp_target_count,
        "host_enum_result_count": record.host_enum_result_count,
        "snmp_result_count": record.snmp_result_count,
        "host_data": record.host_data,
        "snmp_data": record.snmp_data,
        "scan_profile": ctx.profile,
        "safety_profile": safety_profile_to_summary(ctx.safety_profile),
        "script_timeout_seconds": ctx.timeout.seconds,
        "script_timeout_source": ctx.timeout.source,
        "script_timeout_was_sanitized": ctx.timeout.was_sanitized,
        "timeout_policy": {
            "default_seconds": DEFAULT_SCRIPT_TIMEOUT_SECONDS,
            "max_seconds": MAX_SCRIPT_TIMEOUT_SECONDS,
        },
        "run_started_monotonic": ctx.started,
        "run_finished_monotonic": finished,
        "run_duration_seconds": finished - ctx.started,
        "scan_timeout_exceeded": isinstance(outcome, Finished) and outcome.timeout_exceeded,
        "scan_completion_state": state,
        "scan_completion_reason": reason,
        "scope_policy": policy_to_summary(ctx.scope_policy),
        "scope_policy_decision": decision_to_summary(decision),
        "credential_audit": ctx.credential_audit,
        "probe_metrics": record.probe_metrics,
    }


def build_summary(
    ctx: RunContext, record: ScanRecord, outcome: ScanOutcome, finished: float
) -> JsonDict:
    """Assemble the discovery summary contract for any outcome."""
    summary = _core_fields(ctx, record, outcome, finished)
    summary["host_data_count"] = len(as_dict_list(record.host_data))
    summary["snmp_data_count"] = len(as_dict_list(record.snmp_data))
    summary["tcp_port_scan_data"] = record.tcp_port_scan_data
    summary["tcp_port_scan_target_count"] = record.tcp_port_scan_target_count
    summary["tcp_port_scan_result_count"] = record.tcp_port_scan_result_count
    summary["service_data"] = record.service_data
    summary["service_identity"] = build_service_identity_summary(summary)
    summary["provenance"] = make_provenance(
        collector_name=COLLECTOR_NAME,
        collector_version=ctx.collector_version,
        module="src.backend.discovery",
        function_name="discover_all",
        config_snapshot={
            "profile": ctx.profile,
            "script_timeout_seconds": ctx.timeout.seconds,
            "script_timeout_source": ctx.timeout.source,
        },
        credential_audit=ctx.credential_audit,
        evidence=record.scan_data if isinstance(outcome, Finished) else [],
        explainability={"summary": _explainability(outcome)},
    )
    if not (isinstance(outcome, PolicyBlocked) and outcome.stage == "host"):
        summary["health_report"] = make_health_report(
            collector_name=COLLECTOR_NAME,
            collector_version=ctx.collector_version,
            config_snapshot=ctx.config,
            credential_audit=ctx.credential_audit,
            uptime_seconds=finished - ctx.started,
        )
    if isinstance(outcome, Finished) and record.drift_baseline is not None:
        summary["drift_report"] = make_drift_report(
            _subnet_cidrs(summary["subnets"]), record.drift_baseline
        )
    return summary
