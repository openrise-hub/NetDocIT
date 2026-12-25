"""Lightweight HTTP server and REST API for the NetDocIT web dashboard.

Powered by stdlib ``http.server`` - zero extra dependencies.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import math
import threading
import time
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from ...backend.database import (
    DeviceRow,
    get_all_subnets,
    get_device_counts_by_os,
    get_devices_sorted_by_ip,
    init_db,
)
from ...backend.discovery import discover_all
from ...backend.ingestion import ingest_live_data
from ...backend.json_types import JsonDict
from ...backend.runtime_paths import resource_path

logger = logging.getLogger(__name__)

_DASHBOARD_HTML = resource_path("src", "presentation", "web", "dashboard.html")
_DEVICE_FIELDS = ("ip", "mac", "hostname", "os", "vendor")
_SCAN_PROFILES = frozenset({"safe", "balanced", "aggressive"})
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_CSV_FORMULA_SIGNS = ("=", "+", "-", "@")
_ALLOWED_FETCH_SITES = frozenset({"same-origin", "none"})
_MAX_BODY_BYTES = 65536
_HTTP_DEFAULT_PORT = 80


class _PayloadTooLargeError(ValueError):
    """Raised when Content-Length exceeds the configured request body limit."""


# ---- scan state (shared across threads) ----------------------------------

_scan_lock = threading.Lock()
_scan_state: JsonDict = {
    "running": False,
    "phase": "idle",
    "found": 0,
    "enriched": 0,
    "started_at": None,
    "finished_at": None,
    "error": None,
    "devices": [],
    "summary": {},
}


def _device_dicts(rows: list[DeviceRow]) -> list[JsonDict]:
    return [dict(zip(_DEVICE_FIELDS, row, strict=False)) for row in rows]


def _on_progress(event: str, payload: JsonDict | None = None) -> None:
    payload = payload or {}
    with _scan_lock:
        _scan_state["phase"] = event
        if event == "scan_targets_found":
            _scan_state["found"] = int(payload.get("count", 0))
            _scan_state["devices"] = payload.get("targets", [])
        elif event == "host_details_ready":
            _scan_state["enriched"] = len(payload.get("host_data", [])) + len(
                payload.get("snmp_data", [])
            )


def _run_scan_in_background(profile: str = "balanced", timeout: float | None = None) -> None:
    """Daemon-thread body; mirrors discovery progress into ``_scan_state``."""
    with _scan_lock:
        _scan_state.update(
            running=True,
            phase="starting",
            found=0,
            enriched=0,
            started_at=time.time(),
            finished_at=None,
            error=None,
            devices=[],
            summary={},
        )
    try:
        discovery = discover_all(
            log_fn=None,
            progress_fn=_on_progress,
            scan_profile=profile,
            script_timeout_seconds=timeout,
        )
        ingest_live_data(discovery)
        devices = _device_dicts(get_devices_sorted_by_ip())
        with _scan_lock:
            _scan_state.update(
                phase="completed", finished_at=time.time(), summary=discovery, devices=devices
            )
    except Exception as exc:
        # Thread boundary: surface the failure through /api/scan/status.
        logger.debug("background scan failed", exc_info=True)
        with _scan_lock:
            _scan_state.update(phase="error", error=str(exc), finished_at=time.time())
    finally:
        with _scan_lock:
            _scan_state["running"] = False


def _parse_scan_request(body: bytes) -> tuple[str, float | None]:
    try:
        params = json.loads(body) if body else {}
    except json.JSONDecodeError as exc:
        raise ValueError("request body must be valid JSON") from exc
    if not isinstance(params, dict):
        raise TypeError("request body must be a JSON object")

    profile = str(params.get("profile", "balanced")).lower()
    if profile not in _SCAN_PROFILES:
        raise ValueError(f"unknown scan profile: {profile}")

    timeout_value = params.get("timeout")
    if timeout_value is None:
        timeout = None
    elif isinstance(timeout_value, bool):
        raise ValueError("timeout must be a finite positive number")
    else:
        try:
            timeout = float(timeout_value)
        except (TypeError, ValueError) as exc:
            raise ValueError("timeout must be a finite positive number") from exc
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a finite positive number")
    return profile, timeout


def _csv_safe(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES) or text.lstrip(" \t\r\n").startswith(
        _CSV_FORMULA_SIGNS
    ):
        return f"'{text}"
    return text


def _format_host_port(host: str, port: int) -> str:
    stripped = host.strip()
    if ":" in stripped and not stripped.startswith("["):
        stripped = f"[{stripped}]"
    return f"{stripped}:{port}"


def _origin_matches_host(raw_url: str, host: str, *, allow_path: bool) -> bool:
    parsed = urlsplit(raw_url)
    if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
        return False
    if not allow_path and (parsed.path or parsed.query or parsed.fragment):
        return False
    return parsed.netloc.lower() == host.lower()


def _allowed_hosts(configured_host: str, configured_port: int) -> set[str] | None:
    stripped = configured_host.strip().strip("[]")
    try:
        if ipaddress.ip_address(stripped).is_unspecified:
            return None
    except ValueError:
        pass
    if _is_loopback_host(configured_host):
        allowed = {
            f"127.0.0.1:{configured_port}",
            f"localhost:{configured_port}",
            f"[::1]:{configured_port}",
        }
        if configured_port == _HTTP_DEFAULT_PORT:
            allowed.update({"127.0.0.1", "localhost", "[::1]"})
        return allowed
    formatted = _format_host_port(configured_host, configured_port).lower()
    allowed = {formatted}
    if configured_port == _HTTP_DEFAULT_PORT:
        host_only = f"[{stripped}]" if ":" in stripped else stripped
        allowed.add(host_only.lower())
    return allowed


def _is_loopback_host(host: str) -> bool:
    normalized = host.strip().strip("[]").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


# ---- HTTP handler ---------------------------------------------------------


class _DashboardServer(ThreadingHTTPServer):
    netdocit_host: str
    netdocit_port: int


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        """Silence per-request access logs."""

    def _expected_hosts(self) -> set[str] | None:
        server = getattr(self, "server", None)
        configured_host = getattr(server, "netdocit_host", None)
        configured_port = getattr(server, "netdocit_port", None)
        if not isinstance(configured_host, str) or not isinstance(configured_port, int):
            return None
        return _allowed_hosts(configured_host, configured_port)

    def _same_origin_request(self) -> bool:
        host = self.headers.get("Host")
        if not isinstance(host, str) or not host:
            return False
        expected_hosts = self._expected_hosts()
        if expected_hosts is not None and host.lower() not in expected_hosts:
            return False
        sec_fetch_site = self.headers.get("Sec-Fetch-Site")
        if sec_fetch_site and sec_fetch_site.strip().lower() not in _ALLOWED_FETCH_SITES:
            return False
        origin = self.headers.get("Origin")
        if isinstance(origin, str) and origin:
            return _origin_matches_host(origin, host, allow_path=False)
        referer = self.headers.get("Referer")
        if isinstance(referer, str) and referer:
            return _origin_matches_host(referer, host, allow_path=True)
        return True

    def _json_response(self, data: object, status: int = 200) -> None:
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _static_response(
        self,
        content_type: str,
        content: str | bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = content.encode("utf-8") if isinstance(content, str) else content
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or raw_length == "":
            return b""
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("invalid Content-Length header") from exc
        if length < 0:
            raise ValueError("invalid Content-Length header")
        if length > _MAX_BODY_BYTES:
            raise _PayloadTooLargeError("request body too large")
        return b"" if length == 0 else self.rfile.read(length)

    def _get_routes(self) -> dict[str, Callable[[], None]]:
        return {
            "/": self._serve_dashboard,
            "/api/devices": self._api_devices,
            "/api/summary": self._api_summary,
            "/api/scan/status": self._api_scan_status,
            "/api/export/csv": self._api_export_csv,
            "/api/export/json": self._api_export_json,
        }

    def do_GET(self) -> None:
        route = self._get_routes().get(self.path.split("?")[0])
        if route is None:
            self._json_response({"error": "not found"}, 404)
            return
        route()

    def do_POST(self) -> None:
        if self.path.split("?")[0] != "/api/scan/start":
            self._json_response({"error": "not found"}, 404)
            return
        if not self._same_origin_request():
            self._json_response({"error": "invalid origin or host"}, 403)
            return
        try:
            profile, timeout = _parse_scan_request(self._read_body())
        except _PayloadTooLargeError as exc:
            self._json_response({"error": str(exc)}, 413)
            return
        except (TypeError, ValueError) as exc:
            self._json_response({"error": str(exc)}, 400)
            return
        self._api_scan_start(profile, timeout)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    # -- endpoints ----------------------------------------------------------

    def _serve_dashboard(self) -> None:
        if _DASHBOARD_HTML.is_file():
            self._static_response(
                "text/html; charset=utf-8", _DASHBOARD_HTML.read_text(encoding="utf-8")
            )
        else:
            self._json_response({"error": "dashboard.html not found"}, 500)

    def _api_devices(self) -> None:
        data = _device_dicts(get_devices_sorted_by_ip())
        with _scan_lock:
            live = list(_scan_state.get("devices", []))
        self._json_response({"devices": data, "live": live})

    def _api_summary(self) -> None:
        stats = get_device_counts_by_os()
        self._json_response(
            {
                "windows_count": stats.get("windows", 0),
                "appliance_count": stats.get("appliances", 0),
                "subnet_count": len(get_all_subnets()),
                "total_devices": stats.get("windows", 0) + stats.get("appliances", 0),
            }
        )

    def _api_scan_status(self) -> None:
        with _scan_lock:
            state = dict(_scan_state)
        self._json_response(state)

    def _api_scan_start(self, profile: str, timeout: float | None) -> None:
        with _scan_lock:
            if _scan_state["running"]:
                self._json_response({"error": "scan already running"}, 409)
                return
            _scan_state.update(
                running=True,
                phase="starting",
                found=0,
                enriched=0,
                started_at=time.time(),
                finished_at=None,
                error=None,
                devices=[],
                summary={},
            )
        try:
            threading.Thread(
                target=_run_scan_in_background, args=(profile, timeout), daemon=True
            ).start()
        except RuntimeError as exc:
            with _scan_lock:
                _scan_state.update(running=False, phase="error", error=str(exc))
            self._json_response({"error": "could not start scan"}, 503)
            return
        self._json_response({"status": "started", "profile": profile}, 202)

    def _api_export_csv(self) -> None:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["IP", "MAC", "Hostname", "OS", "Vendor"])
        writer.writerows(
            tuple(_csv_safe(value) for value in row) for row in get_devices_sorted_by_ip()
        )
        self._static_response(
            "text/csv; charset=utf-8",
            buffer.getvalue(),
            {"Content-Disposition": 'attachment; filename="netdocit-inventory.csv"'},
        )

    def _api_export_json(self) -> None:
        data = {
            "devices": _device_dicts(get_devices_sorted_by_ip()),
            "subnets": get_all_subnets(),
            "stats": get_device_counts_by_os(),
        }
        body = json.dumps(data, indent=2, default=str).encode("utf-8")
        self._static_response(
            "application/json; charset=utf-8",
            body,
            {"Content-Disposition": 'attachment; filename="netdocit-inventory.json"'},
        )


# ---- public API -----------------------------------------------------------


def start_server(host: str = "127.0.0.1", port: int = 8080, *, open_browser: bool = True) -> None:
    """Launch the web dashboard server.  Blocks until Ctrl+C."""
    init_db()
    if not _is_loopback_host(host):
        logger.warning("web dashboard exposed on non-loopback host %s", host)
        print(f"Warning: web dashboard is listening on non-loopback host {host}.")
    server = _DashboardServer((host, port), _Handler)
    server.netdocit_host = host
    server.netdocit_port = server.server_address[1]
    url = f"http://{_format_host_port(host, server.netdocit_port)}"
    print(f"NetDocIT web dashboard: {url}")
    print("Press Ctrl+C to stop.\n")

    if open_browser:
        try:
            webbrowser.open(url)
        except webbrowser.Error:
            logger.debug("could not open a browser", exc_info=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()
