"""Lightweight HTTP server and REST API for the NetDocIT web dashboard.

Powered by stdlib ``http.server`` — zero extra dependencies.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import threading
import time
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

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

logger = logging.getLogger(__name__)

_DASHBOARD_HTML = Path(__file__).resolve().parent / "dashboard.html"
_DEVICE_FIELDS = ("ip", "mac", "hostname", "os", "vendor")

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
    except json.JSONDecodeError:
        params = {}
    timeout = params.get("timeout")
    return str(params.get("profile", "balanced")), None if timeout is None else float(timeout)


# ---- HTTP handler ---------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        """Silence per-request access logs."""

    def _json_response(self, data: object, status: int = 200) -> None:
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _static_response(self, content_type: str, content: str | bytes) -> None:
        body = content.encode("utf-8") if isinstance(content, str) else content
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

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
        self._api_scan_start(*_parse_scan_request(self._read_body()))

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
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
            live = _scan_state.get("devices", [])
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
        threading.Thread(
            target=_run_scan_in_background, args=(profile, timeout), daemon=True
        ).start()
        self._json_response({"status": "started", "profile": profile})

    def _api_export_csv(self) -> None:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["IP", "MAC", "Hostname", "OS", "Vendor"])
        writer.writerows(get_devices_sorted_by_ip())
        self._static_response("text/csv; charset=utf-8", buffer.getvalue())

    def _api_export_json(self) -> None:
        data = {
            "devices": _device_dicts(get_devices_sorted_by_ip()),
            "subnets": get_all_subnets(),
            "stats": get_device_counts_by_os(),
        }
        body = json.dumps(data, indent=2, default=str).encode("utf-8")
        self._static_response("application/json; charset=utf-8", body)


# ---- public API -----------------------------------------------------------


def start_server(host: str = "127.0.0.1", port: int = 8080, *, open_browser: bool = True) -> None:
    """Launch the web dashboard server.  Blocks until Ctrl+C."""
    init_db()
    server = HTTPServer((host, port), _Handler)
    url = f"http://{host}:{port}"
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
