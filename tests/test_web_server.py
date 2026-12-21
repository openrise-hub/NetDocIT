import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.presentation.exporter import MarkdownGenerator, _embedded_json
from src.presentation.web.server import (
    _Handler,
    _is_loopback_host,
    _scan_lock,
    _scan_state,
    start_server,
)


def _make_handler(
    path: str = "/",
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
):
    """Construct a handler bypassing the real __init__/parse_request chain."""
    h = _Handler.__new__(_Handler)
    h.path = path
    h.command = method
    h.headers = {"Content-Length": str(len(body or b"")), "Host": "127.0.0.1:8080"}
    h.headers.update(headers or {})
    h.rfile = io.BytesIO(body or b"")
    h.wfile = io.BytesIO()
    h.responses = []

    def _send_response(code, message=None):
        h.responses.append(code)

    def _send_header(k, v):
        pass

    def _end_headers():
        pass

    h.send_response = _send_response
    h.send_header = _send_header
    h.end_headers = _end_headers

    def _json_response(data, status=200):
        h.send_response(status)
        body_out = json.dumps(data, default=str).encode("utf-8")
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(body_out)))
        h.end_headers()
        h.wfile.write(body_out)

    def _static_response(ct, content):
        if isinstance(content, str):
            content = content.encode("utf-8")
        h.send_response(200)
        h.send_header("Content-Type", ct)
        h.send_header("Content-Length", str(len(content)))
        h.end_headers()
        h.wfile.write(content)

    def _read_body():
        return body or b""

    h._json_response = _json_response
    h._static_response = _static_response
    h._read_body = _read_body

    return h


class TestDashboardServing(unittest.TestCase):
    def test_root_serves_html_when_present(self):
        h = _make_handler("/")
        h._serve_dashboard()
        self.assertIn(200, h.responses)


class TestApiDevices(unittest.TestCase):
    @patch("src.presentation.web.server.get_devices_sorted_by_ip")
    def test_returns_200(self, mock_devices):
        mock_devices.return_value = [
            ("192.168.0.1", "AA:BB:CC:DD:EE:FF", "router", "Linux", "TP-Link"),
        ]
        h = _make_handler("/api/devices")
        h.do_GET()
        self.assertIn(200, h.responses)


class TestApiSummary(unittest.TestCase):
    @patch("src.presentation.web.server.get_device_counts_by_os")
    @patch("src.presentation.web.server.get_all_subnets")
    def test_returns_200(self, mock_subnets, mock_counts):
        mock_counts.return_value = {"windows": 3, "appliances": 2}
        mock_subnets.return_value = ["192.168.0.0/24"]
        h = _make_handler("/api/summary")
        h.do_GET()
        self.assertIn(200, h.responses)


class TestApiScanStatus(unittest.TestCase):
    def test_returns_200(self):
        h = _make_handler("/api/scan/status")
        h.do_GET()
        self.assertIn(200, h.responses)


class TestApiScanStart(unittest.TestCase):
    def test_refuses_when_already_running(self):
        with _scan_lock:
            _scan_state["running"] = True
        try:
            h = _make_handler("/api/scan/start", method="POST", body=b'{"profile":"safe"}')
            h.do_POST()
            self.assertIn(409, h.responses)
        finally:
            with _scan_lock:
                _scan_state["running"] = False

    @patch("src.presentation.web.server.threading.Thread")
    def test_accepts_when_idle(self, mock_thread):
        with _scan_lock:
            _scan_state["running"] = False
        h = _make_handler("/api/scan/start", method="POST", body=b'{"profile":"balanced"}')
        h.do_POST()
        self.assertIn(202, h.responses)
        mock_thread.return_value.start.assert_called_once()
        with _scan_lock:
            _scan_state["running"] = False

    @patch("src.presentation.web.server.threading.Thread")
    def test_second_start_is_rejected_after_first_is_accepted(self, mock_thread):
        with _scan_lock:
            _scan_state["running"] = False
        try:
            first = _make_handler("/api/scan/start", method="POST", body=b'{"profile":"safe"}')
            first.do_POST()
            second = _make_handler("/api/scan/start", method="POST", body=b'{"profile":"safe"}')
            second.do_POST()
            self.assertIn(202, first.responses)
            self.assertIn(409, second.responses)
        finally:
            with _scan_lock:
                _scan_state["running"] = False


class TestApiExportCsv(unittest.TestCase):
    @patch("src.presentation.web.server.get_devices_sorted_by_ip")
    def test_returns_200(self, mock_devices):
        mock_devices.return_value = [
            ("192.168.0.1", "AA:BB:CC:DD:EE:FF", "router", "Linux", "TP-Link"),
        ]
        h = _make_handler("/api/export/csv")
        h.do_GET()
        self.assertIn(200, h.responses)

    @patch("src.presentation.web.server.get_devices_sorted_by_ip")
    def test_escapes_formula_cells(self, mock_devices):
        mock_devices.return_value = [
            ("=1+1", "+cmd", "-2", "@mention", "\ttext"),
        ]
        h = _make_handler("/api/export/csv")
        h.do_GET()
        rows = list(csv.reader(io.StringIO(h.wfile.getvalue().decode("utf-8"))))
        self.assertEqual(rows[1], ["'=1+1", "'+cmd", "'-2", "'@mention", "'\ttext"])


class TestApiExportJson(unittest.TestCase):
    @patch("src.presentation.web.server.get_all_subnets")
    @patch("src.presentation.web.server.get_device_counts_by_os")
    @patch("src.presentation.web.server.get_devices_sorted_by_ip")
    def test_returns_200(self, mock_devices, mock_counts, mock_subnets):
        mock_devices.return_value = []
        mock_counts.return_value = {"windows": 0, "appliances": 0}
        mock_subnets.return_value = []
        h = _make_handler("/api/export/json")
        h.do_GET()
        self.assertIn(200, h.responses)


class TestRequestValidation(unittest.TestCase):
    def test_rejects_invalid_origin(self):
        h = _make_handler(
            "/api/scan/start",
            method="POST",
            body=b'{"profile":"safe"}',
            headers={"Origin": "http://evil.example"},
        )
        h.do_POST()
        self.assertIn(403, h.responses)

    def test_rejects_invalid_json(self):
        h = _make_handler("/api/scan/start", method="POST", body=b"[]")
        h.do_POST()
        self.assertIn(400, h.responses)


class TestCorsOptions(unittest.TestCase):
    def test_options_returns_204(self):
        h = _make_handler("/api/devices", method="OPTIONS")
        h.do_OPTIONS()
        self.assertIn(204, h.responses)


class TestNotFound(unittest.TestCase):
    def test_bad_path_returns_404(self):
        h = _make_handler("/api/nope")
        h.do_GET()
        self.assertIn(404, h.responses)


class TestSecurityHelpers(unittest.TestCase):
    def test_accepts_only_loopback_bind_hosts(self):
        self.assertTrue(_is_loopback_host("127.0.0.1"))
        self.assertTrue(_is_loopback_host("localhost"))
        self.assertFalse(_is_loopback_host("0.0.0.0"))

    def test_default_server_binds_loopback(self):
        bound = []

        class FakeServer:
            def __init__(self, address, _handler):
                bound.append(address)
                self.server_address = address

            def serve_forever(self):
                raise KeyboardInterrupt

            def shutdown(self):
                return None

        with (
            patch("src.presentation.web.server.init_db"),
            patch("src.presentation.web.server._DashboardServer", FakeServer),
        ):
            start_server(open_browser=False)

        self.assertEqual(bound, [("127.0.0.1", 8080)])

    def test_embedded_json_escapes_script_terminators(self):
        serialized = _embedded_json({"sysDescr": "</script><script>alert(1)</script>"})
        self.assertNotIn("</script>", serialized)
        self.assertIn("\\u003c/script\\u003e", serialized)

    def test_html_escapes_hostname_and_sysdescr(self):
        with tempfile.TemporaryDirectory() as tempdir:
            output = Path(tempdir) / "inventory.html"
            MarkdownGenerator().save_html(
                1,
                {"windows": 0, "appliances": 1},
                [
                    (
                        "192.0.2.1",
                        "AA:BB:CC:DD:EE:FF",
                        "<img src=x onerror=alert(1)>",
                        "Linux",
                        "Vendor",
                    )
                ],
                str(output),
                provenance={"sysDescr": "</script><script>alert(1)</script>"},
            )
            rendered = output.read_text(encoding="utf-8")

        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertNotIn("</script><script>", rendered)


class TestScanStateFields(unittest.TestCase):
    def test_scan_state_has_required_fields(self):
        expected = {
            "running",
            "phase",
            "found",
            "enriched",
            "started_at",
            "finished_at",
            "error",
            "devices",
            "summary",
        }
        with _scan_lock:
            keys = set(_scan_state.keys())
        self.assertTrue(expected.issubset(keys))


if __name__ == "__main__":
    unittest.main()
