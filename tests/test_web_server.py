import csv
import io
import tempfile
import unittest
from email.message import Message
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.presentation.exporter import MarkdownGenerator, _embedded_json
from src.presentation.topology import TopologyManager
from src.presentation.web.server import (
    _DashboardServer,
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
    *,
    server_host: str = "127.0.0.1",
    server_port: int = 8080,
):
    """Construct a handler bypassing the real __init__/parse_request chain."""
    h = _Handler.__new__(_Handler)
    h.path = path
    h.command = method
    msg = Message()
    msg["Content-Length"] = str(len(body or b""))
    msg["Host"] = (
        f"{server_host}:{server_port}"
        if ":" not in server_host
        else f"[{server_host}]:{server_port}"
    )
    for key, value in (headers or {}).items():
        if key in msg:
            del msg[key]
        msg[key] = value
    h.headers = msg
    h.server = SimpleNamespace(netdocit_host=server_host, netdocit_port=server_port)
    h.rfile = io.BytesIO(body or b"")
    h.wfile = io.BytesIO()
    h.responses = []
    h.sent_headers = {}

    def _send_response(code, message=None):
        h.responses.append(code)

    def _send_header(k, v):
        h.sent_headers[k] = v

    def _end_headers():
        pass

    h.send_response = _send_response
    h.send_header = _send_header
    h.end_headers = _end_headers
    return h


class TestDashboardServing(unittest.TestCase):
    def test_root_serves_html_when_present(self):
        h = _make_handler("/")
        h._serve_dashboard()
        self.assertIn(200, h.responses)
        self.assertEqual(h.sent_headers.get("X-Content-Type-Options"), "nosniff")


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
            (" =1+1", "\n+cmd", "\r@x", "normal", "ok"),
        ]
        h = _make_handler("/api/export/csv")
        h.do_GET()
        rows = list(csv.reader(io.StringIO(h.wfile.getvalue().decode("utf-8"))))
        self.assertEqual(rows[1], ["'=1+1", "'+cmd", "'-2", "'@mention", "'\ttext"])
        self.assertEqual(rows[2], ["' =1+1", "'\n+cmd", "'\r@x", "normal", "ok"])
        self.assertIn("attachment", h.sent_headers.get("Content-Disposition", ""))
        self.assertEqual(h.sent_headers.get("X-Content-Type-Options"), "nosniff")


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
        self.assertIn("attachment", h.sent_headers.get("Content-Disposition", ""))
        self.assertEqual(h.sent_headers.get("X-Content-Type-Options"), "nosniff")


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

    def test_rejects_null_origin_and_cross_site_fetch(self):
        for headers in (
            {"Origin": "null"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Referer": "http://evil.example/page"},
        ):
            with self.subTest(headers=headers):
                h = _make_handler(
                    "/api/scan/start",
                    method="POST",
                    body=b'{"profile":"safe"}',
                    headers=headers,
                )
                h.do_POST()
                self.assertIn(403, h.responses)

    @patch("src.presentation.web.server.threading.Thread")
    def test_accepts_loopback_aliases_and_same_origin_referer(self, _mock_thread):
        cases = (
            ("127.0.0.1", {"Host": "localhost:8080", "Origin": "http://localhost:8080"}),
            ("::1", {"Host": "[::1]:8080", "Origin": "http://[::1]:8080"}),
            ("127.0.0.1", {"Referer": "http://127.0.0.1:8080/"}),
        )
        for server_host, headers in cases:
            with self.subTest(server_host=server_host, headers=headers):
                with _scan_lock:
                    _scan_state["running"] = False
                h = _make_handler(
                    "/api/scan/start",
                    method="POST",
                    body=b'{"profile":"safe"}',
                    headers=headers,
                    server_host=server_host,
                )
                h.do_POST()
                self.assertIn(202, h.responses)
        with _scan_lock:
            _scan_state["running"] = False

    def test_rejects_mismatched_host(self):
        h = _make_handler(
            "/api/scan/start",
            method="POST",
            body=b'{"profile":"safe"}',
            headers={"Host": "evil.example:8080"},
        )
        h.do_POST()
        self.assertIn(403, h.responses)

    def test_rejects_invalid_json(self):
        h = _make_handler("/api/scan/start", method="POST", body=b"[]")
        h.do_POST()
        self.assertIn(400, h.responses)

    def test_rejects_invalid_content_length(self):
        for raw_length, expected in (("abc", 400), ("-1", 400), ("70000", 413)):
            with self.subTest(content_length=raw_length):
                h = _make_handler(
                    "/api/scan/start",
                    method="POST",
                    body=b'{"profile":"safe"}',
                    headers={"Content-Length": raw_length},
                )
                h.do_POST()
                self.assertIn(expected, h.responses)

    def test_rejects_invalid_profile_and_timeout(self):
        payloads = (
            b'{"profile":"turbo"}',
            b'{"profile":"safe","timeout":-1}',
            b'{"profile":"safe","timeout":0}',
            b'{"profile":"safe","timeout":true}',
            b'{"profile":"safe","timeout":"nan"}',
            b'{"profile":"safe","timeout":"inf"}',
            b'{"profile":"safe","timeout":"bad"}',
        )
        for body in payloads:
            with self.subTest(body=body):
                h = _make_handler("/api/scan/start", method="POST", body=body)
                h.do_POST()
                self.assertIn(400, h.responses)


class TestCorsOptions(unittest.TestCase):
    def test_options_returns_204_without_wildcard_cors(self):
        h = _make_handler("/api/devices", method="OPTIONS")
        h.do_OPTIONS()
        self.assertIn(204, h.responses)
        self.assertNotIn("Access-Control-Allow-Origin", h.sent_headers)

    @patch("src.presentation.web.server.get_devices_sorted_by_ip", return_value=[])
    def test_json_response_has_nosniff_and_no_wildcard_cors(self, _mock_devices):
        h = _make_handler("/api/devices")
        h.do_GET()
        self.assertIn(200, h.responses)
        self.assertNotIn("Access-Control-Allow-Origin", h.sent_headers)
        self.assertEqual(h.sent_headers.get("X-Content-Type-Options"), "nosniff")


class TestNotFound(unittest.TestCase):
    def test_bad_path_returns_404(self):
        h = _make_handler("/api/nope")
        h.do_GET()
        self.assertIn(404, h.responses)


class TestSecurityHelpers(unittest.TestCase):
    def test_dashboard_server_is_threaded(self):
        self.assertTrue(issubclass(_DashboardServer, ThreadingHTTPServer))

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

    def test_non_loopback_bind_warns_and_ipv6_url_is_bracketed(self):
        class FakeServer:
            def __init__(self, address, _handler):
                self.server_address = (address[0], 9090)

            def serve_forever(self):
                raise KeyboardInterrupt

            def shutdown(self):
                return None

        with (
            patch("src.presentation.web.server.init_db"),
            patch("src.presentation.web.server._DashboardServer", FakeServer),
            patch("src.presentation.web.server.logger.warning") as mock_warn,
            patch("builtins.print") as mock_print,
        ):
            start_server(host="0.0.0.0", port=0, open_browser=False)
            mock_warn.assert_called_once()
            printed = " ".join(str(call.args[0]) for call in mock_print.call_args_list if call.args)
            self.assertIn("Warning:", printed)
            self.assertIn("http://0.0.0.0:9090", printed)

        with (
            patch("src.presentation.web.server.init_db"),
            patch("src.presentation.web.server._DashboardServer", FakeServer),
            patch("builtins.print") as mock_print,
        ):
            start_server(host="::1", port=0, open_browser=False)
            printed = " ".join(str(call.args[0]) for call in mock_print.call_args_list if call.args)
            self.assertIn("http://[::1]:9090", printed)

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

    def test_markdown_table_escapes_pipes_and_newlines(self):
        generator = MarkdownGenerator()
        generator.add_device_table(
            [("192.0.2.1", "AA:BB", "host|name\nline2", "Linux\r\nbox", "Vendor|Inc")]
        )
        row = generator.content[3]
        self.assertEqual(
            row, r"| 192.0.2.1 | host\|name line2 | Vendor\|Inc | Linux  box | AA:BB |"
        )

    def test_topology_escapes_html_in_device_and_placement_tooltips(self):
        manager = TopologyManager()
        manager.build_from_discovery(
            {
                "interfaces": [{"name": "eth0", "ipv4": "192.0.2.1"}],
                "routes": [{"interface": "eth0", "network": "192.0.2.0"}],
                "subnets": [{"cidr": "192.0.2.0/24", "tag": "Lab"}],
                "scan_data": [
                    {
                        "ip": "192.0.2.10",
                        "mac": "<script>1</script>",
                        "vendor": 'A"B',
                        "os": "<img>",
                    }
                ],
                "asset_placements": [
                    {
                        "canonical_asset_id": 7,
                        "label": "<b>asset</b>",
                        "state": "<svg>",
                        "primary": {"subnet_cidr": "192.0.2.0/24", "rationale": "ok"},
                    }
                ],
            }
        )
        dev_title = manager.graph.nodes["dev:192.0.2.10"]["title"]
        asset_title = manager.graph.nodes["asset:7"]["title"]
        self.assertIn("&lt;script&gt;1&lt;/script&gt;", dev_title)
        self.assertIn("A&quot;B", dev_title)
        self.assertIn("&lt;img&gt;", dev_title)
        self.assertIn("&lt;b&gt;asset&lt;/b&gt;", asset_title)
        self.assertIn("&lt;svg&gt;", asset_title)

    def test_dashboard_html_sanitizes_actions_and_accessibility(self):
        html = Path("src/presentation/web/dashboard.html").read_text(encoding="utf-8")
        self.assertNotIn("tbody.innerHTML", html)
        for inline_handler in (
            'onclick="rdpTo',
            'onclick="httpTo',
            'onclick="httpsTo',
            'onclick="copyIP',
        ):
            self.assertNotIn(inline_handler, html)
        self.assertNotIn("\u2014", html)
        self.assertIn("isValidIP", html)
        self.assertIn("noopener,noreferrer", html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn("prefers-reduced-motion", html)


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
