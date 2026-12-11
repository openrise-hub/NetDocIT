"""ICMP transport selection, unprivileged datagram sockets, and per-platform ping syntax."""

import socket
import struct
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from src.backend.platforms.linux import LinuxPlatform
from src.backend.platforms.unsupported import UnsupportedPlatform
from src.backend.platforms.windows import WindowsPlatform
from src.backend.transports import icmp
from src.backend.transports.icmp import (
    ICMP_ECHO_REPLY,
    IcmpScanner,
    _checksum,
    _parse_reply,
    _subprocess_ping,
)


def _icmp_reply(identifier: int, seq: int, sent: float, icmp_type: int = ICMP_ECHO_REPLY):
    payload = struct.pack("!d", sent)
    header = struct.pack("!BBHHH", icmp_type, 0, 0, identifier, seq)
    csum = _checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, 0, csum, identifier, seq) + payload


def _with_ip_header(icmp_bytes: bytes) -> bytes:
    return b"\x45" + b"\x00" * 19 + icmp_bytes


def _scanner(raw: bool, dgram: bool) -> IcmpScanner:
    with (
        patch.object(icmp, "_raw_socket_available", return_value=raw),
        patch.object(icmp, "_dgram_socket_available", return_value=dgram),
    ):
        return IcmpScanner(timeout_ms=200)


class TestParseReply(unittest.TestCase):
    def test_raw_reply_skips_ip_header_and_checks_identifier(self):
        data = _with_ip_header(_icmp_reply(0x1234, 7, 100.0))
        self.assertEqual(_parse_reply(data, 0x1234), (7, 100.0))
        self.assertIsNone(_parse_reply(data, 0x9999))

    def test_datagram_reply_has_no_ip_header_and_kernel_identifier(self):
        data = _icmp_reply(0xBEEF, 3, 50.0)
        self.assertEqual(_parse_reply(data, identifier=None, offset=0), (3, 50.0))

    def test_ignores_non_reply_and_short_packets(self):
        self.assertIsNone(_parse_reply(_icmp_reply(1, 1, 0.0, icmp_type=3), None, offset=0))
        self.assertIsNone(_parse_reply(b"\x00\x00\x00", None, offset=0))

    def test_missing_timestamp_reports_zero(self):
        header_only = _icmp_reply(1, 9, 0.0)[:8]
        self.assertEqual(_parse_reply(header_only, None, offset=0), (9, 0.0))


class TestTransportSelection(unittest.TestCase):
    def test_prefers_raw_then_dgram_then_subprocess(self):
        self.assertEqual(_scanner(raw=True, dgram=True).transport, "raw")
        self.assertEqual(_scanner(raw=False, dgram=True).transport, "dgram")
        self.assertEqual(_scanner(raw=False, dgram=False).transport, "subprocess")

    def test_dgram_is_not_probed_when_raw_works(self):
        with (
            patch.object(icmp, "_raw_socket_available", return_value=True),
            patch.object(icmp, "_dgram_socket_available") as dgram,
        ):
            IcmpScanner()
        dgram.assert_not_called()


class TestDgramSocketAvailable(unittest.TestCase):
    @patch("src.backend.transports.icmp.socket.socket")
    @patch("src.backend.platforms.host_os", return_value="windows")
    def test_never_on_windows(self, _os, mock_socket):
        self.assertFalse(icmp._dgram_socket_available())
        mock_socket.assert_not_called()

    @patch("src.backend.transports.icmp.socket.socket")
    @patch("src.backend.platforms.host_os", return_value="linux")
    def test_linux_opens_an_icmp_datagram_socket(self, _os, mock_socket):
        self.assertTrue(icmp._dgram_socket_available())
        mock_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)

    @patch("src.backend.transports.icmp.socket.socket", side_effect=PermissionError("denied"))
    @patch("src.backend.platforms.host_os", return_value="linux")
    def test_linux_outside_ping_group_range(self, _os, _socket):
        self.assertFalse(icmp._dgram_socket_available())


class TestDgramBatch(unittest.TestCase):
    @patch("src.backend.transports.icmp.select.select")
    @patch("src.backend.transports.icmp.socket.socket")
    def test_alive_host_returns_rtt_from_datagram_reply(self, mock_socket_cls, mock_select):
        scanner = _scanner(raw=False, dgram=True)
        sock = MagicMock()
        sock.__enter__.return_value = sock
        mock_socket_cls.return_value = sock
        sock.recvfrom.return_value = (_icmp_reply(4321, 1, 0.0), ("192.0.2.1", 0))
        mock_select.side_effect = [([sock], [], []), ([], [], [])]

        results = scanner.batch_ping(["192.0.2.1"])

        mock_socket_cls.assert_called_once_with(
            socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP
        )
        self.assertIsNotNone(results["192.0.2.1"])

    @patch("src.backend.transports.icmp._subprocess_ping", return_value=True)
    @patch("src.backend.transports.icmp.socket.socket", side_effect=PermissionError("denied"))
    def test_losing_dgram_permission_falls_back_to_subprocess(self, _socket, mock_ping):
        scanner = _scanner(raw=False, dgram=True)

        results = scanner.batch_ping(["192.0.2.1"])

        self.assertEqual(results, {"192.0.2.1": 0.0})
        self.assertEqual(scanner.transport, "subprocess")
        mock_ping.assert_called_once()

    @patch("src.backend.transports.icmp._dgram_socket_available", return_value=False)
    @patch("src.backend.transports.icmp._subprocess_ping", return_value=False)
    @patch("src.backend.transports.icmp.socket.socket", side_effect=PermissionError("denied"))
    def test_losing_raw_permission_tries_the_next_transport(self, _socket, mock_ping, _dgram):
        scanner = _scanner(raw=True, dgram=False)

        self.assertEqual(scanner.batch_ping(["192.0.2.1"]), {"192.0.2.1": None})
        self.assertEqual(scanner.transport, "subprocess")


class TestSendEcho(unittest.TestCase):
    @patch("src.backend.transports.icmp.select.select")
    def test_full_send_buffer_waits_and_retries(self, mock_select):
        sock = MagicMock()
        sock.sendto.side_effect = [BlockingIOError(), None]

        self.assertTrue(icmp._send_echo(sock, b"echo", "192.0.2.1"))

        self.assertEqual(sock.sendto.call_count, 2)
        mock_select.assert_called_once_with([], [sock], [], icmp._SEND_WAIT_S)

    @patch("src.backend.transports.icmp.select.select")
    def test_gives_up_after_bounded_attempts(self, _select):
        sock = MagicMock()
        sock.sendto.side_effect = BlockingIOError()

        self.assertFalse(icmp._send_echo(sock, b"echo", "192.0.2.1"))
        self.assertEqual(sock.sendto.call_count, icmp._SEND_ATTEMPTS)

    def test_other_send_errors_drop_the_host_immediately(self):
        sock = MagicMock()
        sock.sendto.side_effect = OSError("network unreachable")

        self.assertFalse(icmp._send_echo(sock, b"echo", "192.0.2.1"))
        sock.sendto.assert_called_once()


class TestPingCommand(unittest.TestCase):
    def test_windows_uses_count_and_millisecond_timeout(self):
        self.assertEqual(
            WindowsPlatform().ping_command("192.0.2.1", 500),
            ["ping", "-n", "1", "-w", "500", "192.0.2.1"],
        )

    def test_linux_uses_count_and_whole_second_timeout(self):
        self.assertEqual(
            LinuxPlatform().ping_command("192.0.2.1", 500),
            ["ping", "-c", "1", "-W", "1", "192.0.2.1"],
        )
        self.assertEqual(LinuxPlatform().ping_command("192.0.2.1", 1500)[4], "2")

    def test_other_platforms_rely_on_the_subprocess_timeout(self):
        self.assertEqual(
            UnsupportedPlatform().ping_command("192.0.2.1", 500), ["ping", "-c", "1", "192.0.2.1"]
        )

    @patch("src.backend.platforms.host_os", return_value="linux")
    @patch("src.backend.transports.icmp.subprocess.run")
    def test_subprocess_ping_uses_the_platform_syntax(self, mock_run, _os):
        mock_run.return_value.returncode = 0
        _subprocess_ping("192.0.2.1", 500)
        self.assertEqual(mock_run.call_args.args[0], ["ping", "-c", "1", "-W", "1", "192.0.2.1"])

    @patch("src.backend.transports.icmp.subprocess.run")
    def test_subprocess_ping_is_bounded_by_a_timeout(self, mock_run):
        mock_run.return_value.returncode = 0
        _subprocess_ping("192.0.2.1", 500)
        self.assertEqual(mock_run.call_args.kwargs["timeout"], 2.5)

    @patch(
        "src.backend.transports.icmp.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="ping", timeout=2.5),
    )
    def test_hung_ping_counts_as_no_reply(self, _run):
        self.assertFalse(_subprocess_ping("192.0.2.1", 500))


if __name__ == "__main__":
    unittest.main()
