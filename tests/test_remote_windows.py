"""Credential-free Windows host identification: NBSTAT and the SMB2 NTLM challenge."""

import socket
import struct
import threading
import unittest
from unittest.mock import patch

from src.backend import remote_windows as rw


def _nb_entry(name, suffix, flags):
    return name.encode("ascii").ljust(15, b" ") + bytes([suffix]) + struct.pack("!H", flags)


def _nbstat_response(transaction_id, entries):
    rdata = bytes([len(entries)]) + b"".join(entries) + bytes(46)
    return (
        struct.pack("!HHHHHH", transaction_id, 0x8400, 0, 1, 0, 0)
        + rw._NBSTAT_NAME
        + struct.pack("!HHIH", 0x21, 1, 0, len(rdata))
        + rdata
    )


def _av(av_id, text):
    value = text.encode("utf-16-le")
    return struct.pack("<HH", av_id, len(value)) + value


def _ntlm_challenge(computer="PC-01", domain="WORKGROUP", version=(10, 0, 22631), flags=None):
    target_info = _av(2, domain) + _av(1, computer) + struct.pack("<HH", 0, 0)
    if flags is None:
        flags = rw._NTLM_FLAGS
    return (
        b"NTLMSSP\x00"
        + struct.pack("<I", 2)
        + struct.pack("<HHI", 0, 0, 56)
        + struct.pack("<I", flags)
        + bytes(16)
        + struct.pack("<HHI", len(target_info), len(target_info), 56)
        + struct.pack("<BBH3xB", *version, 15)
        + target_info
    )


def _smb_reply(payload):
    message = b"\xfeSMB" + bytes(60) + payload
    return struct.pack("!I", len(message)) + message


class _FakeSmbServer:
    """Answers one SMB2 negotiate and one session setup on loopback."""

    def __init__(self, challenge):
        self.challenge = challenge
        self.requests = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _read(self, conn):
        size = int.from_bytes(rw._recv_exact(conn, 4)[1:], "big")
        return rw._recv_exact(conn, size)

    def _serve(self):
        conn, _ = self.listener.accept()
        with conn:
            self.requests.append(self._read(conn))
            conn.sendall(_smb_reply(b""))
            self.requests.append(self._read(conn))
            conn.sendall(_smb_reply(bytes(8) + self.challenge))

    def close(self):
        self.thread.join(timeout=5)
        self.listener.close()


class TestNbstat(unittest.TestCase):
    def test_request_is_a_wildcard_node_status_query(self):
        packet = rw.nbstat_request(7)
        self.assertEqual(packet[:2], b"\x00\x07")
        self.assertEqual(packet[12:46], b"\x20CK" + b"A" * 30 + b"\x00")
        self.assertEqual(packet[-4:], b"\x00\x21\x00\x01")

    def test_response_yields_the_unique_workstation_name(self):
        response = _nbstat_response(
            1,
            [
                _nb_entry("WORKGROUP", 0x00, 0x8400),
                _nb_entry("PC-01", 0x00, 0x0400),
                _nb_entry("PC-01", 0x20, 0x0400),
            ],
        )
        self.assertEqual(rw.parse_nbstat_response(response), "PC-01")

    def test_group_only_or_truncated_responses_yield_nothing(self):
        group_only = _nbstat_response(1, [_nb_entry("WORKGROUP", 0x00, 0x8400)])
        self.assertIsNone(rw.parse_nbstat_response(group_only))
        self.assertIsNone(rw.parse_nbstat_response(group_only[:60]))
        self.assertIsNone(rw.parse_nbstat_response(b"\x00" * 5))

    def test_queries_hosts_over_udp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]

            def answer():
                data, client = server.recvfrom(2048)
                transaction_id = struct.unpack("!H", data[:2])[0]
                reply = _nbstat_response(transaction_id, [_nb_entry("PC-01", 0x00, 0x0400)])
                server.sendto(reply, client)

            thread = threading.Thread(target=answer, daemon=True)
            thread.start()
            with patch.object(rw, "NBNS_PORT", port):
                names = rw.query_netbios_names(["127.0.0.1"], timeout_s=2)
            thread.join(timeout=5)

        self.assertEqual(names, {"127.0.0.1": "PC-01"})


class TestNtlm(unittest.TestCase):
    def test_negotiate_token_wraps_an_ntlm_negotiate_in_spnego(self):
        token = rw.ntlm_negotiate_token()
        self.assertEqual(token[0], 0x60)
        self.assertEqual(token[1], len(token) - 2)
        self.assertIn(rw._OID_NTLMSSP, token)
        start = token.index(b"NTLMSSP\x00")
        self.assertEqual(struct.unpack_from("<II", token, start + 8), (1, rw._NTLM_FLAGS))

    def test_session_setup_points_at_its_security_buffer(self):
        request = rw.smb2_session_setup_request()[4:]
        offset, length = struct.unpack_from("<HH", request, 64 + 12)
        self.assertEqual(request[offset : offset + length], rw.ntlm_negotiate_token())

    def test_challenge_yields_names_and_version(self):
        info = rw.parse_ntlm_challenge(b"junk" + _ntlm_challenge())
        self.assertEqual(info, rw.NtlmInfo("PC-01", "WORKGROUP", (10, 0, 22631)))

    def test_challenge_without_version_flag_has_no_version(self):
        flags = rw._NTLM_FLAGS & ~rw._NTLM_NEGOTIATE_VERSION
        self.assertIsNone(rw.parse_ntlm_challenge(_ntlm_challenge(flags=flags)).version)

    def test_garbage_is_not_a_challenge(self):
        self.assertIsNone(rw.parse_ntlm_challenge(b"\xfeSMB" + bytes(100)))
        self.assertIsNone(rw.parse_ntlm_challenge(b"NTLMSSP\x00\x02\x00\x00\x00short"))

    def test_queries_an_smb_server_without_credentials(self):
        server = _FakeSmbServer(_ntlm_challenge())
        try:
            with patch.object(rw, "SMB_PORT", server.port):
                info = rw.query_ntlm_info("127.0.0.1", timeout_s=2)
        finally:
            server.close()

        self.assertEqual(info, rw.NtlmInfo("PC-01", "WORKGROUP", (10, 0, 22631)))
        negotiate, session_setup = server.requests
        self.assertEqual(struct.unpack_from("<H", negotiate, 12)[0], 0)
        self.assertEqual(struct.unpack_from("<H", session_setup, 12)[0], 1)
        self.assertIn(b"NTLMSSP\x00\x01\x00\x00\x00", session_setup)

    def test_closed_port_yields_nothing(self):
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        with patch.object(rw, "SMB_PORT", port):
            self.assertIsNone(rw.query_ntlm_info("127.0.0.1", timeout_s=1))


class TestHostEntries(unittest.TestCase):
    def test_windows_families(self):
        self.assertEqual(rw.windows_family(10, 0, 22631), "Windows 11 / Server 2025")
        self.assertEqual(rw.windows_family(10, 0, 20348), "Windows Server 2022")
        self.assertEqual(rw.windows_family(10, 0, 19045), "Windows 10 / Server 2016-2019")
        self.assertEqual(rw.windows_family(6, 1, 7601), "Windows 7 / Server 2008 R2")
        self.assertEqual(rw.windows_family(5, 1, 2600), "Windows NT 5.1")

    def test_windows_host_matches_the_host_enum_shape(self):
        entry = rw.host_entry("192.0.2.5", rw.NtlmInfo("PC-01", "WG", (10, 0, 22631)), None)
        self.assertEqual(
            entry,
            {
                "ip": "192.0.2.5",
                "hostname": "PC-01",
                "os": "Windows 11 / Server 2025",
                "build": "10.0.22631",
            },
        )

    def test_samba_build_zero_is_not_reported_as_windows(self):
        entry = rw.host_entry("192.0.2.6", rw.NtlmInfo("NAS", "WG", (6, 1, 0)), None)
        self.assertEqual(entry, {"ip": "192.0.2.6", "hostname": "NAS"})

    def test_netbios_name_fills_in_when_smb_is_closed(self):
        self.assertEqual(
            rw.host_entry("192.0.2.7", None, "PRINTER"), {"ip": "192.0.2.7", "hostname": "PRINTER"}
        )

    def test_silent_hosts_are_left_out(self):
        self.assertIsNone(rw.host_entry("192.0.2.8", None, None))

    @patch.object(rw, "query_ntlm_info")
    @patch.object(rw, "query_netbios_names", return_value={"192.0.2.7": "PRINTER"})
    def test_identify_hosts_combines_both_probes(self, _names, mock_ntlm):
        mock_ntlm.side_effect = lambda ip, _timeout: (
            rw.NtlmInfo("PC-01", "WG", (10, 0, 19045)) if ip == "192.0.2.5" else None
        )

        hosts = rw.identify_hosts(["192.0.2.5", "192.0.2.7", "192.0.2.8", "192.0.2.5"], 5)

        self.assertEqual(
            hosts,
            [
                {
                    "ip": "192.0.2.5",
                    "hostname": "PC-01",
                    "os": "Windows 10 / Server 2016-2019",
                    "build": "10.0.19045",
                },
                {"ip": "192.0.2.7", "hostname": "PRINTER"},
            ],
        )
        self.assertEqual(mock_ntlm.call_count, 3)

    def test_no_targets_sends_nothing(self):
        with patch.object(rw, "query_netbios_names") as names:
            self.assertEqual(rw.identify_hosts([], 5), [])
        names.assert_not_called()


if __name__ == "__main__":
    unittest.main()
