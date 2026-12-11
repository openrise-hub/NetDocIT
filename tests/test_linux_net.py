"""Linux network environment: iproute2 JSON / /proc parsers and the scanner wiring.

Fixtures follow the structure of real ``ip -j`` output with documentation addresses
(RFC 5737) and made-up MACs.
"""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.backend import scanner
from src.backend.platforms import linux_net

IP_ADDR = [
    {
        "ifindex": 1,
        "ifname": "lo",
        "flags": ["LOOPBACK", "UP", "LOWER_UP"],
        "operstate": "UNKNOWN",
        "link_type": "loopback",
        "address": "00:00:00:00:00:00",
        "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}],
    },
    {
        "ifindex": 2,
        "ifname": "eth0",
        "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
        "operstate": "UP",
        "link_type": "ether",
        "address": "02:00:5e:10:00:01",
        "addr_info": [
            {"family": "inet", "local": "192.0.2.10", "prefixlen": 24},
            {"family": "inet", "local": "192.0.2.11", "prefixlen": 24},
            {"family": "inet6", "local": "fe80::1", "prefixlen": 64},
        ],
    },
    {
        "ifindex": 3,
        "ifname": "wlan0",
        "flags": ["NO-CARRIER", "BROADCAST", "MULTICAST", "UP"],
        "operstate": "DOWN",
        "link_type": "ether",
        "address": "02:00:5e:10:00:02",
        "addr_info": [{"family": "inet", "local": "198.51.100.7", "prefixlen": 24}],
    },
    {
        "ifindex": 4,
        "ifname": "wg0",
        "flags": ["POINTOPOINT", "NOARP", "UP", "LOWER_UP"],
        "operstate": "UNKNOWN",
        "link_type": "none",
        "addr_info": [{"family": "inet", "local": "10.2.0.2", "prefixlen": 32}],
    },
    {
        "ifindex": 5,
        "ifname": "eth1",
        "flags": ["BROADCAST", "MULTICAST"],
        "operstate": "DOWN",
        "link_type": "ether",
        "address": "02:00:5e:10:00:03",
        "addr_info": [],
    },
]

IP_ROUTE = [
    {
        "dst": "default",
        "gateway": "192.0.2.1",
        "dev": "eth0",
        "protocol": "dhcp",
        "prefsrc": "192.0.2.10",
        "metric": 100,
        "flags": [],
    },
    {
        "dst": "192.0.2.0/24",
        "dev": "eth0",
        "protocol": "kernel",
        "scope": "link",
        "prefsrc": "192.0.2.10",
        "flags": [],
    },
    {"dst": "203.0.113.9", "gateway": "192.0.2.1", "dev": "eth0", "flags": []},
    {"dst": "100.64.0.0/10", "dev": "tun9", "prefsrc": "100.64.0.5", "flags": []},
    {"dst": "not-an-address", "dev": "eth0"},
    "garbage",
]


class TestParseIpAddr(unittest.TestCase):
    def setUp(self):
        self.interfaces = linux_net.parse_ip_addr(IP_ADDR)

    def test_one_entry_per_ipv4_address_and_no_loopback(self):
        self.assertEqual(
            [(i["name"], i["ipv4"]) for i in self.interfaces],
            [
                ("eth0", "192.0.2.10"),
                ("eth0", "192.0.2.11"),
                ("wlan0", "198.51.100.7"),
                ("wg0", "10.2.0.2"),
            ],
        )

    def test_uses_windows_mac_format_and_status_names(self):
        eth0 = self.interfaces[0]
        self.assertEqual(eth0["mac"], "02-00-5E-10-00-01")
        self.assertEqual(eth0["description"], "Up")
        self.assertEqual(self.interfaces[2]["description"], "Disconnected")

    def test_interfaces_without_link_address_have_no_mac(self):
        wg0 = self.interfaces[3]
        self.assertIsNone(wg0["mac"])
        self.assertEqual(wg0["description"], "Unknown")

    def test_matches_env_discovery_field_names(self):
        self.assertEqual(set(self.interfaces[0]), {"name", "description", "ipv4", "mac"})

    def test_non_list_input_returns_nothing(self):
        self.assertEqual(linux_net.parse_ip_addr({"error": "x"}), [])


class TestParseIpRoute(unittest.TestCase):
    def setUp(self):
        self.routes = linux_net.parse_ip_route(IP_ROUTE, linux_net.parse_ip_addr(IP_ADDR))

    def test_default_route_uses_zero_network(self):
        default = self.routes[0]
        self.assertEqual(
            default,
            {
                "network": "0.0.0.0",
                "netmask": "0.0.0.0",
                "prefix_len": "0",
                "gateway": "192.0.2.1",
                "interface": "eth0",
                "local_addr": "192.0.2.10",
            },
        )

    def test_on_link_route_gets_zero_gateway(self):
        on_link = self.routes[1]
        self.assertEqual(on_link["network"], "192.0.2.0")
        self.assertEqual(on_link["netmask"], "255.255.255.0")
        self.assertEqual(on_link["prefix_len"], "24")
        self.assertEqual(on_link["gateway"], "0.0.0.0")

    def test_host_route_without_prefix_is_slash_32(self):
        self.assertEqual(self.routes[2]["prefix_len"], "32")
        self.assertEqual(self.routes[2]["netmask"], "255.255.255.255")

    def test_local_addr_falls_back_to_prefsrc_for_unknown_devices(self):
        self.assertEqual(self.routes[3]["local_addr"], "100.64.0.5")

    def test_skips_unparseable_entries(self):
        self.assertEqual(len(self.routes), 4)

    def test_routes_feed_subnet_selection(self):
        from src.backend.discovery import get_subnets

        self.assertIn("192.0.2.0/24", get_subnets(self.routes))


class TestNeighbourParsers(unittest.TestCase):
    def test_ip_neigh_keeps_only_resolved_entries(self):
        data = [
            {
                "dst": "192.0.2.1",
                "dev": "eth0",
                "lladdr": "02:00:5e:10:00:aa",
                "state": ["REACHABLE"],
            },
            {"dst": "192.0.2.50", "dev": "eth0", "state": ["FAILED"]},
            {"dst": "192.0.2.51", "dev": "eth0", "lladdr": "02:00:5e:10:00:bb", "state": ["STALE"]},
        ]
        self.assertEqual(
            linux_net.parse_ip_neigh(data),
            [("192.0.2.1", "02:00:5e:10:00:aa"), ("192.0.2.51", "02:00:5e:10:00:bb")],
        )

    def test_proc_net_arp_skips_header_and_incomplete_entries(self):
        text = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.0.2.1        0x1         0x2         02:00:5e:10:00:aa     *        eth0\n"
            "192.0.2.60       0x1         0x0         00:00:00:00:00:00     *        eth0\n"
            "192.0.2.61       0x1         0x6         02:00:5e:10:00:cc     *        eth0\n"
            "broken line\n"
        )
        self.assertEqual(
            linux_net.parse_proc_net_arp(text),
            [("192.0.2.1", "02:00:5e:10:00:aa"), ("192.0.2.61", "02:00:5e:10:00:cc")],
        )


def _completed(payload):
    result = MagicMock()
    result.stdout = json.dumps(payload)
    return result


class TestCollectEnvironment(unittest.TestCase):
    @patch("src.backend.platforms.linux_net.subprocess.run")
    def test_runs_ip_addr_and_route(self, mock_run):
        mock_run.side_effect = [_completed(IP_ADDR), _completed(IP_ROUTE)]

        env = linux_net.collect_environment(7)

        self.assertEqual(len(env["interfaces"]), 4)
        self.assertEqual(len(env["routes"]), 4)
        commands = [call.args[0] for call in mock_run.call_args_list]
        self.assertEqual(
            commands, [["ip", "-j", "addr", "show"], ["ip", "-j", "-4", "route", "show"]]
        )
        self.assertEqual(mock_run.call_args.kwargs["timeout"], 7)

    @patch("src.backend.platforms.linux_net.subprocess.run", side_effect=FileNotFoundError("ip"))
    def test_missing_ip_command_is_an_error_payload(self, _run):
        self.assertIn("not found", linux_net.collect_environment(5)["error"])

    @patch(
        "src.backend.platforms.linux_net.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="ip", timeout=5),
    )
    def test_timeout_returns_empty_environment(self, _run):
        self.assertEqual(linux_net.collect_environment(5), {"interfaces": [], "routes": []})

    @patch(
        "src.backend.platforms.linux_net.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, "ip", stderr="boom"),
    )
    def test_command_failure_is_an_error_payload(self, _run):
        self.assertIn("boom", linux_net.collect_environment(5)["error"])

    @patch("src.backend.platforms.linux_net.subprocess.run")
    def test_invalid_json_is_an_error_payload(self, mock_run):
        mock_run.return_value.stdout = "not json"
        self.assertIn("unusable", linux_net.collect_environment(5)["error"])


class TestReadNeighbors(unittest.TestCase):
    @patch("src.backend.platforms.linux_net.subprocess.run")
    def test_prefers_ip_neigh(self, mock_run):
        mock_run.return_value = _completed([{"dst": "192.0.2.1", "lladdr": "02:00:5e:10:00:aa"}])
        self.assertEqual(linux_net.read_neighbors(), [("192.0.2.1", "02:00:5e:10:00:aa")])

    @patch("src.backend.platforms.linux_net.subprocess.run", side_effect=FileNotFoundError("ip"))
    def test_falls_back_to_proc_net_arp_when_ip_is_missing(self, _run):
        with tempfile.TemporaryDirectory() as tmp:
            arp = Path(tmp) / "arp"
            arp.write_text(
                "IP address HW type Flags HW address Mask Device\n"
                "192.0.2.1 0x1 0x2 02:00:5e:10:00:aa * eth0\n",
                encoding="ascii",
            )
            with patch.object(linux_net, "PROC_NET_ARP", arp):
                self.assertEqual(linux_net.read_neighbors(), [("192.0.2.1", "02:00:5e:10:00:aa")])

    @patch("src.backend.platforms.linux_net.subprocess.run")
    def test_unusable_ip_output_does_not_read_the_real_table(self, mock_run):
        mock_run.return_value.stdout = "not json"
        with patch.object(linux_net, "PROC_NET_ARP", Path("/nonexistent/should-not-read")):
            self.assertEqual(linux_net.read_neighbors(), [])


class TestScannerOnLinux(unittest.TestCase):
    def setUp(self):
        patcher = patch("src.backend.platforms.host_os", return_value="linux")
        patcher.start()
        self.addCleanup(patcher.stop)

    @patch("src.backend.platforms.linux_net.collect_environment")
    def test_env_discovery_is_served_without_powershell(self, mock_collect):
        mock_collect.return_value = {"interfaces": [], "routes": []}
        with patch("src.backend.platforms.windows.subprocess.run") as mock_run:
            result = scanner.run_ps_script("env_discovery.ps1", timeout_seconds=12)
        self.assertEqual(result, {"interfaces": [], "routes": []})
        mock_collect.assert_called_once_with(12)
        mock_run.assert_not_called()

    @patch("src.backend.platforms.linux.remote_windows.identify_hosts")
    def test_host_enum_probes_windows_hosts_without_powershell(self, mock_identify):
        mock_identify.return_value = [{"ip": "192.0.2.5", "hostname": "PC-01"}]
        result = scanner.run_ps_script("host_enum.ps1", args=["192.0.2.5"], timeout_seconds=9)
        self.assertEqual(result, [{"ip": "192.0.2.5", "hostname": "PC-01"}])
        mock_identify.assert_called_once_with(["192.0.2.5"], 9)

    def test_unknown_script_is_an_error(self):
        self.assertIn("error", scanner.run_ps_script("nope.ps1"))

    @patch("src.backend.platforms.linux_net.read_neighbors")
    def test_arp_table_comes_from_the_neighbour_table(self, mock_neighbors):
        mock_neighbors.return_value = [
            ("192.0.2.1", "02:00:5e:10:00:aa"),
            ("192.0.2.255", "ff:ff:ff:ff:ff:ff"),
            ("198.51.100.4", "02:00:5e:10:00:bb"),
        ]
        self.assertEqual(
            scanner._parse_arp_table(["192.0.2.0/24"]), {"192.0.2.1": "02:00:5E:10:00:AA"}
        )


class TestScannerOtherPlatforms(unittest.TestCase):
    @patch("src.backend.platforms.host_os", return_value="other")
    def test_unsupported_platform_is_an_error_not_a_crash(self, _os):
        self.assertIn("not supported", scanner.run_ps_script("env_discovery.ps1")["error"])

    @patch("src.backend.platforms.host_os", return_value="windows")
    @patch("src.backend.platforms.windows.os.path.exists", return_value=True)
    @patch(
        "src.backend.platforms.windows.subprocess.run",
        side_effect=FileNotFoundError("powershell.exe"),
    )
    def test_missing_powershell_is_an_error_not_a_crash(self, _run, _exists, _os):
        self.assertIn("PowerShell", scanner.run_ps_script("env_discovery.ps1")["error"])


if __name__ == "__main__":
    unittest.main()
