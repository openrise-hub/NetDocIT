import os
import tempfile
import unittest

from src.backend import database, ingestion


class TestAssetIdentityIngestion(unittest.TestCase):
    def setUp(self):
        self.original_db_path = database.DB_PATH
        fd, self.test_db_path = tempfile.mkstemp(suffix="_asset_identity_ingest.sqlite")
        os.close(fd)
        database.DB_PATH = self.test_db_path
        database.init_db()

    def tearDown(self):
        database.DB_PATH = self.original_db_path
        if os.path.exists(self.test_db_path):
            os.remove(self.test_db_path)

    def test_repeated_sightings_merge_into_one_canonical_asset(self):
        first_summary = {
            "scan_data": [{"ip": "10.0.0.10", "mac": "AA-BB-CC-DD-EE-FF"}],
            "host_data": [{"ip": "10.0.0.10", "hostname": "srv-01", "vendor": "Contoso"}],
            "snmp_data": [
                {
                    "ip": "10.0.0.10",
                    "sysName": "srv-01",
                    "sysDescr": "Contoso Router",
                    "vendor": "Contoso",
                }
            ],
            "scan_completion_state": "completed",
        }
        second_summary = {
            "scan_data": [{"ip": "10.0.0.21", "mac": "11-22-33-44-55-66"}],
            "host_data": [{"ip": "10.0.0.21", "hostname": "srv-01", "vendor": "Contoso"}],
            "snmp_data": [
                {
                    "ip": "10.0.0.21",
                    "sysName": "srv-01",
                    "sysDescr": "Contoso Router",
                    "vendor": "Contoso",
                }
            ],
            "scan_completion_state": "completed",
        }

        ingestion.ingest_live_data(first_summary)
        ingestion.ingest_live_data(second_summary)

        with database.get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM canonical_assets")
            canonical_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM asset_aliases")
            alias_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM devices")
            device_count = cursor.fetchone()[0]

        self.assertEqual(canonical_count, 1)
        self.assertGreaterEqual(alias_count, 2)
        self.assertEqual(device_count, 1)

    def test_devices_sharing_a_vendor_stay_separate_across_scans(self):
        hosts = [
            {
                "ip": f"192.0.2.{n}",
                "hostname": f"192.0.2.{n}",
                "mac": f"02:00:5E:00:00:0{n}",
                "vendor": "Network Device",
            }
            for n in range(1, 5)
        ]
        for _ in range(2):
            ingestion.ingest_live_data({"scan_data": hosts, "scan_completion_state": "completed"})

        rows = database.fetch_all("SELECT ip, mac FROM devices ORDER BY ip")
        self.assertEqual(rows, [(host["ip"], host["mac"]) for host in hosts])

    def test_devices_without_a_known_mac_stay_separate(self):
        for mac in ("Unknown", None):
            with self.subTest(mac=mac):
                for statement in (
                    "DELETE FROM asset_aliases",
                    "DELETE FROM asset_temporal_state",
                    "DELETE FROM asset_lifecycle_events",
                    "DELETE FROM asset_sightings",
                    "DELETE FROM canonical_assets",
                    "DELETE FROM devices",
                ):
                    database.execute_write(statement)
                hosts = [
                    {
                        "ip": f"192.0.2.{n}",
                        "hostname": f"192.0.2.{n}",
                        "mac": mac,
                        "vendor": "Generic",
                    }
                    for n in range(1, 5)
                ]
                ingestion.ingest_live_data(
                    {"scan_data": hosts, "scan_completion_state": "completed"}
                )

                rows = [(row[0], row[1]) for row in database.get_devices_sorted_by_ip()]
                self.assertEqual(rows, [(host["ip"], "Unknown") for host in hosts])

    def test_unknown_mac_and_generic_vendor_promote_on_later_scan(self):
        ingestion.ingest_live_data(
            {
                "scan_data": [
                    {
                        "ip": "192.0.2.1",
                        "mac": "Unknown",
                        "hostname": "192.0.2.1",
                        "vendor": "Generic",
                    }
                ],
                "scan_completion_state": "completed",
            }
        )
        ingestion.ingest_live_data(
            {
                "scan_data": [
                    {
                        "ip": "192.0.2.1",
                        "mac": "02:00:5E:00:00:01",
                        "hostname": "192.0.2.1",
                        "vendor": "Contoso",
                    }
                ],
                "scan_completion_state": "completed",
            }
        )

        self.assertEqual(
            database.fetch_all("SELECT primary_mac, primary_vendor FROM canonical_assets"),
            [("02:00:5E:00:00:01", "Contoso")],
        )
        self.assertEqual(
            database.get_devices_sorted_by_ip(),
            [("192.0.2.1", "02:00:5E:00:00:01", "192.0.2.1", "Unknown", "Contoso")],
        )
        self.assertEqual(
            database.fetch_all(
                "SELECT alias_value FROM asset_aliases WHERE alias_type = 'mac' "
                "AND LOWER(alias_value) = 'unknown'"
            ),
            [],
        )

        ingestion.ingest_live_data(
            {
                "scan_data": [
                    {
                        "ip": "192.0.2.99",
                        "mac": "02:00:5E:00:00:01",
                        "hostname": "192.0.2.99",
                        "vendor": "Contoso",
                    },
                    {
                        "ip": "192.0.2.1",
                        "mac": "02:00:5E:00:00:02",
                        "hostname": "192.0.2.1",
                        "vendor": "Contoso",
                    },
                ],
                "scan_completion_state": "completed",
            }
        )

        self.assertEqual(database.fetch_all("SELECT COUNT(*) FROM canonical_assets"), [(2,)])
        self.assertEqual(
            [(row[0], row[1]) for row in database.get_devices_sorted_by_ip()],
            [
                ("192.0.2.1", "02:00:5E:00:00:02"),
                ("192.0.2.99", "02:00:5E:00:00:01"),
            ],
        )

    def test_devices_without_mac_or_hostname_stay_separate_by_ip(self):
        hosts = [
            {"ip": "192.0.2.1", "mac": "Unknown", "vendor": "Detected-Live"},
            {"ip": "192.0.2.2", "mac": "Unknown", "vendor": "Detected-Live"},
        ]
        for _ in range(2):
            ingestion.ingest_live_data({"scan_data": hosts, "scan_completion_state": "completed"})

        self.assertEqual(database.fetch_all("SELECT COUNT(*) FROM canonical_assets"), [(2,)])
        self.assertEqual(database.fetch_all("SELECT COUNT(*) FROM asset_temporal_state"), [(2,)])
        self.assertEqual(
            [(row[0], row[1]) for row in database.get_devices_sorted_by_ip()],
            [("192.0.2.1", "Unknown"), ("192.0.2.2", "Unknown")],
        )

    def test_same_mac_in_different_formats_merges_across_scans(self):
        ingestion.ingest_live_data(
            {
                "scan_data": [
                    {
                        "ip": "192.0.2.1",
                        "mac": "AA-BB-CC-DD-EE-FF",
                        "hostname": "192.0.2.1",
                        "vendor": "Contoso",
                    }
                ],
                "scan_completion_state": "completed",
            }
        )
        ingestion.ingest_live_data(
            {
                "scan_data": [
                    {
                        "ip": "192.0.2.1",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "hostname": "192.0.2.1",
                        "vendor": "Contoso",
                    }
                ],
                "scan_completion_state": "completed",
            }
        )

        self.assertEqual(database.fetch_all("SELECT COUNT(*) FROM canonical_assets"), [(1,)])
        self.assertEqual(
            [(row[0], row[1]) for row in database.get_devices_sorted_by_ip()],
            [("192.0.2.1", "AA:BB:CC:DD:EE:FF")],
        )


if __name__ == "__main__":
    unittest.main()
