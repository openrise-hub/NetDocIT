import unittest

from src.backend.asset_identity import resolve_canonical_asset


class TestAssetIdentityResolver(unittest.TestCase):
    def test_mac_churn_keeps_same_canonical_asset(self):
        existing_assets = [
            {
                "canonical_key": "aa:bb:cc:dd:ee:ff|contoso|srv-01",
                "primary_mac": "AA-BB-CC-DD-EE-FF",
                "primary_vendor": "Contoso",
                "primary_hostname": "srv-01",
                "confidence": 0.95,
            }
        ]
        sighting = {
            "ip": "10.0.0.21",
            "mac": "11-22-33-44-55-66",
            "hostname": "srv-01",
            "vendor": "Contoso",
            "source": "snmp",
        }

        result = resolve_canonical_asset(sighting, existing_assets)

        self.assertEqual(result["state"], "merged")
        self.assertEqual(result["canonical_key"], "aa:bb:cc:dd:ee:ff|contoso|srv-01")
        self.assertIn("AA-BB-CC-DD-EE-FF", result["aliases"])
        self.assertIn("11-22-33-44-55-66", result["aliases"])

    def test_ambiguous_match_creates_conflict(self):
        existing_assets = [
            {
                "canonical_key": "asset-a",
                "primary_mac": "AA-BB-CC-DD-EE-FF",
                "primary_vendor": "Contoso",
                "primary_hostname": "lab-01",
                "confidence": 0.9,
            },
            {
                "canonical_key": "asset-b",
                "primary_mac": "AA-BB-CC-DD-EE-11",
                "primary_vendor": "Contoso",
                "primary_hostname": "lab-01",
                "confidence": 0.9,
            },
        ]
        sighting = {
            "ip": "10.0.0.50",
            "mac": "AA-BB-CC-DD-EE-99",
            "hostname": "lab-01",
            "vendor": "Contoso",
            "source": "icmp",
        }

        result = resolve_canonical_asset(sighting, existing_assets)

        self.assertEqual(result["state"], "conflict")
        self.assertEqual(result["conflict_reason"], "ambiguous_match")

    def test_shared_vendor_alone_is_a_new_asset(self):
        existing = [
            {
                "canonical_key": "a",
                "primary_mac": "02:00:5E:00:00:01",
                "primary_vendor": "Contoso",
                "primary_hostname": "192.0.2.1",
            }
        ]
        for mac in ("02:00:5E:00:00:02", None):
            with self.subTest(mac=mac):
                sighting = {"mac": mac, "hostname": "192.0.2.2", "vendor": "Contoso"}
                self.assertEqual(resolve_canonical_asset(sighting, existing)["state"], "new")

    def test_reassigned_ip_is_a_new_asset(self):
        existing = [
            {
                "canonical_key": "a",
                "primary_mac": "02:00:5E:00:00:01",
                "primary_vendor": "Contoso",
                "primary_hostname": "192.0.2.1",
            }
        ]
        sighting = {"mac": "02:00:5E:00:00:02", "hostname": "192.0.2.1", "vendor": "Contoso"}
        self.assertEqual(resolve_canonical_asset(sighting, existing)["state"], "new")

    def test_ip_hostname_matches_when_a_mac_is_unknown(self):
        existing = [{"canonical_key": "a", "primary_mac": None, "primary_hostname": "192.0.2.1"}]
        sighting = {"mac": "02:00:5E:00:00:01", "hostname": "192.0.2.1"}
        self.assertEqual(resolve_canonical_asset(sighting, existing)["canonical_key"], "a")

    def test_unknown_mac_is_not_a_shared_mac(self):
        existing = [
            {
                "canonical_key": "a",
                "primary_mac": "Unknown",
                "primary_vendor": "Generic",
                "primary_hostname": "192.0.2.1",
            }
        ]
        other = {"mac": "Unknown", "hostname": "192.0.2.2", "vendor": "Generic"}
        self.assertEqual(resolve_canonical_asset(other, existing)["state"], "new")
        same = {"mac": "02:00:5E:00:00:01", "hostname": "192.0.2.1", "vendor": "Contoso"}
        self.assertEqual(resolve_canonical_asset(same, existing)["canonical_key"], "a")

    def test_same_mac_matches_after_an_ip_change(self):
        existing = [
            {
                "canonical_key": "a",
                "primary_mac": "02:00:5E:00:00:01",
                "primary_hostname": "192.0.2.1",
            }
        ]
        sighting = {"mac": "02:00:5E:00:00:01", "hostname": "192.0.2.9"}
        self.assertEqual(resolve_canonical_asset(sighting, existing)["canonical_key"], "a")


if __name__ == "__main__":
    unittest.main()
