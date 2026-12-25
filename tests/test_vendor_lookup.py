from __future__ import annotations

import gzip
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import src.main as app_main
from src.backend import vendor_db_builder, vendor_lookup

SAMPLE_MANUF = """
# Wireshark manufacturer database excerpt
00:0C:29\tVMware\tVMware, Inc.
70:B3:D5\tIeeeRegi\tIEEE Registration Authority
70:B3:D5:00:10:00/36\tMicroCor\tMicro Instrumentation Corp. # inline comment
00:55:DA\tIeeeRegi\tIEEE Registration Authority
00:55:DA:00:00:00/28\tAcmeSub\tAcme Subsystems LLC
AA:BB:CC\tShortOnly
11:22:33:00:00:00/22\tIgnoredMask\tShould Be Skipped
"""

SAMPLE_OUI_CSV = """Registry,Assignment,Organization Name,Organization Address
MA-L,000C29,"VMware, Inc.","3401 Hillview Avenue"
MA-L,3C5AB4,"Google, Inc.","1600 Amphitheatre Parkway"
"""


class TestVendorDbBuilderAndLookup(unittest.TestCase):
    def test_parse_manuf_handles_24_28_36_bit_prefixes_and_prefers_full_name(self):
        entries = vendor_db_builder.parse_manuf_text(SAMPLE_MANUF)
        self.assertEqual(entries["000C29"], ("VMware, Inc.", "VMware"))
        self.assertEqual(entries["70B3D5"], ("IEEE Registration Authority", "IeeeRegi"))
        self.assertEqual(entries["70B3D5001"], ("Micro Instrumentation Corp.", "MicroCor"))
        self.assertEqual(entries["0055DA0"], ("Acme Subsystems LLC", "AcmeSub"))
        self.assertEqual(entries["AABBCC"], ("ShortOnly", "ShortOnly"))
        self.assertNotIn("112233", entries)

    def test_parse_oui_csv_text(self):
        entries = vendor_db_builder.parse_oui_csv_text(SAMPLE_OUI_CSV)
        self.assertEqual(entries["000C29"], ("VMware, Inc.", "VMware, Inc."))
        self.assertEqual(entries["3C5AB4"], ("Google, Inc.", "Google, Inc."))

    def test_longest_prefix_resolution_and_mac_normalization(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "vendors.sqlite"
            entries = vendor_db_builder.parse_manuf_text(SAMPLE_MANUF)
            count = vendor_db_builder.build_vendors_sqlite(entries, db_path, source_label="fixture")
            self.assertEqual(count, 6)

            with patch.object(vendor_lookup, "_get_vendor_db_path", return_value=db_path):
                self.assertEqual(
                    vendor_lookup.resolve_vendor("70:B3:D5:00:1A:BC"), "Micro Instrumentation Corp."
                )
                self.assertEqual(
                    vendor_lookup.resolve_vendor("70-b3-d5-ff-ff-ff"), "IEEE Registration Authority"
                )
                self.assertEqual(
                    vendor_lookup.resolve_vendor("0055.da0a.1122"), "Acme Subsystems LLC"
                )
                self.assertEqual(vendor_lookup.resolve_vendor("00:0c:29:12:34:56"), "VMware, Inc.")
                self.assertEqual(vendor_lookup.resolve_vendor("aa:bb:cc:11:22:33"), "ShortOnly")
                self.assertEqual(
                    vendor_lookup.resolve_vendor("FF:FF:FF:00:00:01"), "Network Device"
                )
                self.assertEqual(vendor_lookup.resolve_vendor("not-a-mac"), "Network Device")
                self.assertEqual(vendor_lookup.resolve_vendor("Unknown"), "Generic")
                self.assertEqual(vendor_lookup.resolve_vendor(""), "Generic")
                self.assertEqual(vendor_lookup.resolve_vendor(None), "Generic")

    def test_atomic_build_preserves_existing_db_on_validation_error(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "vendors.sqlite"
            entries = vendor_db_builder.parse_manuf_text(SAMPLE_MANUF)
            vendor_db_builder.build_vendors_sqlite(entries, db_path, source_label="initial")

            with self.assertRaises(ValueError):
                vendor_db_builder.build_vendors_sqlite(
                    {}, db_path, source_label="broken", min_entries=1
                )

            with closing(sqlite3.connect(str(db_path))) as conn:
                row = conn.execute("SELECT name FROM vendors WHERE prefix = '000C29'").fetchone()
            self.assertEqual(row, ("VMware, Inc.",))
            leftover = list(Path(tmp_dir).glob("*.tmp"))
            self.assertEqual(leftover, [])

    def test_update_vendor_database_falls_back_to_ieee_csv(self):
        def fake_fetch(url: str, timeout: float) -> str:
            if url == vendor_db_builder.WIRESHARK_MANUF_URL:
                raise OSError("wireshark unavailable")
            return SAMPLE_OUI_CSV

        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "vendors.sqlite"
            with (
                patch.object(vendor_db_builder, "_fetch_url_text", side_effect=fake_fetch),
                patch.object(vendor_db_builder, "_MIN_REMOTE_ENTRIES", 1),
            ):
                target, count, used_source = vendor_db_builder.update_vendor_database(
                    output_path=db_path
                )

            self.assertEqual(target, db_path)
            self.assertEqual(count, 2)
            self.assertEqual(used_source, vendor_db_builder.IEEE_OUI_CSV_URL)

    def test_runtime_path_takes_priority_over_resource_path(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            runtime_db = Path(tmp_dir) / "runtime" / "vendors.sqlite"
            bundled_db = Path(tmp_dir) / "bundled" / "vendors.sqlite"
            runtime_db.parent.mkdir(parents=True)
            bundled_db.parent.mkdir(parents=True)
            bundled_db.write_bytes(b"bundled")

            with (
                patch.object(vendor_lookup, "runtime_path", return_value=runtime_db),
                patch.object(vendor_lookup, "resource_path", return_value=bundled_db),
            ):
                self.assertEqual(vendor_lookup._get_vendor_db_path(), bundled_db)
                runtime_db.write_bytes(b"runtime")
                self.assertEqual(vendor_lookup._get_vendor_db_path(), runtime_db)

    def test_cli_update_vendors_from_local_file(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            fixture_path = Path(tmp_dir) / "manuf"
            output_path = Path(tmp_dir) / "vendors.sqlite"
            fixture_path.write_text(SAMPLE_MANUF, encoding="utf-8")

            argv = [
                "netdocit",
                "update-vendors",
                "--quiet",
                "--source",
                str(fixture_path),
                "--output",
                str(output_path),
            ]
            with patch.object(sys, "argv", argv), patch("src.backend.database.init_db"):
                app_main.main()

            self.assertTrue(output_path.exists())
            with patch.object(vendor_lookup, "_get_vendor_db_path", return_value=output_path):
                self.assertEqual(
                    vendor_lookup.resolve_vendor("70:B3:D5:00:1A:BC"), "Micro Instrumentation Corp."
                )

    def test_build_script_runs_directly_from_any_directory(self):
        script = Path(__file__).resolve().parent.parent / "tools" / "build_vendors_db.py"
        with tempfile.TemporaryDirectory() as tmp_dir:
            fixture_path = Path(tmp_dir) / "manuf"
            output_path = Path(tmp_dir) / "vendors.sqlite"
            fixture_path.write_text(SAMPLE_MANUF, encoding="utf-8")
            args = ["--source", str(fixture_path), "--output", str(output_path)]
            result = subprocess.run(
                [sys.executable, str(script), *args],
                cwd=tmp_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(output_path.exists())

    def test_update_vendor_database_falls_back_to_bundled_snapshot_offline(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            snapshot = Path(tmp_dir) / "manuf.gz"
            snapshot.write_bytes(gzip.compress(SAMPLE_MANUF.encode("utf-8"), mtime=0))
            db_path = Path(tmp_dir) / "vendors.sqlite"

            with (
                patch.object(
                    vendor_db_builder, "_fetch_url_text", side_effect=OSError("no internet")
                ),
                patch.object(vendor_db_builder, "bundled_manuf_path", return_value=snapshot),
            ):
                target, count, used_source = vendor_db_builder.update_vendor_database(
                    output_path=db_path
                )

            self.assertEqual(target, db_path)
            self.assertEqual(count, 6)
            self.assertEqual(used_source, "bundled:data/manuf.gz")

    def test_resolve_vendor_bootstraps_from_bundled_snapshot_offline(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            snapshot = Path(tmp_dir) / "manuf.gz"
            snapshot.write_bytes(gzip.compress(SAMPLE_MANUF.encode("utf-8"), mtime=0))
            runtime_db = Path(tmp_dir) / "runtime" / "vendors.sqlite"
            resource_db = Path(tmp_dir) / "resource" / "vendors.sqlite"

            with (
                patch.object(vendor_db_builder, "bundled_manuf_path", return_value=snapshot),
                patch.object(vendor_db_builder, "runtime_path", return_value=runtime_db),
                patch.object(vendor_db_builder, "resource_path", return_value=resource_db),
                patch.object(vendor_lookup, "runtime_path", return_value=runtime_db),
                patch.object(vendor_lookup, "resource_path", return_value=resource_db),
            ):
                self.assertFalse(runtime_db.exists())
                resolved = vendor_lookup.resolve_vendor("00:0C:29:AA:BB:CC")

            self.assertEqual(resolved, "VMware, Inc.")
            self.assertTrue(runtime_db.exists())


if __name__ == "__main__":
    unittest.main()
