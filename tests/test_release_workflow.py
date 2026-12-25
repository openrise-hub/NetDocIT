import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.backend import vendor_db_builder
from src.presentation.web import server as web_server
from tools import build_release


def _release_workflow() -> str:
    return (
        Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"
    ).read_text(encoding="utf-8")


class TestReleaseWorkflowContract(unittest.TestCase):
    def test_triggers_on_version_tags_and_manual_dispatch(self):
        workflow = _release_workflow()
        self.assertIn("tags:", workflow)
        self.assertIn('"v*"', workflow)
        self.assertIn("workflow_dispatch:", workflow)

    def test_builds_windows_linux_python_and_checksums(self):
        workflow = _release_workflow()
        self.assertIn("NetDocIT-windows-x64.exe", workflow)
        self.assertIn("netdocit-linux-x64.tar.gz", workflow)
        self.assertIn("uv build", workflow)
        self.assertIn("SHA256SUMS.txt", workflow)

    def test_smoke_tests_all_artifacts_before_draft_release(self):
        workflow = _release_workflow()
        self.assertGreaterEqual(workflow.count("tools/build_release.py smoke-test"), 3)
        self.assertIn("needs: [build-windows, build-linux, build-python]", workflow)
        self.assertIn("gh release create", workflow)
        self.assertIn("--draft", workflow)


class TestBuildReleaseHelpers(unittest.TestCase):
    def test_pyinstaller_data_args_windows_and_linux(self):
        vendor_db = Path("stage") / "vendors.sqlite"
        win_args = build_release.pyinstaller_data_args(vendor_db, platform_name="windows")
        win_joined = "\n".join(win_args)
        self.assertIn(";data", win_joined)
        self.assertIn(";src/presentation/templates", win_joined)
        self.assertIn(";src/presentation/web", win_joined)
        self.assertIn(";src/backend/scripts", win_joined)
        self.assertNotIn("netdocit.sqlite", win_joined)
        self.assertNotIn("config.json", win_joined)

        linux_args = build_release.pyinstaller_data_args(vendor_db, platform_name="linux")
        linux_joined = "\n".join(linux_args)
        self.assertIn(":data", linux_joined)
        self.assertIn(":src/presentation/templates", linux_joined)
        self.assertIn(":src/presentation/web", linux_joined)
        self.assertNotIn("scripts", linux_joined)

    def test_write_checksums_sorts_and_excludes_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "b.bin").write_bytes(b"beta")
            (directory / "a.bin").write_bytes(b"alpha")
            (directory / build_release.CHECKSUMS_FILENAME).write_text("stale\n", encoding="utf-8")

            manifest = build_release.write_checksums(directory)
            lines = manifest.read_text(encoding="utf-8").splitlines()

        expected_a = hashlib.sha256(b"alpha").hexdigest()
        expected_b = hashlib.sha256(b"beta").hexdigest()
        self.assertEqual(lines, [f"{expected_a}  a.bin", f"{expected_b}  b.bin"])

    def test_write_checksums_rejects_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            build_release.write_checksums(Path(tmp))

    def test_prepare_artifact_extracts_valid_tarball_and_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good_tar = root / "netdocit-linux-x64.tar.gz"
            with tarfile.open(good_tar, "w:gz") as archive:
                payload = b"#!/bin/sh\necho ok\n"
                info = tarfile.TarInfo("netdocit")
                info.size = len(payload)
                info.mode = 0o755
                archive.addfile(info, io.BytesIO(payload))

            extract_dir = root / "extract"
            extract_dir.mkdir()
            extracted = build_release.prepare_artifact_for_smoke_test(good_tar, extract_dir)
            self.assertEqual(extracted, extract_dir / "netdocit")
            self.assertTrue(extracted.is_file())

            bad_tar = root / "bad.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as archive:
                payload = b"bad"
                info = tarfile.TarInfo("../escape")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))

            with self.assertRaises(ValueError):
                build_release.prepare_artifact_for_smoke_test(bad_tar, extract_dir)

    def test_bundled_manuf_prefers_packaged_path_with_repo_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packaged = root / "src" / "backend" / "data" / "manuf.gz"
            repo = root / "data" / "manuf.gz"

            with patch.object(vendor_db_builder, "resource_path", side_effect=root.joinpath):
                self.assertEqual(vendor_db_builder.bundled_manuf_path(), repo)
                packaged.parent.mkdir(parents=True, exist_ok=True)
                packaged.write_bytes(b"gz")
                self.assertEqual(vendor_db_builder.bundled_manuf_path(), packaged)

    def test_dashboard_html_uses_resource_path(self):
        self.assertTrue(web_server._DASHBOARD_HTML.is_file())
        self.assertEqual(web_server._DASHBOARD_HTML.name, "dashboard.html")


if __name__ == "__main__":
    unittest.main()
