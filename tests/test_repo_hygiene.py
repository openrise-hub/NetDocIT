import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestRepositoryHygiene(unittest.TestCase):
    def test_internal_roadmap_file_is_removed(self):
        self.assertFalse((ROOT / "Fixes-roadmap.md").exists())
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertNotIn("Fixes-roadmap", gitignore)
        self.assertIn("!CONTRIBUTING.md", gitignore)

    def test_docs_contain_no_internal_wave_or_roadmap_jargon(self):
        wave_pattern = re.compile(r"\bwave\s+\d", re.IGNORECASE)
        for name in ("README.md", "CONTRIBUTING.md"):
            path = ROOT / name
            self.assertTrue(path.is_file(), f"Missing {name}")
            content = path.read_text(encoding="utf-8")
            self.assertIsNone(wave_pattern.search(content), f"Found wave label in {name}")
            self.assertNotIn("Fixes-roadmap", content)

    def test_docs_and_source_contain_no_em_dashes(self):
        targets = [ROOT / "README.md", ROOT / "CONTRIBUTING.md"]
        for suffix in ("*.py", "*.html"):
            targets.extend((ROOT / "src").rglob(suffix))
        offenders = [
            str(path.relative_to(ROOT))
            for path in targets
            if "\u2014" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(offenders, [])

    def test_docs_cover_cross_platform_setup_and_quality_gate(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Windows", readme)
        self.assertIn("Linux", readme)
        self.assertIn("NETDOCIT_SECRETS_FILE", readme)

        contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        for command in (
            "uv sync --locked",
            "ruff check .",
            "ruff format --check .",
            "mypy",
            "pytest",
        ):
            self.assertIn(command, contributing)


if __name__ == "__main__":
    unittest.main()
