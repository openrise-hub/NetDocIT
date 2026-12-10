import pathlib
import unittest


def _workflow() -> str:
    return (
        pathlib.Path(__file__).resolve().parent.parent / ".github" / "workflows" / "python-ci.yml"
    ).read_text(encoding="utf-8")


class TestCiWorkflow(unittest.TestCase):
    def test_quality_gate_is_blocking(self):
        workflow = _workflow()
        self.assertIn("quality:", workflow)
        self.assertNotIn("continue-on-error", workflow)

    def test_quality_gate_runs_lint_format_and_strict_typecheck(self):
        workflow = _workflow()
        self.assertIn("ruff check .", workflow)
        self.assertIn("ruff format --check .", workflow)
        self.assertIn("mypy", workflow)

    def test_tests_run_with_pytest_from_the_lockfile(self):
        workflow = _workflow()
        self.assertIn("uv sync --locked", workflow)
        self.assertIn("pytest", workflow)


if __name__ == "__main__":
    unittest.main()
