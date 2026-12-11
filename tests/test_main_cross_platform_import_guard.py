import importlib
import sys
import unittest
from unittest.mock import patch


class TestMainCrossPlatformImportGuard(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "msvcrt is always present on Windows")
    def test_cli_imports_and_polls_keys_without_msvcrt(self):
        # A None entry makes `import msvcrt` raise ImportError, as on Linux/macOS.
        with patch.dict(sys.modules, {"msvcrt": None}):
            for name in ("src.main", "src.presentation.interactive", "src.backend.platforms.keys"):
                sys.modules.pop(name, None)
            keys = importlib.import_module("src.backend.platforms.keys")
            importlib.import_module("src.presentation.interactive")
            importlib.import_module("src.main")

        with (
            patch.object(sys.stdin, "isatty", return_value=False),
            keys.terminal_keys() as read_key,
        ):
            self.assertIsNone(read_key())


if __name__ == "__main__":
    unittest.main()
