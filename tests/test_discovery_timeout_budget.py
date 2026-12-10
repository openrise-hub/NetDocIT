import importlib
import itertools
import sys
import types
import unittest
from unittest.mock import patch


def _clock(*readings):
    """Monotonic readings in order, then the last one forever (other code may read the clock)."""
    return itertools.chain(readings, itertools.repeat(readings[-1]))


class TestDiscoveryTimeoutBudget(unittest.TestCase):
    def test_discover_all_marks_timeout_budget_exceeded(self):
        fake_pysnmp = types.ModuleType("pysnmp")
        fake_hlapi = types.ModuleType("pysnmp.hlapi")

        with patch.dict(sys.modules, {"pysnmp": fake_pysnmp, "pysnmp.hlapi": fake_hlapi}):
            discovery = importlib.import_module("src.backend.discovery")
            log_messages = []

            with (
                patch.object(discovery, "clear_interfaces"),
                patch.object(discovery, "clear_routes"),
                patch.object(discovery, "save_interface"),
                patch.object(discovery, "save_route"),
                patch.object(discovery, "get_active_interfaces", return_value=[]),
                patch.object(discovery, "get_routing_table", return_value=[]),
                patch.object(
                    discovery,
                    "report_readiness",
                    return_value={
                        "subnets": [],
                        "new": [],
                        "missing": [],
                        "priorities": {"high": [], "medium": [], "low": []},
                        "gateways": [],
                    },
                ),
                patch.object(discovery, "run_ps_script", return_value=[]),
                patch.object(discovery, "add_log_entry") as add_log_entry,
                patch.object(discovery.time, "monotonic", side_effect=_clock(10.0, 15.0)),
            ):
                result = discovery.discover_all(
                    script_timeout_seconds=3, log_fn=log_messages.append
                )

                self.assertTrue(result["scan_timeout_exceeded"])
                self.assertEqual(result["scan_completion_state"], "budget_exceeded")
                self.assertEqual(result["scan_completion_reason"], "runtime_budget_exceeded")
                self.assertEqual(result["run_duration_seconds"], 5.0)
                self.assertTrue(any("timeout budget" in message for message in log_messages))
                add_log_entry.assert_called_once()
                self.assertEqual(add_log_entry.call_args.args[0], "WARNING")


if __name__ == "__main__":
    unittest.main()
