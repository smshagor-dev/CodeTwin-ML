import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    acceptance = importlib.import_module("fixture_acceptance")
finally:
    sys.path.pop(0)


class FixtureAcceptanceTests(unittest.TestCase):
    def test_missing_and_skipped_controls_fail_acceptance(self):
        class Probe(unittest.TestCase):
            def test_skipped(self):
                self.skipTest("synthetic skip")

        name = Probe.__module__ + "." + Probe.__qualname__
        with patch.object(acceptance, "SUITES", {"sample": name}), patch.object(
            acceptance, "REQUIRED_CONTROLS", {"sample": ("test_skipped", "test_missing")}
        ), patch.object(
            acceptance.unittest.TestLoader, "loadTestsFromName",
            return_value=unittest.TestSuite([Probe("test_skipped")])
        ):
            report = acceptance.evaluate()
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["production_verified"], 0)
        row = report["families"][0]
        self.assertEqual(row["tests_run"], 1)
        self.assertEqual(row["tests"][0]["status"], "skipped")
        self.assertEqual(row["missing_required_controls"], [name + ".test_missing"])
        self.assertNotIn("synthetic skip", str(report))

    def test_empty_suite_cannot_pass(self):
        with patch.object(acceptance, "SUITES", {"sample": "sample.Test"}), patch.object(
            acceptance, "REQUIRED_CONTROLS", {"sample": ("test_required",)}
        ), patch.object(acceptance.unittest.TestLoader, "loadTestsFromName",
                        return_value=unittest.TestSuite()):
            report = acceptance.evaluate()
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["tests_run"], 0)

    def test_expected_commit_must_match_checkout(self):
        with patch.object(acceptance, "checkout_commit", return_value="a" * 40):
            with self.assertRaises(ValueError):
                acceptance.evaluate("b" * 40)


if __name__ == "__main__":
    unittest.main()
