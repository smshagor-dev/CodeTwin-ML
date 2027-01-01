import importlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))
try:
    coverage = importlib.import_module("wstg_coverage")
finally:
    sys.path.pop(0)


class CoverageTests(unittest.TestCase):
    def test_index_has_no_implicit_production_passes(self):
        ledger = coverage.ledger({})
        self.assertEqual(ledger["test_ids"], 96)
        self.assertEqual(len(set(coverage.TEST_IDS)), 96)
        self.assertEqual(ledger["production_verified"], 0)
        self.assertTrue(all(item["production_verdict"] == "not_established" for item in ledger["entries"]))

    def test_partial_or_malformed_receipt_never_counts_as_controls_reported(self):
        report = {"plan_digest": "0" * 64, "planned_requests": 2, "requests_attempted": 1,
                  "results": [{"id": "allowed_origin", "verdict": "baseline_handshake_verified"}]}
        self.assertEqual(coverage.summarize("websocket", report), "fixture_inconclusive")
        report["requests_attempted"] = 2
        report["results"].append({"id": "untrusted_origin", "verdict": "negative_origin_denied"})
        self.assertEqual(coverage.summarize("websocket", report), "fixture_controls_reported")
        ledger = coverage.ledger({"websocket": report})
        item = next(entry for entry in ledger["entries"] if entry["test_id"] == "WSTG-v42-CLNT-10")
        self.assertEqual(item["production_verdict"], "not_established")
        self.assertEqual(item["fixture_receipt"], "fixture_controls_reported")
        report["results"][1]["verdict"] = "review_untrusted_origin_accepted"
        self.assertEqual(coverage.summarize("websocket", report), "fixture_review_needed")
        report["results"][1]["id"] = "allowed_origin"
        self.assertEqual(coverage.summarize("websocket", report), "fixture_receipt_invalid")


if __name__ == "__main__":
    unittest.main()
