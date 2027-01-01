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
                  "results": [{"id": "allowed_origin", "status": 101, "handshake_verified": True, "verdict": "baseline_handshake_verified"}]}
        self.assertEqual(coverage.summarize("websocket", report), "fixture_inconclusive")
        report["requests_attempted"] = 2
        report["results"].append({"id": "untrusted_origin", "status": 403, "handshake_verified": False, "verdict": "negative_origin_denied"})
        self.assertEqual(coverage.summarize("websocket", report), "fixture_controls_reported")
        ledger = coverage.ledger({"websocket": report})
        item = next(entry for entry in ledger["entries"] if entry["test_id"] == "WSTG-v42-CLNT-10")
        self.assertEqual(item["production_verdict"], "not_established")
        self.assertEqual(item["fixture_receipt"], "fixture_controls_reported")
        report["results"][1].update(status=101, handshake_verified=True, verdict="review_untrusted_origin_accepted")
        self.assertEqual(coverage.summarize("websocket", report), "fixture_review_needed")
        report["results"][1]["id"] = "allowed_origin"
        self.assertEqual(coverage.summarize("websocket", report), "fixture_receipt_invalid")


    def test_inconsistent_status_count_and_baseline_claims_are_invalid(self):
        report = {"plan_digest": "0" * 64, "planned_requests": 2, "requests_attempted": 2,
                  "omitted_cases": 0, "results": [
                      {"id": "baseline", "status": 204, "verdict": "baseline_accepted"},
                      {"id": "name:type", "status": 422, "verdict": "rejected"},
                  ]}
        self.assertEqual(coverage.summarize("api", report), "fixture_controls_reported")
        report["results"][1]["status"] = 200
        self.assertEqual(coverage.summarize("api", report), "fixture_receipt_invalid")
        report["results"][1]["verdict"] = "review_input_accepted"
        self.assertEqual(coverage.summarize("api", report), "fixture_review_needed")
        report["results"][0].update(status=500, verdict="inconclusive")
        self.assertEqual(coverage.summarize("api", report), "fixture_receipt_invalid")
        report["results"][0].update(status=204, verdict="baseline_accepted")
        report["requests_attempted"] = 1
        self.assertEqual(coverage.summarize("api", report), "fixture_receipt_invalid")
        report["requests_attempted"] = 2
        report["omitted_cases"] = False
        self.assertEqual(coverage.summarize("api", report), "fixture_receipt_invalid")

    def test_oauth_exact_request_accounting(self):
        report = {"plan_digest": "a" * 64, "planned_requests": 5, "requests_attempted": 5,
                  "results": [
                      {"id": "valid_code_pkce", "status": 200, "verdict": "baseline_token_observed"},
                      {"id": "unregistered_redirect", "status": 400, "verdict": "redirect_denied"},
                      {"id": "incorrect_pkce_verifier", "status": 400, "verdict": "incorrect_verifier_denied"},
                  ]}
        self.assertEqual(coverage.summarize("oauth", report), "fixture_controls_reported")
        report["requests_attempted"] = 4
        self.assertEqual(coverage.summarize("oauth", report), "fixture_receipt_invalid")
        report["results"][2].update(status=None, verdict="inconclusive_authorization")
        self.assertEqual(coverage.summarize("oauth", report), "fixture_inconclusive")
        report["results"] = report["results"][:1]
        report["results"][0].update(status=403, verdict="inconclusive_authorization")
        report["requests_attempted"] = 1
        self.assertEqual(coverage.summarize("oauth", report), "fixture_inconclusive")


if __name__ == "__main__":
    unittest.main()
