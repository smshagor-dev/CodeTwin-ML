"""Synthetic policy and matched-replay checks; no real benchmark outcomes."""
import json
import unittest

from research.tests.test_assurance import scenario
from research.tests import test_assemble_study as fixtures
from research.tools.assurance import assess, canonical_sha256, AssuranceError
from research.tools.reference_policies import assess_reference, REFERENCE_POLICIES
from research.tools.assemble_study import assemble
from research.tools.analyze_paired import analyze
from research.tools.evaluate import EvidenceError


class ReferencePolicyTests(unittest.TestCase):
    def test_all_reference_policies_accept_clean_record(self):
        record, anchors = scenario()
        for policy in sorted(REFERENCE_POLICIES):
            with self.subTest(policy=policy):
                result = assess_reference(record, anchors, policy=policy)
                self.assertEqual(result.policy, policy)
                self.assertEqual(result.verdict, "verified")

    def test_semantic_failure_distinguishes_functional_only(self):
        record, anchors = scenario()
        record["verification"]["exploit"]["result"] = "failed"
        anchors["oracle_sha256"] = canonical_sha256(record["verification"])
        self.assertEqual(assess_reference(record, anchors, policy="p1_functional_only").verdict, "verified")
        for policy in ("p2_dual_oracle_bound", "p3_approval_bound"):
            self.assertEqual(assess_reference(record, anchors, policy=policy).verdict, "rejected")

    def test_approval_freshness_distinguishes_p2_and_p3(self):
        record, anchors = scenario()
        record["approval"]["expires_at"] = record["application"]["applied_at"] - 1
        anchors["approval_sha256"] = canonical_sha256(record["approval"])
        self.assertEqual(assess_reference(record, anchors, policy="p2_dual_oracle_bound").verdict, "verified")
        self.assertEqual(assess_reference(record, anchors, policy="p3_approval_bound").verdict, "rejected")

    def test_missing_witness_distinguishes_p3_and_p4(self):
        record, anchors = scenario()
        record["final_observation"] = None
        anchors["witness_sha256"] = None
        for policy in ("p2_dual_oracle_bound", "p3_approval_bound"):
            self.assertEqual(assess_reference(record, anchors, policy=policy).verdict, "verified")
        self.assertEqual(assess(record, anchors).verdict, "inconclusive")

    def test_missing_witness_does_not_hide_missing_or_failed_oracle(self):
        record, anchors = scenario()
        record["final_observation"] = None
        anchors["witness_sha256"] = None
        record["verification"]["exploit"] = None
        anchors["oracle_sha256"] = canonical_sha256(record["verification"])
        for policy in ("p2_dual_oracle_bound", "p3_approval_bound"):
            result = assess_reference(record, anchors, policy=policy)
            self.assertEqual(result.verdict, "inconclusive")
            self.assertIn("missing_or_unavailable:exploit", result.reasons)
        record["verification"]["functional"]["result"] = "failed"
        anchors["oracle_sha256"] = canonical_sha256(record["verification"])
        self.assertEqual(assess_reference(record, anchors, policy="p3_approval_bound").verdict, "rejected")

    def test_oracle_anchor_and_binding_are_required_for_p2_p3(self):
        record, anchors = scenario()
        record["verification"]["exploit"]["source_after_sha256"] = "0" * 64
        anchors["oracle_sha256"] = canonical_sha256(record["verification"])
        for policy in ("p2_dual_oracle_bound", "p3_approval_bound"):
            self.assertEqual(assess_reference(record, anchors, policy=policy).verdict, "rejected")
        record, anchors = scenario()
        anchors["oracle_sha256"] = None
        self.assertEqual(assess_reference(record, anchors, policy="p2_dual_oracle_bound").verdict, "inconclusive")

    def test_invalid_policy_and_wrong_anchor_identity_rejected(self):
        record, anchors = scenario()
        with self.assertRaises(AssuranceError):
            assess_reference(record, anchors, policy="unregistered")
        anchors["case_id"] = "different"
        with self.assertRaises(AssuranceError):
            assess_reference(record, anchors, policy="p1_functional_only")


class ReferenceReplayTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PairedStudyTests("test_valid_matching_is_evaluated_without_fake_outcome")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.config["policies"].extend(sorted(REFERENCE_POLICIES))
        for case in self.fixture.cases:
            row = next(r for r in case["observations"] if r["policy"] == "evidence_gated")
            record = json.loads((self.fixture.root / row["record"]["path"]).read_text())
            anchors = json.loads((self.fixture.root / row["anchors"]["path"]).read_text())
            for policy in sorted(REFERENCE_POLICIES):
                receipt = assess_reference(record, anchors, policy=policy).as_dict()
                ref = self.fixture._pin(f"receipts/{case['case_id']}-{policy}.json", receipt)
                case["observations"].append({
                    "policy": policy, "repetition": 0, "elapsed_ms": 1.0, "receipt": ref,
                })

    def test_full_five_policy_matrix_and_pairwise_statistics(self):
        manifest, report = assemble(self.fixture._config())
        self.assertEqual(report["observation_count"], 10)
        self.assertEqual(report["pairing_validation"]["pairs"], 2)
        for policy in sorted(REFERENCE_POLICIES):
            result = analyze(manifest, baseline=policy, bootstrap_draws=100)
            self.assertEqual(result["paired_trials"], 2)
            self.assertEqual(result["baseline"], policy)

    def test_forged_reference_receipt_rejected_even_with_updated_pin(self):
        row = next(r for r in self.fixture.cases[0]["observations"] if r["policy"] == "p2_dual_oracle_bound")
        receipt = json.loads((self.fixture.root / row["receipt"]["path"]).read_text())
        receipt["verdict"] = "rejected"
        row["receipt"] = self.fixture._pin(row["receipt"]["path"], receipt)
        with self.assertRaisesRegex(EvidenceError, "Reference receipt differs"):
            assemble(self.fixture._config())

    def test_missing_reference_row_rejected(self):
        self.fixture.cases[0]["observations"].pop()
        with self.assertRaisesRegex(EvidenceError, "incomplete paired"):
            assemble(self.fixture._config())


if __name__ == "__main__":
    unittest.main()
