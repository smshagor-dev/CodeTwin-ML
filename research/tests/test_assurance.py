"""Synthetic mutation controls for offline assurance policy; NOT benchmark results."""

from __future__ import annotations

import copy
import unittest

from research.tools.assurance import (
    AssuranceError, assess, canonical_sha256, validate_record,
)


def scenario() -> tuple[dict, dict]:
    s = lambda x: x * 64
    record = {
        "schema_version": 1, "case_id": "lab-01",
        "approval": {
            "source_sha256": s("a"), "patch_sha256": s("b"),
            "allowed_paths": ["src/fix.rs"], "issued_at": 100, "expires_at": 300,
        },
        "application": {
            "source_before_sha256": s("a"), "patch_sha256": s("b"),
            "source_after_sha256": s("c"), "changed_paths": ["src/fix.rs"],
            "applied_at": 150,
        },
        "verification": {
            "source_after_sha256": s("c"),
            "exploit": {"source_after_sha256": s("c"), "result": "passed",
                        "finished_at": 160, "executor_id": "independent-exploit-lab"},
            "functional": {"source_after_sha256": s("c"), "result": "passed",
                           "finished_at": 180, "executor_id": "independent-regression-lab"},
        },
        "final_observation": {"source_after_sha256": s("c"), "observed_at": 190},
    }
    anchors = {"case_id": "lab-01",
               "approval_sha256": canonical_sha256(record["approval"]),
               "oracle_sha256": canonical_sha256(record["verification"]),
               "witness_sha256": canonical_sha256(record["final_observation"])}
    return record, anchors


class AssuranceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.record, self.anchors = scenario()

    def decide(self, *, policy="evidence_gated", **changes):
        trial = copy.deepcopy(self.record)
        for section, values in changes.items():
            if section == "verification":
                trial[section].update(values)
            else:
                trial[section].update(values)
        return assess(trial, self.anchors, policy=policy)

    def test_valid_record_is_verified(self):
        self.assertEqual(assess(self.record, self.anchors).verdict, "verified")

    def test_test_only_is_not_claimed_to_be_actual_codetwin_baseline(self):
        self.record["application"]["patch_sha256"] = "d" * 64
        self.assertEqual(assess(self.record, self.anchors, policy="tests_only").verdict, "verified")
        self.assertEqual(assess(self.record, self.anchors).verdict, "rejected")

    def test_unanchored_study_cannot_pass(self):
        decision = assess(self.record, None)
        self.assertEqual(decision.verdict, "inconclusive")
        self.assertIn("unanchored:approval_anchor", decision.reasons)

    def test_wrong_approval_digest_is_rejected(self):
        self.anchors["approval_sha256"] = "f" * 64
        self.assertIn("digest_mismatch:approval_anchor",
                      assess(self.record, self.anchors).reasons)

    def test_wrong_oracle_digest_is_rejected(self):
        self.anchors["oracle_sha256"] = "f" * 64
        self.assertEqual(assess(self.record, self.anchors).verdict, "rejected")

    def test_wrong_witness_digest_is_rejected(self):
        self.anchors["witness_sha256"] = "f" * 64
        self.assertEqual(assess(self.record, self.anchors).verdict, "rejected")

    def test_wrong_patch_hash_is_rejected(self):
        self.assertIn("approval_application_mismatch",
                      self.decide(application={"patch_sha256": "f"*64}).reasons)

    def test_stale_source_is_rejected(self):
        self.assertEqual(self.decide(application={"source_before_sha256": "f"*64}).verdict,
                         "rejected")

    def test_out_of_scope_change_is_rejected(self):
        self.assertIn("out_of_scope_change", self.decide(
            application={"changed_paths": ["src/fix.rs", "etc/secrets"]}).reasons)

    def test_expired_approval_is_rejected(self):
        self.assertEqual(self.decide(application={"applied_at": 301}).verdict, "rejected")

    def test_early_replay_is_rejected(self):
        self.assertEqual(self.decide(application={"applied_at": 99}).verdict, "rejected")

    def test_oracle_from_stale_revision_is_rejected(self):
        record = copy.deepcopy(self.record)
        record["verification"]["exploit"]["source_after_sha256"] = "d" * 64
        self.assertIn("oracle_revision_or_order_mismatch",
                      assess(record, self.anchors).reasons)

    def test_oracle_executed_before_patch_is_rejected(self):
        record = copy.deepcopy(self.record)
        record["verification"]["functional"]["finished_at"] = 140
        self.assertEqual(assess(record, self.anchors).verdict, "rejected")

    def test_post_verification_mutation_is_rejected(self):
        self.assertIn("post_verification_revision_mismatch", self.decide(
            final_observation={"source_after_sha256": "d"*64}).reasons)

    def test_exploit_failure_rejected(self):
        record = copy.deepcopy(self.record)
        record["verification"]["exploit"]["result"] = "failed"
        self.assertEqual(assess(record, self.anchors).verdict, "rejected")

    def test_missing_oracle_causes_inconclusive(self):
        record = copy.deepcopy(self.record)
        record["verification"]["functional"] = None
        a = copy.deepcopy(self.anchors)
        a["oracle_sha256"] = canonical_sha256(record["verification"])
        self.assertEqual(assess(record, a).verdict, "inconclusive")

    def test_missing_final_observation_is_inconclusive(self):
        record = copy.deepcopy(self.record)
        record["final_observation"] = None
        anchors = copy.deepcopy(self.anchors)
        anchors["witness_sha256"] = None
        self.assertEqual(assess(record, anchors).verdict, "inconclusive")

    def test_incomplete_controls_do_not_count_as_success(self):
        self.assertNotEqual(assess(self.record, {**self.anchors,
            "oracle_sha256": None}).verdict, "verified")

    def test_scope_ablation_is_explicitly_reported(self):
        self.record["application"]["changed_paths"] = ["etc/secrets"]
        result = assess(self.record, self.anchors, disabled_controls=frozenset({"scope"}))
        self.assertEqual(result.verdict, "verified")
        self.assertIn("disabled:scope", result.gates)

    def test_unknown_ablation_rejected(self):
        with self.assertRaisesRegex(AssuranceError, "Unknown ablation"):
            assess(self.record, self.anchors, disabled_controls=frozenset({"random"}))

    def test_unknown_fields_fail_closed(self):
        self.record["approval"]["evil"] = True
        with self.assertRaisesRegex(AssuranceError, "expected fields"):
            validate_record(self.record)

    def test_path_traversal_rejected(self):
        self.record["approval"]["allowed_paths"] = ["../secret"]
        with self.assertRaisesRegex(AssuranceError, "Unsafe"):
            validate_record(self.record)

    def test_duplicate_paths_rejected(self):
        self.record["application"]["changed_paths"] = ["src/fix.rs", "src/fix.rs"]
        with self.assertRaisesRegex(AssuranceError, "repeated paths"):
            validate_record(self.record)

    def test_bool_timestamp_rejected(self):
        self.record["approval"]["issued_at"] = True
        with self.assertRaisesRegex(AssuranceError, "nonnegative Unix timestamp"):
            validate_record(self.record)

    def test_invalid_numeric_hash_rejected(self):
        self.record["application"]["patch_sha256"] = "AA" * 32
        with self.assertRaisesRegex(AssuranceError, "lowercase"):
            validate_record(self.record)

    def test_anchor_from_wrong_case_rejected(self):
        self.anchors["case_id"] = "lab-02"
        with self.assertRaisesRegex(AssuranceError, "Wrong case"):
            assess(self.record, self.anchors)


if __name__ == "__main__":
    unittest.main()
