"""Synthetic single-control and exact replay regressions; not research outcomes."""
import json
import unittest

from research.tests.test_assurance import scenario
from research.tests import test_assemble_study as fixtures
from research.tools.assurance import CONTROL_NAMES, AssuranceError, assess, canonical_sha256
from research.tools.reference_policies import (
    ABLATION_CONTROLS, ABLATION_POLICIES, REFERENCE_POLICIES,
    assess_comparison, assess_reference,
)
from research.tools.assemble_study import assemble
from research.tools.analyze_paired import analyze
from research.tools.evaluate import EvidenceError


class AblationPolicyTests(unittest.TestCase):
    def test_clean_record_disables_exactly_one_control_per_registered_policy(self):
        record, anchors = scenario()
        self.assertEqual(set(ABLATION_CONTROLS.values()), CONTROL_NAMES)
        self.assertEqual(len(ABLATION_CONTROLS), 8)
        for policy, control in ABLATION_CONTROLS.items():
            with self.subTest(policy=policy):
                result = assess_comparison(record, anchors, policy=policy)
                self.assertEqual(result.policy, policy)
                self.assertEqual(result.verdict, "verified")
                self.assertEqual(
                    {g for g in result.gates if g.startswith("disabled:")},
                    {"disabled:" + control},
                )

    def test_single_gate_faults_distinguish_only_matching_ablation(self):
        for control in sorted(CONTROL_NAMES):
            record, anchors = scenario()
            if control == "approval_anchor":
                anchors["approval_sha256"] = "0" * 64
            elif control == "oracle_anchor":
                anchors["oracle_sha256"] = "0" * 64
            elif control == "witness_anchor":
                anchors["witness_sha256"] = "0" * 64
            elif control == "authorization_binding":
                record["approval"]["patch_sha256"] = "0" * 64
                anchors["approval_sha256"] = canonical_sha256(record["approval"])
            elif control == "scope":
                record["approval"]["allowed_paths"] = ["src/other.rs"]
                anchors["approval_sha256"] = canonical_sha256(record["approval"])
            elif control == "freshness":
                record["approval"]["expires_at"] = record["application"]["applied_at"] - 1
                anchors["approval_sha256"] = canonical_sha256(record["approval"])
            elif control == "oracle_binding":
                record["verification"]["exploit"]["source_after_sha256"] = "0" * 64
                anchors["oracle_sha256"] = canonical_sha256(record["verification"])
            elif control == "final_observation":
                record["final_observation"]["source_after_sha256"] = "0" * 64
                anchors["witness_sha256"] = canonical_sha256(record["final_observation"])
            with self.subTest(fault=control):
                self.assertEqual(assess(record, anchors).verdict, "rejected")
                for policy, disabled in ABLATION_CONTROLS.items():
                    actual = assess_comparison(record, anchors, policy=policy).verdict
                    self.assertEqual(actual, "verified" if disabled == control else "rejected")

    def test_missing_witness_requires_both_remaining_controls_to_be_considered(self):
        record, anchors = scenario()
        record["final_observation"] = None
        anchors["witness_sha256"] = None
        for policy in ("p4_without_final_observation", "p4_without_witness_anchor"):
            result = assess_comparison(record, anchors, policy=policy)
            self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(assess_reference(record, anchors, policy="p3_approval_bound").verdict, "verified")
        self.assertEqual(assess(record, anchors).verdict, "inconclusive")

    def test_single_control_omission_cannot_clear_failed_oracle(self):
        record, anchors = scenario()
        record["verification"]["functional"]["result"] = "failed"
        anchors["oracle_sha256"] = canonical_sha256(record["verification"])
        for policy in ABLATION_POLICIES:
            self.assertEqual(assess_comparison(record, anchors, policy=policy).verdict, "rejected")

    def test_unknown_or_combined_ablation_is_not_registered(self):
        record, anchors = scenario()
        for policy in ("p4_without_scope_and_freshness", "p4_without_everything"):
            with self.assertRaises(AssuranceError):
                assess_comparison(record, anchors, policy=policy)


class AblationReplayTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PairedStudyTests("test_valid_matching_is_evaluated_without_fake_outcome")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.config["policies"].extend(sorted(REFERENCE_POLICIES | ABLATION_POLICIES))
        for case in self.fixture.cases:
            row = next(r for r in case["observations"] if r["policy"] == "evidence_gated")
            record = json.loads((self.fixture.root / row["record"]["path"]).read_text())
            anchors = json.loads((self.fixture.root / row["anchors"]["path"]).read_text())
            for policy in sorted(REFERENCE_POLICIES | ABLATION_POLICIES):
                receipt = assess_comparison(record, anchors, policy=policy).as_dict()
                ref = self.fixture._pin(f"receipts/{case['case_id']}-{policy}.json", receipt)
                case["observations"].append({
                    "policy": policy, "repetition": 0, "elapsed_ms": 1.0, "receipt": ref,
                })

    def test_thirteen_policy_matrix_and_ablation_comparison(self):
        manifest, report = assemble(self.fixture._config())
        self.assertEqual(report["observation_count"], 26)
        self.assertEqual(report["pairing_validation"]["pairs"], 2)
        result = analyze(manifest, baseline="p4_without_scope", bootstrap_draws=100)
        self.assertEqual(result["paired_trials"], 2)
        self.assertEqual(result["baseline"], "p4_without_scope")

    def test_tampered_ablation_gate_rejected_even_with_updated_pin(self):
        row = next(r for r in self.fixture.cases[0]["observations"] if r["policy"] == "p4_without_scope")
        receipt = json.loads((self.fixture.root / row["receipt"]["path"]).read_text())
        receipt["gates"] = ["disabled:freshness" if g == "disabled:scope" else g for g in receipt["gates"]]
        row["receipt"] = self.fixture._pin(row["receipt"]["path"], receipt)
        with self.assertRaisesRegex(EvidenceError, "Ablation receipt differs"):
            assemble(self.fixture._config())

    def test_missing_ablation_row_rejected(self):
        self.fixture.cases[0]["observations"].pop()
        with self.assertRaisesRegex(EvidenceError, "incomplete paired"):
            assemble(self.fixture._config())


if __name__ == "__main__":
    unittest.main()
