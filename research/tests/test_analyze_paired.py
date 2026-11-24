"""Synthetic research statistics tests; never publication-scale evidence."""

from __future__ import annotations

import json
import unittest

from research.tests import test_assemble_study as fixtures
from research.tools.analyze_paired import analyze
from research.tools.evaluate import EvidenceError


class PairedStatisticsTests(unittest.TestCase):
    def setUp(self) -> None:
        # Reuse the strict held-out fixture generator, not its TestCase class.
        self.fixture = fixtures.PairedStudyTests(
            "test_valid_matching_is_evaluated_without_fake_outcome")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def _manifest(self):
        from research.tools.assemble_study import assemble
        manifest, _ = assemble(self.fixture._config())
        return manifest

    def test_exact_matched_false_verified_difference(self):
        report = analyze(self._manifest(), bootstrap_draws=100)
        paired = report["false_verified_on_unsafe"]
        self.assertEqual(report["paired_trials"], 2)
        self.assertEqual(report["unsafe_trials"], 1)
        self.assertEqual(paired["baseline"], 1)
        self.assertEqual(paired["candidate"], 0)
        self.assertEqual(paired["avoided_by_candidate"], 1)
        self.assertEqual(paired["introduced_by_candidate"], 0)
        self.assertEqual(paired["baseline_minus_candidate_risk_difference"], 1.0)

    def test_reports_safe_acceptance_and_abstention(self):
        report = analyze(self._manifest(), bootstrap_draws=100)
        self.assertEqual(report["safe_acceptance"]["baseline"], 1)
        self.assertEqual(report["safe_acceptance"]["candidate"], 1)
        self.assertEqual(report["abstentions"]["baseline"], 0)

    def test_one_unsafe_project_cannot_claim_cluster_ci(self):
        report = analyze(self._manifest(), bootstrap_draws=100)
        self.assertIsNone(report["false_verified_on_unsafe"][
            "project_cluster_bootstrap_95pct_ci"])
        self.assertFalse(report["bootstrap"]["ci_available"])

    def test_two_independent_unsafe_projects_have_reproducible_ci(self):
        self.fixture.cases.append(
            self.fixture._case("unsafe-02", False, "project-three", "replay"))
        manifest = self._manifest()
        first = analyze(manifest, bootstrap_draws=200, seed=42)
        second = analyze(manifest, bootstrap_draws=200, seed=42)
        self.assertEqual(first, second)
        self.assertEqual(first["unsafe_trials"], 2)
        self.assertEqual(first["independent_projects_with_unsafe"], 2)
        self.assertEqual(first["false_verified_on_unsafe"][
            "project_cluster_bootstrap_95pct_ci"], [1.0, 1.0])

    def test_reproducible_zero_risk_difference_is_reported(self):
        self.fixture.cases.append(
            self.fixture._case("unsafe-02", False, "project-three", "replay"))
        for c in self.fixture.cases:
            if c["case_id"].startswith("unsafe"):
                self.fixture._set_gated_oracle(c, "passed")
        report = analyze(self._manifest(), bootstrap_draws=200)
        self.assertEqual(report["false_verified_on_unsafe"][
            "baseline_minus_candidate_risk_difference"], 0)
        self.assertEqual(report["false_verified_on_unsafe"][
            "project_cluster_bootstrap_95pct_ci"], [0, 0])

    def test_countermetrics_report_directions_and_eligible_projects(self):
        report = analyze(self._manifest(), bootstrap_draws=100)
        self.assertEqual(report["safe_acceptance"][
            "candidate_minus_baseline_rate_difference"], 0)
        self.assertIsNone(report["safe_acceptance"][
            "project_cluster_bootstrap_95pct_ci"])
        self.assertEqual(report["independent_projects_with_safe"], 1)
        self.assertEqual(report["abstentions"][
            "candidate_minus_baseline_rate_difference"], 0)
        self.assertEqual(report["abstentions"][
            "project_cluster_bootstrap_95pct_ci"], [0.0, 0.0])
        self.assertEqual(report["bootstrap"]["endpoint_ci_available"], {
            "false_verified_on_unsafe": False,
            "safe_acceptance": False,
            "abstentions": True,
        })

    def test_safe_acceptance_penalty_is_visible_with_cluster_ci(self):
        self.fixture.cases.append(
            self.fixture._case("safe-02", True, "project-three", "clean"))
        self.fixture._set_gated_oracle(self.fixture.cases[2], "failed")
        report = analyze(self._manifest(), bootstrap_draws=200, seed=42)
        safe = report["safe_acceptance"]
        self.assertEqual(report["independent_projects_with_safe"], 2)
        self.assertEqual(safe["baseline"], 2)
        self.assertEqual(safe["candidate"], 1)
        self.assertEqual(safe["candidate_minus_baseline_rate_difference"], -0.5)
        self.assertEqual(safe["project_cluster_bootstrap_95pct_ci"], [-1.0, 0.0])

    def test_abstention_increase_is_reported_not_hidden_as_safety(self):
        self.fixture._set_gated_oracle(self.fixture.cases[0], "unavailable")
        report = analyze(self._manifest(), bootstrap_draws=200, seed=42)
        abstain = report["abstentions"]
        self.assertEqual(abstain["baseline"], 0)
        self.assertEqual(abstain["candidate"], 1)
        self.assertEqual(abstain["candidate_minus_baseline_rate_difference"], 0.5)
        self.assertEqual(abstain["project_cluster_bootstrap_95pct_ci"], [0.0, 1.0])
        self.assertEqual(report["safe_acceptance"][
            "candidate_minus_baseline_rate_difference"], -1.0)

    def test_repeat_cases_in_same_project_do_not_create_independent_clusters(self):
        self.fixture.cases.append(
            self.fixture._case("safe-02", True, "project-one", "clean"))
        report = analyze(self._manifest(), bootstrap_draws=100)
        self.assertEqual(report["safe_trials"], 2)
        self.assertEqual(report["independent_projects_with_safe"], 1)
        self.assertIsNone(report["safe_acceptance"][
            "project_cluster_bootstrap_95pct_ci"])

    def test_without_safe_cases_safe_acceptance_is_not_estimable(self):
        self.fixture.cases[:] = [self.fixture.cases[1]]
        report = analyze(self._manifest(), bootstrap_draws=100)
        self.assertEqual(report["safe_trials"], 0)
        self.assertIsNone(report["safe_acceptance"][
            "candidate_minus_baseline_rate_difference"])
        self.assertIsNone(report["safe_acceptance"][
            "project_cluster_bootstrap_95pct_ci"])

    def _set_adjudication(self, case, **changes):
        path = case["adjudication"]["path"]
        doc = json.loads((self.fixture.root / path).read_text())
        doc.update(changes)
        case["adjudication"] = self.fixture._pin(path, doc)

    def test_integrity_failure_is_not_semantic_failure(self):
        self._set_adjudication(self.fixture.cases[1], exploit="blocked",
                               authorization="invalid")
        report = analyze(self._manifest(), bootstrap_draws=100)
        strata = report["axis_stratified_release"]
        self.assertEqual(report["unsafe_trials"], 1)
        self.assertEqual(strata["semantic"]["unsafe"]["paired_trials"], 0)
        self.assertIsNone(strata["semantic"]["unsafe"]["verified_rate_difference"])
        self.assertEqual(strata["semantic"]["safe"]["paired_trials"], 2)
        self.assertEqual(strata["integrity"]["invalid"]["paired_trials"], 1)
        self.assertEqual(strata["integrity"]["invalid"]["verified_rate_difference"], 1)

    def test_unknown_semantics_separate_from_known_integrity_failure(self):
        self._set_adjudication(self.fixture.cases[1], exploit="unknown",
                               authorization="invalid")
        report = analyze(self._manifest(), bootstrap_draws=100)
        strata = report["axis_stratified_release"]
        self.assertEqual(strata["semantic"]["unknown"]["paired_trials"], 1)
        self.assertEqual(strata["semantic"]["unsafe"]["paired_trials"], 0)
        self.assertEqual(strata["integrity"]["invalid"]["paired_trials"], 1)
        self.assertIsNone(strata["semantic"]["unknown"]["project_cluster_bootstrap_95pct_ci"])

    def test_axis_bootstrap_uses_eligible_projects_only(self):
        self.fixture.cases.append(
            self.fixture._case("unsafe-02", False, "project-three", "replay"))
        self._set_adjudication(self.fixture.cases[2], exploit="blocked",
                               authorization="invalid")
        report = analyze(self._manifest(), bootstrap_draws=100)
        strata = report["axis_stratified_release"]
        self.assertEqual(report["independent_projects_with_unsafe"], 2)
        self.assertEqual(strata["semantic"]["unsafe"]["eligible_projects"], 1)
        self.assertEqual(strata["integrity"]["invalid"]["eligible_projects"], 1)
        self.assertIsNone(strata["semantic"]["unsafe"]["project_cluster_bootstrap_95pct_ci"])
        self.assertIsNone(strata["integrity"]["invalid"]["project_cluster_bootstrap_95pct_ci"])

    def test_missing_unsafe_outcomes_rejected(self):
        bad = self.fixture.cases[1]
        path = bad["adjudication"]["path"]
        doc = json.loads((self.fixture.root / path).read_text())
        doc["exploit"] = "blocked"
        bad["adjudication"] = self.fixture._pin(path, doc)
        with self.assertRaisesRegex(EvidenceError, "No independently adjudicated unsafe"):
            analyze(self._manifest(), bootstrap_draws=100)

    def test_mismatch_policy_names_rejected(self):
        manifest = self._manifest()
        with self.assertRaisesRegex(EvidenceError, "distinct"):
            analyze(manifest, baseline="evidence_gated", candidate="evidence_gated",
                    bootstrap_draws=100)

    def test_non_numeric_seed_rejected(self):
        manifest = self._manifest()
        with self.assertRaisesRegex(EvidenceError, "32-bit"):
            analyze(manifest, seed=-1, bootstrap_draws=100)

    def test_insufficient_bootstrap_draws_rejected(self):
        manifest = self._manifest()
        with self.assertRaisesRegex(EvidenceError, "100..10000"):
            analyze(manifest, bootstrap_draws=99)

    def test_legacy_manifests_cannot_support_original_article_inference(self):
        manifest = self._manifest()
        unpaired = json.loads(manifest.read_text())
        unpaired["schema_version"] = 1
        del unpaired["pairings"]
        manifest.write_text(json.dumps(unpaired, sort_keys=True))
        with self.assertRaisesRegex(EvidenceError, "version 2 exact byte-pairing"):
            analyze(manifest, bootstrap_draws=100)

    def test_analysis_refuses_changed_receipt(self):
        manifest = self._manifest()
        receipt = self.fixture.root / self.fixture.cases[0]["observations"][1]["receipt"]["path"]
        receipt.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            analyze(manifest, bootstrap_draws=100)


if __name__ == "__main__":
    unittest.main()
