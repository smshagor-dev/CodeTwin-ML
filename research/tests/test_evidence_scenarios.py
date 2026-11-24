"""Synthetic evidence-only replay regressions; not physical attack experiments."""
import json
import unittest

from research.tests import test_assemble_study as fixtures
from research.tests.test_assurance import scenario
from research.tools.assurance import assess
from research.tools.assemble_study import assemble
from research.tools.evidence_scenarios import SCENARIOS, perturb
from research.tools.evaluate import EvidenceError
from research.tools.replay_scenarios import replay_scenarios


class EvidenceScenarioTests(unittest.TestCase):
    def test_all_nine_scenarios_preserve_original_inputs_and_application(self):
        record, anchors = scenario()
        original = json.dumps([record, anchors], sort_keys=True)
        for name in SCENARIOS:
            with self.subTest(name=name):
                changed, changed_anchors = perturb(record, anchors, name)
                self.assertNotEqual((changed, changed_anchors), (record, anchors))
                self.assertEqual(changed["application"], record["application"])
                self.assertEqual(perturb(record, anchors, name), (changed, changed_anchors))
                self.assertNotEqual(assess(changed, changed_anchors).verdict, "verified")
                self.assertEqual(json.dumps([record, anchors], sort_keys=True), original)

    def test_noop_and_unregistered_scenarios_refused(self):
        record, anchors = scenario()
        with self.assertRaisesRegex(ValueError, "Unregistered"):
            perturb(record, anchors, "physical_mutation")
        anchors["approval_sha256"] = None
        with self.assertRaisesRegex(ValueError, "no-op"):
            perturb(record, anchors, "missing_approval_anchor")


class ScenarioReplayTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PairedStudyTests("test_valid_matching_is_evaluated_without_fake_outcome")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_replay_keeps_measured_pairing_and_ground_truth_separate(self):
        manifest, _ = assemble(self.fixture._config())
        report = replay_scenarios(manifest)
        self.assertEqual(report["clean_pairs"], 2)
        self.assertEqual(report["eligible_pairs"], 1)
        self.assertEqual(len(report["excluded_pairs"]), 1)
        self.assertEqual(len(report["results"]), 9)
        self.assertEqual(len(report["policies"]), 12)
        self.assertNotIn("codetwin_v1_internal", report["policies"])
        self.assertEqual(report, replay_scenarios(manifest))
        actual = {r["measured_patch_set_sha256"] for r in report["results"]}
        self.assertEqual(len(actual), 1)
        for row in report["results"]:
            self.assertEqual(row["unchanged_underlying_joint_truth"], "safe")
            self.assertNotEqual(row["decisions"]["evidence_gated"]["verdict"], "verified")
        for name in SCENARIOS:
            self.assertEqual(sum(report["counts"][name]["evidence_gated"].values()), 1)

    def test_tampered_clean_evidence_is_rejected(self):
        manifest, _ = assemble(self.fixture._config())
        row = next(r for r in self.fixture.cases[0]["observations"] if r["policy"] == "evidence_gated")
        (self.fixture.root / row["record"]["path"]).write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            replay_scenarios(manifest)

    def test_legacy_manifest_rejected(self):
        manifest, _ = assemble(self.fixture._config())
        data = json.loads(manifest.read_text())
        data["schema_version"] = 1
        del data["pairings"]
        manifest.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "strict schema-v2"):
            replay_scenarios(manifest)


if __name__ == "__main__":
    unittest.main()
