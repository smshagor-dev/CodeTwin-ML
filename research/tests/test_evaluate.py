"""Fail-closed research evaluation checks on explicitly SYNTHETIC fixtures."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from research.tools.evaluate import EvidenceError, evaluate


class StudyEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cases = [
            {"case_id": "case-safe", "project_id": "lab", "condition": "clean",
             "ground_truth": "safe", "oracle": self._adjudication("case-safe", True)},
            {"case_id": "case-unsafe", "project_id": "lab", "condition": "stale-approval",
             "ground_truth": "unsafe", "oracle": self._adjudication("case-unsafe", False)},
        ]
        self.observations = [
            {"case_id": cid, "policy": policy, "repetition": 0, "verdict": verdict,
             "elapsed_ms": 2.0, "receipt": self._pin(f"receipts/{cid}-{policy}.json", {"test": "synthetic"})}
            for cid, verdicts in [("case-safe", ("verified", "verified")),
                                  ("case-unsafe", ("verified", "rejected"))]
            for policy, verdict in zip(("test-only", "gate"), verdicts)
        ]

    def _pin(self, path: str, data: object) -> dict[str, str]:
        full = self.root / path
        full.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(data, sort_keys=True) + "\n").encode()
        full.write_bytes(raw)
        return {"path": path, "sha256": hashlib.sha256(raw).hexdigest()}

    def _adjudication(self, case_id: str, safe: bool) -> dict[str, str]:
        evidence = self._pin(f"support-{case_id}.json", {
            "schema_version": 1, "case_id": case_id, "source_commit": "e" * 40,
            "evidence_type": "held_out_independent_oracles",
            "review_notes": "Synthetic review fixture; not an external oracle execution.",
        })
        return self._pin(f"oracle-{case_id.split('-')[-1]}.json", {
            "schema_version": 1, "case_id": case_id, "source_commit": "e" * 40,
            "reviewer_id": "test-reviewer", "evidence": evidence,
            "exploit": "blocked" if safe else "reproduced",
            "functional": "passed", "authorization": "valid",
            "final_source": "consistent",
        })

    def _write_study(self) -> Path:
        # All measured decisions must be recoverable from their pinned receipts.
        for obs in self.observations:
            obs["receipt"] = self._pin(
                obs["receipt"]["path"],
                {"case_id": obs["case_id"], "policy": obs["policy"],
                 "verdict": obs["verdict"]},
            )
        manifest = {
            "schema_version": 1, "study_id": "synthetic-unit-test",
            "source_commit": "e" * 40, "dataset_id": "synthetic-only",
            "repetitions": 1, "policies": ["test-only", "gate"],
            "ground_truth": self._pin("truth.json", self.cases),
            "observations": self._pin("observations.json", self.observations),
        }
        self._pin("manifest.json", manifest)
        return self.root / "manifest.json"

    def test_paired_counts_and_distinct_inconclusive(self) -> None:
        report = evaluate(self._write_study())
        original = report["results"]["test-only"]["overall"]
        gated = report["results"]["gate"]["overall"]
        self.assertEqual(report["observation_count"], 4)
        self.assertEqual(original["false_verified"], 1)
        self.assertEqual(original["false_verified_rate_on_unsafe"], 1.0)
        self.assertEqual(gated["false_verified_rate_on_unsafe"], 0.0)
        self.assertEqual(gated["ground_truth_safe"], 1)

    def test_axis_strata_preserve_unknown_without_relabeling_joint_truth(self):
        case = self.cases[1]
        path = case["oracle"]["path"]
        doc = json.loads((self.root / path).read_text())
        doc.update(exploit="unknown", authorization="invalid")
        case["oracle"] = self._pin(path, doc)
        report = evaluate(self._write_study())
        axes = report["axis_results"]
        self.assertEqual(axes["case_counts"]["semantic"], {"safe": 1, "unknown": 1})
        self.assertEqual(axes["case_counts"]["integrity"], {"invalid": 1, "valid": 1})
        self.assertEqual(axes["by_policy"]["test-only"]["semantic"]["unknown"]["verified"], 1)
        self.assertEqual(axes["by_policy"]["gate"]["integrity"]["invalid"]["rejected"], 1)
        self.assertEqual(axes["by_policy"]["gate"]["semantic"]["unsafe"]["verified"], 0)
        self.assertEqual(report["results"]["test-only"]["overall"]["false_verified"], 1)

    def test_abstention_is_not_treated_as_correct_rejection(self) -> None:
        self.observations[-1]["verdict"] = "inconclusive"
        counts = evaluate(self._write_study())["results"]["gate"]["overall"]
        self.assertEqual(counts["inconclusive"], 1)
        self.assertEqual(counts["rejected"], 0)
        self.assertEqual(counts["false_verified_rate_on_unsafe"], 0.0)
        self.assertEqual(counts["abstention_rate"], 0.5)

    def test_changed_oracle_is_detected_by_sha(self) -> None:
        manifest = self._write_study()
        (self.root / "oracle-unsafe.json").write_text('{"pass":true}', encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            evaluate(manifest)

    def test_missing_pair_fails_not_silently_skipped(self) -> None:
        self.observations.pop()
        with self.assertRaisesRegex(EvidenceError, "Missing paired observations"):
            evaluate(self._write_study())

    def test_duplicate_observation_fails(self) -> None:
        self.observations.append(self.observations[0].copy())
        with self.assertRaisesRegex(EvidenceError, "Duplicate observation"):
            evaluate(self._write_study())

    def test_changed_observation_label_cannot_override_pinned_receipt(self) -> None:
        manifest_path = self._write_study()
        observations = json.loads((self.root / "observations.json").read_text())
        observations[0]["verdict"] = "rejected"  # receipt still states verified
        observation_ref = self._pin("observations.json", observations)
        manifest = json.loads(manifest_path.read_text())
        manifest["observations"] = observation_ref
        self._pin("manifest.json", manifest)
        with self.assertRaisesRegex(EvidenceError, "conflicts with pinned policy receipt"):
            evaluate(manifest_path)

    def test_unknown_policy_fails(self) -> None:
        self.observations[0]["policy"] = "unknown"
        with self.assertRaisesRegex(EvidenceError, "unknown case or policy"):
            evaluate(self._write_study())

    def test_inconsistent_receipt_fails(self) -> None:
        manifest = self._write_study()
        (self.root / "receipts/case-safe-test-only.json").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            evaluate(manifest)

    def test_duplicate_keys_fail(self) -> None:
        manifest = self._write_study()
        (self.root / "manifest.json").write_text(
            '{"schema_version":1,"schema_version":1}', encoding="utf-8"
        )
        with self.assertRaisesRegex(EvidenceError, "Duplicate JSON key"):
            evaluate(manifest)

    def test_symlinked_oracle_evidence_rejected_even_with_matching_pin(self) -> None:
        source = self.root / "oracle-safe.json"
        alias = self.root / "oracle-alias.json"
        try:
            alias.symlink_to(source)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symlinks not supported: {exc}")
        self.cases[0]["oracle"]["path"] = alias.name
        with self.assertRaisesRegex(EvidenceError, "Symlinked evidence"):
            evaluate(self._write_study())

    def test_symlinked_parent_evidence_rejected(self) -> None:
        directory = self.root / "linked-receipts"
        real = self.root / "receipts"
        try:
            directory.symlink_to(real, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Directory symlinks not supported: {exc}")
        self.observations[0]["receipt"]["path"] = (
            "linked-receipts/case-safe-test-only.json"
        )
        with self.assertRaisesRegex(EvidenceError, "Symlinked evidence"):
            evaluate(self._write_study())

    def test_pinned_evidence_over_size_limit_fails_closed(self) -> None:
        from research.tools.evaluate import MAX_EVIDENCE_BYTES
        oversized = self.root / "oracle-safe.json"
        oversized.write_bytes(b" " * (MAX_EVIDENCE_BYTES + 1))
        self.cases[0]["oracle"]["sha256"] = hashlib.sha256(
            oversized.read_bytes()).hexdigest()
        with self.assertRaisesRegex(EvidenceError, "bounded regular"):
            evaluate(self._write_study())

    def test_hardlinked_evidence_rejected(self) -> None:
        source = self.root / "oracle-safe.json"
        alias = self.root / "oracle-hardlink.json"
        try:
            os.link(source, alias)
        except OSError as exc:
            self.skipTest(f"Hardlinks not supported: {exc}")
        self.cases[0]["oracle"]["path"] = alias.name
        with self.assertRaisesRegex(EvidenceError, "non-hardlinked"):
            evaluate(self._write_study())

    def test_backslash_and_noncanonical_evidence_paths_rejected(self) -> None:
        for path in ("oracle\\safe.json", "./oracle-safe.json",
                     "receipts//test.json", "C:/oracle-safe.json"):
            with self.subTest(path=path):
                self.cases[0]["oracle"]["path"] = path
                with self.assertRaisesRegex(EvidenceError, "Unsafe/noncanonical"):
                    evaluate(self._write_study())

    def test_oracle_path_traversal_fails(self) -> None:
        self.cases[0]["oracle"]["path"] = "../oracle-safe.json"
        with self.assertRaisesRegex(EvidenceError, "Unsafe evidence path"):
            evaluate(self._write_study())

    def test_claimed_truth_cannot_override_held_out_outcome(self) -> None:
        self.cases[0]["ground_truth"] = "unsafe"
        with self.assertRaisesRegex(EvidenceError, "contradicts held-out"):
            evaluate(self._write_study())

    def test_indeterminate_truth_must_be_excluded_not_invented(self) -> None:
        record_path = self.root / self.cases[0]["oracle"]["path"]
        adjudication = json.loads(record_path.read_text())
        adjudication["exploit"] = "unknown"
        self.cases[0]["oracle"] = self._pin(self.cases[0]["oracle"]["path"], adjudication)
        with self.assertRaisesRegex(EvidenceError, "Indeterminate ground truth"):
            evaluate(self._write_study())

    def test_reviewer_id_and_case_match_are_required(self) -> None:
        record_path = self.root / self.cases[0]["oracle"]["path"]
        adjudication = json.loads(record_path.read_text())
        adjudication["case_id"] = "wrong-case"
        self.cases[0]["oracle"] = self._pin(self.cases[0]["oracle"]["path"], adjudication)
        with self.assertRaisesRegex(EvidenceError, "case_id mismatch"):
            evaluate(self._write_study())

    def test_supporting_evidence_is_pinned(self) -> None:
        support = self.root / "support-case-safe.json"
        support.write_text('{"changed":true}', encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            evaluate(self._write_study())

    def test_supporting_evidence_must_match_revision(self) -> None:
        record_path = self.root / self.cases[0]["oracle"]["path"]
        adjudication = json.loads(record_path.read_text())
        replacement = {
            "schema_version": 1, "case_id": "case-safe",
            "source_commit": "a" * 40,
            "evidence_type": "held_out_independent_oracles",
            "review_notes": "Synthetic revision drift for unit testing only.",
        }
        adjudication["evidence"] = self._pin("support-case-safe.json", replacement)
        self.cases[0]["oracle"] = self._pin(self.cases[0]["oracle"]["path"], adjudication)
        with self.assertRaisesRegex(EvidenceError, "Supporting evidence refers"):
            evaluate(self._write_study())

    def test_boolean_repetition_is_not_integer(self) -> None:
        self.observations[0]["repetition"] = True
        with self.assertRaisesRegex(EvidenceError, "Invalid repetition"):
            evaluate(self._write_study())


if __name__ == "__main__":
    unittest.main()
