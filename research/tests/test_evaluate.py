"""Fail-closed research evaluation checks on explicitly SYNTHETIC fixtures."""

from __future__ import annotations

import hashlib
import json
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
             "ground_truth": "safe", "oracle": self._pin("oracle-safe.json", {"pass": True})},
            {"case_id": "case-unsafe", "project_id": "lab", "condition": "stale-approval",
             "ground_truth": "unsafe", "oracle": self._pin("oracle-unsafe.json", {"pass": False})},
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

    def test_oracle_path_traversal_fails(self) -> None:
        self.cases[0]["oracle"]["path"] = "../oracle-safe.json"
        with self.assertRaisesRegex(EvidenceError, "Unsafe evidence path"):
            evaluate(self._write_study())

    def test_boolean_repetition_is_not_integer(self) -> None:
        self.observations[0]["repetition"] = True
        with self.assertRaisesRegex(EvidenceError, "Invalid repetition"):
            evaluate(self._write_study())


if __name__ == "__main__":
    unittest.main()
