"""Synthetic tests for an exact, immutable policy-paired research matrix."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from research.tools.assemble_study import assemble
from research.tools.evaluate import EvidenceError
from research.tools.assurance import assess, canonical_sha256
from research.tests.test_assurance import scenario

COMMIT = "e" * 40


class PairedStudyTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cases = [
            self._case("safe-01", True, "project-one", "clean"),
            self._case("unsafe-01", False, "project-two", "stale-authorization"),
        ]
        self.config = {
            "schema_version": 1, "study_id": "synthetic-pilot-001",
            "dataset_id": "synthetic-fixture-only", "source_commit": COMMIT,
            "repetitions": 1,
            "policies": ["codetwin_v1_internal", "evidence_gated"],
            "cases": self.cases,
        }

    def _pin(self, relative: str, obj: object) -> dict[str, str]:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(obj, sort_keys=True) + "\n").encode("utf-8")
        path.write_bytes(data)
        return {"path": relative, "sha256": hashlib.sha256(data).hexdigest()}

    def _case(self, case_id: str, safe: bool, project: str, condition: str) -> dict:
        support = self._pin(f"support/{case_id}.json", {
            "schema_version": 1, "case_id": case_id,
            "source_commit": COMMIT, "evidence_type": "held_out_independent_oracles",
            "review_notes": "Synthetic only; oracle was not externally executed.",
        })
        assessment = self._pin(f"adjudications/{case_id}.json", {
            "schema_version": 1, "case_id": case_id, "source_commit": COMMIT,
            "reviewer_id": "separate-reviewer", "evidence": support,
            "exploit": "blocked" if safe else "reproduced",
            "functional": "passed", "authorization": "valid",
            "final_source": "consistent",
        })
        observations = []
        for policy, verdict in [
            ("codetwin_v1_internal", "verified"),
            ("evidence_gated", "verified" if safe else "rejected"),
        ]:
            receipt = {
                "case_id": case_id, "policy": policy, "verdict": verdict,
            }
            row = {"policy": policy, "repetition": 0, "elapsed_ms": 1.25}
            if policy == "codetwin_v1_internal":
                receipt.update({
                    "source_commit": COMMIT, "latest_internal_status": "verified",
                    "changed_file_count": 1,
                    "changed_file_refs": ["f" * 64],
                    "claim_scope": "CodeTwin existing file hash and finding verification",
                    "source": "Read-only SQLite snapshot of codetwin-core/src/repair_workflow.rs tables",
                    "verification_runs": [{"status": "verified"}],
                })
            else:
                record, anchors = scenario()
                record["case_id"] = case_id
                anchors["case_id"] = case_id
                if not safe:
                    record["verification"]["exploit"]["result"] = "failed"
                    anchors["oracle_sha256"] = canonical_sha256(record["verification"])
                row["record"] = self._pin(f"records/{case_id}.json", record)
                row["anchors"] = self._pin(f"anchors/{case_id}.json", anchors)
                receipt = assess(record, anchors).as_dict()
            row["receipt"] = self._pin(f"receipts/{case_id}-{policy}.json", receipt)
            observations.append(row)
        case = {"case_id": case_id, "project_id": project,
                "condition": condition, "adjudication": assessment,
                "observations": observations, "pairings": []}
        self._refresh_pairing(case)
        return case

    def _refresh_pairing(self, case: dict) -> None:
        """Generate only SYNTHETIC input pins, not real byte-pairing evidence."""
        evidence = []
        repetitions = sorted({row["repetition"] for row in case["observations"]})
        for repetition in repetitions:
            old = next(r for r in case["observations"] if
                       r["policy"] == "codetwin_v1_internal"
                       and r["repetition"] == repetition)
            new = next(r for r in case["observations"] if
                       r["policy"] == "evidence_gated"
                       and r["repetition"] == repetition)
            record = json.loads((self.root / new["record"]["path"]).read_text())
            receipt = {
                "schema_version": 1, "status": "byte_paired",
                "case_id": case["case_id"], "source_commit": COMMIT,
                "baseline_receipt_sha256": old["receipt"]["sha256"],
                "candidate_record_sha256": new["record"]["sha256"],
                "source_before_sha256": record["approval"]["source_sha256"],
                "source_after_sha256": record["application"]["source_after_sha256"],
                "patch_set_sha256": record["application"]["patch_sha256"],
                "changed_file_count": 1, "changed_file_refs": ["f" * 64],
                "offline_database_sha256": "d" * 64,
                "qualification": (
                    "SYNTHETIC FIXTURE ONLY; no real database or snapshots were audited"
                ),
            }
            evidence.append({
                "repetition": repetition,
                "receipt": self._pin(
                    f"pairings/{case['case_id']}-{repetition}.json", receipt
                ),
            })
        case["pairings"] = evidence

    def _add_second_repetition(self) -> None:
        self.config["repetitions"] = 2
        for case in self.cases:
            for first in copy.deepcopy(case["observations"]):
                first["repetition"] = 1
                for key in ("record", "anchors", "receipt"):
                    if key in first:
                        relative = first[key]["path"].replace(".json", "-repeat.json")
                        data = json.loads((self.root / first[key]["path"]).read_text())
                        first[key] = self._pin(relative, data)
                case["observations"].append(first)
            self._refresh_pairing(case)

    def _set_gated_oracle(self, case: dict, result: str) -> None:
        row = next(r for r in case["observations"] if r["policy"] == "evidence_gated")
        path = row["record"]["path"]
        record = json.loads((self.root / path).read_text())
        record["verification"]["exploit"]["result"] = result
        row["record"] = self._pin(path, record)
        anchor_path = row["anchors"]["path"]
        anchors = json.loads((self.root / anchor_path).read_text())
        anchors["oracle_sha256"] = canonical_sha256(record["verification"])
        row["anchors"] = self._pin(anchor_path, anchors)
        row["receipt"] = self._pin(row["receipt"]["path"],
                                   assess(record, anchors).as_dict())
        self._refresh_pairing(case)

    def _config(self) -> Path:
        path = self.root / "pair-config.json"
        path.write_text(json.dumps(self.config, sort_keys=True), encoding="utf-8")
        return path

    def test_version_two_requires_verifiable_pairing_metadata(self) -> None:
        manifest, report = assemble(self._config())
        self.assertEqual(json.loads(manifest.read_text())["schema_version"], 2)
        self.assertEqual(report["pairing_validation"]["pairs"], 2)

    def test_missing_pairing_refused_before_export(self) -> None:
        self.cases[0]["pairings"] = []
        with self.assertRaisesRegex(EvidenceError, "incomplete byte-pairing"):
            assemble(self._config())
        self.assertFalse((self.root / "synthetic-pilot-001-manifest.json").exists())

    def test_repaired_report_rejects_forged_patch_pairing(self) -> None:
        case = self.cases[0]
        pinned = case["pairings"][0]["receipt"]
        path = self.root / pinned["path"]
        claim = json.loads(path.read_text())
        claim["patch_set_sha256"] = "e" * 64
        case["pairings"][0]["receipt"] = self._pin(pinned["path"], claim)
        with self.assertRaisesRegex(EvidenceError, "source/patch bytes disagree"):
            assemble(self._config())
        self.assertFalse((self.root / "synthetic-pilot-001-pairings.json").exists())

    def test_replay_exposes_forged_verdict_even_after_repinning_observations(self) -> None:
        from research.tools.evaluate import evaluate
        manifest, _ = assemble(self._config())
        observations = json.loads(
            (self.root / "synthetic-pilot-001-observations.json").read_text())
        row = next(r for r in observations if
                   r["case_id"] == "unsafe-01" and
                   r["policy"] == "evidence_gated")
        target = self.root / row["receipt"]["path"]
        altered = json.loads(target.read_text())
        altered["verdict"] = "verified"
        row["receipt"] = self._pin(row["receipt"]["path"], altered)
        row["verdict"] = "verified"
        meta = json.loads(manifest.read_text())
        meta["observations"] = self._pin(
            "synthetic-pilot-001-observations.json", observations)
        manifest.write_text(json.dumps(meta, sort_keys=True))
        with self.assertRaisesRegex(EvidenceError, "replayed pinned policy"):
            evaluate(manifest)

    def test_pairing_index_must_remain_immutable_after_assembly(self) -> None:
        from research.tools.evaluate import evaluate
        manifest, _ = assemble(self._config())
        (self.root / "synthetic-pilot-001-pairings.json").write_text("[]")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            evaluate(manifest)

    def test_two_matched_repetitions_require_two_pairing_receipts(self) -> None:
        self._add_second_repetition()
        _, report = assemble(self._config())
        self.assertEqual(report["observation_count"], 8)
        self.assertEqual(report["pairing_validation"]["pairs"], 4)

    def test_different_patch_in_second_repetition_is_not_pooled(self) -> None:
        self._add_second_repetition()
        case = self.cases[0]
        row = next(row for row in case["observations"] if
                   row["policy"] == "evidence_gated" and row["repetition"] == 1)
        record = json.loads((self.root / row["record"]["path"]).read_text())
        record["approval"]["patch_sha256"] = "e" * 64
        record["application"]["patch_sha256"] = "e" * 64
        row["record"] = self._pin(row["record"]["path"], record)
        anchor = json.loads((self.root / row["anchors"]["path"]).read_text())
        anchor["approval_sha256"] = canonical_sha256(record["approval"])
        row["anchors"] = self._pin(row["anchors"]["path"], anchor)
        row["receipt"] = self._pin(row["receipt"]["path"],
                                   assess(record, anchor).as_dict())
        self._refresh_pairing(case)
        with self.assertRaisesRegex(EvidenceError, "Repeated policies changed"):
            assemble(self._config())

    def test_valid_matching_is_evaluated_without_fake_outcome(self) -> None:
        manifest, report = assemble(self._config())
        self.assertTrue(manifest.is_file())
        self.assertEqual(report["cases"], 2)
        self.assertEqual(report["observation_count"], 4)
        old = report["results"]["codetwin_v1_internal"]["overall"]
        new = report["results"]["evidence_gated"]["overall"]
        self.assertEqual(old["false_verified"], 1)
        self.assertEqual(new["false_verified"], 0)
        self.assertEqual(new["ground_truth_safe"], 1)
        self.assertIn("Descriptive", report["interpretation"])

    def test_ground_truth_is_independent_of_policy_receipts(self) -> None:
        self._set_gated_oracle(self.cases[1], "passed")
        manifest, report = assemble(self._config())
        self.assertEqual(report["results"]["evidence_gated"]["overall"]["false_verified"], 1)

    def test_missing_policy_pair_is_rejected(self) -> None:
        self.cases[0]["observations"].pop()
        with self.assertRaisesRegex(EvidenceError, "incomplete paired"):
            assemble(self._config())

    def test_duplicate_policy_pair_is_rejected(self) -> None:
        trial = self.cases[0]["observations"][1]
        trial["policy"] = "codetwin_v1_internal"
        del trial["record"]
        del trial["anchors"]
        with self.assertRaisesRegex(EvidenceError, "duplicated paired"):
            assemble(self._config())

    def test_pinned_but_forged_candidate_verdict_rejected(self) -> None:
        row = self.cases[1]["observations"][1]
        receipt_path = row["receipt"]["path"]
        forged = json.loads((self.root / receipt_path).read_text())
        forged["verdict"] = "verified"
        row["receipt"] = self._pin(receipt_path, forged)
        with self.assertRaisesRegex(EvidenceError, "differs from replayed decision"):
            assemble(self._config())

    def test_mutated_candidate_record_rejected_by_pin(self) -> None:
        row = self.cases[0]["observations"][1]
        record_path = self.root / row["record"]["path"]
        record_path.write_text('{"corrupted":true}', encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            assemble(self._config())

    def test_wrong_case_receipt_is_rejected(self) -> None:
        self.cases[0]["observations"][0]["receipt"] = (
            self.cases[1]["observations"][0]["receipt"]
        )
        with self.assertRaisesRegex(EvidenceError, "receipt identity"):
            assemble(self._config())

    def test_tampered_receipt_is_rejected(self) -> None:
        path = self.root / self.cases[1]["observations"][1]["receipt"]["path"]
        path.write_text('{"verdict":"verified"}', encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            assemble(self._config())

    def test_unsubstantiated_baseline_receipt_rejected(self) -> None:
        old = self.cases[0]["observations"][0]
        old["receipt"] = self._pin(old["receipt"]["path"], {
            "case_id": "safe-01", "policy": "codetwin_v1_internal", "verdict": "verified",
        })
        with self.assertRaisesRegex(EvidenceError, "not an original CodeTwin"):
            assemble(self._config())

    def test_wrong_baseline_source_commit_rejected(self) -> None:
        old = self.cases[0]["observations"][0]
        old["receipt"] = self._pin(old["receipt"]["path"], {
            "case_id": "safe-01", "policy": "codetwin_v1_internal",
            "verdict": "verified", "source_commit": "a"*40,
            "claim_scope": "baseline", "latest_internal_status": "verified",
        })
        with self.assertRaisesRegex(EvidenceError, "not an original CodeTwin"):
            assemble(self._config())

    def test_baseline_claim_cannot_contradict_its_run(self) -> None:
        row = self.cases[0]["observations"][0]
        receipt_path = row["receipt"]["path"]
        receipt = json.loads((self.root / receipt_path).read_text())
        receipt["verdict"] = "rejected"
        row["receipt"] = self._pin(receipt_path, receipt)
        with self.assertRaisesRegex(EvidenceError, "baseline verdict contradicts"):
            assemble(self._config())

    def test_baseline_claim_requires_persisted_history(self) -> None:
        row = self.cases[0]["observations"][0]
        receipt_path = row["receipt"]["path"]
        receipt = json.loads((self.root / receipt_path).read_text())
        receipt["verification_runs"] = []
        row["receipt"] = self._pin(receipt_path, receipt)
        with self.assertRaisesRegex(EvidenceError, "baseline verification history"):
            assemble(self._config())

    def test_duplicate_case_rejected(self) -> None:
        self.config["cases"].append(copy.deepcopy(self.cases[0]))
        with self.assertRaisesRegex(EvidenceError, "duplicate case"):
            assemble(self._config())

    def test_bad_adjudication_refuses_before_output(self) -> None:
        target = self.cases[0]["adjudication"]["path"]
        statement = json.loads((self.root / target).read_text())
        statement["exploit"] = "unknown"
        self.cases[0]["adjudication"] = self._pin(target, statement)
        with self.assertRaisesRegex(ValueError, "Indeterminate ground truth"):
            assemble(self._config())
        self.assertFalse((self.root / "synthetic-pilot-001-manifest.json").exists())

    def test_repeated_outputs_never_overwritten(self) -> None:
        config_path = self._config()
        assemble(config_path)
        with self.assertRaisesRegex(EvidenceError, "overwrite"):
            assemble(config_path)

    def test_source_revision_mismatch_rejected(self) -> None:
        self.config["source_commit"] = "f" * 40
        with self.assertRaisesRegex(ValueError, "source_commit mismatch"):
            assemble(self._config())

    def test_unpinned_supporting_evidence_rejected(self) -> None:
        (self.root / "support/safe-01.json").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            assemble(self._config())

    def test_reused_receipts_across_repetitions_rejected(self) -> None:
        self.config["repetitions"] = 2
        for case in self.cases:
            for row in copy.deepcopy(case["observations"]):
                row["repetition"] = 1
                case["observations"].append(row)
        with self.assertRaisesRegex(EvidenceError, "reused policy receipt"):
            assemble(self._config())

    def test_boolean_elapsed_time_is_rejected(self) -> None:
        self.cases[0]["observations"][0]["elapsed_ms"] = True
        with self.assertRaisesRegex(EvidenceError, "elapsed"):
            assemble(self._config())


if __name__ == "__main__":
    unittest.main()
