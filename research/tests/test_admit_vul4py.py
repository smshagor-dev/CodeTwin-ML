"""Synthetic-only Vul4Py inventory tests; no upstream benchmark is executed."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import tempfile
import unittest

from research.tools.admit_vul4py import AdmissionError, preflight

COMMIT = "a" * 40
SCAN_FIELDS = (
    "cve_id", "status", "verdict_src", "func_vuln_rc", "func_fixed_rc",
    "exploit_vuln_rc", "exploit_fixed_rc", "fv_pfes", "ff_pfes",
    "ev_pfes", "ef_pfes",
)


class Vul4PyPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.workspace = self.root / "workspaces"
        self.workspace.mkdir()
        self.dataset = self.root / "vul4py.csv"
        self.scan = self.workspace / "scan_report.tsv"
        self.catalog = [
            ("CVE-2024-12345", "https://github.com/example/project-a", "b" * 40),
            ("CVE-2024-12346", "https://github.com/example/project-a", "c" * 40),
            ("GHSA-abcd-efgh-1234", "https://github.com/example/project-b", "d" * 40),
        ]
        self.scans = {
            case: ("OK", "struct+struct+struct+struct")
            for case, _, _ in self.catalog
        }
        for case, repo, commit in self.catalog:
            folder = self.workspace / case
            folder.mkdir()
            metadata = {
                "cve_id": case, "repo_url": repo, "fix_commit": commit,
                "fixed_ref": commit, "vulnerable_ref": "e" * 40,
                "versions": {"vulnerable": {"git_ref": "e" * 40},
                             "fixed": {"git_ref": commit}},
                "new_test_files": ["tests/test_exploit.py"],
            }
            (folder / "meta.json").write_text(json.dumps(metadata))
        self.persist()

    def persist(self) -> None:
        with self.dataset.open("w", encoding="utf-8", newline="") as out:
            writer = csv.writer(out)
            writer.writerow(["vuln_id", "repo_url", "fix_commit"])
            writer.writerows(self.catalog)
        with self.scan.open("w", encoding="utf-8", newline="") as out:
            writer = csv.writer(out, delimiter="\t")
            writer.writerow(SCAN_FIELDS)
            for case, (status, source) in self.scans.items():
                writer.writerow([case, status, source, "0", "0", "1", "0",
                                 "1/0/0/0", "1/0/0/0", "0/1/0/0", "1/0/0/0"])

    def run_preflight(self, *, size: int = 20, seed: int = 42):
        return preflight(self.dataset, self.scan, self.workspace, COMMIT,
                         pilot_size=size, seed=seed)

    def test_all_valid_rows_are_only_candidates_not_results(self) -> None:
        out = self.run_preflight()
        self.assertEqual(out["status"], "candidate_inventory_only")
        self.assertEqual(out["structurally_eligible_cases"], 3)
        self.assertEqual(len(out["selected_cases"]), 3)
        self.assertEqual(out["selected_independent_projects"], 2)
        self.assertIn("no executable exploit", " ".join(out["limitations"]).lower())

    def test_diverse_projects_selected_before_repeat_case(self) -> None:
        out = self.run_preflight(size=2)
        self.assertEqual(len(out["selected_cases"]), 2)
        self.assertEqual(out["selected_independent_projects"], 2)

    def test_determinism_given_pinned_files_and_seed(self) -> None:
        self.assertEqual(self.run_preflight(size=2, seed=999),
                         self.run_preflight(size=2, seed=999))

    def test_nonoracle_scans_excluded_not_dropped(self) -> None:
        case = self.catalog[0][0]
        self.scans[case] = ("NON_ORACLE", "struct+struct+struct+struct")
        self.persist()
        out = self.run_preflight()
        self.assertIn({"case_id": case, "reason": "scan_non_oracle"},
                      out["excluded_cases"])
        self.assertEqual(out["catalog_cases"], 3)

    def test_rc_fallback_requires_manual_review(self) -> None:
        case = self.catalog[0][0]
        self.scans[case] = ("OK", "struct+struct+rc+struct")
        self.persist()
        self.assertIn({"case_id": case, "reason": "oracle_structural_review_required"},
                      self.run_preflight()["excluded_cases"])

    def test_missing_scan_is_explicit_exclusion(self) -> None:
        case = self.catalog[0][0]
        del self.scans[case]
        self.persist()
        self.assertIn({"case_id": case, "reason": "not_scanned"},
                      self.run_preflight()["excluded_cases"])

    def test_catalog_duplicate_rejected(self) -> None:
        self.catalog.append(self.catalog[0])
        self.persist()
        with self.assertRaisesRegex(AdmissionError, "duplicate"):
            self.run_preflight()

    def test_stale_fixed_source_revision_rejected(self) -> None:
        case = self.catalog[0][0]
        path = self.workspace / case / "meta.json"
        meta = json.loads(path.read_text())
        meta["fixed_ref"] = "f" * 40
        path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(AdmissionError, "metadata mismatch"):
            self.run_preflight()

    def test_empty_oracle_tests_excluded(self) -> None:
        case = self.catalog[0][0]
        path = self.workspace / case / "meta.json"
        meta = json.loads(path.read_text())
        meta["new_test_files"] = []
        path.write_text(json.dumps(meta))
        self.assertIn({"case_id": case, "reason": "no_auditable_exploit_tests"},
                      self.run_preflight()["excluded_cases"])

    def test_unlisted_scan_entry_rejected(self) -> None:
        self.scans["CVE-2024-77777"] = ("OK", "struct+struct+struct+struct")
        self.persist()
        with self.assertRaisesRegex(AdmissionError, "unlisted"):
            self.run_preflight()

    def test_invalid_source_pin_rejected(self) -> None:
        with self.assertRaisesRegex(AdmissionError, "full, lowercase"):
            preflight(self.dataset, self.scan, self.workspace, "main")

    def test_report_source_is_not_success_with_rc_only(self) -> None:
        self.scans = {k: ("OK", "rc+rc+rc+rc") for k in self.scans}
        self.persist()
        result = self.run_preflight()
        self.assertEqual(result["structurally_eligible_cases"], 0)
        self.assertEqual(result["selected_cases"], [])
        self.assertEqual(len(result["excluded_cases"]), 3)


if __name__ == "__main__":
    unittest.main()
