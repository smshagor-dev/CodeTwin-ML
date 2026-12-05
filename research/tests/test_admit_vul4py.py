"""Synthetic-only Vul4Py inventory tests; no upstream benchmark is executed."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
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
            logs = folder / "logs"
            logs.mkdir()
            for label, name in {
                "fv": "functional_vulnerable.junit.xml",
                "ff": "functional_fixed.junit.xml",
                "ev": "exploit_vulnerable.junit.xml",
                "ef": "exploit_fixed.junit.xml",
            }.items():
                failed = label == "ev"
                body = ('<testcase classname="tests.test_exploit" '
                        'file="tests/test_exploit.py" name="test_patch">'
                        + ('<failure message="still vulnerable" />' if failed else '')
                        + '</testcase>')
                xml = (f'<testsuites><testsuite tests="1" failures="{int(failed)}" '
                       f'errors="0" skipped="0">{body}</testsuite></testsuites>')
                (logs / name).write_text(xml)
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

    def test_valid_summary_provenance_is_recorded_as_unverified(self) -> None:
        row = self.run_preflight()["selected_cases"][0]
        evidence = row["scan_evidence_summary"]
        self.assertEqual(evidence["exit_codes"], {"fv": 0, "ff": 0,
                                                   "ev": 1, "ef": 0})
        self.assertEqual(evidence["junit_counts"]["ev"]["failed"], 1)

    def test_mislabelled_ok_with_failed_fixed_exploit_is_excluded(self) -> None:
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("ef_pfes")] = "0/1/0/0"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        self.assertIn({"case_id": self.catalog[0][0],
                       "reason": "scan_oracle_summary_inconsistent"},
                      self.run_preflight()["excluded_cases"])

    def test_inconsistent_exit_codes_are_excluded(self) -> None:
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("exploit_fixed_rc")] = "1"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        self.assertIn({"case_id": self.catalog[0][0],
                       "reason": "scan_oracle_summary_inconsistent"},
                      self.run_preflight()["excluded_cases"])

    def test_broken_pytest_infrastructure_is_not_oracle_evidence(self) -> None:
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("func_vuln_rc")] = "-2"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        self.assertIn({"case_id": self.catalog[0][0],
                       "reason": "scan_oracle_execution_nonstandard"},
                      self.run_preflight()["excluded_cases"])

    def test_no_tests_executed_is_not_valid_functional_evidence(self) -> None:
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("fv_pfes")] = "0/0/0/10"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        self.assertIn({"case_id": self.catalog[0][0],
                       "reason": "scan_oracle_no_executed_tests"},
                      self.run_preflight()["excluded_cases"])

    def test_missing_junit_summary_is_explicit_exclusion(self) -> None:
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("ev_pfes")] = "-"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        self.assertIn({"case_id": self.catalog[0][0],
                       "reason": "scan_oracle_summary_malformed"},
                      self.run_preflight()["excluded_cases"])

    def test_requested_pilot_shortfall_is_not_reported_complete(self) -> None:
        inventory = self.run_preflight(size=20)
        self.assertFalse(inventory["selection_complete"])
        self.assertEqual(inventory["pilot_shortfall"], 17)
        complete = self.run_preflight(size=2)
        self.assertTrue(complete["selection_complete"])
        self.assertEqual(complete["pilot_shortfall"], 0)

    def test_raw_junit_digests_recorded_without_raw_xml(self) -> None:
        row = self.run_preflight()["selected_cases"][0]
        self.assertEqual(set(row["raw_junit_sha256"]), {"fv", "ff", "ev", "ef"})
        self.assertTrue(all(len(digest) == 64 for digest in row["raw_junit_sha256"].values()))

    def test_missing_raw_junit_is_explicitly_excluded(self) -> None:
        name = self.catalog[0][0]
        (self.workspace / name / "logs" / "functional_fixed.junit.xml").unlink()
        self.assertIn({"case_id": name, "reason": "junit_logs_missing"},
                      self.run_preflight()["excluded_cases"])

    def test_modified_raw_junit_without_scan_update_rejected(self) -> None:
        name = self.catalog[0][0]
        path = self.workspace / name / "logs" / "exploit_fixed.junit.xml"
        data = path.read_text()
        path.write_text(data.replace('failures="0"', 'failures="1"'))
        self.assertIn({"case_id": name, "reason": "junit_malformed"},
                      self.run_preflight()["excluded_cases"])

    def test_raw_junit_must_link_exploit_to_new_tests(self) -> None:
        name = self.catalog[0][0]
        path = self.workspace / name / "logs" / "exploit_vulnerable.junit.xml"
        path.write_text(path.read_text().replace('tests/test_exploit.py', 'tests/other.py')
                        .replace('tests.test_exploit', 'tests.other'))
        self.assertIn({"case_id": name, "reason": "junit_exploit_not_linked_to_new_tests"},
                      self.run_preflight()["excluded_cases"])

    def test_raw_junit_change_matching_counts_still_pinned(self) -> None:
        name = self.catalog[0][0]
        before = next(x for x in self.run_preflight()["selected_cases"]
                      if x["case_id"] == name)["raw_junit_sha256"]
        path = self.workspace / name / "logs" / "functional_fixed.junit.xml"
        path.write_text(path.read_text().replace('test_patch', 'test_patch_v2'))
        after = next(x for x in self.run_preflight()["selected_cases"]
                     if x["case_id"] == name)["raw_junit_sha256"]
        self.assertNotEqual(before["ff"], after["ff"])

    def test_raw_junit_with_dtd_is_rejected(self) -> None:
        name = self.catalog[0][0]
        path = self.workspace / name / "logs" / "exploit_fixed.junit.xml"
        path.write_text('<!DOCTYPE foo [<!ENTITY hi "hi">]>' + path.read_text())
        self.assertIn({"case_id": name, "reason": "junit_unsafe_or_oversized"},
                      self.run_preflight()["excluded_cases"])

    def _cli(self, output: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run([
            sys.executable, "-m", "research.tools.admit_vul4py",
            "--dataset-csv", str(self.dataset),
            "--scan-report", str(self.scan),
            "--workspace-root", str(self.workspace),
            "--benchmark-revision", COMMIT,
            "--pilot-size", "2", "--seed", "42",
            "--output", str(output),
        ], cwd=Path(__file__).resolve().parents[2], text=True,
            capture_output=True, timeout=10)

    def test_cli_creates_a_single_nonempirical_inventory(self) -> None:
        output = self.root / "private" / "candidate-inventory.json"
        run = self._cli(output)
        self.assertEqual(run.returncode, 0, run.stderr)
        receipt = json.loads(output.read_text())
        self.assertEqual(receipt["status"], "candidate_inventory_only")
        self.assertEqual(len(receipt["selected_cases"]), 2)
        self.assertTrue(receipt["selection_complete"])
        self.assertIn("no benchmark executed", run.stdout)

    def test_cli_does_not_overwrite_frozen_inventories(self) -> None:
        output = self.root / "private" / "candidate-inventory.json"
        self.assertEqual(self._cli(output).returncode, 0)
        frozen = output.read_bytes()
        second = self._cli(output)
        self.assertEqual(second.returncode, 2)
        self.assertIn("Refusing to overwrite", second.stderr)
        self.assertEqual(output.read_bytes(), frozen)

    def test_cli_refuses_output_inside_benchmark_workspace(self) -> None:
        output = self.workspace / "candidate-inventory.json"
        result = self._cli(output)
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside mutable upstream", result.stderr)
        self.assertFalse(output.exists())

    def test_vulnerable_exploit_error_is_not_security_reproduction(self) -> None:
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("ev_pfes")] = "0/0/1/0"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        self.assertIn({"case_id": self.catalog[0][0],
                       "reason": "scan_oracle_summary_inconsistent"},
                      self.run_preflight()["excluded_cases"])

    def test_error_xml_does_not_count_as_exploit_reproducer(self) -> None:
        case = self.catalog[0][0]
        self.persist()
        lines = self.scan.read_text().splitlines()
        cells = lines[1].split("\t")
        cells[SCAN_FIELDS.index("ev_pfes")] = "0/0/1/0"
        lines[1] = "\t".join(cells)
        self.scan.write_text("\n".join(lines) + "\n")
        target = self.workspace / case / "logs/exploit_vulnerable.junit.xml"
        target.write_text(target.read_text().replace('failures="1"', 'failures="0"')
                          .replace('errors="0"', 'errors="1"')
                          .replace('<failure message="still vulnerable" />',
                                   '<error message="import failed" />'))
        self.assertIn({"case_id": case,
                       "reason": "scan_oracle_summary_inconsistent"},
                      self.run_preflight()["excluded_cases"])

    def test_substring_forged_exploit_filename_is_rejected(self) -> None:
        case = self.catalog[0][0]
        target = self.workspace / case / "logs/exploit_vulnerable.junit.xml"
        target.write_text(target.read_text().replace(
            'file="tests/test_exploit.py"', 'file="tests/eviltest_exploit.py"').replace(
            'classname="tests.test_exploit"', 'classname="tests.eviltest_exploit"'))
        self.assertIn({"case_id": case,
                       "reason": "junit_exploit_not_linked_to_new_tests"},
                      self.run_preflight()["excluded_cases"])

    def test_dotted_module_token_cannot_be_substring_forged(self) -> None:
        case = self.catalog[0][0]
        target = self.workspace / case / "logs/exploit_vulnerable.junit.xml"
        target.write_text(target.read_text().replace(
            'file="tests/test_exploit.py"', 'file="other/irrelevant.py"').replace(
            'classname="tests.test_exploit"', 'classname="tests.test_exploit_fake"'))
        self.assertIn({"case_id": case,
                       "reason": "junit_exploit_not_linked_to_new_tests"},
                      self.run_preflight()["excluded_cases"])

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
