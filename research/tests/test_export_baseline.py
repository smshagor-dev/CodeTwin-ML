"""Tests for exporting actual CodeTwin repair receipts from a read-only SQLite fixture.

All fixtures are synthetic; no production database is opened or represented.
"""

from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from research.tools.export_baseline import BaselineError, _read_key, export_receipt

COMMIT = "e1af74c3b7c41b50e9873024e463c2658eb229d9"
KEY = bytes(range(32))


class BaselineExporterTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "snapshot.sqlite"
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
                CREATE TABLE repair_plans(
                    id TEXT, project_id TEXT, finding_id TEXT, status TEXT);
                CREATE TABLE repair_changes(
                    id TEXT, repair_id TEXT, relative_path TEXT,
                    base_content_hash TEXT, proposed_content_hash TEXT);
                CREATE TABLE repair_verification_runs(
                    id TEXT, repair_id TEXT, project_id TEXT, status TEXT,
                    finding_status TEXT, matched_changes INTEGER,
                    mismatched_changes INTEGER, missing_changes INTEGER, created_at TEXT);
                CREATE TABLE repair_verification_items(
                    run_id TEXT, change_id TEXT, state TEXT,
                    expected_hash TEXT, observed_hash TEXT);
            """)
            conn.execute("INSERT INTO repair_plans VALUES (?,?,?,?)",
                         ("repair-secret-id", "customer-project", "finding-1", "verified"))
            conn.execute("INSERT INTO repair_changes VALUES (?,?,?,?,?)",
                         ("change1", "repair-secret-id", "src/private-code.py",
                          "a" * 64, "b" * 64))
            conn.execute("INSERT INTO repair_verification_runs VALUES (?,?,?,?,?,?,?,?,?)",
                         ("run1", "repair-secret-id", "customer-project", "verified",
                          "resolved", 1, 0, 0, "2026-11-22 19:00:00"))
            conn.execute("INSERT INTO repair_verification_items VALUES (?,?,?,?,?)",
                         ("run1", "change1", "matched", "b" * 64, "b" * 64))
            conn.commit()

    def mutate(self, query: str, args: tuple = ()) -> None:
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(query, args)
            conn.commit()

    def export(self) -> dict:
        return export_receipt(self.db, "repair-secret-id", KEY, COMMIT)

    def test_actual_internal_verified_is_explicitly_not_exploit_proof(self) -> None:
        report = self.export()
        self.assertEqual(report["policy"], "codetwin_v1_internal")
        self.assertEqual(report["verdict"], "verified")
        self.assertEqual(report["latest_internal_status"], "verified")
        self.assertIn("NOT an independent exploit", report["claim_scope"])

    def test_redacts_project_repair_and_path_names(self) -> None:
        content = json.dumps(self.export())
        for secret in ("repair-secret-id", "customer-project", "src/private-code.py",
                       "finding-1", "run1", "change1"):
            self.assertNotIn(secret, content)
        self.assertEqual(len(self.export()["case_id"]), 64)

    def test_stable_case_id_across_same_secret(self) -> None:
        self.assertEqual(self.export()["case_id"], self.export()["case_id"])
        self.assertNotEqual(self.export()["case_id"],
                            export_receipt(self.db, "repair-secret-id", b"Z" * 32, COMMIT)["case_id"])

    def test_database_file_is_not_modified(self) -> None:
        before = self.db.read_bytes()
        self.export()
        self.assertEqual(before, self.db.read_bytes())

    def test_finding_not_resolved_rejects_forged_verified_status(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET finding_status=NULL")
        with self.assertRaisesRegex(BaselineError, "conflicts"):
            self.export()

    def test_unlinked_finding_can_be_verified_in_current_product(self) -> None:
        self.mutate("UPDATE repair_plans SET finding_id=NULL")
        self.mutate("UPDATE repair_verification_runs SET finding_status=NULL")
        self.assertEqual(self.export()["verdict"], "verified")

    def test_mismatching_file_is_exposed_as_rejected_claim(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET status='mismatch', "
                    "matched_changes=0, mismatched_changes=1")
        self.mutate("UPDATE repair_verification_items SET state='mismatch', observed_hash=?",
                    ("c" * 64,))
        self.assertEqual(self.export()["verdict"], "rejected")
        self.assertEqual(self.export()["verification_runs"][0]["mismatched_changes"], 1)

    def test_incomplete_is_inconclusive_not_safe(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET status='incomplete', "
                    "matched_changes=0, missing_changes=1")
        self.mutate("UPDATE repair_verification_items SET state='missing', observed_hash=NULL")
        self.assertEqual(self.export()["verdict"], "inconclusive")

    def test_open_finding_is_inconclusive(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET status='applied_finding_open', "
                    "finding_status='open'")
        self.assertEqual(self.export()["verdict"], "inconclusive")

    def test_missing_history_is_inconclusive(self) -> None:
        self.mutate("DELETE FROM repair_verification_items")
        self.mutate("DELETE FROM repair_verification_runs")
        self.assertEqual(self.export()["latest_internal_status"], "not_run")
        self.assertEqual(self.export()["verdict"], "inconclusive")

    def test_missing_plan_rejected(self) -> None:
        with self.assertRaisesRegex(BaselineError, "not found"):
            export_receipt(self.db, "not-exists", KEY, COMMIT)

    def test_broken_item_counts_fail_closed(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET matched_changes=12")
        with self.assertRaisesRegex(BaselineError, "does not agree"):
            self.export()

    def test_missing_item_fail_closed(self) -> None:
        self.mutate("DELETE FROM repair_verification_items")
        with self.assertRaisesRegex(BaselineError, "item count"):
            self.export()

    def test_mismatched_hash_state_fails_closed(self) -> None:
        self.mutate("UPDATE repair_verification_items SET observed_hash=?", ("c" * 64,))
        with self.assertRaisesRegex(BaselineError, "contradicts"):
            self.export()

    def test_corrupt_expected_digest_must_match_proposed_patch(self) -> None:
        self.mutate("UPDATE repair_verification_items SET expected_hash=?, observed_hash=?",
                    ("c" * 64, "c" * 64))
        with self.assertRaisesRegex(BaselineError, "original proposed"):
            self.export()

    def test_missing_repair_change_fails_closed(self) -> None:
        self.mutate("DELETE FROM repair_changes")
        with self.assertRaisesRegex(BaselineError, "changes absent"):
            self.export()

    def test_wrong_project_fails_closed(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET project_id='wrong'")
        with self.assertRaisesRegex(BaselineError, "project conflicts"):
            self.export()

    def test_unknown_status_fails_closed(self) -> None:
        self.mutate("UPDATE repair_verification_runs SET status='madeup'")
        with self.assertRaisesRegex(BaselineError, "Unknown"):
            self.export()

    def test_invalid_commit_rejected(self) -> None:
        with self.assertRaisesRegex(BaselineError, "Source commit"):
            export_receipt(self.db, "repair-secret-id", KEY, "bad")

    def test_no_original_database_file_rejected(self) -> None:
        with self.assertRaisesRegex(BaselineError, "Database must"):
            export_receipt(self.root / "none", "repair-secret-id", KEY, COMMIT)

    def test_key_minimum_length_enforced(self) -> None:
        path = self.root / "key"
        path.write_bytes(b"123")
        with self.assertRaisesRegex(BaselineError, "32"):
            _read_key(path)

    def test_key_symlink_rejected(self) -> None:
        path = self.root / "key"
        path.write_bytes(KEY)
        link = self.root / "link"
        try:
            link.symlink_to(path)
        except (NotImplementedError, OSError):
            self.skipTest("Symlink unsupported")
        with self.assertRaisesRegex(BaselineError, "non-symlink"):
            _read_key(link)


if __name__ == "__main__":
    unittest.main()
