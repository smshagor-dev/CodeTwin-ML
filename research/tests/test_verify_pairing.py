"""Synthetic offline exact-byte pairing tests. NO real vulnerability was run."""

from __future__ import annotations

import copy
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from research.tools.export_baseline import export_receipt
from research.tools.oracle_runner import tree_sha256
from research.tools.verify_pairing import PairingError, _patch_digest, verify_pair


KEY = bytes(range(32))
COMMIT = "e1af74c3b7c41b50e9873024e463c2658eb229d9"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class BytePairingTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.before = self.root / "before"
        self.after = self.root / "after"
        for folder in (self.before, self.after):
            (folder / "src").mkdir(parents=True)
            (folder / "src/unchanged.py").write_text("shared\n")
        self.old = b"vulnerable\n"
        self.new = b"fixed\n"
        (self.before / "src/fix.py").write_bytes(self.old)
        (self.after / "src/fix.py").write_bytes(self.new)
        self.db = self.root / "offline.sqlite"
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
                CREATE TABLE repair_plans (
                    id TEXT, project_id TEXT, finding_id TEXT, status TEXT);
                CREATE TABLE repair_changes (
                    id TEXT, repair_id TEXT, relative_path TEXT,
                    base_content_hash TEXT, proposed_content_hash TEXT,
                    proposed_content TEXT, proposed_byte_size INTEGER);
                CREATE TABLE repair_verification_runs (
                    id TEXT, repair_id TEXT, project_id TEXT, status TEXT,
                    finding_status TEXT, matched_changes INTEGER,
                    mismatched_changes INTEGER, missing_changes INTEGER, created_at TEXT);
                CREATE TABLE repair_verification_items (
                    run_id TEXT, change_id TEXT, state TEXT,
                    expected_hash TEXT, observed_hash TEXT);
            """)
            conn.execute("INSERT INTO repair_plans VALUES (?,?,?,?)",
                         ("approved-repair", "lab-project", None, "verified"))
            conn.execute("INSERT INTO repair_changes VALUES (?,?,?,?,?,?,?)",
                         ("change-1", "approved-repair", "src/fix.py",
                          digest(self.old), digest(self.new),
                          self.new.decode("utf-8"), len(self.new)))
            conn.execute("INSERT INTO repair_verification_runs VALUES (?,?,?,?,?,?,?,?,?)",
                         ("run-1", "approved-repair", "lab-project", "verified",
                          None, 1, 0, 0, "2026-11-23 13:00:00"))
            conn.execute("INSERT INTO repair_verification_items VALUES (?,?,?,?,?)",
                         ("run-1", "change-1", "matched", digest(self.new),
                          digest(self.new)))
            conn.commit()
        self.baseline = export_receipt(self.db, "approved-repair", KEY, COMMIT)
        patch_set = [{"path": "src/fix.py", "base": digest(self.old),
                      "proposed": digest(self.new)}]
        old_tree, new_tree = tree_sha256(self.before), tree_sha256(self.after)
        self.record = {
            "schema_version": 1, "case_id": self.baseline["case_id"],
            "approval": {
                "source_sha256": old_tree,
                "patch_sha256": _patch_digest(patch_set),
                "allowed_paths": ["src/fix.py"],
                "issued_at": 100, "expires_at": 200,
            },
            "application": {
                "source_before_sha256": old_tree,
                "patch_sha256": _patch_digest(patch_set),
                "source_after_sha256": new_tree,
                "changed_paths": ["src/fix.py"], "applied_at": 150,
            },
            "verification": {
                "source_after_sha256": new_tree,
                "exploit": None, "functional": None,
            },
            "final_observation": {
                "source_after_sha256": new_tree, "observed_at": 180,
            },
        }
        self.baseline_path = self.root / "baseline.json"
        self.record_path = self.root / "candidate.json"
        self.persist()

    def persist(self) -> None:
        self.baseline_path.write_text(json.dumps(self.baseline, sort_keys=True))
        self.record_path.write_text(json.dumps(self.record, sort_keys=True))

    def check(self) -> dict:
        return verify_pair(self.db, "approved-repair", KEY, self.baseline_path,
                           self.record_path, self.before, self.after)

    def test_real_bytes_are_bound_without_leaking_source(self) -> None:
        output = self.check()
        self.assertEqual(output["status"], "byte_paired")
        self.assertEqual(output["case_id"], self.baseline["case_id"])
        self.assertEqual(output["changed_file_count"], 1)
        self.assertEqual(output["patch_set_sha256"],
                         self.record["approval"]["patch_sha256"])
        for sensitive in ("src/fix.py", "approved-repair", "vulnerable"):
            self.assertNotIn(sensitive, json.dumps(output))

    def test_forged_baseline_export_rejected(self) -> None:
        self.baseline["plan_status"] = "approved"
        self.persist()
        with self.assertRaisesRegex(PairingError, "differs from original"):
            self.check()

    def test_forged_candidate_patch_digest_rejected(self) -> None:
        self.record["application"]["patch_sha256"] = "f" * 64
        self.persist()
        with self.assertRaisesRegex(PairingError, "patch-set digest"):
            self.check()

    def test_candidate_source_before_mismatch_rejected(self) -> None:
        self.record["approval"]["source_sha256"] = "a" * 64
        self.persist()
        with self.assertRaisesRegex(PairingError, "source-before"):
            self.check()

    def test_other_file_modified_without_approval_rejected(self) -> None:
        (self.after / "src/unchanged.py").write_text("secret-modification\n")
        with self.assertRaisesRegex(PairingError, "omitted changed paths"):
            self.check()

    def test_stored_patch_text_tampering_rejected(self) -> None:
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("UPDATE repair_changes SET proposed_content=?",
                         ("other\n",))
            conn.commit()
        with self.assertRaisesRegex(PairingError, "proposed bytes"):
            self.check()

    def test_wrong_snapshot_after_rejected(self) -> None:
        (self.after / "src/fix.py").write_text("wrong-patched-bytes\n")
        with self.assertRaisesRegex(PairingError, "patched file"):
            self.check()

    def test_added_file_rejected_without_claiming_full_replacement(self) -> None:
        (self.after / "src/extra.py").write_text("new file\n")
        with self.assertRaisesRegex(PairingError, "full-file replacement"):
            self.check()

    def test_symlink_source_file_rejected(self) -> None:
        target = self.after / "src/fix.py"
        target.unlink()
        try:
            target.symlink_to(self.before / "src/fix.py")
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symlinks unavailable: {exc}")
        with self.assertRaises((PairingError, ValueError)):
            self.check()

    def test_active_wal_companion_rejected(self) -> None:
        Path(str(self.db) + "-wal").write_bytes(b"fake")
        with self.assertRaisesRegex(PairingError, "WAL"):
            self.check()

    def test_unchanged_oracle_outcomes_do_not_prove_repair(self) -> None:
        self.record["final_observation"] = None
        self.persist()
        self.assertIn("independent vulnerability oracles remain unverified",
                      self.check()["qualification"])


if __name__ == "__main__":
    unittest.main()
