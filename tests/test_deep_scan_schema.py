"""SQLite migration/regression tests for crash-resumable Workspace scans.

Run from the repository root:
    python -m unittest discover -s tests -p 'test_deep_scan_schema.py'
No third-party dependencies are required.
"""
import sqlite3
import unittest
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[1] / "crates" / "codetwin-core" / "migrations"


class DeepScanSchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(
            """
            CREATE TABLE projects(id TEXT PRIMARY KEY);
            CREATE TABLE analysis_runs(id TEXT PRIMARY KEY);
            CREATE TABLE scan_file_inventory(
                id TEXT PRIMARY KEY,project_id TEXT,run_id TEXT,
                file_id TEXT,relative_path TEXT
            );
            CREATE TABLE source_index_stream_files(
                project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                relative_path_identity TEXT NOT NULL,relative_path TEXT NOT NULL,
                content_hash TEXT,
                result_kind TEXT NOT NULL CHECK(result_kind IN ('indexed','unchanged','skipped')),
                payload_json TEXT,reason TEXT,generation INTEGER NOT NULL,
                PRIMARY KEY(project_id,relative_path_identity)
            );
            CREATE INDEX idx_source_stream_seen
                ON source_index_stream_files(project_id,generation,relative_path_identity);
            INSERT INTO projects(id) VALUES('p');
            INSERT INTO analysis_runs(id) VALUES('index');
            INSERT INTO source_index_stream_files
              VALUES('p','old','old','sha','indexed',NULL,NULL,1);
            """
        )

    def tearDown(self):
        self.db.close()

    def apply(self, name):
        self.db.executescript((MIGRATIONS / name).read_text(encoding="utf-8"))

    def test_unparsed_migration_preserves_existing_staging(self):
        self.apply("0078_stream_unparsed_receipts.sql")
        self.db.execute(
            "INSERT INTO source_index_stream_files VALUES(?,?,?,?,?,?,?,?)",
            ("p", "legacy.lua", "legacy.lua", None, "unparsed", None, "no parser", 2),
        )
        records = self.db.execute(
            "SELECT relative_path,result_kind FROM source_index_stream_files ORDER BY relative_path"
        ).fetchall()
        self.assertEqual(records, [("legacy.lua", "unparsed"), ("old", "indexed")])

    def test_trigger_counters_are_atomic_idempotent_and_fast(self):
        self.apply("0078_stream_unparsed_receipts.sql")
        self.apply("0079_deep_scan_queue.sql")
        self.db.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status,total_files,total_chunks) "
            "VALUES('job','p','index','/safe','running',2,1)"
        )
        self.db.execute(
            "INSERT INTO deep_scan_chunks(id,run_id,ordinal) VALUES('chunk','job',0)"
        )
        self.db.executemany(
            "INSERT INTO deep_scan_files(chunk_id,file_id,relative_path,content_hash,byte_size,"
            "language,inventory_status) VALUES('chunk',?,?,'digest',1,'JavaScript','read')",
            [("one", "one.js"), ("two", "two.js")],
        )
        self.db.execute("UPDATE deep_scan_chunks SET status='leased' WHERE id='chunk'")
        self.db.execute(
            "UPDATE deep_scan_files SET status='analyzed' WHERE file_id='one'"
        )
        self.db.execute(
            "UPDATE deep_scan_files SET status='unsupported' WHERE file_id='two'"
        )
        self.db.execute("UPDATE deep_scan_chunks SET status='completed' WHERE id='chunk'")
        fields = (
            "processed_files,analyzed_files,unsupported_files,completed_chunks,leased_chunks"
        )
        self.assertEqual(
            self.db.execute(f"SELECT {fields} FROM deep_scan_runs WHERE id='job'").fetchone(),
            (2, 1, 1, 1, 0),
        )
        # Crash-replay of an already recorded outcome must not double count it.
        self.db.execute(
            "UPDATE deep_scan_files SET status='analyzed' WHERE file_id='one'"
        )
        self.assertEqual(
            self.db.execute(f"SELECT {fields} FROM deep_scan_runs WHERE id='job'").fetchone(),
            (2, 1, 1, 1, 0),
        )

    def test_secret_stage_migration_keeps_existing_verified_native_runs(self):
        self.apply("0078_stream_unparsed_receipts.sql")
        self.apply("0079_deep_scan_queue.sql")
        self.db.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status,"
            "total_files,total_chunks) VALUES('previous','p','index','/safe','verified',1,1)"
        )
        self.apply("0080_deep_scan_secret_stage.sql")
        self.db.execute(
            "INSERT INTO analysis_runs(id) VALUES('secrets')"
        )
        self.db.execute(
            "UPDATE deep_scan_runs SET secret_run_id='secrets',"
            "secret_coverage_complete=1 WHERE id='previous'"
        )
        recorded = self.db.execute(
            "SELECT status,secret_run_id,secret_coverage_complete FROM deep_scan_runs"
        ).fetchone()
        self.assertEqual(recorded, ("verified", "secrets", 1))
        # Rollback of the secret stage must leave existing native coverage data.
        self.apply("0080_deep_scan_secret_stage.down.sql")
        native = self.db.execute(
            "SELECT status,total_files,total_chunks FROM deep_scan_runs"
        ).fetchone()
        self.assertEqual(native, ("verified", 1, 1))
        self.assertNotIn(
            "secret_run_id",
            [row[1] for row in self.db.execute("PRAGMA table_info(deep_scan_runs)")]
        )

    def test_quality_stage_migration_preserves_prior_stage_results(self):
        self.apply("0078_stream_unparsed_receipts.sql")
        self.apply("0079_deep_scan_queue.sql")
        self.apply("0080_deep_scan_secret_stage.sql")
        self.db.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status,"
            "total_files,total_chunks,secret_coverage_complete)"
            " VALUES('job','p','index','/safe','partial',3,1,1)"
        )
        self.apply("0081_deep_scan_quality_stage.sql")
        self.db.execute(
            "INSERT INTO analysis_runs(id) VALUES('quality-run')"
        )
        self.db.execute(
            "UPDATE deep_scan_runs SET quality_run_id='quality-run',"
            "quality_complete=1,quality_note=NULL WHERE id='job'"
        )
        result = self.db.execute(
            "SELECT status,total_files,secret_coverage_complete,"
            "quality_run_id,quality_complete FROM deep_scan_runs WHERE id='job'"
        ).fetchone()
        self.assertEqual(result, ("partial", 3, 1, "quality-run", 1))
        self.apply("0081_deep_scan_quality_stage.down.sql")
        preserved = self.db.execute(
            "SELECT status,total_files,secret_coverage_complete FROM deep_scan_runs"
        ).fetchone()
        self.assertEqual(preserved, ("partial", 3, 1))

    def test_quality_stage_failure_does_not_become_verified(self):
        self.apply("0078_stream_unparsed_receipts.sql")
        self.apply("0079_deep_scan_queue.sql")
        self.apply("0080_deep_scan_secret_stage.sql")
        self.apply("0081_deep_scan_quality_stage.sql")
        self.db.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status,"
            "total_files,total_chunks) VALUES('job','p','index','/safe','partial',2,1)"
        )
        self.db.execute(
            "UPDATE deep_scan_runs SET quality_complete=0,"
            "quality_note='unsupported graph stage' WHERE id='job'"
        )
        self.assertEqual(
            self.db.execute(
                "SELECT status,quality_complete FROM deep_scan_runs"
            ).fetchone(),
            ("partial", 0),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "UPDATE deep_scan_runs SET quality_complete=2 WHERE id='job'"
            )

    def test_one_active_run_per_project_and_safe_rollback(self):
        self.apply("0078_stream_unparsed_receipts.sql")
        self.apply("0079_deep_scan_queue.sql")
        self.db.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status) "
            "VALUES('first','p','index','/safe','planned')"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status) "
                "VALUES('second','p','index','/safe','planned')"
            )
        self.db.execute("UPDATE deep_scan_runs SET status='partial' WHERE id='first'")
        self.db.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status) "
            "VALUES('second','p','index','/safe','planned')"
        )
        self.apply("0079_deep_scan_queue.down.sql")
        self.assertIsNone(
            self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='deep_scan_chunks'"
            ).fetchone()
        )


if __name__ == "__main__":
    unittest.main()
