"""Verify the shipped workbench history migration independently of Rust."""
import sqlite3
import unittest
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[2] / "crates" / "codetwin-core" / "migrations"
UP = (MIGRATIONS / "0103_web_workbench_history.sql").read_text(encoding="utf-8")
DOWN = (MIGRATIONS / "0103_web_workbench_history.down.sql").read_text(encoding="utf-8")
INSERT = """INSERT INTO web_workbench_history(
    id, observed_ms, origin, method, profile, authenticated,
    http_status, elapsed_ms, body_bytes, truncated, requests_used
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""


class HistoryMigrationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("CREATE TABLE unrelated(id INTEGER PRIMARY KEY);")
        self.db.executescript(UP)

    def test_exact_metadata_columns_and_idempotent_migration(self):
        self.db.executescript(UP)
        columns = [row[1] for row in self.db.execute("PRAGMA table_info(web_workbench_history)")]
        self.assertEqual(columns, [
            "id", "observed_ms", "origin", "method", "profile", "authenticated",
            "http_status", "elapsed_ms", "body_bytes", "truncated", "requests_used",
        ])
        self.db.execute(INSERT, self.valid())
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM web_workbench_history").fetchone()[0], 1)

    def valid(self):
        return ["web-request_" + "0" * 24, 1, "https://example.com:8443", "GET", "http",
                1, 200, 15, 32, 0, 1]

    def test_rejects_sensitive_urls_and_invalid_metadata(self):
        for index, value in (
            (0, "arbitrary-sensitive-id"), (2, "http://example.com"),
            (2, "https://example.com/private"), (2, "https://example.com?token=fixture"),
            (2, "https://user@example.com"), (2, "https://example.com#fragment"),
            (3, "POST"), (4, "unknown"), (5, 2), (6, 999), (8, 262145), (9, 2),
            (10, 4), (10, 2),
        ):
            with self.subTest(index=index, value=value):
                row = self.valid()
                row[index] = value
                with self.assertRaises(sqlite3.IntegrityError):
                    self.db.execute(INSERT, row)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM web_workbench_history").fetchone()[0], 0)

    def test_rollback_and_reapply_preserve_other_tables(self):
        self.db.execute(INSERT, self.valid())
        self.db.execute("INSERT INTO unrelated VALUES(1)")
        self.db.executescript(DOWN)
        self.assertIsNone(self.db.execute(
            "SELECT name FROM sqlite_master WHERE name='web_workbench_history'"
        ).fetchone())
        self.assertEqual(self.db.execute("SELECT id FROM unrelated").fetchone(), (1,))
        self.db.executescript(UP)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM web_workbench_history").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
