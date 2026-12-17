"""Reproducible SQLite-only queue-claim microbenchmark.

Uses the shipped v83 queue schema and v102 indexes. No HTTP requests,
Chromium, Rust integration, external load, or production performance claims.
The legacy query scans in depth/id order; the v102 query isolates fresh
URLs from future-dated retries, while prioritizing due retries.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import time
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[1] / "crates" / "codetwin-core" / "migrations"

LEGACY_PICK = """
    SELECT i.id FROM web_discovery_items i
    JOIN web_discovery_runs r ON r.scan_id=i.scan_id
    WHERE i.scan_id=?1 AND r.status='running'
      AND i.status='queued' AND i.next_attempt_ms<=?2
    ORDER BY i.depth,i.id LIMIT 1
"""

INDEXED_PICK = """
    SELECT COALESCE(
        (SELECT i.id FROM web_discovery_items i
         WHERE i.scan_id=?1 AND i.status='queued'
           AND i.next_attempt_ms>0 AND i.next_attempt_ms<=?2
         ORDER BY i.next_attempt_ms,i.depth,i.id LIMIT 1),
        (SELECT i.id FROM web_discovery_items i
         WHERE i.scan_id=?1 AND i.status='queued'
           AND i.next_attempt_ms<=0
         ORDER BY i.depth,i.id LIMIT 1)
    )
    WHERE EXISTS(SELECT 1 FROM web_discovery_runs
                 WHERE scan_id=?1 AND status='running')
"""

ATOMIC_CLAIM = """
    UPDATE web_discovery_items SET status='leased',lease_owner=?2,
        lease_until_ms=?3,attempts=attempts+1,updated_at=CURRENT_TIMESTAMP
    WHERE id=COALESCE(
        (SELECT i.id FROM web_discovery_items i
         WHERE i.scan_id=?1 AND i.status='queued'
           AND i.next_attempt_ms>0 AND i.next_attempt_ms<=?4
         ORDER BY i.next_attempt_ms,i.depth,i.id LIMIT 1),
        (SELECT i.id FROM web_discovery_items i
         WHERE i.scan_id=?1 AND i.status='queued'
           AND i.next_attempt_ms<=0 ORDER BY i.depth,i.id LIMIT 1)
    ) AND status='queued' AND next_attempt_ms<=?4
      AND EXISTS(SELECT 1 FROM web_discovery_runs
                 WHERE scan_id=?1 AND status='running')
    RETURNING id,scan_id,url,depth,attempts
"""


def build_fixture(rows: int) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("CREATE TABLE web_security_scans(id TEXT PRIMARY KEY);")
    for sql_file in (
        "0083_web_discovery_queue.sql",
        "0102_web_retry_queue_indexes.sql",
    ):
        db.executescript((MIGRATIONS / sql_file).read_text(encoding="utf-8"))
    db.execute("INSERT INTO web_security_scans(id) VALUES('fixture')")
    db.execute("INSERT INTO web_discovery_runs(scan_id,status) VALUES('fixture','running')")
    db.executemany(
        "INSERT INTO web_discovery_items(scan_id,url,depth,next_attempt_ms) "
        "VALUES('fixture',?,0,9999999999999)",
        ((f"https://example.invalid/delayed/{i}",) for i in range(rows)),
    )
    db.execute(
        "INSERT INTO web_discovery_items(scan_id,url,depth,next_attempt_ms) "
        "VALUES('fixture','https://example.invalid/ready',1,0)"
    )
    db.commit()
    return db


def sample_ms(db: sqlite3.Connection, query: str, samples: int, expected: int) -> list[float]:
    timings = []
    for _ in range(samples):
        start = time.perf_counter_ns()
        candidate = db.execute(query, ("fixture", 1000)).fetchone()
        timings.append((time.perf_counter_ns() - start) / 1_000_000)
        assert candidate == (expected,), f"claim candidate mismatch: {candidate}"
    return sorted(timings)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=100_000)
    parser.add_argument("--samples", type=int, default=25)
    args = parser.parse_args()
    if not (1 <= args.rows <= 2_000_000 and 3 <= args.samples <= 200):
        parser.error("rows must be 1..2,000,000 and samples 3..200")
    db = build_fixture(args.rows)
    expected = db.execute(
        "SELECT id FROM web_discovery_items WHERE url='https://example.invalid/ready'"
    ).fetchone()[0]

    # The SQL planner must use both v102 indexes for the two eligible queues.
    plan = db.execute(
        "EXPLAIN QUERY PLAN " + INDEXED_PICK, ("fixture", 1000)
    ).fetchall()
    plan_text = " ".join(map(str, plan))
    assert "idx_web_discovery_retry_due" in plan_text, plan_text
    assert "idx_web_discovery_ready" in plan_text, plan_text

    # Warm the SQLite statement caches before collecting local timings.
    sample_ms(db, LEGACY_PICK, 3, expected)
    sample_ms(db, INDEXED_PICK, 3, expected)
    legacy = sample_ms(db, LEGACY_PICK, args.samples, expected)
    indexed = sample_ms(db, INDEXED_PICK, args.samples, expected)
    # Verify the actual one-statement write path and real schema triggers.
    claimed = db.execute(
        ATOMIC_CLAIM, ("fixture", "bench-worker", 5000, 1000)
    ).fetchone()
    assert claimed and claimed[0] == expected
    state = db.execute(
        "SELECT queued_count,leased_count FROM web_discovery_runs "
        "WHERE scan_id='fixture'"
    ).fetchone()
    assert state == (args.rows, 1), state

    i = int(args.samples * 0.95)
    report = {
        "mode": "sqlite_only_synthetic_queue_claim",
        "db": sqlite3.sqlite_version,
        "rows_deferred": args.rows,
        "ready_rows": 1,
        "samples": args.samples,
        "legacy_median_ms": round(statistics.median(legacy), 4),
        "legacy_p95_ms": round(legacy[i], 4),
        "indexed_median_ms": round(statistics.median(indexed), 4),
        "indexed_p95_ms": round(indexed[i], 4),
        "atomic_claim_and_trigger_validated": True,
        "http_or_windows_throughput_measured": False,
    }
    print(json.dumps(report, indent=2))
    db.close()


if __name__ == "__main__":
    main()
