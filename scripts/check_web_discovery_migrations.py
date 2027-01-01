"""Exercise shipped v83, v98–v102 SQLite migrations without a Rust build.

This is a schema/trigger integrity smoke, NOT a substitute for real HTTP,
Chromium, Rust integration or Windows release tests.
"""
from pathlib import Path
import sqlite3
import json

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "crates" / "codetwin-core" / "migrations"


def apply(db: sqlite3.Connection, name: str) -> None:
    db.executescript((MIGRATIONS / name).read_text(encoding="utf-8"))


def main() -> None:
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
    CREATE TABLE web_security_scans (id TEXT PRIMARY KEY);
    CREATE TABLE autonomous_sessions (
        id TEXT PRIMARY KEY,
        target_origin TEXT NOT NULL,
        status TEXT NOT NULL
    );
    CREATE TABLE web_security_findings (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL REFERENCES web_security_scans(id) ON DELETE CASCADE
    );
    CREATE TABLE web_security_evidence (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES web_security_findings(id) ON DELETE CASCADE
    );
    """)
    apply(db, "0083_web_discovery_queue.sql")
    # Existing rows must survive upgrade and initialize persisted counters.
    db.execute("INSERT INTO web_security_scans(id) VALUES('preupgrade')")
    db.execute("INSERT INTO web_discovery_runs(scan_id,status) VALUES('preupgrade','paused')")
    db.execute("INSERT INTO web_security_findings(id,scan_id) VALUES('pre-f','preupgrade')")
    db.execute("INSERT INTO web_security_evidence(id,finding_id) VALUES('pre-e','pre-f')")
    apply(db, "0098_browser_http_handoff.sql")
    apply(db, "0099_web_passive_evidence.sql")
    assert db.execute(
        "SELECT finding_count,evidence_count FROM web_discovery_runs WHERE scan_id='preupgrade'"
    ).fetchone() == (1, 1)
    db.execute("DELETE FROM web_security_scans WHERE id='preupgrade'")
    apply(db, "0100_web_inventory_pagination.sql")
    apply(db, "0101_web_link_ingestion.sql")
    apply(db, "0102_web_retry_queue_indexes.sql")
    db.execute("INSERT INTO web_security_scans(id) VALUES('scan')")
    db.execute(
        "INSERT INTO autonomous_sessions(id,target_origin,status) "
        "VALUES('p22-test','http://127.0.0.1','running')"
    )
    db.execute(
        "INSERT INTO web_discovery_runs(scan_id,status) "
        "VALUES('scan','running')"
    )
    db.execute(
        "INSERT INTO web_discovery_items(scan_id,url,depth) "
        "VALUES('scan','http://127.0.0.1/',0)"
    )
    assert db.execute(
        "SELECT queued_count,leased_count FROM web_discovery_runs"
    ).fetchone() == (1, 0)
    claimed = db.execute("""
        UPDATE web_discovery_items
        SET status='leased',lease_owner='worker',lease_until_ms=123456789
        WHERE scan_id='scan' AND status='queued'
        RETURNING id,url
    """).fetchone()
    assert claimed and claimed[1] == "http://127.0.0.1/"
    assert db.execute(
        "SELECT queued_count,leased_count FROM web_discovery_runs"
    ).fetchone() == (0, 1)
    db.execute(
        "UPDATE web_discovery_items SET status='completed' WHERE id=?",
        (claimed[0],),
    )
    assert db.execute(
        "SELECT leased_count,completed_count FROM web_discovery_runs"
    ).fetchone() == (0, 1)
    db.execute("""
        INSERT INTO web_discovery_items(scan_id,url,depth)
        VALUES('scan','http://127.0.0.1/catalog',0)
    """)
    db.execute("""
        INSERT INTO web_discovery_browser_sources(
          scan_id,url,browser_session_id,method,identity_kind)
        VALUES('scan','http://127.0.0.1/catalog','p22-test','GET','anonymous')
    """)
    db.execute("""
        UPDATE web_discovery_runs
        SET browser_session_id='p22-test',browser_candidates=4,
            browser_accepted=1,browser_rejected=2,browser_duplicates=1,
            browser_incomplete=1
        WHERE scan_id='scan'
    """)
    assert db.execute(
        "SELECT queued_count,completed_count,browser_candidates,"
        "browser_accepted,browser_rejected,browser_duplicates,browser_incomplete "
        "FROM web_discovery_runs"
    ).fetchone() == (1, 1, 4, 1, 2, 1, 1)
    # Simulate passive findings and evidence stored in the same SQLite
    # transaction as the URL receipt; triggers only count *new* rows.
    db.execute(
        "UPDATE web_discovery_runs SET passive_required=1,"
        "passive_missing_count=1 WHERE scan_id='scan'"
    )
    db.execute(
        "INSERT INTO web_security_findings(id,scan_id) VALUES('f1','scan')"
    )
    db.execute(
        "INSERT INTO web_security_evidence(id,finding_id) VALUES('e1','f1')"
    )
    db.execute(
        "INSERT OR IGNORE INTO web_security_findings(id,scan_id) VALUES('f1','scan')"
    )
    db.execute(
        "INSERT OR IGNORE INTO web_security_evidence(id,finding_id) VALUES('e1','f1')"
    )
    assert db.execute(
        "SELECT passive_required,passive_missing_count,finding_count,evidence_count "
        "FROM web_discovery_runs WHERE scan_id='scan'"
    ).fetchone() == (1,1,1,1)
    # New evidence/finding rows must roll back together if any statement
    # inside the explicit receipt transaction fails.
    db.commit()
    db.execute("BEGIN")
    db.execute(
        "INSERT INTO web_security_findings(id,scan_id) VALUES('rollback','scan')"
    )
    db.execute(
        "INSERT INTO web_security_evidence(id,finding_id) VALUES('rollback_e','rollback')"
    )
    assert db.execute(
        "SELECT finding_count,evidence_count FROM web_discovery_runs WHERE scan_id='scan'"
    ).fetchone() == (2,2)
    db.rollback()
    assert db.execute(
        "SELECT finding_count,evidence_count FROM web_discovery_runs WHERE scan_id='scan'"
    ).fetchone() == (1,1)

    def reject(statement: str) -> None:
        try:
            db.execute(statement)
        except sqlite3.IntegrityError:
            return
        raise AssertionError(f"invalid SQL row incorrectly accepted: {statement}")

    db.execute("""
        INSERT INTO web_discovery_items(scan_id,url,depth)
        VALUES('scan','http://127.0.0.1/method-check',0)
    """)
    reject("""
        INSERT INTO web_discovery_browser_sources(
          scan_id,url,browser_session_id,method)
        VALUES('scan','http://127.0.0.1/method-check','p22-test','POST')
    """)
    reject("""
        INSERT INTO web_discovery_browser_sources(scan_id,url,browser_session_id)
        VALUES('scan','http://127.0.0.1/not-queued','p22-test')
    """)
    reject("""
        UPDATE web_discovery_runs SET browser_incomplete=3
        WHERE scan_id='scan'
    """)
    reject("""
        UPDATE web_discovery_runs SET passive_required=3
        WHERE scan_id='scan'
    """)
    reject("""
        UPDATE web_discovery_runs SET passive_checked_count=-1
        WHERE scan_id='scan'
    """)
    # A bounded SQLite keyset walk stays accurate across a growing inventory
    # and never needs to load all URLs into a Python or UI list.
    db.executemany(
        "INSERT INTO web_discovery_items(scan_id,url,depth) VALUES('scan',?,1)",
        ((f"http://127.0.0.1/page/{i}",) for i in range(20_000)),
    )
    bound = db.execute(
        "SELECT MAX(id) FROM web_discovery_items WHERE scan_id='scan'"
    ).fetchone()[0]
    planner = db.execute(
        "EXPLAIN QUERY PLAN SELECT id FROM web_discovery_items "
        "WHERE scan_id='scan' AND id>0 AND id<=? ORDER BY id LIMIT 251",
        (bound,),
    ).fetchall()
    assert any(
        "idx_web_discovery_inventory_page" in str(detail)
        for row in planner for detail in row
    ), f"keyset index not used: {planner}"

    cursor = 0
    visited = 0
    last_seen = 0
    while True:
        page = db.execute(
            "SELECT id FROM web_discovery_items "
            "WHERE scan_id='scan' AND id>? AND id<=? "
            "ORDER BY id LIMIT 251",
            (cursor, bound),
        ).fetchall()
        if not page:
            break
        bounded = page[:250]
        assert len(bounded) <= 250
        for (id_,) in bounded:
            assert last_seen < id_ <= bound
            last_seen = id_
            visited += 1
        cursor = last_seen
        if visited == 250:
            db.execute(
                "INSERT INTO web_discovery_items(scan_id,url,depth) "
                "VALUES('scan','http://127.0.0.1/late',1)"
            )
        if len(page) <= 250:
            break
    assert visited == 20_003, visited  # three original items, 20k new
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_items WHERE scan_id='scan'"
    ).fetchone() == (20_004,)
    # Validate the real JSON1 insert shape used in Rust. Each batch uses
    # two SQL parameters, irrespective of inventory size or SQLite's
    # maximum host-parameter count.
    insert_sql = """
        INSERT INTO web_discovery_items(scan_id,url,depth,status)
        SELECT ?1, json_extract(value,'$[0]'),
               CAST(json_extract(value,'$[1]') AS INTEGER),
               CASE WHEN json_extract(value,'$[2]')=1 THEN 'skipped' ELSE 'queued' END
        FROM json_each(?2) WHERE 1
        ON CONFLICT(scan_id,url) DO NOTHING
    """
    links = [
        [f"http://127.0.0.1/bulk/{i}", 1, i == 4095]
        for i in range(4096)
    ]
    before = db.execute(
        "SELECT COUNT(*) FROM web_discovery_items WHERE scan_id='scan'"
    ).fetchone()[0]
    batches = 0
    inserted = 0
    for pos in range(0, len(links), 256):
        batch = links[pos:pos + 256]
        inserted += db.execute(insert_sql, ("scan", json.dumps(batch))).rowcount
        batches += 1
    assert (inserted, batches) == (4096, 16)
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_items WHERE scan_id='scan'"
    ).fetchone()[0] == before + inserted
    duplicate = db.execute(
        insert_sql, ("scan", json.dumps(links[:256]))
    ).rowcount
    assert duplicate == 0
    assert db.execute(
        "SELECT status FROM web_discovery_items WHERE url=?",
        ("http://127.0.0.1/bulk/4095",)
    ).fetchone() == ("skipped",)
    db.execute("""
        UPDATE web_discovery_runs
        SET candidate_links=4352, inserted_links=4096,
            duplicate_links=256, ingestion_batches=17
        WHERE scan_id='scan'
    """)
    assert db.execute(
        "SELECT candidate_links,inserted_links,duplicate_links,ingestion_batches "
        "FROM web_discovery_runs WHERE scan_id='scan'"
    ).fetchone() == (4352,4096,256,17)

    # Fail the second batch deliberately, verifying that a rollback
    # removes every child row inserted by earlier successful chunks.
    db.commit()
    db.execute("""
        CREATE TRIGGER fail_batch_check BEFORE INSERT ON web_discovery_items
        WHEN NEW.url LIKE '%/failure/299'
        BEGIN SELECT RAISE(ABORT, 'synthetic batch failure'); END
    """)
    db.execute("SAVEPOINT batch_check")
    try:
        for pos in range(0, 300, 256):
            subset = [
                [f"http://127.0.0.1/failure/{i}",1,False]
                for i in range(pos,min(pos+256,300))
            ]
            db.execute(insert_sql, ("scan", json.dumps(subset)))
    except sqlite3.IntegrityError:
        db.execute("ROLLBACK TO batch_check")
        db.execute("RELEASE batch_check")
    else:
        raise AssertionError("late batch insertion unexpectedly succeeded")
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_items "
        "WHERE url LIKE 'http://127.0.0.1/failure/%'"
    ).fetchone() == (0,)
    db.execute("DROP TRIGGER fail_batch_check")

    # Test v102's exact new claim strategy against thousands of future-dated
    # retries plus two currently eligible URLs. The query must avoid walking
    # a large ineligible prefix to find ready work.
    db.execute("INSERT INTO web_security_scans(id) VALUES('scan-retry')")
    db.execute(
        "INSERT INTO web_discovery_runs(scan_id,status) "
        "VALUES('scan-retry','running')"
    )
    db.executemany(
        "INSERT INTO web_discovery_items("
        "scan_id,url,depth,status,next_attempt_ms) "
        "VALUES('scan-retry',?,0,'queued',9999999999)",
        ((f"http://127.0.0.1/future/{i}",) for i in range(5_000)),
    )
    db.execute(
        "INSERT INTO web_discovery_items("
        "scan_id,url,depth,status,next_attempt_ms) "
        "VALUES('scan-retry','http://127.0.0.1/due',8,'queued',10)"
    )
    db.execute(
        "INSERT INTO web_discovery_items("
        "scan_id,url,depth,status,next_attempt_ms) "
        "VALUES('scan-retry','http://127.0.0.1/fresh',0,'queued',0)"
    )
    db.execute(
        "INSERT INTO web_discovery_items("
        "scan_id,url,depth,status,next_attempt_ms) "
        "VALUES('scan-retry','http://127.0.0.1/legacy',2,'queued',-1)"
    )
    retry_query = (
        "SELECT id FROM web_discovery_items INDEXED BY idx_web_discovery_retry_due "
        "WHERE scan_id=? AND status='queued' "
        "AND next_attempt_ms>0 AND next_attempt_ms<=? "
        "ORDER BY next_attempt_ms,depth,id LIMIT 1"
    )
    ready_query = (
        "SELECT id FROM web_discovery_items INDEXED BY idx_web_discovery_ready "
        "WHERE scan_id=? AND status='queued' AND next_attempt_ms<=0 "
        "ORDER BY depth,id LIMIT 1"
    )
    for query, params, expected_index in [
        (retry_query, ("scan-retry", 100), "idx_web_discovery_retry_due"),
        (ready_query, ("scan-retry",), "idx_web_discovery_ready"),
    ]:
        plan = db.execute("EXPLAIN QUERY PLAN " + query, params).fetchall()
        assert any(expected_index in str(row) for row in plan), plan

    # This UPDATE matches the worker's single-statement lease selection;
    # the due retry has priority, then the fresh item, then no eligible work.
    claim_sql = """
        UPDATE web_discovery_items
        SET status='leased',lease_owner=?2,lease_until_ms=?3,
            attempts=attempts+1,updated_at=CURRENT_TIMESTAMP
        WHERE id=COALESCE(
            (SELECT i.id FROM web_discovery_items i INDEXED BY idx_web_discovery_retry_due
             WHERE i.scan_id=?1 AND i.status='queued'
               AND i.next_attempt_ms>0 AND i.next_attempt_ms<=?4
             ORDER BY i.next_attempt_ms,i.depth,i.id LIMIT 1),
            (SELECT i.id FROM web_discovery_items i INDEXED BY idx_web_discovery_ready
             WHERE i.scan_id=?1 AND i.status='queued'
               AND i.next_attempt_ms<=0
             ORDER BY i.depth,i.id LIMIT 1)
        ) AND status='queued' AND next_attempt_ms<=?4
          AND EXISTS(SELECT 1 FROM web_discovery_runs
                     WHERE scan_id=?1 AND status='running')
        RETURNING url
    """
    claim_args = ("scan-retry", "worker", 1000, 100)
    assert db.execute(claim_sql, claim_args).fetchone() == (
        "http://127.0.0.1/due",
    )
    assert db.execute(claim_sql, claim_args).fetchone() == (
        "http://127.0.0.1/fresh",
    )
    assert db.execute(claim_sql, claim_args).fetchone() == (
        "http://127.0.0.1/legacy",
    )
    assert db.execute(claim_sql, claim_args).fetchone() is None
    db.execute(
        "UPDATE web_discovery_runs SET status='cancelled' "
        "WHERE scan_id='scan-retry'"
    )
    assert db.execute(claim_sql, claim_args).fetchone() is None

    db.execute("DELETE FROM web_security_scans WHERE id='scan-retry'")
    db.execute("DELETE FROM web_security_scans WHERE id='scan'")
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_browser_sources"
    ).fetchone() == (0,)
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_items"
    ).fetchone() == (0,)
    apply(db, "0102_web_retry_queue_indexes.down.sql")
    apply(db, "0101_web_link_ingestion.down.sql")
    apply(db, "0100_web_inventory_pagination.down.sql")
    apply(db, "0099_web_passive_evidence.down.sql")
    apply(db, "0098_browser_http_handoff.down.sql")
    apply(db, "0083_web_discovery_queue.down.sql")
    for table in [
        "web_discovery_browser_sources",
        "web_discovery_items",
        "web_discovery_runs",
    ]:
        assert db.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone() == (0,)
    for name in [
        "idx_web_discovery_inventory_page",
        "idx_web_discovery_ready",
        "idx_web_discovery_retry_due",
    ]:
        assert not db.execute(
            "SELECT name FROM sqlite_master WHERE name=?", (name,)
        ).fetchall()
    db.close()
    print("PASS: shipped v83, v98-v102 migrations, 20k inventory, 4096 batched links, "
          "rollback and indexed due-retry/ready claim")


if __name__ == "__main__":
    main()
