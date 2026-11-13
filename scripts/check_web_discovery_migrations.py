"""Exercise the shipped v83/v84 SQLite migrations without a Rust build.

This is a schema/trigger integrity smoke, NOT a substitute for real HTTP,
Chromium, Rust integration or Windows release tests.
"""
from pathlib import Path
import sqlite3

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
    apply(db, "0084_browser_http_handoff.sql")
    apply(db, "0085_web_passive_evidence.sql")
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
    db.execute("DELETE FROM web_security_scans WHERE id='scan'")
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_browser_sources"
    ).fetchone() == (0,)
    assert db.execute(
        "SELECT COUNT(*) FROM web_discovery_items"
    ).fetchone() == (0,)
    apply(db, "0085_web_passive_evidence.down.sql")
    apply(db, "0084_browser_http_handoff.down.sql")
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
    db.close()
    print("PASS: shipped v83/v84/v85 SQLite queue, handoff, passive findings/evidence, FK and rollback")


if __name__ == "__main__":
    main()
