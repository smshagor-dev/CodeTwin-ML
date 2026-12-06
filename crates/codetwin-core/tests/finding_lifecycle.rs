//! Finding-lifecycle regression (acceptance): after a rung-4 security-flow
//! vulnerability is fixed and the project is rescanned, BOTH surfaces must agree
//! that it is no longer open:
//! (1) the latest-run Security Graph shows no live flow, and (2) the shared
//! findings store (`findings`, read by `list_findings`, reports, agents, desktop)
//! no longer reports it as `open` — it is reconciled to `resolved`, while its
//! historical evidence and any manual review state are preserved.
//!
//! Driven end-to-end through the real `ProjectIndexService` across three
//! revisions (A: vulnerable, B: fixed, C: regressed again).

use codetwin_core::security_graph::{build_graph, GraphQuery};
use codetwin_core::{CodeSecurityService, Database, ProjectIndexService};
use rusqlite::params;
use std::fs;
use std::path::Path;

const VULNERABLE: &str =
    "from flask import request\nimport os\n\ndef run_cmd():\n    cmd = request.args.get('cmd')\n    os.system(cmd)\n";
const FIXED: &str =
    "from flask import request\nimport os\nimport shlex\n\ndef run_cmd():\n    cmd = shlex.quote(request.args.get('cmd'))\n    os.system(cmd)\n";

fn write(root: &Path, body: &str) {
    fs::write(root.join("vuln.py"), body).unwrap();
}

/// The security-flow CWE-78 finding's (status, resolved_at, fingerprint), if any.
fn flow_finding(db: &Database, project_id: &str) -> Option<(String, Option<String>, String)> {
    db.connection()
        .query_row(
            "SELECT status, resolved_at, fingerprint FROM findings \
             WHERE project_id = ?1 AND analyzer_key = 'security_flow' AND cwe = 'CWE-78'",
            params![project_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
}

/// Does the latest-run Security Graph show a live (unsanitized) CWE-78 flow?
fn graph_shows_live_cwe78(db: &Database, project_id: &str) -> bool {
    let g = build_graph(db.connection(), project_id, &GraphQuery::default()).unwrap();
    g.edges
        .iter()
        .any(|e| e.category == "taint" && e.cwe.as_deref() == Some("CWE-78") && !e.sanitized)
}

/// Is a fingerprint present in the shared OPEN findings list?
fn open_list_contains(db: &Database, project_id: &str, fingerprint: &str) -> bool {
    CodeSecurityService::new(db)
        .list_findings(project_id, Some("open"), 500)
        .unwrap()
        .iter()
        .any(|f| f.fingerprint == fingerprint)
}

fn evidence_count(db: &Database, finding_project: &str) -> i64 {
    db.connection()
        .query_row(
            "SELECT COUNT(*) FROM finding_evidence e \
             JOIN findings f ON f.id = e.finding_id \
             WHERE f.project_id = ?1 AND f.analyzer_key = 'security_flow'",
            params![finding_project],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn fixed_rung4_flow_is_closed_in_graph_and_shared_findings_then_reopens_on_regression() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let db = Database::open_in_memory().unwrap();
    let svc = ProjectIndexService::new(&db);

    // ---- Revision A: vulnerable ----
    write(root, VULNERABLE);
    let a = svc.index_project(root).unwrap();
    let (status_a, resolved_a, fingerprint) =
        flow_finding(&db, &a.project_id).expect("A records a security-flow CWE-78 finding");
    assert_eq!(status_a, "open", "A: the vulnerability is open");
    assert!(resolved_a.is_none(), "A: not resolved");
    assert!(
        open_list_contains(&db, &a.project_id, &fingerprint),
        "A: shared open list reports it"
    );
    assert!(
        graph_shows_live_cwe78(&db, &a.project_id),
        "A: graph shows the live flow"
    );
    let evidence_a = evidence_count(&db, &a.project_id);
    assert_eq!(evidence_a, 2, "A: source + sink evidence recorded");

    // ---- Revision B: fixed (sanitized) + rescan ----
    write(root, FIXED);
    let b = svc.index_project(root).unwrap();
    assert_ne!(a.run_id, b.run_id);
    // (1) Latest-run graph no longer shows the vulnerability.
    assert!(
        !graph_shows_live_cwe78(&db, &b.project_id),
        "B: graph shows no live CWE-78 flow"
    );
    // (2) Shared findings store no longer reports it as open — reconciled to resolved.
    let (status_b, resolved_b, fp_b) =
        flow_finding(&db, &b.project_id).expect("the finding row still exists (history preserved)");
    assert_eq!(fp_b, fingerprint, "same finding, stable fingerprint");
    assert_eq!(
        status_b, "resolved",
        "B: the fixed vulnerability is reconciled to resolved"
    );
    assert!(resolved_b.is_some(), "B: resolved_at is stamped");
    assert!(
        !open_list_contains(&db, &b.project_id, &fingerprint),
        "B: shared OPEN list no longer reports it"
    );
    // Historical evidence preserved (never deleted on closure).
    assert_eq!(
        evidence_count(&db, &b.project_id),
        2,
        "B: historical evidence preserved"
    );

    // ---- Revision C: the vulnerability is reintroduced + rescan ----
    write(root, VULNERABLE);
    let c = svc.index_project(root).unwrap();
    let (status_c, resolved_c, fp_c) =
        flow_finding(&db, &c.project_id).expect("C re-records the finding");
    assert_eq!(
        fp_c, fingerprint,
        "same stable fingerprint across the full lifecycle"
    );
    assert_eq!(status_c, "open", "C: a regression reopens the finding");
    assert!(resolved_c.is_none(), "C: resolved_at cleared on reopen");
    assert!(
        open_list_contains(&db, &c.project_id, &fingerprint),
        "C: shared open list reports it again"
    );
    assert!(
        graph_shows_live_cwe78(&db, &c.project_id),
        "C: graph shows the live flow again"
    );
}

#[test]
fn manual_false_positive_survives_a_fix_and_rescan() {
    // A finding a human marked as a false positive must never be auto-resolved by
    // reconciliation, even once its flow disappears — the manual state is durable.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let db = Database::open_in_memory().unwrap();
    let svc = ProjectIndexService::new(&db);

    write(root, VULNERABLE);
    let a = svc.index_project(root).unwrap();
    let (_, _, fingerprint) = flow_finding(&db, &a.project_id).expect("A finding");
    // Human triages it as a false positive.
    db.connection()
        .execute(
            "UPDATE findings SET status='false_positive' WHERE project_id=?1 AND fingerprint=?2",
            params![a.project_id, fingerprint],
        )
        .unwrap();

    // Fix the code and rescan — reconciliation runs but must not touch the manual state.
    write(root, FIXED);
    let _b = svc.index_project(root).unwrap();
    let (status, _, _) = flow_finding(&db, &a.project_id).expect("finding row preserved");
    assert_eq!(
        status, "false_positive",
        "manual review state is preserved across a fix+rescan"
    );
}
