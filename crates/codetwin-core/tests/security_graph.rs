//! The security relationship graph (Stage 8) built from a real
//! `ProjectIndexService` scan: taint flows and authorization findings produced
//! by the scan surface in the graph, with accurate historical snapshots.

use codetwin_core::security_graph::{build_graph, list_graph_runs, GraphQuery};
use codetwin_core::{Database, ProjectIndexService};
use std::fs;

fn vulnerable_source() -> &'static str {
    // One handler with BOTH a taint flow (request.args -> os.system, CWE-78) and
    // a missing-authorization refund (authz).
    "from flask import request\nimport os\n\n@app.route('/refund')\ndef do_refund():\n    order = request.args.get('order')\n    os.system('refund ' + order)\n    process_refund(order)\n"
}

#[test]
fn graph_reflects_taint_and_authz_from_a_real_scan_with_history() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), vulnerable_source()).unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let g = build_graph(db.connection(), &a.project_id, &GraphQuery::default()).unwrap();
    assert_eq!(g.run_id, a.run_id, "default graph uses the latest scan run");

    // Taint flow is an edge carrying its CWE and evidence rung.
    let taint: Vec<_> = g.edges.iter().filter(|e| e.category == "taint").collect();
    assert!(
        !taint.is_empty(),
        "the request->os.system taint flow is an edge: {:?}",
        g.edges
    );
    assert!(
        taint
            .iter()
            .any(|e| e.cwe.as_deref() == Some("CWE-78") && e.evidence_rung == Some(4)),
        "the command-injection flow is CWE-78 at rung 4: {taint:?}"
    );

    // Authorization finding is anchored on the handler file node.
    let node = g
        .nodes
        .iter()
        .find(|n| n.id == "file:app.py")
        .expect("app.py node");
    assert!(
        node.finding_count >= 1,
        "authz finding anchored at app.py: {node:?}"
    );
    assert!(
        node.findings
            .iter()
            .any(|f| f.class == "missing_authorization"
                && f.sensitive_operation.as_deref() == Some("refund")),
        "the unguarded refund is a missing_authorization finding: {:?}",
        node.findings
    );
    assert!(g.summary.authz_findings >= 1 && g.summary.taint_edges >= 1);

    // Rescan B: sanitize the taint (fix the command injection) but leave the
    // refund unguarded — the new snapshot has no live CWE-78 edge yet still
    // carries the authorization finding (so it is a distinct graph-bearing run).
    fs::write(
        dir.path().join("app.py"),
        "from flask import request\nimport os\nimport shlex\n\n@app.route('/refund')\ndef do_refund():\n    order = shlex.quote(request.args.get('order'))\n    os.system('refund ' + order)\n    process_refund(order)\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let gb = build_graph(db.connection(), &b.project_id, &GraphQuery::default()).unwrap();
    assert_eq!(gb.run_id, b.run_id);
    assert!(
        gb.edges
            .iter()
            .all(|e| e.cwe.as_deref() != Some("CWE-78") || e.sanitized),
        "run B has no live CWE-78 taint edge after sanitizing: {:?}",
        gb.edges
    );

    // Historical run A is immutable — the graph for run A still shows the vuln.
    let ga = build_graph(
        db.connection(),
        &a.project_id,
        &GraphQuery {
            run_id: Some(a.run_id.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        ga.edges.iter().any(|e| e.cwe.as_deref() == Some("CWE-78")),
        "run A snapshot is unchanged"
    );

    // Run selection lists both runs, newest first.
    let runs = list_graph_runs(db.connection(), &a.project_id).unwrap();
    assert!(runs.len() >= 2, "both runs carry graph data: {runs:?}");
    assert_eq!(runs[0].run_id, b.run_id, "newest run first");
}

#[test]
fn category_filter_through_the_real_graph_api() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), vulnerable_source()).unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();

    // Only authz requested → no taint edges, but the authz finding is present.
    let q = GraphQuery {
        categories: Some(vec!["authz".to_string()]),
        ..Default::default()
    };
    let g = build_graph(db.connection(), &run.project_id, &q).unwrap();
    assert!(
        g.edges.iter().all(|e| e.category != "taint"),
        "taint excluded by filter"
    );
    assert!(g.summary.authz_findings >= 1, "authz still included");
}
