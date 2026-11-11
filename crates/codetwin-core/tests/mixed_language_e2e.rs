//! Stage 9 — a single mixed-language project exercising every cross-boundary
//! analyzer at once (FFI, REST, taint, authorization) through the REAL
//! `ProjectIndexService`, then read back through the Stage-8 security graph.
//!
//! It also measures honest precision/recall over a small labeled set that pairs
//! each vulnerable construct with a secure control in its own file, so a false
//! positive on a control is directly observable.

use codetwin_core::security_graph::{build_graph, GraphQuery, SecurityGraph};
use codetwin_core::{Database, ProjectIndexService};
use std::fs;
use std::path::Path;

fn write(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

/// Build the mixed-language fixture; returns the project root.
fn build_fixture(root: &Path) {
    // ---- FFI: Rust imports a C symbol defined in the project (resolved) and a
    //      missing one (unresolved, never invented). ----
    write(
        root,
        "src/lib.rs",
        "#[link(name = \"crypto\")]\nextern \"C\" {\n    fn encrypt(x: i32) -> i32;\n    fn missing_symbol(x: i32) -> i32;\n}\n\n#[no_mangle]\npub extern \"C\" fn rust_entry(x: i32) -> i32 { x + 1 }\n",
    );
    write(root, "native/crypto.c", "int encrypt(int x) {\n  return x ^ 7;\n}\n");

    // ---- REST: a TS gateway calls a Python FastAPI route (resolved) and an
    //      external API (unresolved). ----
    write(
        root,
        "services/api.py",
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get(\"/users/{id}\")\ndef get_user(id: int):\n    return {\"id\": id}\n\n@app.post(\"/refund\")\ndef do_refund(order_id):\n    process_refund(order_id)\n",
    );
    write(
        root,
        "web/gateway.ts",
        "export async function loadUser(id: string) {\n  const r = await fetch(`/users/${id}`);\n  const ext = await fetch('https://api.github.com/x');\n  return r;\n}\n\nexport function runCmd(req: any) {\n  const child_process = require('child_process');\n  const cmd = req.query.cmd;\n  child_process.exec(cmd);\n}\n",
    );

    // ---- Taint: a vulnerable Python command injection vs a secure (sanitized)
    //      control in its OWN file (a false positive on it is observable). ----
    write(
        root,
        "jobs/vuln.py",
        "from flask import request\nimport os\n\ndef run_cmd():\n    cmd = request.args.get('cmd')\n    os.system(cmd)\n",
    );
    write(
        root,
        "jobs/secure.py",
        "from flask import request\nimport os\nimport shlex\n\ndef safe_cmd():\n    cmd = shlex.quote(request.args.get('cmd'))\n    os.system(cmd)\n",
    );

    // ---- Authorization: Rails inheritance (authenticated base, refund
    //      authorized, payout authentication-only) + a guarded Python control. ----
    write(
        root,
        "app/controllers/application_controller.rb",
        "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
    );
    write(
        root,
        "app/controllers/payments_controller.rb",
        "class PaymentsController < ApplicationController\n  before_action :require_admin, only: [:refund]\n\n  def refund\n    process_refund(params[:id])\n  end\n\n  def payout\n    issue_payout(params[:id])\n  end\nend\n",
    );
    write(
        root,
        "secure_admin.py",
        "@admin_required\ndef grant():\n    make_admin(request.args.get('uid'))\n",
    );
}

fn taint_edges(graph: &SecurityGraph) -> Vec<&codetwin_core::security_graph::GraphEdge> {
    graph.edges.iter().filter(|e| e.category == "taint").collect()
}

#[test]
fn mixed_language_project_exercises_every_boundary_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    build_fixture(dir.path());

    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
    let g = build_graph(db.connection(), &run.project_id, &GraphQuery::default()).unwrap();

    // Every boundary category is represented.
    assert!(g.summary.ffi_edges >= 1, "FFI edges present: {:?}", g.summary);
    assert!(g.summary.rest_edges >= 1, "REST edges present: {:?}", g.summary);
    assert!(g.summary.taint_edges >= 2, "python + js taint flows present: {:?}", g.summary);
    assert!(g.summary.authz_findings >= 1, "authorization findings present: {:?}", g.summary);

    // FFI: the Rust import of a defined C symbol resolves to the C file.
    assert!(
        g.edges.iter().any(|e| e.category == "ffi"
            && e.resolution_state.as_deref() == Some("resolved")
            && e.target_path.as_deref() == Some("native/crypto.c")),
        "resolved Rust→C FFI edge: {:?}",
        g.edges.iter().filter(|e| e.category == "ffi").collect::<Vec<_>>()
    );
    // FFI: the missing symbol stays unresolved (external node, no invented target).
    assert!(
        g.edges.iter().any(|e| e.category == "ffi" && e.resolution_state.as_deref() == Some("unresolved")),
        "the missing C symbol is an unresolved FFI edge"
    );

    // REST: the /users/{id} client call resolves to the FastAPI route; the
    // external github call is unresolved (never invented).
    assert!(
        g.edges.iter().any(|e| e.category == "rest" && e.resolution_state.as_deref() == Some("resolved")),
        "resolved REST edge to the FastAPI route"
    );
    assert!(
        g.edges.iter().any(|e| e.category == "rest" && e.resolution_state.as_deref() == Some("unresolved")),
        "the external API call is an unresolved REST edge"
    );

    // ---- Precision / recall over a labeled set (vulnerable vs secure control) ----
    let taint = taint_edges(&g);
    // Vulnerable taint recall: python os.system + js exec, both CWE-78.
    let py_taint = taint.iter().any(|e| e.source_path == "jobs/vuln.py" && e.cwe.as_deref() == Some("CWE-78"));
    let js_taint = taint.iter().any(|e| e.source_path == "web/gateway.ts" && e.cwe.as_deref() == Some("CWE-78"));
    assert!(py_taint, "python command-injection detected: {taint:?}");
    assert!(js_taint, "js command-injection detected: {taint:?}");
    // Precision: the sanitized control must NOT appear as a live taint edge.
    let secure_fp = taint.iter().any(|e| e.source_path == "jobs/secure.py" && !e.sanitized);
    assert!(!secure_fp, "the sanitized handler must not be a live taint edge (false positive)");

    // Authorization recall: the unguarded /refund is flagged.
    let authz_nodes: Vec<_> = g
        .nodes
        .iter()
        .flat_map(|n| n.findings.iter())
        .collect();
    let refund_flagged = authz_nodes
        .iter()
        .any(|f| f.file == "services/api.py" && f.class == "missing_authorization");
    assert!(refund_flagged, "the unguarded refund route is a missing_authorization finding: {authz_nodes:?}");
    // Rails payout inherits authentication only → authentication_only (not missing).
    let payout_authn_only = authz_nodes
        .iter()
        .any(|f| f.file == "app/controllers/payments_controller.rb" && f.class == "authentication_only");
    assert!(payout_authn_only, "Rails payout is authentication_only: {authz_nodes:?}");
    // Precision: the @admin_required Python control is NOT flagged.
    let secure_admin_fp = authz_nodes.iter().any(|f| f.file == "secure_admin.py");
    assert!(!secure_admin_fp, "a guarded admin handler must not be flagged (false positive)");
    // Precision: the authorized Rails refund (require_admin, only: [:refund]) is
    // NOT flagged — any refund finding on that controller is a false positive.
    let rails_refund_fp = authz_nodes
        .iter()
        .any(|f| f.file == "app/controllers/payments_controller.rb" && f.sensitive_operation.as_deref() == Some("refund"));
    assert!(!rails_refund_fp, "the authorized Rails refund must not be flagged (false positive)");

    // Aggregate precision/recall over the labeled set.
    // Vulnerable (4): py taint, js taint, refund authz, payout authn-only.
    // Secure controls (3): jobs/secure.py, secure_admin.py, authorized Rails refund.
    let tp = [py_taint, js_taint, refund_flagged, payout_authn_only]
        .iter()
        .filter(|x| **x)
        .count();
    let fp = [secure_fp, secure_admin_fp, rails_refund_fp].iter().filter(|x| **x).count();
    let precision = tp as f64 / (tp + fp) as f64;
    let recall = tp as f64 / 4.0;
    assert_eq!(fp, 0, "no false positives on any secure control");
    assert!((precision - 1.0).abs() < f64::EPSILON, "precision = {precision}");
    assert!(recall >= 0.75, "recall = {recall} (tp={tp})");
}
