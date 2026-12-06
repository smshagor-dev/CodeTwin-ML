//! Route snapshot isolation across incremental rescans (Phase 2, slice 2).
//!
//! Drives the real `ProjectIndexService` over an Express project across three
//! source revisions and asserts that each index run's route snapshot is an
//! accurate, immutable record: unchanged routes stay visible without a false
//! "re-analyzed" claim, deleted routes leave the current snapshot but remain in
//! their historical one, and modified routes gain a new representation while the
//! old one is preserved.

use codetwin_core::{route_snapshot, Database, ProjectIndexService};
use std::fs;

fn write_route(dir: &std::path::Path, file: &str, method: &str, path: &str, body: &str) {
    fs::write(
        dir.join(file),
        format!(
            "const express = require(\"express\");\nconst app = express();\napp.{method}(\"{path}\", (req, res) => {{ {body} }});\n"
        ),
    )
    .unwrap();
}

fn members(db: &Database, project: &str, run: &str) -> Vec<(String, String)> {
    route_snapshot::route_members(db.connection(), project, run)
        .unwrap()
        .into_iter()
        .map(|m| {
            (
                format!("{} {}", m.http_method, m.path_template),
                m.membership,
            )
        })
        .collect()
}

#[test]
fn route_snapshots_isolate_unchanged_deleted_and_modified_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);

    // ---- Scan A: login, admin, refund -------------------------------------
    write_route(root, "login.js", "post", "/login", "res.json({ok:true});");
    write_route(root, "admin.js", "get", "/admin", "res.json({ok:true});");
    write_route(
        root,
        "refund.js",
        "post",
        "/api/refund",
        "res.json({ok:true});",
    );
    let a = service.index_project(root).unwrap();

    let a_members = members(&db, &a.project_id, &a.run_id);
    assert_eq!(a_members.len(), 3, "scan A has three routes");
    assert!(a_members.iter().all(|(_, m)| m == "discovered"));
    assert_eq!(
        route_snapshot::route_count(db.connection(), &a.project_id, &a.run_id).unwrap(),
        3
    );
    let has = |ms: &[(String, String)], key: &str| ms.iter().any(|(k, _)| k == key);
    assert!(
        has(&a_members, "POST /login")
            && has(&a_members, "GET /admin")
            && has(&a_members, "POST /api/refund")
    );

    // ---- Scan B: keep login+admin, delete refund, add reports -------------
    fs::remove_file(root.join("refund.js")).unwrap();
    write_route(
        root,
        "reports.js",
        "get",
        "/reports",
        "res.json({ok:true});",
    );
    let b = service.index_project(root).unwrap();
    assert_ne!(a.run_id, b.run_id);

    let b_members = members(&db, &b.project_id, &b.run_id);
    assert_eq!(
        b_members.len(),
        3,
        "scan B has three routes (login, admin, reports)"
    );
    // Unchanged routes remain visible, marked unchanged (not re-analyzed).
    assert_eq!(
        b_members
            .iter()
            .find(|(k, _)| k == "POST /login")
            .map(|(_, m)| m.as_str()),
        Some("unchanged")
    );
    assert_eq!(
        b_members
            .iter()
            .find(|(k, _)| k == "GET /admin")
            .map(|(_, m)| m.as_str()),
        Some("unchanged")
    );
    // The new route appears only in B, marked discovered.
    assert_eq!(
        b_members
            .iter()
            .find(|(k, _)| k == "GET /reports")
            .map(|(_, m)| m.as_str()),
        Some("discovered")
    );
    // The deleted route is gone from B...
    assert!(
        !has(&b_members, "POST /api/refund"),
        "deleted route absent from B"
    );
    // ...but history is intact: A still shows all three, including refund.
    let a_again = members(&db, &a.project_id, &a.run_id);
    assert_eq!(a_again.len(), 3);
    assert!(
        has(&a_again, "POST /api/refund"),
        "deleted route preserved in A's history"
    );

    // ---- Scan C: modify login --------------------------------------------
    write_route(
        root,
        "login.js",
        "post",
        "/login",
        "res.json({ok:true, v:2});",
    );
    let c = service.index_project(root).unwrap();
    let c_members = members(&db, &c.project_id, &c.run_id);
    assert_eq!(
        c_members
            .iter()
            .find(|(k, _)| k == "POST /login")
            .map(|(_, m)| m.as_str()),
        Some("modified"),
        "a route whose source changed is marked modified"
    );
    // Admin/reports were not touched in C → carried forward unchanged.
    assert_eq!(
        c_members
            .iter()
            .find(|(k, _)| k == "GET /admin")
            .map(|(_, m)| m.as_str()),
        Some("unchanged")
    );
    // Historical representations are immutable: A still shows login as discovered.
    let a_final = members(&db, &a.project_id, &a.run_id);
    assert_eq!(
        a_final
            .iter()
            .find(|(k, _)| k == "POST /login")
            .map(|(_, m)| m.as_str()),
        Some("discovered"),
        "A's historical login membership is unchanged by later runs"
    );
}
