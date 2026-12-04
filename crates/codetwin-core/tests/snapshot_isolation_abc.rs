//! A/B/C snapshot isolation acceptance, driven through the real production
//! services (`ProjectIndexService` + `AssessmentJobs`), not fabricated results.
//!
//! Three source revisions of one project exercise route, finding, review, and
//! coverage isolation together: unchanged routes persist, deleted routes leave
//! only newer snapshots, modified routes keep their history, a historical
//! confirmed review never transfers to changed source, current findings never
//! inherit historical ones, and each assessment's stored coverage snapshot is
//! immutable.

use codetwin_core::{
    assessment_jobs::{AssessmentJobs, AssessmentPlanRequest},
    coverage_metrics, coverage_snapshot, route_snapshot, Database, ProjectIndexService,
};
use std::fs;

/// Write a self-contained Express route; `body` is the handler body.
fn route(dir: &std::path::Path, file: &str, method: &str, path: &str, body: &str) {
    fs::write(
        dir.join(file),
        format!(
            "const express = require(\"express\");\nconst app = express();\napp.{method}(\"{path}\", (req, res) => {{ {body} }});\n"
        ),
    )
    .unwrap();
}

fn plan(project: &str) -> AssessmentPlanRequest {
    AssessmentPlanRequest {
        project_id: project.into(),
        tools: vec!["code.sast".into()],
        max_files: 50,
        budget_seconds: 60,
    }
}

fn route_membership(db: &Database, project: &str, run: &str) -> Vec<(String, String)> {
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

fn member(ms: &[(String, String)], key: &str) -> Option<String> {
    ms.iter().find(|(k, _)| k == key).map(|(_, m)| m.clone())
}

fn confirmed(metrics: &coverage_metrics::CoverageMetrics) -> u64 {
    metrics
        .metrics
        .iter()
        .find(|m| m.id == "vulnerability_verification")
        .and_then(|m| m.details["confirmed_vulnerabilities"].as_u64())
        .unwrap_or(u64::MAX)
}

fn total_findings(metrics: &coverage_metrics::CoverageMetrics) -> u64 {
    metrics
        .metrics
        .iter()
        .find(|m| m.id == "vulnerability_verification")
        .and_then(|m| m.details["total_findings"].as_u64())
        .unwrap_or(u64::MAX)
}

#[test]
fn abc_snapshot_isolation_routes_findings_reviews_and_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let db = Database::open_in_memory().unwrap();
    let index = ProjectIndexService::new(&db);
    let jobs = AssessmentJobs::new(&db);

    // ===== Scan A: login (vulnerable eval), admin, refund =====
    route(root, "login.js", "post", "/login", "eval(req.body.cmd);");
    route(root, "admin.js", "get", "/admin", "res.json({ok:true});");
    route(
        root,
        "refund.js",
        "post",
        "/api/refund",
        "res.json({ok:true});",
    );
    let a = index.index_project(root).unwrap();
    let job_a = jobs
        .execute(&jobs.create_plan(plan(&a.project_id)).unwrap().id)
        .unwrap();
    assert_eq!(job_a.status, "completed", "assessment A completes");
    let index_a = job_a.index_run_id.clone().unwrap();
    let sast_a = job_a.steps.iter().find_map(|s| s.run_id.clone()).unwrap();

    // Route snapshot A: all three discovered.
    let a_routes = route_membership(&db, &a.project_id, &a.run_id);
    assert_eq!(a_routes.len(), 3);
    assert!(a_routes.iter().all(|(_, m)| m == "discovered"));

    // A real security finding exists for the eval in login.js; confirm it (a
    // human review scoped to A's analysis run).
    let finding_a: String = db
        .connection()
        .query_row(
            "SELECT id FROM findings WHERE project_id=?1 AND run_id=?2 AND category='security' LIMIT 1",
            rusqlite::params![a.project_id, sast_a],
            |r| r.get(0),
        )
        .expect("scan A produced a security finding");
    db.connection()
        .execute(
            "INSERT INTO security_finding_reviews(finding_id, project_id, scan_run_id, verdict, note) \
             VALUES (?1, ?2, ?3, 'confirmed', 'confirmed by reviewer')",
            rusqlite::params![finding_a, a.project_id, sast_a],
        )
        .unwrap();

    let snap_a_metrics_at_a = serde_json::to_string(
        &coverage_snapshot::load_for_assessment(db.connection(), &job_a.id)
            .unwrap()
            .unwrap()
            .metrics,
    )
    .unwrap();

    // ===== Scan B: login FIXED, admin unchanged, refund deleted, reports (new vuln) =====
    route(root, "login.js", "post", "/login", "res.json({ok:true});"); // eval removed
    fs::remove_file(root.join("refund.js")).unwrap();
    route(root, "reports.js", "get", "/reports", "eval(req.query.q);"); // new vuln
    let b = index.index_project(root).unwrap();
    let job_b = jobs
        .execute(&jobs.create_plan(plan(&b.project_id)).unwrap().id)
        .unwrap();
    assert_eq!(job_b.status, "completed");
    let index_b = job_b.index_run_id.clone().unwrap();
    let sast_b = job_b.steps.iter().find_map(|s| s.run_id.clone()).unwrap();
    assert_ne!(index_a, index_b);

    // Route snapshot B: admin unchanged, login modified (source changed), reports
    // discovered, refund gone — but refund still present in A's history.
    let b_routes = route_membership(&db, &b.project_id, &b.run_id);
    assert_eq!(
        member(&b_routes, "GET /admin").as_deref(),
        Some("unchanged")
    );
    assert_eq!(
        member(&b_routes, "POST /login").as_deref(),
        Some("modified")
    );
    assert_eq!(
        member(&b_routes, "GET /reports").as_deref(),
        Some("discovered")
    );
    assert!(
        member(&b_routes, "POST /api/refund").is_none(),
        "refund gone from B"
    );
    let a_routes_again = route_membership(&db, &a.project_id, &a.run_id);
    assert!(
        member(&a_routes_again, "POST /api/refund").is_some(),
        "refund preserved in A's history"
    );

    // Finding isolation: B's stored snapshot must NOT inherit A's login finding
    // nor A's confirmed review (the login vuln was fixed; its finding/review are
    // scoped to A's runs).
    let snap_b = coverage_snapshot::load_for_assessment(db.connection(), &job_b.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        confirmed(&snap_b.metrics),
        0,
        "B does not inherit A's confirmed review"
    );
    // B sees its own finding(s) only (the reports eval), not A's login finding.
    assert!(total_findings(&snap_b.metrics) >= 1);
    let b_has_login_finding: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE project_id=?1 AND run_id=?2 AND id=?3",
            rusqlite::params![b.project_id, sast_b, finding_a],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        b_has_login_finding, 0,
        "A's login finding is not attributed to B's run"
    );

    // The confirmed review IS correctly attributed to A's scope (live compute).
    let live_a = coverage_metrics::compute_scoped(
        db.connection(),
        &a.project_id,
        &index_a,
        &[index_a.as_str(), sast_a.as_str()],
    )
    .unwrap();
    assert_eq!(
        confirmed(&live_a),
        1,
        "A's scope still reflects its own confirmed review"
    );

    // ===== Scan C: admin modified (adds a vuln) =====
    route(root, "admin.js", "get", "/admin", "eval(req.query.x);");
    let c = index.index_project(root).unwrap();
    let job_c = jobs
        .execute(&jobs.create_plan(plan(&c.project_id)).unwrap().id)
        .unwrap();
    assert_eq!(job_c.status, "completed");

    // Route snapshot C: admin modified; login/reports carried unchanged.
    let c_routes = route_membership(&db, &c.project_id, &c.run_id);
    assert_eq!(member(&c_routes, "GET /admin").as_deref(), Some("modified"));
    assert_eq!(
        member(&c_routes, "POST /login").as_deref(),
        Some("unchanged")
    );
    // A's admin history is intact (discovered), unchanged by C.
    assert_eq!(
        member(
            &route_membership(&db, &a.project_id, &a.run_id),
            "GET /admin"
        )
        .as_deref(),
        Some("discovered"),
        "A's admin membership is immutable"
    );

    // Coverage snapshot immutability: A's stored metrics are byte-identical after
    // B and C, because history is read from the store, not recomputed.
    let snap_a_metrics_after_c = serde_json::to_string(
        &coverage_snapshot::load_for_assessment(db.connection(), &job_a.id)
            .unwrap()
            .unwrap()
            .metrics,
    )
    .unwrap();
    assert_eq!(
        snap_a_metrics_at_a, snap_a_metrics_after_c,
        "A's coverage snapshot is immutable across later scans"
    );
    // And the trigger rejects any direct rewrite.
    assert!(db
        .connection()
        .execute(
            "UPDATE coverage_snapshots SET metrics_json='{}' WHERE assessment_job_id=?1",
            [&job_a.id]
        )
        .is_err());
}
