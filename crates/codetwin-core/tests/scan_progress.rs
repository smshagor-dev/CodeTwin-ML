//! Live scan progress persistence, produced by the real `ProjectIndexService`.

use codetwin_core::{scan_progress, Database, ProjectIndexService};
use std::fs;
use std::sync::atomic::AtomicBool;

#[test]
fn incremental_rescan_progress_reports_reused_analysis_provenance() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("app.ts"),
        "export function run() { return 1; }",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    service.index_project(dir.path()).unwrap();
    // Rescan with no change: the file is unchanged and its analysis is reused.
    let rescan = service.index_project(dir.path()).unwrap();

    let page =
        scan_progress::page(db.connection(), &rescan.project_id, &rescan.run_id, 0, 2000).unwrap();
    let unchanged = page
        .events
        .iter()
        .find(|e| e.phase == "file_unchanged")
        .expect("rescan reports an unchanged file");
    // Provenance is explicit: reused, not freshly executed.
    assert_eq!(unchanged.disposition.as_deref(), Some("unchanged"));
    assert_eq!(unchanged.detail.as_deref(), Some("cached_analysis_reused"));
    // A reused file is never reported as freshly indexed in the same rescan.
    assert!(!page.events.iter().any(|e| e.phase == "file_indexed"));
    assert_eq!(page.events.last().unwrap().phase, "run_completed");
}

#[test]
fn cancelled_scan_progress_shows_failed_never_completed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    // Cancel before the walk starts.
    let cancel = AtomicBool::new(true);
    let result = service.index_project_with_cancel(dir.path(), &cancel);
    assert!(result.is_err(), "a cancelled scan returns an error");

    let run: String = db
        .connection()
        .query_row(
            "SELECT id FROM analysis_runs ORDER BY rowid DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let project: String = db
        .connection()
        .query_row(
            "SELECT project_id FROM analysis_runs WHERE id=?1",
            [&run],
            |r| r.get(0),
        )
        .unwrap();
    let page = scan_progress::page(db.connection(), &project, &run, 0, 2000).unwrap();
    let phases: Vec<&str> = page.events.iter().map(|e| e.phase.as_str()).collect();
    assert!(
        phases.contains(&"run_failed"),
        "a cancelled scan records run_failed"
    );
    assert!(
        !phases.contains(&"run_completed"),
        "a cancelled scan never appears completed"
    );
}

#[test]
fn scan_progress_is_recorded_ordered_terminal_and_run_scoped() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("app.ts"),
        "export function run() { return 1; }",
    )
    .unwrap();
    fs::write(dir.path().join("notes.txt"), "no native parser").unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let page = scan_progress::page(db.connection(), &a.project_id, &a.run_id, 0, 2000).unwrap();
    assert!(!page.events.is_empty(), "a scan records progress events");
    // Sequence is strictly increasing (ordered, monotonic).
    assert!(page.events.windows(2).all(|w| w[0].seq < w[1].seq));

    let phases: Vec<&str> = page.events.iter().map(|e| e.phase.as_str()).collect();
    assert_eq!(
        phases.first(),
        Some(&"discovery"),
        "first event is discovery"
    );
    assert_eq!(
        phases.last(),
        Some(&"run_completed"),
        "terminal event is completion"
    );
    assert!(
        phases.iter().any(|p| p.starts_with("file_")),
        "per-file events present"
    );
    assert!(phases.contains(&"inventory_persisted"));
    assert!(phases.contains(&"ledger_persisted"));
    assert!(phases.contains(&"coverage_validated"));
    // The current-progress snapshot is the completed event.
    let latest = scan_progress::latest(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .unwrap();
    assert_eq!(latest.phase, "run_completed");

    // Cursor paging: after the first event, only newer events come back.
    let first_seq = page.events[0].seq;
    let rest =
        scan_progress::page(db.connection(), &a.project_id, &a.run_id, first_seq, 2000).unwrap();
    assert!(rest.events.iter().all(|e| e.seq > first_seq));
    assert_eq!(rest.events.len(), page.events.len() - 1);

    // A second scan is a different run; its progress is isolated.
    fs::write(
        dir.path().join("app.ts"),
        "export function run() { return 2; }",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    assert_ne!(a.run_id, b.run_id);
    let page_b = scan_progress::page(db.connection(), &b.project_id, &b.run_id, 0, 2000).unwrap();
    assert!(!page_b.events.is_empty());
    // A's page is unchanged and never contains B's run.
    let page_a = scan_progress::page(db.connection(), &a.project_id, &a.run_id, 0, 2000).unwrap();
    assert_eq!(
        page_a.events.len(),
        page.events.len(),
        "A's event set is stable"
    );
    assert_eq!(page_a.run_id, a.run_id);
    assert_eq!(page_b.run_id, b.run_id);
}

#[test]
fn failed_scan_records_failed_not_completed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    // One good scan to learn the project id.
    let good = service.index_project(dir.path()).unwrap();

    // Break coverage persistence so the next scan fails after indexing.
    db.connection()
        .execute("DROP TABLE source_line_ledger", [])
        .unwrap();
    fs::write(dir.path().join("app.ts"), "export const x = 2;\n").unwrap();
    assert!(service.index_project(dir.path()).is_err());

    // The latest run must show a failed terminal phase, never completed.
    let failed_run: String = db
        .connection()
        .query_row(
            "SELECT id FROM analysis_runs WHERE project_id=?1 ORDER BY rowid DESC LIMIT 1",
            [&good.project_id],
            |r| r.get(0),
        )
        .unwrap();
    let page =
        scan_progress::page(db.connection(), &good.project_id, &failed_run, 0, 2000).unwrap();
    let phases: Vec<&str> = page.events.iter().map(|e| e.phase.as_str()).collect();
    assert!(
        phases.contains(&"run_failed"),
        "a failed scan records run_failed"
    );
    assert!(
        !phases.contains(&"run_completed"),
        "a failed scan never appears completed"
    );
}
