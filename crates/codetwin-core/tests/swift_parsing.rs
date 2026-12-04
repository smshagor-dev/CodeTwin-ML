//! Swift files are natively parsed by the real `ProjectIndexService` scan
//! (Stage 7), not dropped, and fall back to lexical coverage if parsing fails.

use codetwin_core::{Database, ProjectIndexService};
use std::fs;

fn swift_symbol_count(db: &Database, project_id: &str) -> i64 {
    db.connection()
        .query_row(
            "SELECT COUNT(*) FROM symbols s \
             JOIN files f ON f.id = s.file_id \
             WHERE f.project_id = ?1 AND f.language = 'Swift'",
            [project_id],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn real_scan_parses_swift_natively_and_records_symbols() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Service.swift"),
        "import Foundation\n\nfunc chargeCard(amount: Int) -> Bool {\n    return amount > 0\n}\n\nclass PaymentService {\n    func refund(id: String) {\n        process(id)\n    }\n}\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();

    // The file is recorded with the Swift language (not dropped / unknown).
    let lang: Option<String> = db
        .connection()
        .query_row(
            "SELECT language FROM files WHERE project_id = ?1 AND relative_path = 'Service.swift'",
            [&run.project_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        lang.as_deref(),
        Some("Swift"),
        "the .swift file is indexed as Swift"
    );

    // Native tree-sitter parsing extracted definition symbols.
    assert!(
        swift_symbol_count(&db, &run.project_id) > 0,
        "native Swift parsing should record at least one symbol"
    );
}
