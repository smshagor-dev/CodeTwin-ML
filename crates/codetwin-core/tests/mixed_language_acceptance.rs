//! End-to-end acceptance test (P0.7/P0.8): run the *real* indexing pipeline over
//! a mixed-language project and verify the universal-coverage invariants —
//! every file inventoried, every source line accounted for, unsupported
//! languages not silently dropped, lexical findings reaching the shared findings
//! database, per-language tiers reported honestly, and rescans not duplicating
//! findings. No simulated scan results: this drives `ProjectIndexService`.

use codetwin_core::line_ledger;
use codetwin_core::{Database, ProjectIndexService};
use std::fs;
use std::sync::atomic::AtomicBool;
use tempfile::tempdir;

#[test]
fn mixed_language_project_full_chain_acceptance() {
    let dir = tempdir().expect("tempdir");

    // Natively parsed languages (structural tier).
    fs::write(
        dir.path().join("api.ts"),
        "export function handler(req: Request) {\n  return req.body;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("main.go"),
        "package main\n\nfunc main() {}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("service.py"),
        "import os\n# refund handler\ndef refund(amount):\n    return amount\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("lib.rs"),
        "pub fn add(a: i32) -> i32 {\n    a + 1\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("util.c"),
        "#include <string.h>\nvoid f(char *d, char *s) { strcpy(d, s); }\n",
    )
    .unwrap();

    // Unsupported-language files (lexical tier) — Ruby carries a command-injection
    // lead; Assembly and the unknown file must still be inventoried.
    fs::write(
        dir.path().join("wallet.rb"),
        "def refund(amount)\n  system(\"pay \" + amount)\nend\n",
    )
    .unwrap();
    fs::write(dir.path().join("boot.asm"), "section .text\nmov eax, 1\n").unwrap();
    fs::write(dir.path().join("payload.qqq"), "unknown language content\n").unwrap();

    let db = Database::open_in_memory().expect("db");
    let service = ProjectIndexService::new(&db);
    let summary = service.index_project(dir.path()).expect("index");

    // --- Every source line is accounted for, nothing silently skipped. ---
    let coverage =
        line_ledger::coverage_for_run(db.connection(), &summary.project_id, &summary.run_id)
            .expect("coverage");
    assert!(
        coverage.is_fully_accounted(),
        "every line must be accounted exactly once: {coverage:?}"
    );
    assert!(
        coverage.files >= 8,
        "all 8 source files must have a per-line ledger, got {}",
        coverage.files
    );
    assert!(coverage.total_lines >= 15);

    // --- Per-language tiers reported honestly (native vs lexical vs unknown). ---
    let languages =
        line_ledger::language_coverage(db.connection(), &summary.project_id, &summary.run_id)
            .expect("language coverage");
    let has = |lang: &str, tier: &str| {
        languages
            .iter()
            .any(|l| l.language == lang && l.analysis_tier == tier)
    };
    // analysis_tier is the language's capability tier (native grammar vs lexical
    // fallback); the per-line disposition (structurally_analyzed) is a separate
    // axis recorded in the interval rows.
    assert!(has("Ruby", "lexical"), "Ruby is lexical: {languages:?}");
    assert!(has("Assembly", "lexical"), "Assembly is lexical");
    assert!(
        has("TypeScript", "native") || has("TypeScript TSX", "native"),
        "TypeScript has a native parser: {languages:?}"
    );
    assert!(has("C", "native"), "C has a native parser");
    assert!(
        languages.iter().any(|l| l.language == "Unknown"),
        "the unknown-language file must be inventoried, not dropped: {languages:?}"
    );

    // --- Lexical finding from the unsupported Ruby file reached the findings DB. ---
    let (finding_count, cwe): (i64, String) = db
        .connection()
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(cwe), '') FROM findings \
             WHERE project_id = ?1 AND analyzer_key = 'lexical_scan'",
            [&summary.project_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("findings query");
    assert!(
        finding_count >= 1,
        "the Ruby command-injection lead must reach the findings DB"
    );
    assert_eq!(cwe, "CWE-78");

    // The evidence carries the correct source path.
    let evidence_path: String = db
        .connection()
        .query_row(
            "SELECT e.uri FROM finding_evidence e JOIN findings f ON f.id = e.finding_id \
             WHERE f.project_id = ?1 AND f.analyzer_key = 'lexical_scan' LIMIT 1",
            [&summary.project_id],
            |row| row.get(0),
        )
        .expect("evidence");
    assert_eq!(evidence_path, "wallet.rb");

    // --- Rescan must not duplicate findings (stable fingerprints). ---
    let before: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE project_id = ?1",
            [&summary.project_id],
            |row| row.get(0),
        )
        .expect("count before");
    service.index_project(dir.path()).expect("rescan");
    let after: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE project_id = ?1",
            [&summary.project_id],
            |row| row.get(0),
        )
        .expect("count after");
    assert_eq!(before, after, "rescan must not duplicate findings");
}

#[test]
fn parse_errors_produce_partial_disposition_not_silent_skip() {
    let dir = tempdir().expect("tempdir");
    // Syntactically broken C: the native parser recovers with error nodes, so the
    // file parses "with errors" rather than cleanly.
    fs::write(
        dir.path().join("broken.c"),
        "int main( { ) return ;;; } garbage %%% (((\n",
    )
    .unwrap();

    let db = Database::open_in_memory().expect("db");
    let summary = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .expect("index");

    // The file is still inventoried and every line accounted for (not dropped).
    let coverage =
        line_ledger::coverage_for_run(db.connection(), &summary.project_id, &summary.run_id)
            .expect("coverage");
    assert!(coverage.is_fully_accounted());
    assert!(coverage.files >= 1);

    // Its code lines are recorded as partially_analyzed (parse errors), never as
    // semantically/structurally verified.
    let partial: i64 = db
        .connection()
        .query_row(
            "SELECT COALESCE(SUM(line_count), 0) FROM source_line_ledger \
             WHERE project_id = ?1 AND run_id = ?2 AND disposition = 'partially_analyzed'",
            [&summary.project_id, &summary.run_id],
            |row| row.get(0),
        )
        .expect("partial query");
    assert!(
        partial >= 1,
        "parse-error file's code lines must be partially_analyzed, not dropped or over-claimed"
    );
}

#[test]
fn cancelled_scan_never_reports_completed() {
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join("a.ts"), "export const x = 1;\n").unwrap();
    fs::write(dir.path().join("b.rb"), "puts 1\n").unwrap();

    let db = Database::open_in_memory().expect("db");
    let service = ProjectIndexService::new(&db);

    // Cancelled before it starts: the pipeline must fail closed.
    let cancel = AtomicBool::new(true);
    let result = service.index_project_with_cancel(dir.path(), &cancel);
    assert!(
        result.is_err(),
        "a cancelled scan must not return a completed summary"
    );

    // And it must never leave a run marked completed.
    let completed: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM analysis_runs WHERE status = 'completed'",
            [],
            |row| row.get(0),
        )
        .expect("count completed runs");
    assert_eq!(
        completed, 0,
        "a cancelled scan must not leave a completed run"
    );
}
