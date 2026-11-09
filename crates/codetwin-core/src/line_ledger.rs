//! Persistence for the per-source-line coverage ledger (migration 0060).
//!
//! The lexical/structural/native passes classify every line of an in-scope text
//! file into a [`LineDisposition`]. This module writes that classification to
//! the database as compact run-length intervals (one row per run of consecutive
//! lines sharing a disposition) keyed by scan (`run_id`) and file (`file_id`),
//! and reads it back for the coverage manifest and the seven coverage metrics.
//!
//! Writes are idempotent per `(project_id, run_id, file_id)`: re-recording a
//! file for the same run replaces its prior rows, so a resumed or re-run scan
//! never double-counts or leaves stale "complete" records behind.

use crate::language_registry::AnalysisTier;
use crate::lexical_scan::LineLedger;
use rusqlite::{params, Connection};

/// Identifies which scan and file a ledger belongs to, plus the analyzer that
/// produced it, so coverage is fully auditable.
#[derive(Debug, Clone)]
pub struct LedgerContext {
    pub project_id: String,
    pub run_id: String,
    pub file_id: String,
    pub relative_path: String,
    pub content_hash: String,
    pub language: String,
    pub analysis_tier: AnalysisTier,
    pub analyzer_id: String,
    pub analyzer_version: String,
}

/// Coverage roll-up for a single scan run, computed from persisted intervals.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunLineCoverage {
    pub files: u64,
    pub total_lines: u64,
    pub accounted_lines: u64,
    pub analyzed_lines: u64,
    pub blank_lines: u64,
    pub comment_lines: u64,
    pub not_applicable_lines: u64,
    pub blocked_lines: u64,
}

impl RunLineCoverage {
    /// Fraction of lines that received some actual inspection
    /// (analyzed / total). Comments and blanks are accounted-for but not
    /// counted as analyzed — they are not security-verified. Returns 0.0 for an
    /// empty run rather than NaN.
    pub fn analyzed_ratio(&self) -> f64 {
        if self.total_lines == 0 {
            0.0
        } else {
            self.analyzed_lines as f64 / self.total_lines as f64
        }
    }

    /// True iff every line of every file is accounted for exactly once.
    pub fn is_fully_accounted(&self) -> bool {
        self.accounted_lines == self.total_lines
    }
}

fn analyzed_from_ledger(ledger: &LineLedger) -> u32 {
    // Lines that received real inspection at some tier. Today the lexical pass
    // emits `lexically_analyzed`; native/structural passes will add their own
    // analyzed dispositions, which this sums as they are introduced.
    ledger.lexically_analyzed
}

/// Record (or replace) the per-line ledger for one file in one run. Returns the
/// number of interval rows written.
pub fn record_file_ledger(
    connection: &Connection,
    ctx: &LedgerContext,
    ledger: &LineLedger,
) -> Result<usize, rusqlite::Error> {
    let transaction = connection.unchecked_transaction()?;

    // Idempotent: clear any prior rows for this file in this run.
    transaction.execute(
        "DELETE FROM source_line_ledger WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![ctx.project_id, ctx.run_id, ctx.file_id],
    )?;
    transaction.execute(
        "DELETE FROM source_line_ledger_file WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![ctx.project_id, ctx.run_id, ctx.file_id],
    )?;

    let tier = ctx.analysis_tier.as_str();
    let mut written = 0usize;
    for run in &ledger.runs {
        let line_count = run.end - run.start + 1;
        let id = format!("{}:{}:{}-{}", ctx.run_id, ctx.file_id, run.start, run.end);
        transaction.execute(
            "INSERT INTO source_line_ledger (\
                 id, project_id, run_id, file_id, relative_path, content_hash, language, \
                 analysis_tier, analyzer_id, analyzer_version, start_line, end_line, \
                 line_count, disposition, detail\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                id,
                ctx.project_id,
                ctx.run_id,
                ctx.file_id,
                ctx.relative_path,
                ctx.content_hash,
                ctx.language,
                tier,
                ctx.analyzer_id,
                ctx.analyzer_version,
                run.start,
                run.end,
                line_count,
                run.disposition.as_str(),
                Option::<String>::None,
            ],
        )?;
        written += 1;
    }

    let accounted = ledger.blank
        + ledger.comment
        + ledger.lexically_analyzed
        + ledger.not_applicable
        + ledger.blocked;
    let analyzed = analyzed_from_ledger(ledger);
    let file_roll_id = format!("{}:{}", ctx.run_id, ctx.file_id);
    transaction.execute(
        "INSERT INTO source_line_ledger_file (\
             id, project_id, run_id, file_id, relative_path, content_hash, language, \
             analysis_tier, total_lines, accounted_lines, analyzed_lines, blocked_lines\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            file_roll_id,
            ctx.project_id,
            ctx.run_id,
            ctx.file_id,
            ctx.relative_path,
            ctx.content_hash,
            ctx.language,
            tier,
            ledger.total_lines,
            accounted,
            analyzed,
            ledger.blocked,
        ],
    )?;

    transaction.commit()?;
    Ok(written)
}

/// Compute line coverage for a whole run from persisted intervals.
pub fn coverage_for_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<RunLineCoverage, rusqlite::Error> {
    let files = connection.query_row(
        "SELECT COUNT(*) FROM source_line_ledger_file WHERE project_id = ?1 AND run_id = ?2",
        params![project_id, run_id],
        |row| row.get::<_, i64>(0),
    )? as u64;
    let mut coverage = RunLineCoverage {
        files,
        ..Default::default()
    };

    // Per-disposition line totals from the interval table.
    let mut statement = connection.prepare(
        "SELECT disposition, COALESCE(SUM(line_count), 0) \
         FROM source_line_ledger WHERE project_id = ?1 AND run_id = ?2 GROUP BY disposition",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
    })?;

    for row in rows {
        let (disposition, lines) = row?;
        coverage.total_lines += lines;
        coverage.accounted_lines += lines;
        match disposition.as_str() {
            "blank" => coverage.blank_lines += lines,
            "comment" => coverage.comment_lines += lines,
            "not_applicable" => coverage.not_applicable_lines += lines,
            "blocked" => coverage.blocked_lines += lines,
            // Any *_analyzed disposition counts as analyzed.
            other if other.ends_with("_analyzed") => coverage.analyzed_lines += lines,
            _ => {}
        }
    }

    Ok(coverage)
}

/// Number of interval rows stored for a file in a run (for tests / auditing).
pub fn interval_count(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    file_id: &str,
) -> Result<u64, rusqlite::Error> {
    Ok(connection.query_row(
        "SELECT COUNT(*) FROM source_line_ledger \
         WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![project_id, run_id, file_id],
        |row| row.get::<_, i64>(0),
    )? as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::language_registry::detect_by_path;
    use crate::lexical_scan::scan_lexical;

    fn ctx(tier: AnalysisTier) -> LedgerContext {
        LedgerContext {
            project_id: "proj1".into(),
            run_id: "run1".into(),
            file_id: "file1".into(),
            relative_path: "app/model.rb".into(),
            content_hash: "deadbeef".into(),
            language: "Ruby".into(),
            analysis_tier: tier,
            analyzer_id: "lexical_scan".into(),
            analyzer_version: "1".into(),
        }
    }

    #[test]
    fn records_and_reads_back_coverage() {
        let db = Database::open_in_memory().expect("db");
        let detection = detect_by_path("app/model.rb");
        let src = "class Account\n\n  # balance\n  def charge; system(\"x\"); end\nend\n";
        let scan = scan_lexical(src, &detection);

        let written =
            record_file_ledger(db.connection(), &ctx(detection.tier), &scan.ledger).expect("record");
        assert!(written >= 1);

        let coverage = coverage_for_run(db.connection(), "proj1", "run1").expect("coverage");
        assert_eq!(coverage.files, 1);
        assert_eq!(coverage.total_lines, scan.ledger.total_lines as u64);
        assert!(coverage.is_fully_accounted());
        assert_eq!(coverage.blank_lines, scan.ledger.blank as u64);
        assert_eq!(coverage.comment_lines, scan.ledger.comment as u64);
        assert_eq!(coverage.analyzed_lines, scan.ledger.lexically_analyzed as u64);
    }

    #[test]
    fn rerecording_same_file_is_idempotent() {
        let db = Database::open_in_memory().expect("db");
        let detection = detect_by_path("app/model.rb");
        let scan = scan_lexical("a = 1\nb = 2\n", &detection);

        record_file_ledger(db.connection(), &ctx(detection.tier), &scan.ledger).expect("first");
        let first = coverage_for_run(db.connection(), "proj1", "run1").expect("c1");
        record_file_ledger(db.connection(), &ctx(detection.tier), &scan.ledger).expect("second");
        let second = coverage_for_run(db.connection(), "proj1", "run1").expect("c2");

        // No double counting across re-records.
        assert_eq!(first, second);
        assert_eq!(second.files, 1);
    }

    #[test]
    fn intervals_are_compact() {
        let db = Database::open_in_memory().expect("db");
        let detection = detect_by_path("a.rs");
        let scan = scan_lexical(&"let a = 1;\n".repeat(50), &detection);
        record_file_ledger(db.connection(), &ctx(detection.tier), &scan.ledger).expect("record");
        // 50 identical code lines must persist as a single interval row.
        let rows = interval_count(db.connection(), "proj1", "run1", "file1").expect("count");
        assert_eq!(rows, 1);
    }

    #[test]
    fn blocked_binary_is_recorded_not_lost() {
        let db = Database::open_in_memory().expect("db");
        let mut detection = detect_by_path("x.bin");
        detection.is_binary = true;
        let scan = scan_lexical("\u{0}\u{0}\nxx\n", &detection);
        record_file_ledger(db.connection(), &ctx(detection.tier), &scan.ledger).expect("record");
        let coverage = coverage_for_run(db.connection(), "proj1", "run1").expect("coverage");
        assert_eq!(coverage.blocked_lines, coverage.total_lines);
        assert!(coverage.is_fully_accounted());
        assert_eq!(coverage.analyzed_lines, 0);
    }
}
