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
use rusqlite::{params, Connection, OptionalExtension};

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

/// Record (or replace) the per-line ledger for one file in one run. Returns the
/// number of interval rows written.
pub fn record_file_ledger(
    connection: &Connection,
    ctx: &LedgerContext,
    ledger: &LineLedger,
) -> Result<usize, rusqlite::Error> {
    // Participate in a caller's transaction when one is already open (the
    // streaming promotion wraps an entire run in one transaction and calls this);
    // only open our own when invoked standalone. `unchecked_transaction` issues
    // BEGIN, which SQLite rejects inside an existing transaction.
    let owned_tx = if connection.is_autocommit() {
        Some(connection.unchecked_transaction()?)
    } else {
        None
    };
    let transaction: &Connection = owned_tx.as_deref().unwrap_or(connection);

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

    let accounted = ledger.accounted();
    let analyzed = ledger.analyzed();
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

    if let Some(tx) = owned_tx {
        tx.commit()?;
    }
    Ok(written)
}

/// A prior run's ledger for a file, surfaced so an incremental rescan can decide
/// whether the cached analysis may be reused. The caller is responsible for
/// verifying that the content hash and analyzer version still match before reuse.
#[derive(Debug, Clone)]
pub struct ReusableLedger {
    /// The run that originally produced (or last carried) this file's ledger.
    pub source_run_id: String,
    pub content_hash: String,
    pub analyzer_id: String,
    pub analyzer_version: String,
}

/// Find the most recent prior run's ledger for a file, excluding `current_run_id`.
/// Returns the metadata needed to decide reuse; `None` when the file has never
/// been ledgered. Reuse itself (and the hash/version checks that gate it) is the
/// caller's decision — this only locates the candidate.
pub fn find_reusable_ledger(
    connection: &Connection,
    project_id: &str,
    file_id: &str,
    current_run_id: &str,
) -> Result<Option<ReusableLedger>, rusqlite::Error> {
    connection
        .query_row(
            "SELECT run_id, content_hash, analyzer_id, analyzer_version \
             FROM source_line_ledger \
             WHERE project_id = ?1 AND file_id = ?2 AND run_id != ?3 \
             ORDER BY created_at DESC, run_id DESC LIMIT 1",
            params![project_id, file_id, current_run_id],
            |row| {
                Ok(ReusableLedger {
                    source_run_id: row.get(0)?,
                    content_hash: row.get(1)?,
                    analyzer_id: row.get(2)?,
                    analyzer_version: row.get(3)?,
                })
            },
        )
        .optional()
}

/// Copy a file's ledger from `source_run_id` into `target_run_id`, marking the
/// copied rows as **reused** (not re-executed) and preserving the originating
/// run and the original analysis timestamp. Used on an incremental rescan for an
/// unchanged file whose cached analysis is still valid, so the new run has
/// complete, run-scoped accounting without the ledger claiming the analyzer ran
/// again. Idempotent for the target run. Returns the number of interval rows
/// copied.
pub fn copy_file_ledger_forward(
    connection: &Connection,
    project_id: &str,
    file_id: &str,
    source_run_id: &str,
    target_run_id: &str,
) -> Result<usize, rusqlite::Error> {
    // Participate in a caller's transaction when one is already open; only open
    // our own when invoked standalone (see `record_file_ledger`).
    let owned_tx = if connection.is_autocommit() {
        Some(connection.unchecked_transaction()?)
    } else {
        None
    };
    let transaction: &Connection = owned_tx.as_deref().unwrap_or(connection);

    // Idempotent: clear any prior rows for this file in the target run.
    transaction.execute(
        "DELETE FROM source_line_ledger WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![project_id, target_run_id, file_id],
    )?;
    transaction.execute(
        "DELETE FROM source_line_ledger_file WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![project_id, target_run_id, file_id],
    )?;

    // Copy interval rows verbatim (original analyzer id/version/hash/dispositions
    // preserved), re-keyed to the target run and flagged provenance='reused'.
    let copied = transaction.execute(
        "INSERT INTO source_line_ledger (\
             id, project_id, run_id, file_id, relative_path, content_hash, language, \
             analysis_tier, analyzer_id, analyzer_version, start_line, end_line, \
             line_count, disposition, detail, provenance, source_run_id) \
         SELECT printf('%s:%s:%d-%d', ?4, file_id, start_line, end_line), project_id, ?4, \
             file_id, relative_path, content_hash, language, analysis_tier, analyzer_id, \
             analyzer_version, start_line, end_line, line_count, disposition, detail, \
             'reused', run_id \
         FROM source_line_ledger \
         WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![project_id, source_run_id, file_id, target_run_id],
    )?;

    // Copy the per-file roll-up, preserving the original analysis timestamp.
    transaction.execute(
        "INSERT INTO source_line_ledger_file (\
             id, project_id, run_id, file_id, relative_path, content_hash, language, \
             analysis_tier, total_lines, accounted_lines, analyzed_lines, blocked_lines, \
             provenance, source_run_id, analyzed_at) \
         SELECT printf('%s:%s', ?4, file_id), project_id, ?4, file_id, relative_path, \
             content_hash, language, analysis_tier, total_lines, accounted_lines, \
             analyzed_lines, blocked_lines, 'reused', run_id, created_at \
         FROM source_line_ledger_file \
         WHERE project_id = ?1 AND run_id = ?2 AND file_id = ?3",
        params![project_id, source_run_id, file_id, target_run_id],
    )?;

    if let Some(tx) = owned_tx {
        tx.commit()?;
    }
    Ok(copied)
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

/// Per-language, per-tier coverage roll-up for one run — the analysis-limitation
/// view the AI agents consume to understand what was and was not deeply analyzed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageCoverage {
    pub language: String,
    pub analysis_tier: String,
    pub files: u64,
    pub total_lines: u64,
    pub analyzed_lines: u64,
    pub blocked_lines: u64,
}

/// The most recent run id that has a persisted line ledger for this project.
pub fn latest_run_id(
    connection: &Connection,
    project_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    // `created_at` is `datetime('now')` (second granularity), so two scans in the
    // same second tie. The tiebreak MUST be monotonic with insertion order, or
    // "latest" can resolve to an older run: `run_id` is a content/hash id (not
    // time-ordered), so it is wrong here. `rowid` increases with every insert and
    // a later run's ledger rows are all inserted after an earlier run's, so
    // `rowid DESC` deterministically returns the most-recently-written run.
    connection
        .query_row(
            "SELECT run_id FROM source_line_ledger_file WHERE project_id = ?1 \
             ORDER BY created_at DESC, rowid DESC LIMIT 1",
            params![project_id],
            |row| row.get::<_, String>(0),
        )
        .map(Some)
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
}

/// Coverage grouped by language and analysis tier, so a caller can see, e.g.,
/// "Rust: native, 40 files" versus "COBOL: lexical, 3 files" — the per-language
/// semantic-analysis limitation, not a single misleading percentage.
pub fn language_coverage(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<LanguageCoverage>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT language, analysis_tier, COUNT(*), \
                COALESCE(SUM(total_lines), 0), COALESCE(SUM(analyzed_lines), 0), \
                COALESCE(SUM(blocked_lines), 0) \
         FROM source_line_ledger_file \
         WHERE project_id = ?1 AND run_id = ?2 \
         GROUP BY language, analysis_tier \
         ORDER BY SUM(total_lines) DESC, language",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok(LanguageCoverage {
            language: row.get(0)?,
            analysis_tier: row.get(1)?,
            files: row.get::<_, i64>(2)? as u64,
            total_lines: row.get::<_, i64>(3)? as u64,
            analyzed_lines: row.get::<_, i64>(4)? as u64,
            blocked_lines: row.get::<_, i64>(5)? as u64,
        })
    })?;
    rows.collect()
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

        let written = record_file_ledger(db.connection(), &ctx(detection.tier), &scan.ledger)
            .expect("record");
        assert!(written >= 1);

        let coverage = coverage_for_run(db.connection(), "proj1", "run1").expect("coverage");
        assert_eq!(coverage.files, 1);
        assert_eq!(coverage.total_lines, scan.ledger.total_lines as u64);
        assert!(coverage.is_fully_accounted());
        assert_eq!(coverage.blank_lines, scan.ledger.blank as u64);
        assert_eq!(coverage.comment_lines, scan.ledger.comment as u64);
        assert_eq!(
            coverage.analyzed_lines,
            scan.ledger.lexically_analyzed as u64
        );
    }

    #[test]
    fn latest_run_id_breaks_created_at_ties_by_insertion_order_not_hash() {
        // Two runs with an IDENTICAL created_at (datetime('now') is second-grained,
        // so rapid rescans collide). The later run is inserted with a
        // lexicographically-SMALLER run_id, so the old `run_id DESC` tiebreak would
        // wrongly return the earlier run. `latest_run_id` must return the
        // most-recently-WRITTEN run (monotonic rowid), i.e. the later insert.
        let db = Database::open_in_memory().expect("db");
        let conn = db.connection();
        conn.execute_batch(
            "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');",
        )
        .unwrap();
        let insert = |run: &str| {
            conn.execute(
                "INSERT INTO source_line_ledger_file(id,project_id,run_id,file_id,relative_path,content_hash,language,analysis_tier,total_lines,accounted_lines,analyzed_lines,blocked_lines,created_at) \
                 VALUES (?1,'p',?2,'f','a.py','h','Python','native',1,1,1,0,'2026-01-01T00:00:00Z')",
                params![format!("lf_{run}"), run],
            )
            .unwrap();
        };
        // Insert the EARLIER run with the GREATER run_id, then the LATER run with
        // the SMALLER run_id — same created_at for both.
        insert("zzz_earlier");
        insert("aaa_later");
        assert_eq!(
            latest_run_id(conn, "p").unwrap().as_deref(),
            Some("aaa_later"),
            "latest must be the most-recently-written run, not the hash-greater one"
        );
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

    #[test]
    fn language_coverage_and_latest_run_id_expose_per_language_tiers() {
        let db = Database::open_in_memory().expect("db");
        let rb = LedgerContext {
            project_id: "p".into(),
            run_id: "r1".into(),
            file_id: "f1".into(),
            relative_path: "a.rb".into(),
            content_hash: "h1".into(),
            language: "Ruby".into(),
            analysis_tier: AnalysisTier::Lexical,
            analyzer_id: "lexical_scan".into(),
            analyzer_version: "1".into(),
        };
        let ts = LedgerContext {
            project_id: "p".into(),
            run_id: "r1".into(),
            file_id: "f2".into(),
            relative_path: "b.ts".into(),
            content_hash: "h2".into(),
            language: "TypeScript".into(),
            analysis_tier: AnalysisTier::Native,
            analyzer_id: "source_indexer".into(),
            analyzer_version: "1".into(),
        };
        let rb_scan = scan_lexical("x = 1\n", &detect_by_path("a.rb"));
        record_file_ledger(db.connection(), &rb, &rb_scan.ledger).expect("rb");
        let ts_ledger = crate::lexical_scan::classify_lines(
            "const x = 1;\n",
            crate::language_registry::CommentStyle::CFamily,
            false,
            crate::lexical_scan::LineDisposition::StructurallyAnalyzed,
        );
        record_file_ledger(db.connection(), &ts, &ts_ledger).expect("ts");

        assert_eq!(
            latest_run_id(db.connection(), "p")
                .expect("latest")
                .as_deref(),
            Some("r1")
        );

        let coverage = language_coverage(db.connection(), "p", "r1").expect("language coverage");
        assert_eq!(coverage.len(), 2);
        assert!(coverage
            .iter()
            .any(|c| c.language == "Ruby" && c.analysis_tier == "lexical" && c.files == 1));
        assert!(coverage
            .iter()
            .any(|c| c.language == "TypeScript" && c.analysis_tier == "native" && c.files == 1));
    }
}
