//! Seven independent coverage metrics (P1.1), computed from persisted scanner
//! data with honest, consistent coverage states.
//!
//! Core rules enforced here:
//! * An untracked dimension is [`CoverageValue::Unmeasured`], never a fabricated
//!   `0%` or `100%`.
//! * An unknown total is [`CoverageValue::CountOnly`] (numerator only), never an
//!   invented denominator.
//! * Native AST parsing is **structural**, not semantic. True interprocedural
//!   data-flow is not tracked, so semantic-analysis coverage is `Unmeasured`.
//! * Source-line accounting uses an **independent** denominator (the run's own
//!   `files_scanned`) and validates the ledger intervals (gaps / overlaps /
//!   duplicates / missing files) rather than trusting the ledger against itself.
//! * Vulnerability verification uses real review verdicts
//!   (`security_finding_reviews`), not a finding's `status`; a resolved/closed
//!   finding is never auto-counted as a verified vulnerability.

use rusqlite::Connection;
use serde::Serialize;
use std::collections::BTreeMap;

/// A coverage value in a single, consistent representation so callers never
/// confuse "untracked" with "zero".
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CoverageValue {
    /// Numerator and a known denominator; `percentage` is derived.
    Ratio {
        numerator: u64,
        denominator: u64,
        percentage: f64,
    },
    /// Numerator known, denominator genuinely unknown (e.g. undiscovered routes).
    CountOnly { numerator: u64 },
    /// Dimension not tracked / not executed — no number is fabricated.
    Unmeasured { reason: String },
}

impl CoverageValue {
    fn ratio(numerator: u64, denominator: u64) -> Self {
        let percentage = if denominator > 0 {
            (numerator as f64 / denominator as f64) * 100.0
        } else {
            0.0
        };
        CoverageValue::Ratio {
            numerator,
            denominator,
            percentage,
        }
    }
    fn unmeasured(reason: &str) -> Self {
        CoverageValue::Unmeasured {
            reason: reason.to_string(),
        }
    }

    /// A ratio, but an empty scope (denominator 0) is `Unmeasured`, never a
    /// misleading 0%/100% on zero items.
    fn ratio_or_empty(numerator: u64, denominator: u64, empty_reason: &str) -> Self {
        if denominator == 0 {
            CoverageValue::unmeasured(empty_reason)
        } else {
            CoverageValue::ratio(numerator, denominator)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageMetric {
    pub id: String,
    pub name: String,
    pub value: CoverageValue,
    pub scope: String,
    pub method: String,
    /// Items left unresolved / not fully covered within this dimension.
    pub unresolved: u64,
    pub notes: String,
    /// Dimension-specific breakdown (counts by disposition, verdict, etc.).
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageMetrics {
    pub project_id: String,
    pub run_id: String,
    pub metrics: Vec<CoverageMetric>,
}

fn count(connection: &Connection, sql: &str, args: &[&str]) -> Result<u64, rusqlite::Error> {
    let params = rusqlite::params_from_iter(args.iter());
    Ok(connection.query_row(sql, params, |row| row.get::<_, i64>(0))? as u64)
}

/// Per-file result of validating the ledger intervals against the file's total.
#[derive(Default)]
struct LineAccounting {
    total_lines: u64,
    /// Lines in files whose intervals exactly tile `[1, total_lines]`.
    cleanly_accounted: u64,
    missing_interval_files: u64,
    overlapping_files: u64,
}

/// Validate that each file's ledger intervals tile `[1, total_lines]` exactly —
/// no gaps, overlaps, or duplicates — so the accounting cannot silently claim a
/// line is covered when it is not.
fn validate_line_accounting(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<LineAccounting, rusqlite::Error> {
    // Per-file declared totals.
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    {
        let mut stmt = connection.prepare(
            "SELECT file_id, total_lines FROM source_line_ledger_file \
             WHERE project_id = ?1 AND run_id = ?2",
        )?;
        let rows = stmt.query_map([project_id, run_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })?;
        for row in rows {
            let (file_id, total) = row?;
            totals.insert(file_id, total);
        }
    }

    // Intervals per file, ordered.
    let mut intervals: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    {
        let mut stmt = connection.prepare(
            "SELECT file_id, start_line, end_line FROM source_line_ledger \
             WHERE project_id = ?1 AND run_id = ?2 ORDER BY file_id, start_line, end_line",
        )?;
        let rows = stmt.query_map([project_id, run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, i64>(2)? as u64,
            ))
        })?;
        for row in rows {
            let (file_id, start, end) = row?;
            intervals.entry(file_id).or_default().push((start, end));
        }
    }

    let mut acc = LineAccounting::default();
    for (file_id, total) in &totals {
        acc.total_lines += *total;
        let runs = intervals.get(file_id).cloned().unwrap_or_default();
        // An empty file (total 0) is trivially tiled.
        if *total == 0 && runs.is_empty() {
            continue;
        }
        let mut expected_next = 1u64;
        let mut clean = true;
        for (start, end) in &runs {
            if *start != expected_next {
                // gap (start > expected) or overlap/duplicate (start < expected)
                clean = false;
                if *start < expected_next {
                    acc.overlapping_files += 1;
                }
                break;
            }
            expected_next = end + 1;
        }
        if clean && expected_next.saturating_sub(1) == *total {
            acc.cleanly_accounted += *total;
        } else {
            if clean {
                // No overlap, but the intervals did not reach total_lines.
                acc.missing_interval_files += 1;
            }
            // Count the validly tiled prefix as accounted; the rest is unresolved.
            acc.cleanly_accounted += expected_next.saturating_sub(1).min(*total);
        }
    }
    Ok(acc)
}

/// Compute all seven coverage metrics for an index run from persisted data.
pub fn compute(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<CoverageMetrics, rusqlite::Error> {
    // Independent denominator for this run: the number of files the indexer
    // walked (recorded by source-indexer, not derived from the ledger).
    let files_scanned = count(
        connection,
        "SELECT COALESCE(MAX(files_scanned), 0) FROM analysis_runs WHERE id = ?1",
        &[run_id],
    )?;
    let files_ledgered = count(
        connection,
        "SELECT COUNT(*) FROM source_line_ledger_file WHERE project_id = ?1 AND run_id = ?2",
        &[project_id, run_id],
    )?;

    // --- 1. File inventory coverage (independent denominator) ---
    let inventory_denominator = files_scanned.max(files_ledgered);
    let missing_files = inventory_denominator.saturating_sub(files_ledgered);
    let file_inventory = CoverageMetric {
        id: "file_inventory".into(),
        name: "File inventory coverage".into(),
        value: CoverageValue::ratio_or_empty(
            files_ledgered,
            inventory_denominator,
            "no files were in scope for this run",
        ),
        scope: "this index run".into(),
        method: "files with a persisted per-line disposition / files the indexer walked (files_scanned)".into(),
        unresolved: missing_files,
        notes: "Denominator is the run's independent files_scanned, so a walked file missing from the ledger shows as uncovered rather than silently 100%.".into(),
        details: serde_json::json!({ "files_ledgered": files_ledgered, "files_walked": files_scanned, "missing_from_ledger": missing_files }),
    };

    // --- 2. Source-line accounting coverage (interval-validated) ---
    let acc = validate_line_accounting(connection, project_id, run_id)?;
    let line_unresolved = acc.total_lines.saturating_sub(acc.cleanly_accounted);
    // If walked files are missing from the ledger, their line counts are unknown,
    // so the true total is unknowable — report a count, never a false 100%.
    // Otherwise, with every walked file present, the ledger total is a trustworthy
    // denominator.
    let line_value = if missing_files > 0 {
        CoverageValue::CountOnly {
            numerator: acc.cleanly_accounted,
        }
    } else if acc.total_lines == 0 {
        CoverageValue::unmeasured("no source lines in scope for this run")
    } else {
        CoverageValue::ratio(acc.cleanly_accounted, acc.total_lines)
    };
    let line_accounting = CoverageMetric {
        id: "source_line_accounting".into(),
        name: "Source-line accounting coverage".into(),
        value: line_value,
        scope: "this index run".into(),
        method: "lines in files whose intervals exactly tile [1, total] / total lines; denominator is trustworthy only when every walked file is ledgered".into(),
        unresolved: line_unresolved + missing_files,
        notes: "Intervals are validated for gaps, overlaps, and duplicates. If any walked file is missing from the ledger its lines are unknown, so the metric is reported as a count (unknown total), never a false 100%. Blank/comment/blocked/partial lines are accounted for but not semantically verified.".into(),
        details: serde_json::json!({
            "files_with_missing_intervals": acc.missing_interval_files,
            "files_with_overlaps": acc.overlapping_files,
            "walked_files_missing_from_ledger": missing_files,
        }),
    };

    // --- 3. Analyzer execution coverage (disposition-based, not ledger-presence) ---
    let completed_files = count(
        connection,
        "SELECT COUNT(*) FROM source_line_ledger_file \
         WHERE project_id = ?1 AND run_id = ?2 AND analyzed_lines > 0 AND blocked_lines = 0",
        &[project_id, run_id],
    )?;
    let blocked_files = count(
        connection,
        "SELECT COUNT(*) FROM source_line_ledger_file \
         WHERE project_id = ?1 AND run_id = ?2 AND blocked_lines > 0",
        &[project_id, run_id],
    )?;
    let partial_lines = count(
        connection,
        "SELECT COALESCE(SUM(line_count),0) FROM source_line_ledger \
         WHERE project_id = ?1 AND run_id = ?2 AND disposition = 'partially_analyzed'",
        &[project_id, run_id],
    )?;
    let analyzer_execution = CoverageMetric {
        id: "analyzer_execution".into(),
        name: "Analyzer execution coverage".into(),
        value: CoverageValue::ratio_or_empty(
            completed_files,
            inventory_denominator,
            "no files were in scope for this run",
        ),
        scope: "this index run".into(),
        method: "files with analyzed lines and no blocked content / files walked".into(),
        unresolved: inventory_denominator.saturating_sub(completed_files),
        notes: "Completed = analyzer ran and inspected content; blocked = binary/unreadable; partial = parsed with errors. Ledger presence alone is not treated as success.".into(),
        details: serde_json::json!({
            "completed_files": completed_files,
            "blocked_files": blocked_files,
            "partially_analyzed_lines": partial_lines,
            "files_without_ledger": missing_files,
        }),
    };

    // --- 4. Semantic-analysis coverage (honestly unmeasured) ---
    let native_lines = count(
        connection,
        "SELECT COALESCE(SUM(line_count),0) FROM source_line_ledger \
         WHERE project_id = ?1 AND run_id = ?2 AND analysis_tier = 'native'",
        &[project_id, run_id],
    )?;
    let semantic = CoverageMetric {
        id: "semantic_analysis".into(),
        name: "Semantic-analysis coverage".into(),
        value: CoverageValue::unmeasured(
            "No analyzer records interprocedural data-flow / semantic execution. Native AST parsing (reported separately as structural_ast_lines) is NOT semantic analysis.",
        ),
        scope: "this index run".into(),
        method: "unmeasured; structural AST line count provided for context".into(),
        unresolved: 0,
        notes: "Semantic (data-flow) analysis is not yet implemented, so it is reported as unmeasured rather than approximated from native parser tiers.".into(),
        details: serde_json::json!({ "structural_ast_lines": native_lines, "total_lines": acc.total_lines }),
    };

    // --- 5. Route discovery coverage (denominator genuinely unknown) ---
    let routes_discovered = count(
        connection,
        "SELECT COUNT(*) FROM source_routes WHERE project_id = ?1",
        &[project_id],
    )?;
    let route_discovery = CoverageMetric {
        id: "route_discovery".into(),
        name: "Route discovery coverage".into(),
        value: CoverageValue::CountOnly {
            numerator: routes_discovered,
        },
        scope: "project (cumulative across runs)".into(),
        method: "count of statically discovered routes; total routes unknowable".into(),
        unresolved: 0,
        notes: "The total number of routes (including runtime/dynamic ones) cannot be known from static source analysis, so no denominator is invented.".into(),
        details: serde_json::json!({ "discovered": routes_discovered }),
    };

    // --- 6. Route security-analysis coverage (untracked -> unmeasured) ---
    let route_security = CoverageMetric {
        id: "route_security_analysis".into(),
        name: "Route security-analysis coverage".into(),
        value: CoverageValue::unmeasured(
            "Per-route security-analysis execution is not tracked yet (pending P2 route expansion).",
        ),
        scope: "project (cumulative across runs)".into(),
        method: "unmeasured".into(),
        unresolved: routes_discovered,
        notes: "Reported as unmeasured, not 0%, to avoid implying routes were analysed and found clean.".into(),
        details: serde_json::json!({ "routes_discovered": routes_discovered }),
    };

    // --- 7. Vulnerability verification coverage (real review verdicts) ---
    let total_findings = count(
        connection,
        "SELECT COUNT(*) FROM findings WHERE project_id = ?1",
        &[project_id],
    )?;
    // Use the LATEST review verdict per finding so a finding with historical
    // confirmed + false_positive reviews is counted once, under its current state.
    let latest_verdict = |verdict: &str| -> Result<u64, rusqlite::Error> {
        count(
            connection,
            "SELECT COUNT(*) FROM ( \
               SELECT finding_id, verdict, \
                      ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY id DESC) AS rn \
               FROM security_finding_reviews WHERE project_id = ?1 \
             ) WHERE rn = 1 AND verdict = ?2",
            &[project_id, verdict],
        )
    };
    let confirmed = latest_verdict("confirmed")?;
    let false_positive = latest_verdict("false_positive")?;
    let needs_review = latest_verdict("needs_review")?;
    // verified counts each reviewed finding at most once and can never exceed
    // the number of findings.
    let verified = (confirmed + false_positive).min(total_findings);
    let verification = CoverageMetric {
        id: "vulnerability_verification".into(),
        name: "Vulnerability verification coverage".into(),
        value: CoverageValue::ratio_or_empty(
            verified,
            total_findings,
            "no findings to verify",
        ),
        scope: "project (cumulative across runs)".into(),
        method: "findings whose LATEST review verdict is confirmed or false_positive / total findings".into(),
        unresolved: total_findings.saturating_sub(verified),
        notes: "Uses real review evidence (security_finding_reviews), not a finding's status: a resolved/closed finding is NOT counted as verified. 'confirmed' (a verified vulnerability) is reported separately from the overall verified-disposition rate.".into(),
        details: serde_json::json!({
            "confirmed_vulnerabilities": confirmed,
            "false_positive": false_positive,
            "needs_review_pending": needs_review,
            "unreviewed": total_findings.saturating_sub(verified + needs_review),
            "total_findings": total_findings,
        }),
    };

    Ok(CoverageMetrics {
        project_id: project_id.to_string(),
        run_id: run_id.to_string(),
        metrics: vec![
            file_inventory,
            line_accounting,
            analyzer_execution,
            semantic,
            route_discovery,
            route_security,
            verification,
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::ProjectIndexService;
    use rusqlite::params;
    use std::fs;
    use tempfile::tempdir;

    fn fixture() -> (Database, String, String) {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        fs::write(
            dir.path().join("wallet.rb"),
            "def refund(a)\n  system(\"pay \" + a)\nend\n",
        )
        .unwrap();
        let db = Database::open_in_memory().expect("db");
        // All file reads happen inside index_project; the tempdir may drop after.
        let summary = ProjectIndexService::new(&db)
            .index_project(dir.path())
            .expect("index");
        (db, summary.project_id, summary.run_id)
    }

    fn metric(metrics: &CoverageMetrics, id: &str) -> CoverageMetric {
        metrics.metrics.iter().find(|m| m.id == id).unwrap().clone()
    }

    #[test]
    fn semantic_is_unmeasured_not_derived_from_native() {
        let (db, project_id, run_id) = fixture();
        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        assert!(matches!(
            metric(&metrics, "semantic_analysis").value,
            CoverageValue::Unmeasured { .. }
        ));
    }

    #[test]
    fn route_discovery_has_no_invented_denominator() {
        let (db, project_id, run_id) = fixture();
        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        assert!(matches!(
            metric(&metrics, "route_discovery").value,
            CoverageValue::CountOnly { .. }
        ));
    }

    #[test]
    fn route_security_is_unmeasured_not_zero() {
        let (db, project_id, run_id) = fixture();
        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        assert!(matches!(
            metric(&metrics, "route_security_analysis").value,
            CoverageValue::Unmeasured { .. }
        ));
    }

    #[test]
    fn missing_ledger_file_reduces_inventory_below_100() {
        let (db, project_id, run_id) = fixture();
        // Simulate a walked file that never got a ledger: drop one file's rows.
        let victim: String = db
            .connection()
            .query_row(
                "SELECT file_id FROM source_line_ledger_file WHERE project_id=?1 AND run_id=?2 LIMIT 1",
                params![project_id, run_id],
                |r| r.get(0),
            )
            .unwrap();
        db.connection()
            .execute(
                "DELETE FROM source_line_ledger_file WHERE file_id = ?1 AND run_id = ?2",
                params![victim, run_id],
            )
            .unwrap();

        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        let inv = metric(&metrics, "file_inventory");
        match inv.value {
            CoverageValue::Ratio {
                numerator,
                denominator,
                percentage,
            } => {
                assert!(numerator < denominator, "missing file must lower coverage");
                assert!(percentage < 100.0);
                assert!(inv.unresolved >= 1);
            }
            other => panic!("expected ratio, got {other:?}"),
        }
        // Line accounting must NOT read 100%: with a walked file missing from the
        // ledger its line count is unknown, so the total is reported as a count.
        let lines = metric(&metrics, "source_line_accounting");
        assert!(
            matches!(lines.value, CoverageValue::CountOnly { .. }),
            "missing file => unknown line total (CountOnly), got {:?}",
            lines.value
        );
    }

    #[test]
    fn verification_uses_latest_verdict_without_double_counting() {
        let (db, project_id, run_id) = fixture();
        // One real finding, reviewed twice: confirmed then (latest) false_positive.
        db.connection()
            .execute(
                "INSERT INTO findings(id, project_id, run_id, category, severity, title, description, status, fingerprint) \
                 VALUES ('f1', ?1, ?2, 'security', 'high', 't', 'd', 'open', 'fp1')",
                params![project_id, run_id],
            )
            .unwrap();
        for verdict in ["confirmed", "false_positive"] {
            db.connection()
                .execute(
                    "INSERT INTO security_finding_reviews(finding_id, project_id, scan_run_id, verdict, note) \
                     VALUES ('f1', ?1, ?2, ?3, 'n')",
                    params![project_id, run_id, verdict],
                )
                .unwrap();
        }
        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        let v = metric(&metrics, "vulnerability_verification");
        // Latest verdict is false_positive; confirmed must be 0, verified counts once.
        assert_eq!(v.details["confirmed_vulnerabilities"].as_u64().unwrap(), 0);
        assert_eq!(v.details["false_positive"].as_u64().unwrap(), 1);
        if let CoverageValue::Ratio { numerator, denominator, .. } = v.value {
            assert_eq!(numerator, 1, "counted once");
            assert!(numerator <= denominator, "verified never exceeds findings");
        } else {
            panic!("expected ratio");
        }
    }

    #[test]
    fn empty_project_metrics_are_unmeasured_not_zero_or_hundred() {
        let dir = tempdir().expect("tempdir");
        // No source files at all.
        let db = Database::open_in_memory().expect("db");
        let summary = ProjectIndexService::new(&db)
            .index_project(dir.path())
            .expect("index");
        let metrics = compute(db.connection(), &summary.project_id, &summary.run_id).unwrap();
        for id in ["file_inventory", "analyzer_execution", "vulnerability_verification"] {
            assert!(
                matches!(metric(&metrics, id).value, CoverageValue::Unmeasured { .. }),
                "{id} must be Unmeasured for an empty project, not 0%/100%"
            );
        }
    }

    #[test]
    fn overlapping_intervals_are_flagged() {
        let (db, project_id, run_id) = fixture();
        let (file_id, hash): (String, String) = db
            .connection()
            .query_row(
                "SELECT file_id, content_hash FROM source_line_ledger_file WHERE project_id=?1 AND run_id=?2 LIMIT 1",
                params![project_id, run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        // Insert a duplicate/overlapping interval for an existing file.
        db.connection()
            .execute(
                "INSERT INTO source_line_ledger( \
                   id, project_id, run_id, file_id, relative_path, content_hash, language, \
                   analysis_tier, analyzer_id, analyzer_version, start_line, end_line, line_count, disposition \
                 ) VALUES ('dupe', ?1, ?2, ?3, 'x', ?4, 'X', 'lexical', 't', '1', 1, 1, 1, 'lexically_analyzed')",
                params![project_id, run_id, file_id, hash],
            )
            .unwrap();

        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        let details = &metric(&metrics, "source_line_accounting").details;
        assert!(
            details["files_with_overlaps"].as_u64().unwrap() >= 1,
            "overlap must be detected: {details}"
        );
    }

    #[test]
    fn closed_unverified_finding_is_not_counted_verified() {
        let (db, project_id, run_id) = fixture();
        // Insert a 'resolved' finding with NO review verdict.
        db.connection()
            .execute(
                "INSERT INTO findings( \
                   id, project_id, run_id, category, severity, title, description, status, fingerprint \
                 ) VALUES ('f-closed', ?1, ?2, 'security', 'high', 't', 'd', 'resolved', 'fp-closed')",
                params![project_id, run_id],
            )
            .unwrap();

        let metrics = compute(db.connection(), &project_id, &run_id).unwrap();
        let verification = metric(&metrics, "vulnerability_verification");
        // The resolved-but-unreviewed finding is in the denominator, not verified.
        match verification.value {
            CoverageValue::Ratio { numerator, .. } => {
                assert_eq!(numerator, 0, "no review verdict => not verified");
            }
            other => panic!("expected ratio, got {other:?}"),
        }
        assert_eq!(
            verification.details["confirmed_vulnerabilities"].as_u64().unwrap(),
            0
        );
    }
}
