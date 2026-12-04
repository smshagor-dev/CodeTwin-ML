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
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A coverage value in a single, consistent representation so callers never
/// confuse "untracked" with "zero".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageMetrics {
    pub project_id: String,
    pub run_id: String,
    pub metrics: Vec<CoverageMetric>,
}

fn count(connection: &Connection, sql: &str, args: &[&str]) -> Result<u64, rusqlite::Error> {
    let params = rusqlite::params_from_iter(args.iter());
    Ok(connection.query_row(sql, params, |row| row.get::<_, i64>(0))? as u64)
}

/// Count findings whose producing run is within `run_ids` — the finding scope of
/// one assessment. An empty scope counts nothing (never project-cumulative), so
/// a prior scan's findings cannot leak into this assessment's totals.
fn count_findings_in_runs(
    connection: &Connection,
    project_id: &str,
    run_ids: &[&str],
) -> Result<u64, rusqlite::Error> {
    if run_ids.is_empty() {
        return Ok(0);
    }
    let placeholders = (0..run_ids.len())
        .map(|i| format!("?{}", i + 2))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT COUNT(*) FROM findings WHERE project_id = ?1 AND run_id IN ({placeholders})"
    );
    let mut args: Vec<&str> = Vec::with_capacity(run_ids.len() + 1);
    args.push(project_id);
    args.extend_from_slice(run_ids);
    count(connection, &sql, &args)
}

/// Count findings whose LATEST review verdict (restricted to the scoped runs)
/// equals `verdict`. Reviews made outside the scope are ignored, so a prior
/// scan's verdict cannot leak into this assessment's verification totals.
fn count_reviews_in_runs(
    connection: &Connection,
    project_id: &str,
    run_ids: &[&str],
    verdict: &str,
) -> Result<u64, rusqlite::Error> {
    if run_ids.is_empty() {
        return Ok(0);
    }
    let placeholders = (0..run_ids.len())
        .map(|i| format!("?{}", i + 3))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT COUNT(*) FROM ( \
           SELECT finding_id, verdict, \
                  ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY id DESC) AS rn \
           FROM security_finding_reviews \
           WHERE project_id = ?1 AND scan_run_id IN ({placeholders}) \
         ) WHERE rn = 1 AND verdict = ?2"
    );
    let mut args: Vec<&str> = Vec::with_capacity(run_ids.len() + 2);
    args.push(project_id);
    args.push(verdict);
    args.extend_from_slice(run_ids);
    count(connection, &sql, &args)
}

/// Per-file result of validating the ledger intervals against the file's total.
#[derive(Default)]
struct LineAccounting {
    /// True once the independent `scan_file_inventory` exists for this run.
    has_inventory: bool,
    /// Files in the independent inventory (the expected set).
    inventory_files: u64,
    /// Independent expected-line denominator (sum of inventory line counts).
    inventory_lines: u64,
    /// Inventory files that also have a ledger record.
    ledgered_files: u64,
    /// Lines in files that match the inventory (present, hash ok, count ok, and
    /// whose intervals exactly tile `[1, total]`).
    cleanly_accounted: u64,
    missing_from_ledger: u64,
    hash_mismatches: u64,
    count_mismatches: u64,
    missing_interval_files: u64,
    overlapping_files: u64,
    changed_during_scan: u64,
    /// Files whose line count is unknown (unreadable / oversized / binary /
    /// skipped). Excluded from the measurable denominator so they never inflate
    /// or deflate the percentage; surfaced explicitly instead.
    unknown_line_count_files: u64,
}

/// Validate the per-line ledger against the **independent** `scan_file_inventory`
/// (the authoritative expected set), detecting missing files, content-hash
/// mismatches, line-count mismatches, files changed during the scan, and broken
/// interval tiling (gaps / overlaps / duplicates). Because the denominator comes
/// from the inventory — not the ledger — a file missing from the ledger lowers
/// coverage instead of silently reading 100%.
fn validate_line_accounting(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<LineAccounting, rusqlite::Error> {
    // Independent expected set: expected_line_count is Option (NULL = unknown).
    let mut inventory: BTreeMap<String, (Option<u64>, String, String)> = BTreeMap::new();
    {
        let mut stmt = connection.prepare(
            "SELECT file_id, expected_line_count, content_hash, read_status \
             FROM scan_file_inventory WHERE project_id = ?1 AND run_id = ?2",
        )?;
        let rows = stmt.query_map([project_id, run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (file_id, lines, hash, read_status) = row?;
            inventory.insert(file_id, (lines, hash, read_status));
        }
    }

    // Ledger per-file totals + hashes.
    let mut ledger_file: BTreeMap<String, (u64, String)> = BTreeMap::new();
    {
        let mut stmt = connection.prepare(
            "SELECT file_id, total_lines, content_hash FROM source_line_ledger_file \
             WHERE project_id = ?1 AND run_id = ?2",
        )?;
        let rows = stmt.query_map([project_id, run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (file_id, total, hash) = row?;
            ledger_file.insert(file_id, (total, hash));
        }
    }

    // Ledger intervals per file, ordered.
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

    let mut acc = LineAccounting {
        has_inventory: !inventory.is_empty(),
        ..Default::default()
    };
    for (file_id, (expected_lines, inv_hash, read_status)) in &inventory {
        acc.inventory_files += 1;
        let changed = read_status == "changed_during_scan";
        if changed {
            acc.changed_during_scan += 1;
        }
        // Unknown line count (unreadable / oversized / binary / skipped): cannot
        // be measured, so it is excluded from the denominator entirely — never
        // counted as 0 and never inflating the percentage.
        let Some(expected_lines) = expected_lines else {
            acc.unknown_line_count_files += 1;
            continue;
        };
        acc.inventory_lines += *expected_lines;
        let Some((ledger_total, ledger_hash)) = ledger_file.get(file_id) else {
            // In the expected set but absent from the ledger: its lines are in
            // the denominator but not accounted.
            acc.missing_from_ledger += 1;
            continue;
        };
        acc.ledgered_files += 1;
        let hash_ok = ledger_hash == inv_hash;
        if !hash_ok {
            acc.hash_mismatches += 1;
        }
        let count_ok = ledger_total == expected_lines;
        if !count_ok {
            acc.count_mismatches += 1;
        }
        // Validate interval tiling of [1, ledger_total].
        let runs = intervals.get(file_id).cloned().unwrap_or_default();
        let mut expected_next = 1u64;
        let mut clean = true;
        for (start, end) in &runs {
            if *start != expected_next {
                clean = false;
                if *start < expected_next {
                    acc.overlapping_files += 1;
                }
                break;
            }
            expected_next = end + 1;
        }
        let tiled = clean && expected_next.saturating_sub(1) == *ledger_total;
        if clean && !tiled {
            acc.missing_interval_files += 1;
        }
        // Count as accounted only when everything agrees AND the file did not
        // change during the scan (unstable content is never "cleanly validated").
        if tiled && count_ok && hash_ok && !changed {
            acc.cleanly_accounted += *expected_lines;
        }
    }
    Ok(acc)
}

/// Compute all seven coverage metrics for an index run from persisted data.
/// Backward-compatible single-run coverage: the run's own findings are the
/// finding scope. Equivalent to [`compute_scoped`] with `finding_run_ids =
/// [run_id]`.
pub fn compute(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<CoverageMetrics, rusqlite::Error> {
    compute_scoped(connection, project_id, run_id, &[run_id])
}

/// Snapshot-scoped coverage with no project-cumulative reads, so two assessments
/// on different source revisions never contaminate each other.
///
/// * `run_id` is the pinned INDEX run — it scopes the source snapshot: file
///   inventory, per-line ledger, and the route snapshot (incremental-safe).
/// * `finding_run_ids` are the runs whose findings and review verdicts belong to
///   this assessment (the index run's lexical leads plus each tool run). Findings
///   and reviews outside this set are historical and are excluded.
pub fn compute_scoped(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    finding_run_ids: &[&str],
) -> Result<CoverageMetrics, rusqlite::Error> {
    // Independent expected set: the run-scoped scan inventory (hashes + expected
    // line counts), written independently of the ledger. Falls back to the run's
    // files_scanned for runs that predate the inventory.
    let acc = validate_line_accounting(connection, project_id, run_id)?;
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

    let (inventory_denominator, inventory_numerator, missing_files) = if acc.has_inventory {
        (
            acc.inventory_files,
            acc.ledgered_files,
            acc.missing_from_ledger,
        )
    } else {
        let denom = files_scanned.max(files_ledgered);
        (denom, files_ledgered, denom.saturating_sub(files_ledgered))
    };

    // --- 1. File inventory coverage (independent denominator) ---
    let file_inventory = CoverageMetric {
        id: "file_inventory".into(),
        name: "File inventory coverage".into(),
        value: CoverageValue::ratio_or_empty(
            inventory_numerator,
            inventory_denominator,
            "no files were in scope for this run",
        ),
        scope: "this index run".into(),
        method: "files present in both the independent scan inventory and the ledger / files in the inventory".into(),
        unresolved: missing_files,
        notes: "Denominator is the independent scan_file_inventory (or files_scanned for older runs), so a walked file missing from the ledger shows as uncovered rather than silently 100%.".into(),
        details: serde_json::json!({
            "inventory_files": acc.inventory_files,
            "ledgered_files": acc.ledgered_files,
            "files_walked": files_scanned,
            "missing_from_ledger": missing_files,
            "content_hash_mismatches": acc.hash_mismatches,
            "changed_during_scan": acc.changed_during_scan,
            "has_independent_inventory": acc.has_inventory,
        }),
    };

    // --- 2. Source-line accounting coverage (validated vs independent inventory) ---
    let line_value = if !acc.has_inventory {
        CoverageValue::unmeasured(
            "no independent scan inventory for this run (predates scan_file_inventory)",
        )
    } else if acc.inventory_lines == 0 {
        CoverageValue::unmeasured("no source lines in scope for this run")
    } else {
        // Denominator is the INDEPENDENT inventory line total, so a missing file
        // genuinely lowers coverage below 100%.
        CoverageValue::ratio(acc.cleanly_accounted, acc.inventory_lines)
    };
    let line_accounting = CoverageMetric {
        id: "source_line_accounting".into(),
        name: "Source-line accounting coverage".into(),
        value: line_value,
        scope: "this index run".into(),
        method: "lines in files that match the inventory (present, hash ok, count ok, intervals tile [1,total]) / independent inventory line total".into(),
        unresolved: acc.inventory_lines.saturating_sub(acc.cleanly_accounted),
        notes: "Validated against the independent scan inventory: detects missing files, content-hash mismatches, line-count mismatches, files changed during the scan, and interval gaps/overlaps/duplicates. A missing file cannot read 100%.".into(),
        details: serde_json::json!({
            "inventory_lines": acc.inventory_lines,
            "cleanly_accounted": acc.cleanly_accounted,
            "missing_from_ledger": acc.missing_from_ledger,
            "content_hash_mismatches": acc.hash_mismatches,
            "line_count_mismatches": acc.count_mismatches,
            "files_with_missing_intervals": acc.missing_interval_files,
            "files_with_overlaps": acc.overlapping_files,
            "changed_during_scan": acc.changed_during_scan,
            "unknown_line_count_files": acc.unknown_line_count_files,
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
        details: serde_json::json!({ "structural_ast_lines": native_lines, "inventory_lines": acc.inventory_lines }),
    };

    // --- 5. Route discovery coverage (denominator genuinely unknown) ---
    // Run-scoped via the route snapshot: counts the routes in THIS index run's
    // source snapshot (incremental-safe — unchanged routes are included), not a
    // project-cumulative total that would mix other revisions' routes.
    let routes_discovered = crate::route_snapshot::route_count(connection, project_id, run_id)?;
    let route_breakdown =
        crate::route_snapshot::membership_breakdown(connection, project_id, run_id)?;
    let route_discovery = CoverageMetric {
        id: "route_discovery".into(),
        name: "Route discovery coverage".into(),
        value: CoverageValue::CountOnly {
            numerator: routes_discovered,
        },
        scope: "this index run's snapshot".into(),
        method: "count of statically discovered routes in this run's snapshot; total routes unknowable".into(),
        unresolved: 0,
        notes: "Routes are counted from this index run's immutable route snapshot (including routes carried forward unchanged), not project-cumulative. The total number of routes (including runtime/dynamic ones) cannot be known from static source analysis, so no denominator is invented.".into(),
        details: serde_json::json!({
            "discovered": routes_discovered,
            "membership_breakdown": route_breakdown
                .iter()
                .map(|(kind, n)| (kind.clone(), *n))
                .collect::<std::collections::BTreeMap<String, u64>>(),
        }),
    };

    // --- 6. Route security-analysis coverage (untracked -> unmeasured) ---
    let route_security = CoverageMetric {
        id: "route_security_analysis".into(),
        name: "Route security-analysis coverage".into(),
        value: CoverageValue::unmeasured(
            "Per-route security-analysis execution is not tracked yet (pending P2 route expansion).",
        ),
        scope: "this index run's snapshot".into(),
        method: "unmeasured".into(),
        unresolved: routes_discovered,
        notes: "Reported as unmeasured, not 0%, to avoid implying routes were analysed and found clean.".into(),
        details: serde_json::json!({ "routes_discovered": routes_discovered }),
    };

    // --- 7. Vulnerability verification coverage (real review verdicts) ---
    // Scoped to the findings and reviews of THIS assessment's runs, so a prior
    // scan's findings/verdicts never contaminate the current totals.
    let total_findings = count_findings_in_runs(connection, project_id, finding_run_ids)?;
    // Use the LATEST review verdict per finding (within scope) so a finding with
    // historical confirmed + false_positive reviews is counted once, under its
    // current state.
    let latest_verdict = |verdict: &str| -> Result<u64, rusqlite::Error> {
        count_reviews_in_runs(connection, project_id, finding_run_ids, verdict)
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
        scope: "this assessment's runs".into(),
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
        // Line accounting must NOT read 100%: the independent inventory still
        // knows the missing file's lines, so coverage drops below 100%.
        let lines = metric(&metrics, "source_line_accounting");
        match lines.value {
            CoverageValue::Ratio {
                numerator,
                denominator,
                percentage,
            } => {
                assert!(
                    numerator < denominator,
                    "missing file must lower line coverage"
                );
                assert!(percentage < 100.0);
            }
            other => panic!("expected ratio against the independent inventory, got {other:?}"),
        }
        assert!(lines.details["missing_from_ledger"].as_u64().unwrap() >= 1);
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
        if let CoverageValue::Ratio {
            numerator,
            denominator,
            ..
        } = v.value
        {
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
        for id in [
            "file_inventory",
            "analyzer_execution",
            "vulnerability_verification",
        ] {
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
            verification.details["confirmed_vulnerabilities"]
                .as_u64()
                .unwrap(),
            0
        );
    }

    #[test]
    fn binary_file_has_unknown_line_count_not_zero() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("blob.bin"), [0u8, 1, 2, 0, 255, 0]).unwrap();
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        let db = Database::open_in_memory().expect("db");
        let summary = ProjectIndexService::new(&db)
            .index_project(dir.path())
            .expect("index");

        // The binary file's expected_line_count is NULL (unknown), never 0.
        let null_count: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM scan_file_inventory \
                 WHERE project_id = ?1 AND run_id = ?2 AND relative_path = 'blob.bin' \
                 AND expected_line_count IS NULL",
                params![summary.project_id, summary.run_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            null_count, 1,
            "binary line count must be unknown (NULL), not 0"
        );

        let metrics = compute(db.connection(), &summary.project_id, &summary.run_id).unwrap();
        let lines = metric(&metrics, "source_line_accounting");
        assert!(lines.details["unknown_line_count_files"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn inventory_write_failure_fails_run_not_completed() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        let db = Database::open_in_memory().expect("db");
        // Break the inventory table so the coverage write fails.
        db.connection()
            .execute("DROP TABLE scan_file_inventory", [])
            .unwrap();

        let result = ProjectIndexService::new(&db).index_project(dir.path());
        assert!(result.is_err(), "a failed coverage write must fail the run");

        let completed: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM analysis_runs WHERE status = 'completed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            completed, 0,
            "incomplete coverage must never be marked completed"
        );
    }

    #[test]
    fn unchanged_files_are_inventoried_on_rescan() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        let db = Database::open_in_memory().expect("db");
        let service = ProjectIndexService::new(&db);
        service.index_project(dir.path()).expect("first");
        let second = service.index_project(dir.path()).expect("rescan");

        let unchanged: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM scan_file_inventory \
                 WHERE project_id = ?1 AND run_id = ?2 AND discovery_status = 'unchanged'",
                params![second.project_id, second.run_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            unchanged >= 1,
            "unchanged files must be inventoried on rescan"
        );
    }

    #[test]
    fn rescan_reuses_unchanged_ledger_with_complete_accounting() {
        let dir = tempdir().expect("tempdir");
        fs::write(
            dir.path().join("app.ts"),
            "export const x = 1;\nexport const y = 2;\n",
        )
        .unwrap();
        let db = Database::open_in_memory().expect("db");
        let service = ProjectIndexService::new(&db);
        let first = service.index_project(dir.path()).expect("first");
        let second = service.index_project(dir.path()).expect("rescan");
        assert_ne!(first.run_id, second.run_id);

        // The second run has its own complete per-line ledger for the unchanged
        // file — not an empty/partial one that would read as lost coverage.
        let cov = crate::line_ledger::coverage_for_run(
            db.connection(),
            &second.project_id,
            &second.run_id,
        )
        .expect("coverage");
        assert_eq!(cov.files, 1, "unchanged file is ledgered in the rescan");
        assert!(cov.total_lines >= 2);
        assert!(
            cov.is_fully_accounted(),
            "every line is accounted for in the rescan"
        );

        // And the ledger is marked REUSED (not re-executed), recording the run it
        // originally came from — honest provenance, no false re-analysis claim.
        let (provenance, source_run): (String, String) = db
            .connection()
            .query_row(
                "SELECT provenance, source_run_id FROM source_line_ledger_file \
                 WHERE project_id = ?1 AND run_id = ?2",
                params![second.project_id, second.run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(provenance, "reused");
        assert_eq!(
            source_run, first.run_id,
            "reused ledger records its originating run"
        );
    }

    #[test]
    fn changed_file_between_scans_is_reanalyzed_not_reused() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("app.ts");
        fs::write(&path, "export const x = 1;\n").unwrap();
        let db = Database::open_in_memory().expect("db");
        let service = ProjectIndexService::new(&db);
        service.index_project(dir.path()).expect("first");
        fs::write(
            &path,
            "export const x = 1;\nexport const y = 2;\nexport const z = 3;\n",
        )
        .unwrap();
        let second = service.index_project(dir.path()).expect("rescan");

        // A changed file is freshly analyzed this run (provenance 'analyzed'),
        // and its ledger reflects the NEW content — no stale reuse carry-over.
        let (provenance, total): (String, i64) = db
            .connection()
            .query_row(
                "SELECT provenance, total_lines FROM source_line_ledger_file \
                 WHERE project_id = ?1 AND run_id = ?2",
                params![second.project_id, second.run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            provenance, "analyzed",
            "a changed file must be re-analyzed, never reused"
        );
        assert_eq!(total, 3, "ledger reflects the new content's line count");
    }

    #[test]
    fn ledger_write_failure_fails_run_not_completed() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        let db = Database::open_in_memory().expect("db");
        // Break the ledger table so the coverage ledger write fails AFTER the
        // index rows have already been persisted — exercising atomic completion.
        db.connection()
            .execute("DROP TABLE source_line_ledger", [])
            .unwrap();

        let result = ProjectIndexService::new(&db).index_project(dir.path());
        assert!(result.is_err(), "a failed ledger write must fail the run");

        let completed: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM analysis_runs WHERE status = 'completed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            completed, 0,
            "completion is never published before the ledger persists"
        );
    }

    #[test]
    fn findings_and_verification_are_scoped_per_run_not_project_cumulative() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        let db = Database::open_in_memory().expect("db");
        let service = ProjectIndexService::new(&db);
        let a = service.index_project(dir.path()).expect("A");
        // A finding + confirmed review bound to run A.
        db.connection()
            .execute(
                "INSERT INTO findings(id, project_id, run_id, category, severity, title, description, status, fingerprint) \
                 VALUES ('fa', ?1, ?2, 'security', 'high', 't', 'd', 'open', 'fa')",
                params![a.project_id, a.run_id],
            )
            .unwrap();
        db.connection()
            .execute(
                "INSERT INTO security_finding_reviews(finding_id, project_id, scan_run_id, verdict, note) \
                 VALUES ('fa', ?1, ?2, 'confirmed', 'n')",
                params![a.project_id, a.run_id],
            )
            .unwrap();

        // Second scan → run B, with its own distinct finding.
        fs::write(dir.path().join("app.ts"), "export const x = 2;\n").unwrap();
        let b = service.index_project(dir.path()).expect("B");
        db.connection()
            .execute(
                "INSERT INTO findings(id, project_id, run_id, category, severity, title, description, status, fingerprint) \
                 VALUES ('fb', ?1, ?2, 'security', 'high', 't', 'd', 'open', 'fb')",
                params![b.project_id, b.run_id],
            )
            .unwrap();

        // Run A's coverage sees ONLY A's finding and verdict; B's sees ONLY B's —
        // neither inherits the other's totals (no project-cumulative contamination).
        let ma = compute(db.connection(), &a.project_id, &a.run_id).unwrap();
        let va = metric(&ma, "vulnerability_verification");
        assert_eq!(
            va.details["total_findings"].as_u64().unwrap(),
            1,
            "A sees only its own finding"
        );
        assert_eq!(va.details["confirmed_vulnerabilities"].as_u64().unwrap(), 1);

        let mb = compute(db.connection(), &b.project_id, &b.run_id).unwrap();
        let vb = metric(&mb, "vulnerability_verification");
        assert_eq!(
            vb.details["total_findings"].as_u64().unwrap(),
            1,
            "B does not inherit A's finding"
        );
        assert_eq!(
            vb.details["confirmed_vulnerabilities"].as_u64().unwrap(),
            0,
            "B does not inherit A's confirmed verdict"
        );
    }
}
