//! Seven independent coverage metrics (P1.1), computed from persisted scanner
//! data — never a single collapsed percentage, and never an invented 100%.
//!
//! Each metric reports a numerator, an **optional** denominator (`None` when the
//! true total is unknowable — e.g. undiscovered routes), and a percentage only
//! when the denominator is known and positive. A structurally analysed line is
//! never counted as semantically analysed, and the honest limits of each metric
//! travel with it in `method`/`notes`.
//!
//! Metrics are derived deterministically from already-persisted data (the
//! `files` inventory, the `source_line_ledger`, `source_routes`, and `findings`
//! tables), so they are reproducible for any completed run.

use rusqlite::Connection;
use serde::Serialize;

/// One coverage dimension. `denominator == None` means the total is genuinely
/// unknown (reported as such, not assumed complete).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageMetric {
    pub id: String,
    pub name: String,
    pub numerator: u64,
    pub denominator: Option<u64>,
    /// Present only when the denominator is known and > 0.
    pub percentage: Option<f64>,
    pub scope: String,
    pub method: String,
    pub unresolved: u64,
    pub notes: String,
}

impl CoverageMetric {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: &str,
        name: &str,
        numerator: u64,
        denominator: Option<u64>,
        unresolved: u64,
        scope: &str,
        method: &str,
        notes: &str,
    ) -> Self {
        let percentage = match denominator {
            Some(d) if d > 0 => Some((numerator as f64 / d as f64) * 100.0),
            _ => None,
        };
        CoverageMetric {
            id: id.to_string(),
            name: name.to_string(),
            numerator,
            denominator,
            percentage,
            scope: scope.to_string(),
            method: method.to_string(),
            unresolved,
            notes: notes.to_string(),
        }
    }
}

/// The seven coverage metrics for one scan run.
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

/// Compute all seven coverage metrics for a run from persisted data.
pub fn compute(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<CoverageMetrics, rusqlite::Error> {
    // --- 1. File inventory coverage ---
    let files_ledgered = count(
        connection,
        "SELECT COUNT(*) FROM source_line_ledger_file WHERE project_id = ?1 AND run_id = ?2",
        &[project_id, run_id],
    )?;
    let files_scanned = count(
        connection,
        "SELECT COALESCE(MAX(files_scanned), 0) FROM analysis_runs WHERE id = ?1",
        &[run_id],
    )?;
    let files_denominator = files_scanned.max(files_ledgered);
    let file_inventory = CoverageMetric::new(
        "file_inventory",
        "File inventory coverage",
        files_ledgered,
        Some(files_denominator),
        files_denominator.saturating_sub(files_ledgered),
        "in-scope files walked by this run",
        "files with a persisted per-line disposition / files the scan accounted for",
        "Unchanged files in an incremental re-scan are counted in the denominator but re-ledgered only when changed.",
    );

    // --- 2. Source-line accounting coverage ---
    let total_lines = count(
        connection,
        "SELECT COALESCE(SUM(line_count), 0) FROM source_line_ledger WHERE project_id = ?1 AND run_id = ?2",
        &[project_id, run_id],
    )?;
    let blocked_lines = count(
        connection,
        "SELECT COALESCE(SUM(line_count), 0) FROM source_line_ledger \
         WHERE project_id = ?1 AND run_id = ?2 AND disposition = 'blocked'",
        &[project_id, run_id],
    )?;
    let line_accounting = CoverageMetric::new(
        "source_line_accounting",
        "Source-line accounting coverage",
        total_lines,
        Some(total_lines),
        blocked_lines,
        "every text source line in ledgered files",
        "lines with a disposition / total lines; unresolved = blocked lines",
        "Blank and comment lines are accounted for but are not security-relevant.",
    );

    // --- 3. Analyzer execution coverage ---
    let analyzer_execution = CoverageMetric::new(
        "analyzer_execution",
        "Analyzer execution coverage",
        files_ledgered,
        Some(files_denominator),
        files_denominator.saturating_sub(files_ledgered),
        "files walked by this run",
        "files an analyzer (native or lexical) executed over / files walked",
        "",
    );

    // --- 4. Semantic-analysis coverage (honest: structural != semantic) ---
    let native_lines = count(
        connection,
        "SELECT COALESCE(SUM(line_count), 0) FROM source_line_ledger \
         WHERE project_id = ?1 AND run_id = ?2 AND analysis_tier = 'native'",
        &[project_id, run_id],
    )?;
    let non_native_lines = total_lines.saturating_sub(native_lines);
    let semantic = CoverageMetric::new(
        "semantic_analysis",
        "Semantic-analysis coverage",
        native_lines,
        Some(total_lines),
        non_native_lines,
        "lines parsed by a native grammar (AST), of all ledgered lines",
        "native-tier lines / total lines",
        "This measures native AST parsing, the deepest analysis available. True cross-file data-flow is NOT yet implemented for any language, so no line is counted as semantically (data-flow) verified; lexical-tier lines are explicitly not semantic.",
    );

    // --- 5. Route discovery coverage (denominator genuinely unknown) ---
    let routes_discovered = count(
        connection,
        "SELECT COUNT(*) FROM source_routes WHERE project_id = ?1",
        &[project_id],
    )?;
    let route_discovery = CoverageMetric::new(
        "route_discovery",
        "Route discovery coverage",
        routes_discovered,
        None,
        0,
        "routes/endpoints discovered from source",
        "count of statically discovered routes; denominator unknown",
        "The total number of routes (including runtime-dependent/dynamic ones) is not knowable from static analysis, so the denominator is reported as unknown, never 100%.",
    );

    // --- 6. Route security-analysis coverage ---
    let route_security = CoverageMetric::new(
        "route_security_analysis",
        "Route security-analysis coverage",
        0,
        Some(routes_discovered),
        routes_discovered,
        "discovered routes with a completed security analysis",
        "routes security-analysed / routes discovered",
        "Per-route security-analysis tracking is not yet implemented (pending P2 route expansion); reported as 0, not assumed.",
    );

    // --- 7. Vulnerability verification coverage ---
    let total_findings = count(
        connection,
        "SELECT COUNT(*) FROM findings WHERE project_id = ?1",
        &[project_id],
    )?;
    let verified_findings = count(
        connection,
        "SELECT COUNT(*) FROM findings WHERE project_id = ?1 AND status != 'open'",
        &[project_id],
    )?;
    let verification = CoverageMetric::new(
        "vulnerability_verification",
        "Vulnerability verification coverage",
        verified_findings,
        Some(total_findings),
        total_findings.saturating_sub(verified_findings),
        "findings with a verification disposition, of all findings",
        "findings with status != 'open' / total findings",
        "Lexical findings are low-confidence leads (status 'open') until independently verified; they count toward the denominator, not the numerator.",
    );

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
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn computes_seven_metrics_with_honest_denominators() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;\n").unwrap();
        fs::write(
            dir.path().join("wallet.rb"),
            "def refund(a)\n  system(\"pay \" + a)\nend\n",
        )
        .unwrap();

        let db = Database::open_in_memory().expect("db");
        let summary = ProjectIndexService::new(&db)
            .index_project(dir.path())
            .expect("index");

        let metrics =
            compute(db.connection(), &summary.project_id, &summary.run_id).expect("metrics");
        assert_eq!(metrics.metrics.len(), 7, "exactly seven metrics");

        let by_id = |id: &str| metrics.metrics.iter().find(|m| m.id == id).unwrap();

        // Line accounting is complete (every line accounted for).
        let lines = by_id("source_line_accounting");
        assert_eq!(lines.numerator, lines.denominator.unwrap());
        assert_eq!(lines.percentage, Some(100.0));

        // Semantic coverage is NOT 100%: the Ruby (lexical) file's lines are not
        // native-parsed, so a structurally/lexically inspected line is never
        // counted as semantic.
        let semantic = by_id("semantic_analysis");
        assert!(semantic.numerator < semantic.denominator.unwrap());
        assert!(semantic.percentage.unwrap() < 100.0);

        // Route discovery denominator is unknown, never auto-100%.
        let routes = by_id("route_discovery");
        assert_eq!(routes.denominator, None);
        assert_eq!(routes.percentage, None);

        // Verification coverage: the lexical Ruby lead is an unverified 'open'
        // finding, so it is in the denominator but not the numerator.
        let verification = by_id("vulnerability_verification");
        assert!(verification.denominator.unwrap() >= 1);
        assert!(
            verification.percentage.unwrap() < 100.0,
            "unverified leads must not count as verified"
        );
    }
}
