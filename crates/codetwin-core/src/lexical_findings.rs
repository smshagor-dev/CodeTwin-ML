//! Persist lexical-fallback security findings into the **existing** findings
//! store (the `findings` + `finding_evidence` tables used by the native
//! security analyzer), so a vulnerability discovered in an unsupported-language
//! file flows through the same database, reports (SARIF/HTML/JSON), and desktop
//! UI as every other finding — not a parallel system.
//!
//! Lexical findings are leads, not confirmations. They are written with a low
//! confidence and `analyzer_key = 'lexical_scan'` so the verification pipeline
//! and UI can present them as **potential** until independently verified, and
//! with a stable fingerprint so rescans update rather than duplicate them.

use crate::identity::deterministic_id;
use crate::lexical_scan::LexicalFinding;
use rusqlite::{params, Connection};
use serde_json::json;

/// Confidence assigned to a lexical-only finding (0.0–1.0). Deliberately low:
/// these are pattern-matched leads, not data-flow-verified vulnerabilities.
const LEXICAL_CONFIDENCE: f64 = 0.3;
const LEXICAL_ANALYZER_KEY: &str = "lexical_scan";
const LEXICAL_RULE_VERSION: &str = "lexical-1";

/// Stable fingerprint for a lexical finding: identical inputs across rescans
/// yield the same fingerprint, so `ON CONFLICT(project_id, fingerprint)` updates
/// the existing row instead of creating a duplicate.
pub fn fingerprint(project_id: &str, relative_path: &str, rule_id: &str, line: u32) -> String {
    deterministic_id(
        "lexical-finding",
        &[project_id, relative_path, rule_id, &line.to_string()],
    )
}

/// Persist a file's lexical findings into the shared findings store. `file_id`
/// is `Some` when the file has an inventory row (native-parsed files) and `None`
/// for unsupported files that were inventoried but not persisted as a row — in
/// which case the path and line still travel with the finding and its evidence.
/// Returns the number of findings written.
pub fn persist_lexical_findings(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    file_id: Option<&str>,
    relative_path: &str,
    content_hash: &str,
    findings: &[LexicalFinding],
) -> Result<usize, rusqlite::Error> {
    if findings.is_empty() {
        return Ok(0);
    }
    // Participate in a caller's transaction when one is open (the index promotion
    // calls this inside its run-wide transaction); only open our own standalone.
    let owned_tx = if connection.is_autocommit() {
        Some(connection.unchecked_transaction()?)
    } else {
        None
    };
    let transaction: &Connection = owned_tx.as_deref().unwrap_or(connection);
    let mut written = 0usize;
    for finding in findings {
        let fp = fingerprint(project_id, relative_path, &finding.rule_id, finding.line);
        let finding_id = deterministic_id("security-finding-id", &[project_id, &fp]);
        let line = i64::from(finding.line);
        let description = format!(
            "Lexical-analysis lead ({}) in {}. Potential until independently verified.",
            finding.rule_id, relative_path
        );

        transaction.execute(
            "INSERT INTO findings( \
               id, project_id, run_id, category, sub_category, severity, confidence, title, description, \
               file_id, symbol_id, source_start_line, source_end_line, cwe, owasp, status, fingerprint, \
               rule_version, first_seen, last_seen, analyzer_key, last_run_id, resolved_at \
             ) VALUES (?1, ?2, ?3, 'security', ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12, NULL, \
                       'open', ?13, ?14, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?15, ?3, NULL) \
             ON CONFLICT(project_id, fingerprint) DO UPDATE SET \
               run_id = excluded.run_id, category = excluded.category, sub_category = excluded.sub_category, \
               severity = excluded.severity, confidence = excluded.confidence, title = excluded.title, \
               description = excluded.description, file_id = excluded.file_id, \
               source_start_line = excluded.source_start_line, source_end_line = excluded.source_end_line, \
               cwe = excluded.cwe, status = 'open', rule_version = excluded.rule_version, \
               last_seen = CURRENT_TIMESTAMP, analyzer_key = excluded.analyzer_key, \
               last_run_id = excluded.last_run_id, resolved_at = NULL",
            params![
                finding_id,
                project_id,
                run_id,
                finding.rule_id,
                finding.severity,
                LEXICAL_CONFIDENCE,
                finding.title,
                description,
                file_id,
                line,
                line,
                finding.cwe,
                fp,
                LEXICAL_RULE_VERSION,
                LEXICAL_ANALYZER_KEY,
            ],
        )?;

        transaction.execute(
            "DELETE FROM finding_evidence WHERE finding_id = ?1",
            [&finding_id],
        )?;
        let evidence_id = deterministic_id("lexical-evidence", &[&finding_id, relative_path]);
        let metadata_json = json!({
            "content_hash": content_hash,
            "analyzer": LEXICAL_ANALYZER_KEY,
            "analysis_tier": "lexical",
            "confidence_label": "potential",
            "secret_values_persisted": false,
        })
        .to_string();
        transaction.execute(
            "INSERT INTO finding_evidence( \
               id, finding_id, evidence_type, uri, line_start, line_end, summary, metadata_json \
             ) VALUES (?1, ?2, 'source', ?3, ?4, ?5, ?6, ?7)",
            params![
                evidence_id,
                finding_id,
                relative_path,
                line,
                line,
                finding.evidence,
                metadata_json,
            ],
        )?;
        written += 1;
    }
    if let Some(tx) = owned_tx {
        tx.commit()?;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_distinct() {
        let a = fingerprint("p", "a/b.rb", "lexical.command_execution", 4);
        let b = fingerprint("p", "a/b.rb", "lexical.command_execution", 4);
        let c = fingerprint("p", "a/b.rb", "lexical.command_execution", 5);
        assert_eq!(a, b, "same inputs -> same fingerprint (dedup on rescan)");
        assert_ne!(a, c, "different line -> different fingerprint");
    }

    #[test]
    fn empty_findings_write_nothing() {
        let db = crate::db::Database::open_in_memory().expect("db");
        let n =
            persist_lexical_findings(db.connection(), "proj", "run", None, "x.rb", "hash", &[])
                .expect("persist");
        assert_eq!(n, 0);
    }
}
