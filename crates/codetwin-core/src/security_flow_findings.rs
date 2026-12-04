//! Persist evidence-backed taint flows into the **existing** findings store (the
//! `findings` + `finding_evidence` tables), so a verified source→sink data flow
//! surfaces through the same database, reports (SARIF/HTML/JSON), desktop UI and
//! agent tools as every other security finding — not a parallel system
//! (Stage 5.5). Mirrors the `lexical_findings.rs` contract.
//!
//! Only **rung-4 (verified data-flow) UNSANITIZED** flows become findings. A
//! sanitized flow is a mitigated control, and a rung-1/2/3 flow (including a
//! cross-boundary egress) is a lead whose far-side sink is unproven — neither is
//! auto-promoted into the findings store. Findings anchor at the SINK (the
//! dangerous operation) and carry the source and the sink as evidence plus the
//! full `path_json`, with a stable fingerprint so rescans update rather than
//! duplicate.
//!
//! Lifecycle: `persist_flow_findings` upserts the flows still present. Closure of
//! a flow that disappeared (e.g. the code was fixed) is a SEPARATE, explicit step
//! — [`reconcile_resolved_flow_findings`] — that the pipeline runs ONLY after a
//! fully-complete security-flow scan (every candidate file validated, none
//! skipped). It transitions a no-longer-observed finding from `open` to
//! `resolved` and records `resolved_at`/`last_run_id`, but NEVER touches a
//! finding in any non-`open` (manual review) state and NEVER deletes the finding
//! or its evidence — historical evidence is preserved. Running it only on a
//! complete scan is the failure/partial-scan safety guard: on a partial scan an
//! absent flow may be merely unanalyzed, not fixed, so nothing is closed.

use crate::identity::deterministic_id;
use crate::security_flow::{SecurityFlow, RUNG_VERIFIED_DATAFLOW};
use rusqlite::{params, Connection};
use serde_json::json;
use std::collections::BTreeMap;

/// Confidence for a rung-4 verified-dataflow finding (0.0–1.0). Higher than a
/// lexical lead (0.3) because the value was tracked to the sink, but never 1.0:
/// static analysis alone does not independently confirm exploitability (rung-5).
const FLOW_CONFIDENCE: f64 = 0.8;
const FLOW_ANALYZER_KEY: &str = "security_flow";
const FLOW_RULE_VERSION: &str = "security-flow-1";

/// Map a CWE to a (severity, human title fragment). Unknown CWEs degrade to a
/// generic medium-severity tainted-data-flow finding rather than guessing high.
fn cwe_severity_title(cwe: Option<&str>) -> (&'static str, &'static str) {
    match cwe {
        Some("CWE-78") => ("critical", "OS command injection"),
        Some("CWE-94") => ("critical", "Code injection"),
        Some("CWE-89") => ("high", "SQL injection"),
        Some("CWE-502") => ("high", "Unsafe deserialization"),
        Some("CWE-22") => ("high", "Path traversal"),
        _ => ("medium", "Untrusted data flow to a sensitive sink"),
    }
}

/// Stable fingerprint for a flow finding: identical source→sink inputs across
/// rescans yield the same fingerprint, so `ON CONFLICT(project_id, fingerprint)`
/// updates the existing row instead of duplicating it.
pub fn fingerprint(project_id: &str, flow: &SecurityFlow) -> String {
    deterministic_id(
        "security-flow-finding",
        &[
            project_id,
            &flow.source_relative_path,
            &flow.source_line.unwrap_or(0).to_string(),
            &flow.sink_relative_path,
            &flow.sink_line.unwrap_or(0).to_string(),
            &flow.sink_kind,
            flow.tainted_symbol.as_deref().unwrap_or(""),
        ],
    )
}

/// Whether a flow is eligible to become a finding: rung-4 and unsanitized.
pub fn is_reportable(flow: &SecurityFlow) -> bool {
    flow.confidence_rung == RUNG_VERIFIED_DATAFLOW && !flow.sanitized
}

/// Persist the reportable (rung-4, unsanitized) flows into the shared findings
/// store, anchored at the sink. `path_to_file_id` links a relative path to its
/// `files.id` for the finding's `file_id`; a path absent from the map (rare)
/// still travels via the evidence `uri`. Returns the number of findings written.
pub fn persist_flow_findings(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    flows: &[SecurityFlow],
    path_to_file_id: &BTreeMap<String, String>,
) -> Result<usize, rusqlite::Error> {
    let reportable: Vec<&SecurityFlow> = flows.iter().filter(|f| is_reportable(f)).collect();
    if reportable.is_empty() {
        return Ok(0);
    }
    let transaction = connection.unchecked_transaction()?;
    let mut written = 0usize;
    for flow in reportable {
        let fp = fingerprint(project_id, flow);
        let finding_id = deterministic_id("security-finding-id", &[project_id, &fp]);
        let (severity, title_kind) = cwe_severity_title(flow.cwe.as_deref());
        let sink_line = flow.sink_line.unwrap_or(0);
        let file_id = path_to_file_id.get(&flow.sink_relative_path);
        let sink_symbol = flow.sink_symbol.as_deref().unwrap_or("a sensitive sink");
        let title = format!("{title_kind}: untrusted input reaches {sink_symbol}");
        let description = format!(
            "A value from {} ({}) is tracked across the code into {}() in {}. \
             Verified data-flow (rung 4): the value reaches the sink without an applicable \
             sanitizer. Not independently confirmed (never rung 5).",
            flow.source_symbol
                .as_deref()
                .unwrap_or("an untrusted source"),
            flow.source_relative_path,
            sink_symbol,
            flow.sink_relative_path,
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
                flow.sink_kind,
                severity,
                FLOW_CONFIDENCE,
                title,
                description,
                file_id,
                sink_line,
                sink_line,
                flow.cwe,
                fp,
                FLOW_RULE_VERSION,
                FLOW_ANALYZER_KEY,
            ],
        )?;

        transaction.execute(
            "DELETE FROM finding_evidence WHERE finding_id = ?1",
            [&finding_id],
        )?;
        // Sink evidence (where the dangerous operation executes).
        let sink_evidence_id = deterministic_id(
            "security-flow-evidence-sink",
            &[&finding_id, &flow.sink_relative_path],
        );
        let sink_metadata = json!({
            "role": "sink",
            "analyzer": FLOW_ANALYZER_KEY,
            "confidence_label": "verified_dataflow",
            "confidence_rung": flow.confidence_rung,
            "cwe": flow.cwe,
            "language": flow.language,
            "tainted_symbol": flow.tainted_symbol,
            "path_json": flow.path_json,
            "source_content_hash": flow.source_content_hash,
        })
        .to_string();
        transaction.execute(
            "INSERT INTO finding_evidence( \
               id, finding_id, evidence_type, uri, line_start, line_end, summary, metadata_json \
             ) VALUES (?1, ?2, 'source', ?3, ?4, ?5, ?6, ?7)",
            params![
                sink_evidence_id,
                finding_id,
                flow.sink_relative_path,
                sink_line,
                sink_line,
                flow.evidence,
                sink_metadata,
            ],
        )?;
        // Source evidence (where the untrusted value enters) — a distinct row so
        // the full source→sink chain is visible in reports and the UI.
        let source_evidence_id = deterministic_id(
            "security-flow-evidence-source",
            &[
                &finding_id,
                &flow.source_relative_path,
                &flow.source_line.unwrap_or(0).to_string(),
            ],
        );
        let source_line = flow.source_line.unwrap_or(0);
        let source_metadata = json!({
            "role": "source",
            "source_kind": flow.source_kind,
            "source_symbol": flow.source_symbol,
        })
        .to_string();
        transaction.execute(
            "INSERT INTO finding_evidence( \
               id, finding_id, evidence_type, uri, line_start, line_end, summary, metadata_json \
             ) VALUES (?1, ?2, 'source', ?3, ?4, ?5, ?6, ?7)",
            params![
                source_evidence_id,
                finding_id,
                flow.source_relative_path,
                source_line,
                source_line,
                format!(
                    "Untrusted source {} enters here",
                    flow.source_symbol.as_deref().unwrap_or("value")
                ),
                source_metadata,
            ],
        )?;
        written += 1;
    }
    transaction.commit()?;
    Ok(written)
}

/// Close security-flow findings whose flow is no longer reported (the code was
/// fixed): transition them from `open` to `resolved`, stamping `resolved_at` and
/// `last_run_id`. `flows` is the SAME flow set just persisted for this run; the
/// still-reportable (rung-4, unsanitized) flows define what stays open.
///
/// Safety — the caller must invoke this ONLY after a fully-complete security-flow
/// scan (no skipped files); on a partial scan an absent flow may be unanalyzed,
/// not fixed. This function additionally:
///   * only ever touches rows in `status = 'open'`, so a MANUAL review state
///     (`false_positive`, `accepted_risk`, `triaged`, … anything not `open`) is
///     preserved verbatim;
///   * only updates `status`/`resolved_at`/`last_run_id` — the finding row and
///     all of its `finding_evidence` (historical source→sink evidence) are left
///     intact;
///   * is scoped to `analyzer_key = 'security_flow'`, so other analyzers'
///     findings are never affected.
///
/// Returns the number of findings resolved.
pub fn reconcile_resolved_flow_findings(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    flows: &[SecurityFlow],
) -> Result<usize, rusqlite::Error> {
    // Fingerprints this scan STILL reports (rung-4, unsanitized) — exactly the
    // set `persist_flow_findings` (re)opened. Everything else that is currently
    // open for this analyzer has disappeared and is a fix to close.
    let current: std::collections::BTreeSet<String> = flows
        .iter()
        .filter(|f| is_reportable(f))
        .map(|f| fingerprint(project_id, f))
        .collect();

    // Load the open security-flow findings and diff in Rust (clear and
    // placeholder-safe for any set size, including empty — all-fixed).
    let open: Vec<(String, String)> = {
        let mut stmt = connection.prepare(
            "SELECT id, fingerprint FROM findings \
             WHERE project_id = ?1 AND analyzer_key = ?2 AND status = 'open'",
        )?;
        let rows = stmt.query_map(params![project_id, FLOW_ANALYZER_KEY], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    let transaction = connection.unchecked_transaction()?;
    let mut resolved = 0usize;
    for (id, fp) in open {
        if !current.contains(&fp) {
            resolved += transaction.execute(
                "UPDATE findings SET status = 'resolved', resolved_at = CURRENT_TIMESTAMP, \
                   last_run_id = ?1 \
                 WHERE id = ?2 AND analyzer_key = ?3 AND status = 'open'",
                params![run_id, id, FLOW_ANALYZER_KEY],
            )?;
        }
    }
    transaction.commit()?;
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(rung: i64, sanitized: bool, cwe: Option<&str>) -> SecurityFlow {
        SecurityFlow {
            source_relative_path: "app.py".to_string(),
            source_line: Some(2),
            source_kind: "http_request_args".to_string(),
            source_symbol: Some("request.args".to_string()),
            sink_relative_path: "lib.py".to_string(),
            sink_line: Some(3),
            sink_kind: "os_command".to_string(),
            sink_symbol: Some("os.system".to_string()),
            tainted_symbol: Some("cmd".to_string()),
            language: "Python".to_string(),
            source_content_hash: "h".to_string(),
            confidence_rung: rung,
            sanitized,
            sanitizer_evidence: None,
            cwe: cwe.map(str::to_string),
            path_json: Some("[]".to_string()),
            evidence: "tracked".to_string(),
            resolution_detail: None,
        }
    }

    fn setup() -> crate::db::Database {
        let db = crate::db::Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('rA','p','completed','v','source_index');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('rB','p','completed','v','source_index');
                 INSERT INTO files(id,project_id,relative_path,content_hash,byte_size) \
                   VALUES ('file-lib','p','lib.py','h',10);",
            )
            .unwrap();
        db
    }

    #[test]
    fn only_rung4_unsanitized_flows_become_findings() {
        assert!(is_reportable(&flow(
            RUNG_VERIFIED_DATAFLOW,
            false,
            Some("CWE-78")
        )));
        assert!(
            !is_reportable(&flow(RUNG_VERIFIED_DATAFLOW, true, Some("CWE-78"))),
            "sanitized is not a finding"
        );
        assert!(
            !is_reportable(&flow(3, false, None)),
            "rung-3 egress is not a finding"
        );
    }

    #[test]
    fn fingerprint_is_stable_across_rescans() {
        let a = fingerprint("p", &flow(RUNG_VERIFIED_DATAFLOW, false, Some("CWE-78")));
        let b = fingerprint("p", &flow(RUNG_VERIFIED_DATAFLOW, false, Some("CWE-78")));
        assert_eq!(a, b);
    }

    #[test]
    fn persists_a_rung4_finding_with_source_and_sink_evidence_and_dedups() {
        let db = setup();
        let mut map = BTreeMap::new();
        map.insert("lib.py".to_string(), "file-lib".to_string());
        let flows = vec![
            flow(RUNG_VERIFIED_DATAFLOW, false, Some("CWE-78")),
            flow(RUNG_VERIFIED_DATAFLOW, true, Some("CWE-78")), // sanitized — skipped
            flow(3, false, None),                               // rung-3 — skipped
        ];
        let n = persist_flow_findings(db.connection(), "p", "r", &flows, &map).unwrap();
        assert_eq!(n, 1, "only the rung-4 unsanitized flow is a finding");

        let (cnt, sev, cwe, fid, akey): (i64, String, String, Option<String>, String) = db
            .connection()
            .query_row(
                "SELECT COUNT(*), severity, cwe, file_id, analyzer_key FROM findings WHERE project_id='p'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(sev, "critical");
        assert_eq!(cwe, "CWE-78");
        assert_eq!(
            fid.as_deref(),
            Some("file-lib"),
            "anchored at the sink file"
        );
        assert_eq!(akey, "security_flow");

        let ev: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM finding_evidence", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ev, 2, "a source row and a sink row");

        // Rescan: the same flow upserts, not duplicates.
        let n2 = persist_flow_findings(db.connection(), "p", "r", &flows, &map).unwrap();
        assert_eq!(n2, 1);
        let total: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM findings WHERE project_id='p'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(total, 1, "stable fingerprint dedups across rescans");
    }

    #[test]
    fn no_reportable_flows_writes_nothing() {
        let db = setup();
        let n = persist_flow_findings(
            db.connection(),
            "p",
            "r",
            &[flow(3, false, None)],
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(n, 0);
    }

    fn flow_at(sink_line: i64) -> SecurityFlow {
        let mut f = flow(RUNG_VERIFIED_DATAFLOW, false, Some("CWE-78"));
        f.sink_line = Some(sink_line);
        f
    }

    fn status_of(db: &crate::db::Database, fp: &str) -> (String, Option<String>) {
        db.connection()
            .query_row(
                "SELECT status, resolved_at FROM findings WHERE project_id='p' AND fingerprint=?1",
                [fp],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn reconcile_resolves_only_disappeared_flow_findings() {
        let db = setup();
        let mut map = BTreeMap::new();
        map.insert("lib.py".to_string(), "file-lib".to_string());
        let a = flow_at(3);
        let b = flow_at(9);
        let fa = fingerprint("p", &a);
        let fb = fingerprint("p", &b);
        // Scan A: both vulnerabilities present → two open findings.
        persist_flow_findings(db.connection(), "p", "rA", &[a.clone(), b.clone()], &map).unwrap();
        assert_eq!(status_of(&db, &fa).0, "open");
        assert_eq!(status_of(&db, &fb).0, "open");

        // Scan B: only A is still reported (B was fixed). Reconcile closes B, keeps A.
        persist_flow_findings(db.connection(), "p", "rB", std::slice::from_ref(&a), &map).unwrap();
        let resolved =
            reconcile_resolved_flow_findings(db.connection(), "p", "rB", std::slice::from_ref(&a))
                .unwrap();
        assert_eq!(resolved, 1, "exactly the disappeared finding is resolved");
        assert_eq!(
            status_of(&db, &fa).0,
            "open",
            "still-present vuln stays open"
        );
        let (status_b, resolved_at_b) = status_of(&db, &fb);
        assert_eq!(status_b, "resolved", "fixed vuln is closed");
        assert!(resolved_at_b.is_some(), "resolved_at is stamped");
    }

    #[test]
    fn reconcile_closes_a_flow_that_became_sanitized() {
        // A fix via an applicable sanitizer makes the flow no longer reportable;
        // the open finding must close just as if the flow had vanished.
        let db = setup();
        let mut map = BTreeMap::new();
        map.insert("lib.py".to_string(), "file-lib".to_string());
        let vuln = flow_at(3);
        let fp = fingerprint("p", &vuln);
        persist_flow_findings(
            db.connection(),
            "p",
            "rA",
            std::slice::from_ref(&vuln),
            &map,
        )
        .unwrap();
        assert_eq!(status_of(&db, &fp).0, "open");
        let sanitized = flow(RUNG_VERIFIED_DATAFLOW, true, Some("CWE-78")); // same fingerprint, sanitized
        let resolved = reconcile_resolved_flow_findings(
            db.connection(),
            "p",
            "rB",
            std::slice::from_ref(&sanitized),
        )
        .unwrap();
        assert_eq!(resolved, 1);
        assert_eq!(status_of(&db, &fp).0, "resolved");
    }

    #[test]
    fn reconcile_preserves_manual_review_states() {
        let db = setup();
        let mut map = BTreeMap::new();
        map.insert("lib.py".to_string(), "file-lib".to_string());
        let vuln = flow_at(3);
        let fp = fingerprint("p", &vuln);
        persist_flow_findings(db.connection(), "p", "rA", &[vuln], &map).unwrap();
        // A human triages this finding as a false positive.
        db.connection()
            .execute(
                "UPDATE findings SET status='false_positive' WHERE project_id='p' AND fingerprint=?1",
                [&fp],
            )
            .unwrap();
        // The flow is now gone, but a non-open (manual) state must NOT be touched.
        let resolved = reconcile_resolved_flow_findings(db.connection(), "p", "rB", &[]).unwrap();
        assert_eq!(
            resolved, 0,
            "a manually-reviewed finding is never auto-resolved"
        );
        assert_eq!(
            status_of(&db, &fp).0,
            "false_positive",
            "manual state preserved"
        );
    }

    #[test]
    fn reconcile_preserves_historical_evidence() {
        let db = setup();
        let mut map = BTreeMap::new();
        map.insert("lib.py".to_string(), "file-lib".to_string());
        let vuln = flow_at(3);
        persist_flow_findings(db.connection(), "p", "rA", &[vuln], &map).unwrap();
        let before: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM finding_evidence", [], |r| r.get(0))
            .unwrap();
        assert_eq!(before, 2, "source + sink evidence");
        reconcile_resolved_flow_findings(db.connection(), "p", "rB", &[]).unwrap();
        let after: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM finding_evidence", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            after, 2,
            "resolving a finding never deletes its historical evidence"
        );
    }

    #[test]
    fn reconcile_with_no_findings_is_a_noop() {
        let db = setup();
        let resolved = reconcile_resolved_flow_findings(db.connection(), "p", "rB", &[]).unwrap();
        assert_eq!(resolved, 0);
    }
}
