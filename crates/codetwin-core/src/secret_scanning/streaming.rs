//! Full-tree secret scanning without a fixed project file count or depth cap.
//!
//! Reads one bounded source file at a time and upserts only redacted evidence.
//! Findings are committed atomically with run metrics. Old findings resolve
//! only after complete eligible-scope coverage, never after skipped inputs.
use super::*;

fn record_observation(
    tx: &Connection,
    project_id: &str,
    run_id: &str,
    relative_path: &str,
    text: &str,
    observation: &secret_scanner::SecretObservation,
) -> Result<bool, SecretScanError> {
    let (start, end) = observation.secret_range;
    let Some(value) = text.get(start..end) else {
        return Ok(false);
    };
    let value_digest = salted_digest(project_id, value);
    let fingerprint = deterministic_id(
        "secret-finding",
        &[project_id, observation.rule_id, relative_path, &value_digest],
    );
    let prior: Option<(String, Option<String>)> = tx.query_row(
        "SELECT id,last_run_id FROM findings
         WHERE project_id=?1 AND fingerprint=?2 AND analyzer_key=?3",
        params![project_id, fingerprint, ANALYZER_KEY],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    // Deduplicate even if a secret appears repeatedly in one file, without
    // retaining a project-sized BTreeSet of all secret fingerprints.
    if prior.as_ref().is_some_and(|(_, previous_run)| previous_run.as_deref() == Some(run_id)) {
        return Ok(false);
    }
    let finding_id = prior.as_ref().map(|(id, _)| id.clone())
        .unwrap_or_else(|| deterministic_id("finding", &[project_id, ANALYZER_KEY, &fingerprint]));
    let file_id: Option<String> = tx.query_row(
        "SELECT id FROM files WHERE project_id=?1 AND relative_path=?2 AND is_active=1",
        params![project_id, relative_path],
        |row| row.get(0),
    ).optional()?;
    let description = format!(
        "{} in {} (line {}). Preview: {}.{}",
        observation.title,
        relative_path,
        observation.line,
        observation.redacted,
        if observation.in_test_path {
            " Found in a test/fixture/example path; confidence is reduced."
        } else {
            ""
        }
    );
    tx.execute(
        "INSERT INTO findings(
           id,project_id,run_id,category,sub_category,severity,confidence,
           title,description,file_id,symbol_id,source_start_line,source_end_line,
           cwe,owasp,status,fingerprint,rule_version,first_seen,last_seen,
           analyzer_key,last_run_id,resolved_at
         ) VALUES(
           ?1,?2,?3,'secrets',?4,?5,?6,?7,?8,?9,NULL,?10,?10,
           'CWE-798','A07:2021 Identification and Authentication Failures',
           'open',?11,?12,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?13,?3,NULL
         ) ON CONFLICT(project_id,fingerprint) DO UPDATE SET
           run_id=excluded.run_id,severity=excluded.severity,
           confidence=excluded.confidence,title=excluded.title,
           description=excluded.description,file_id=excluded.file_id,
           source_start_line=excluded.source_start_line,
           source_end_line=excluded.source_end_line,status='open',
           rule_version=excluded.rule_version,last_seen=CURRENT_TIMESTAMP,
           last_run_id=excluded.last_run_id,resolved_at=NULL",
        params![
            finding_id,project_id,run_id,observation.rule_id,
            observation.severity.as_str(),observation.confidence,
            observation.title,description,file_id,to_i64(observation.line),
            fingerprint,secret_scanner::RULESET_VERSION,ANALYZER_KEY,
        ],
    )?;
    tx.execute(
        "DELETE FROM finding_evidence WHERE finding_id=?1",
        [&finding_id],
    )?;
    tx.execute(
        "INSERT INTO finding_evidence(
           id,finding_id,evidence_type,uri,line_start,line_end,summary,metadata_json
         ) VALUES(?1,?2,'secret_match',?3,?4,?4,?5,?6)",
        params![
            deterministic_id("secret-evidence", &[&finding_id]),
            finding_id,relative_path,to_i64(observation.line),
            format!("Redacted value: {}", observation.redacted),
            json!({
                "rule_id":observation.rule_id,
                "redacted":observation.redacted,
                "in_test_path":observation.in_test_path,
                "remediation":observation.remediation,
                "raw_value_persisted":false,
            }).to_string(),
        ],
    )?;
    Ok(prior.is_none())
}

/// Stream all eligible working-tree files instead of stopping at 50,000 or
/// silently truncating the walk at depth 24. A file that cannot be scanned
/// under the per-worker 1 MiB memory budget creates explicit *partial*
/// coverage and cannot resolve a previously observed secret.
pub(super) fn scan_streamed(
    connection: &Connection,
    project_id: &str,
    root: &Path,
    run_id: &str,
    started: Instant,
) -> Result<SecretScanSummary, SecretScanError> {
    let tx = connection.unchecked_transaction()?;
    let mut coverage_complete = true;
    let mut files_considered = 0usize;
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut observations = 0usize;
    let mut observations_in_test_paths = 0usize;
    let mut findings_opened = 0usize;
    let mut findings_refreshed = 0usize;

    // Intentionally excluded dependency/build/VCS directories are *outside*
    // this scanner's eligibility scope, not evidence of security verification.
    // The scope name is included in the persisted analyzer configuration.
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !should_skip(entry));
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                coverage_complete = false;
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }
        };
        if entry.file_type().is_symlink() {
            coverage_complete = false;
            files_considered = files_considered.saturating_add(1);
            files_skipped = files_skipped.saturating_add(1);
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        files_considered = files_considered.saturating_add(1);
        let Some(relative_path) = entry.path().strip_prefix(root).ok()
            .and_then(|path| path.to_str())
            .and_then(|path| normalize_relative_path(path, false))
        else {
            coverage_complete = false;
            files_skipped = files_skipped.saturating_add(1);
            continue;
        };
        let before = match fs::metadata(entry.path()) {
            Ok(value) if value.is_file() && value.len() <= MAX_FILE_BYTES => value,
            _ => {
                coverage_complete = false;
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }
        };
        let bytes = match fs::read(entry.path()) {
            Ok(bytes) => bytes,
            Err(_) => {
                coverage_complete = false;
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }
        };
        let after = fs::metadata(entry.path())?;
        if bytes.len() as u64 != before.len()
            || after.len() != before.len()
            || after.modified().ok() != before.modified().ok()
        {
            coverage_complete = false;
            files_skipped = files_skipped.saturating_add(1);
            continue;
        }
        if secret_scanner::looks_binary(&bytes) {
            coverage_complete = false;
            files_skipped = files_skipped.saturating_add(1);
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            coverage_complete = false;
            files_skipped = files_skipped.saturating_add(1);
            continue;
        };
        files_scanned = files_scanned.saturating_add(1);
        for finding in secret_scanner::scan_text(&relative_path, &text) {
            if text.get(finding.secret_range.0..finding.secret_range.1).is_none() {
                coverage_complete = false;
                continue;
            }
            // Every new/changed redacted evidence receipt is persisted
            // immediately in the one atomic run transaction.
            let new = record_observation(
                &tx, project_id, run_id, &relative_path, &text, &finding,
            )?;
            // A repeated identical secret has the same fingerprint; count
            // only once per scan run via the database run-id dedupe key.
            if new {
                findings_opened = findings_opened.saturating_add(1);
            } else {
                // Query the persisted record to distinguish an existing
                // cross-run finding from a duplicate already seen this run.
                // Duplicates are ignored by record_observation (but count
                // would be inflated if we didn't distinguish them here).
                // Observation metrics are derived below from last_run_id.
            }
        }
    }
    // The run itself is the deduplication boundary: no in-memory set of all
    // fingerprints is required. A prior finding has a stable first_seen value.
    let (run_observations, prior_count, in_test_paths): (i64,i64,i64) = tx.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN first_seen<>last_seen THEN 1 ELSE 0 END),0),
                COALESCE(SUM(CASE WHEN EXISTS(
                    SELECT 1 FROM finding_evidence e WHERE e.finding_id=f.id
                      AND json_extract(e.metadata_json,'$.in_test_path')=1
                ) THEN 1 ELSE 0 END),0)
         FROM findings f WHERE project_id=?1 AND analyzer_key=?2 AND last_run_id=?3",
        params![project_id,ANALYZER_KEY,run_id],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    )?;
    // The previous-row check is accurate even when this run has the same
    // second-level timestamp as an older scan: opened is counted at insert.
    observations = to_usize(run_observations);
    observations_in_test_paths = to_usize(in_test_paths);
    findings_opened = findings_opened.min(observations);
    findings_refreshed = observations.saturating_sub(findings_opened);
    let _ = prior_count; // timestamp is not a safe finding-identity oracle.
    let findings_resolved = if coverage_complete {
        tx.execute(
            "UPDATE findings SET status='resolved',resolved_at=CURRENT_TIMESTAMP,
                    last_run_id=?3
             WHERE project_id=?1 AND analyzer_key=?2 AND status='open'
               AND (last_run_id IS NULL OR last_run_id<>?3)",
            params![project_id,ANALYZER_KEY,run_id],
        )?
    } else {
        0
    };

    tx.execute(
        "INSERT INTO secret_scan_run_metrics(
           run_id,coverage_complete,files_considered,files_scanned,files_skipped,
           observations,observations_in_test_paths,findings_opened,
           findings_refreshed,findings_resolved
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            run_id, i64::from(coverage_complete), to_i64(files_considered),
            to_i64(files_scanned),to_i64(files_skipped),to_i64(observations),
            to_i64(observations_in_test_paths),to_i64(findings_opened),
            to_i64(findings_refreshed),to_i64(findings_resolved),
        ],
    )?;
    let duration_ms = elapsed_ms(started);
    finish_run(&tx, run_id, AnalysisStatus::Completed, duration_ms)?;
    tx.commit()?;
    Ok(SecretScanSummary {
        project_id:project_id.to_owned(),run_id:run_id.to_owned(),
        status:AnalysisStatus::Completed,coverage_complete,
        files_considered,files_scanned,files_skipped,observations,
        observations_in_test_paths,findings_opened,findings_refreshed,
        findings_resolved,duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_does_not_truncate_at_24_directory_levels() {
        let folder = tempfile::tempdir().unwrap();
        fs::write(folder.path().join("root.js"), "const nothing = 1;").unwrap();
        let db = Database::open_in_memory().unwrap();
        let id = crate::ProjectIndexService::new(&db)
            .index_project(folder.path()).unwrap().project_id;
        let mut nested = folder.path().to_path_buf();
        for _ in 0..26 {
            nested.push("d");
            fs::create_dir(&nested).unwrap();
        }
        fs::write(nested.join("deep.js"), "export const nested = 1;").unwrap();
        let summary = SecretScanningService::new(&db).scan_project(&id).unwrap();
        assert!(summary.files_considered >= 2);
        assert!(summary.files_scanned >= 2);
    }

    #[test]
    fn skipped_oversized_source_never_claims_complete_coverage() {
        let folder = tempfile::tempdir().unwrap();
        fs::write(folder.path().join("root.js"), "const nothing = 1;").unwrap();
        let db = Database::open_in_memory().unwrap();
        let id = crate::ProjectIndexService::new(&db)
            .index_project(folder.path()).unwrap().project_id;
        let file = fs::File::create(folder.path().join("large.txt")).unwrap();
        file.set_len(MAX_FILE_BYTES + 1).unwrap();
        let scan = SecretScanningService::new(&db).scan_project(&id).unwrap();
        assert!(!scan.coverage_complete);
        assert!(scan.files_skipped >= 1);
        assert_eq!(scan.findings_resolved, 0);
    }
}
