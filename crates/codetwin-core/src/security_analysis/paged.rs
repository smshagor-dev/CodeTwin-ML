//! Bounded-memory, full-project security analysis.
//!
//! All active files are considered using stable (relative_path, id) keyset
//! pages; no global count cap. Only a single source file and one page of file
//! metadata need to be resident. A transaction keeps findings and metrics
//! invisible until the entire run is committed or rolled back.
use super::*;

fn load_file_page(
    conn: &Connection,
    project_id: &str,
    cursor: Option<&(String, String)>,
) -> Result<Vec<IndexedSecurityFile>, SecurityAnalysisError> {
    let after_path = cursor.map_or("", |c| c.0.as_str());
    let after_id = cursor.map_or("", |c| c.1.as_str());
    let mut statement = conn.prepare(
        "SELECT id, relative_path, language, content_hash, byte_size, parse_state
         FROM files WHERE project_id=?1 AND is_active=1
           AND (relative_path > ?2 OR (relative_path = ?2 AND id > ?3))
         ORDER BY relative_path, id LIMIT ?4",
    )?;
    let rows = statement.query_map(
        params![project_id, after_path, after_id, FILE_BATCH_SIZE as i64],
        |row| {
            Ok(IndexedSecurityFile {
                id: row.get(0)?,
                relative_path: row.get(1)?,
                language: row.get(2)?,
                content_hash: row.get(3)?,
                byte_size: to_u64(row.get(4)?),
                parse_state: row.get(5)?,
            })
        },
    )?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

/// The latest source index and its independent inventory must cover the exact
/// same corpus before this *analyzer* may report complete coverage. A streaming
/// import that has no scan_file_inventory yet is explicitly partial.
fn trustworthy_source_inventory(
    conn: &Connection,
    project_id: &str,
    considered: usize,
) -> Result<bool, SecurityAnalysisError> {
    let latest: Option<(String, String)> = conn
        .query_row(
            "SELECT id, status FROM analysis_runs WHERE project_id=?1
         AND run_kind='source_index' ORDER BY rowid DESC LIMIT 1",
            [project_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((index_id, status)) = latest else {
        return Ok(false);
    };
    if status != "completed" || considered == 0 {
        return Ok(false);
    }
    let (inventory_files, unresolved): (i64, i64) = conn.query_row(
        "SELECT COUNT(*),
           COALESCE(SUM(CASE WHEN read_status <> 'read' THEN 1 ELSE 0 END),0)
         FROM scan_file_inventory WHERE project_id=?1 AND run_id=?2",
        params![project_id, index_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(to_usize(inventory_files) == considered && unresolved == 0)
}

/// Scan every active file, with only a bounded batch of metadata in memory.
/// Findings are published only when the whole project transaction commits,
/// and previous findings resolve only when coverage is verified as complete.
pub(super) fn analyze_paged(
    connection: &Connection,
    project_id: &str,
    canonical_root: &Path,
    run_id: &str,
    started: Instant,
) -> Result<SecurityRunSummary, SecurityAnalysisError> {
    let tx = connection.unchecked_transaction()?;
    let mut files_considered = 0usize;
    let mut files_analyzed = 0usize;
    let mut files_stale = 0usize;
    let mut files_skipped = 0usize;
    let mut observations = 0usize;
    let mut opened = 0usize;
    let mut refreshed = 0usize;
    let mut hardcoded_credentials = 0usize;
    let mut dynamic_execution = 0usize;
    let mut weak_crypto = 0usize;
    let mut unsafe_c_apis = 0usize;
    let mut cursor: Option<(String, String)> = None;

    loop {
        let files = load_file_page(&tx, project_id, cursor.as_ref())?;
        if files.is_empty() {
            break;
        }
        for file in &files {
            files_considered = files_considered.saturating_add(1);
            let Some(language) = file.language.as_deref() else {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            };
            if !supported_language(language)
                || file.parse_state.as_deref() != Some("parsed")
                || file.byte_size > MAX_SOURCE_BYTES
            {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }
            let Some(bytes) = read_verified_source(canonical_root, file)? else {
                files_stale = files_stale.saturating_add(1);
                continue;
            };
            let Ok(source) = String::from_utf8(bytes) else {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            };
            let analysis = analyze_source(language, &source)?;
            if analysis.parsed_with_errors {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }
            files_analyzed = files_analyzed.saturating_add(1);

            for observation in analysis.observations {
                observations = observations.saturating_add(1);
                match observation.rule_id.as_str() {
                    "security.hardcoded_credential_literal" => hardcoded_credentials += 1,
                    "security.dynamic_code_execution" => dynamic_execution += 1,
                    "security.weak_cryptographic_hash" | "java.crypto.weak_cipher" => {
                        weak_crypto += 1
                    }
                    "security.unsafe_c_string_api" => unsafe_c_apis += 1,
                    _ => {}
                }
                let item = PersistedObservation {
                    file: file.clone(),
                    observation,
                };
                let fingerprint = finding_fingerprint(project_id, &item);
                let prior: Option<(String, Option<String>)> = tx
                    .query_row(
                        "SELECT status, last_run_id FROM findings
                     WHERE project_id=?1 AND fingerprint=?2",
                        params![project_id, fingerprint],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                // A duplicate observation within this run is not a new finding.
                if prior
                    .as_ref()
                    .is_some_and(|(_, id)| id.as_deref() == Some(run_id))
                {
                    continue;
                }
                if prior.as_ref().is_some_and(|(status, _)| status == "open") {
                    refreshed = refreshed.saturating_add(1);
                } else {
                    opened = opened.saturating_add(1);
                }
                persist_finding(&tx, project_id, run_id, &fingerprint, &item)?;
            }
        }
        let last = files.last().expect("nonempty page");
        cursor = Some((last.relative_path.clone(), last.id.clone()));
    }

    let coverage_complete = files_considered > 0
        && files_stale == 0
        && files_skipped == 0
        && files_analyzed == files_considered
        && trustworthy_source_inventory(&tx, project_id, files_considered)?;
    // Never close old findings when a file, parser, inventory or hash was
    // skipped/stale. This prevents misleading "clean" results.
    let resolved = if coverage_complete {
        tx.execute(
            "UPDATE findings SET status='resolved', resolved_at=CURRENT_TIMESTAMP,
                 last_run_id=?3
             WHERE project_id=?1 AND analyzer_key=?2 AND status='open'
               AND (last_run_id IS NULL OR last_run_id <> ?3)",
            params![project_id, ANALYZER_KEY, run_id],
        )?
    } else {
        0
    };
    let duration_ms = elapsed_ms(started);
    tx.execute(
        "INSERT INTO security_run_metrics(
           run_id, files_considered, files_analyzed, files_stale, files_skipped, observations,
           findings_opened, findings_refreshed, findings_resolved, hardcoded_credentials,
           dynamic_execution, weak_crypto, unsafe_c_apis
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            run_id,
            to_i64(files_considered),
            to_i64(files_analyzed),
            to_i64(files_stale),
            to_i64(files_skipped),
            to_i64(observations),
            to_i64(opened),
            to_i64(refreshed),
            to_i64(resolved),
            to_i64(hardcoded_credentials),
            to_i64(dynamic_execution),
            to_i64(weak_crypto),
            to_i64(unsafe_c_apis),
        ],
    )?;
    finish_run(&tx, run_id, AnalysisStatus::Completed, duration_ms)?;
    tx.commit()?;

    Ok(SecurityRunSummary {
        project_id: project_id.to_owned(),
        run_id: run_id.to_owned(),
        status: AnalysisStatus::Completed,
        coverage_complete,
        files_considered,
        files_analyzed,
        files_stale,
        files_skipped,
        observations,
        findings_opened: opened,
        findings_refreshed: refreshed,
        findings_resolved: resolved,
        hardcoded_credentials,
        dynamic_execution,
        weak_crypto,
        unsafe_c_apis,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn paged_security_scan_visits_every_file_past_the_first_batch() {
        let root = tempdir().expect("fixture");
        let expected = FILE_BATCH_SIZE + 17;
        for index in 0..expected {
            fs::write(
                root.path().join(format!("source_{index:04}.js")),
                format!("export const value{index} = {index};"),
            )
            .expect("write fixture");
        }
        let db = Database::open_in_memory().expect("database");
        let project_id = crate::ProjectIndexService::new(&db)
            .index_project(root.path())
            .expect("index")
            .project_id;
        let service = CodeSecurityService::new(&db);
        let run = service.analyze_project(&project_id).expect("paged scan");
        assert_eq!(run.files_considered, expected);
        assert_eq!(run.files_analyzed, expected);
        assert_eq!(run.files_stale, 0);
        assert_eq!(run.files_skipped, 0);
    }

    #[test]
    fn source_index_without_coverage_inventory_cannot_certify_security_scan() {
        let root = tempdir().expect("fixture");
        fs::write(root.path().join("a.js"), "export const ok = 1;").expect("write");
        let db = Database::open_in_memory().expect("database");
        let project = crate::ProjectIndexService::new(&db)
            .open_project(root.path())
            .expect("project");
        let conn = db.connection();
        let valid_index = "test-streaming-index-no-inventory";
        conn.execute(
            "INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind)
             VALUES(?1,?2,'completed','v','source_index')",
            params![valid_index, project.id],
        )
        .expect("run");
        assert!(!trustworthy_source_inventory(conn, &project.id, 1).unwrap());
    }
}
