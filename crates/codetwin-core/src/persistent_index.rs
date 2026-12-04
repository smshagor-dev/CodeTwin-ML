use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{params, Connection, OptionalExtension, Params};
use serde_json::{json, Value};
pub use source_indexer::IndexProgress;
use source_indexer::{IndexResult, IndexedFile, IndexedImportBinding, IndexedSymbol, ParseState};
use thiserror::Error;

use crate::{
    deterministic_id, file_id, graph_edge_id, graph_node_id, is_windows_path_identity,
    normalize_path_identity, normalize_relative_path, project_id, resolve_import_with_php_psr4,
    symbol_fingerprint, AnalysisStatus, Database, GraphSummary, IndexDelta, IndexSummary,
    PhpPsr4Root, ProjectRecord,
};

mod streaming;

/// Set extra directory names (e.g. `vendor`, custom heavy folders) to skip on the
/// next index run, additive to the built-in dependency/build exclusions. The
/// desktop calls this from the import flow before indexing; an empty list clears
/// any prior selection so each import is deterministic.
pub fn set_excluded_dirs(names: Vec<String>) {
    source_indexer::set_extra_excluded_dirs(names);
}

/// Persist, per project, the directory names the operator chose to skip, so a
/// later re-index / rebuild reuses them without re-prompting. Stored as a JSON
/// array on the `projects` row.
pub fn set_project_excluded_dirs(
    db: &Database,
    project_id: &str,
    names: &[String],
) -> Result<(), IndexServiceError> {
    let json = serde_json::to_string(names).unwrap_or_else(|_| "[]".to_string());
    db.connection().execute(
        "UPDATE projects SET excluded_dirs = ?2, updated_at = CURRENT_TIMESTAMP WHERE id = ?1",
        params![project_id, json],
    )?;
    Ok(())
}

fn parse_excluded(stored: Option<String>) -> Vec<String> {
    stored
        .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
        .unwrap_or_default()
}

/// The remembered skip-list for a project, by id. Empty if none / unknown.
pub fn project_excluded_dirs(db: &Database, project_id: &str) -> Vec<String> {
    let stored = db
        .connection()
        .query_row(
            "SELECT excluded_dirs FROM projects WHERE id = ?1",
            [project_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten();
    parse_excluded(stored)
}

/// The remembered skip-list for a project, by its stored root path (used by
/// re-index, which identifies the project by path). Empty if none / unknown.
pub fn project_excluded_dirs_by_root(db: &Database, root_path: &str) -> Vec<String> {
    let stored = db
        .connection()
        .query_row(
            "SELECT excluded_dirs FROM projects WHERE root_path = ?1",
            [root_path],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten();
    parse_excluded(stored)
}

const DEFAULT_CONFIG_JSON: &str = "{}";
const MAX_COMPOSER_JSON_BYTES: u64 = 1024 * 1024;
const MAX_COMPOSER_PSR4_ROOTS: usize = 256;

type ParameterLocations = BTreeMap<String, Vec<String>>;

fn insert_parameter_location(
    locations: &mut ParameterLocations,
    name: impl Into<String>,
    location: impl Into<String>,
) {
    let values = locations.entry(name.into()).or_default();
    let location = location.into();
    if !values.iter().any(|value| value == &location) {
        values.push(location);
        values.sort();
    }
}

fn parameter_names_from_indexed(
    parameters: &[source_indexer::IndexedRouteParameter],
) -> Vec<String> {
    let mut names: Vec<String> = parameters
        .iter()
        .map(|parameter| parameter.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn parameter_locations_from_indexed(
    parameters: &[source_indexer::IndexedRouteParameter],
) -> ParameterLocations {
    let mut locations = ParameterLocations::new();
    for parameter in parameters {
        insert_parameter_location(
            &mut locations,
            parameter.name.clone(),
            parameter.location.clone(),
        );
    }
    locations
}

fn parse_parameter_locations_json(raw: &str) -> ParameterLocations {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return ParameterLocations::new();
    };
    let Some(object) = value.as_object() else {
        return ParameterLocations::new();
    };
    let mut locations = ParameterLocations::new();
    for (name, raw_location) in object {
        match raw_location {
            Value::String(location) => {
                insert_parameter_location(&mut locations, name.clone(), location.clone());
            }
            Value::Array(values) => {
                for value in values {
                    if let Some(location) = value.as_str() {
                        insert_parameter_location(
                            &mut locations,
                            name.clone(),
                            location.to_string(),
                        );
                    }
                }
            }
            _ => {}
        }
    }
    locations
}

#[derive(Debug, Error)]
pub enum IndexServiceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("source index error: {0}")]
    Index(#[from] source_indexer::IndexError),
    #[error("unsafe relative path: {0}")]
    UnsafeRelativePath(String),
    #[error("coverage integrity error: {0}")]
    CoverageIntegrity(String),
    #[error("source file changed after staging: {0}")]
    SourceChanged(String),
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct IndexCheckpoint {
    pub project_id: String,
    pub run_id: String,
    pub staged_files: usize,
    pub updated_at: String,
    pub status: String,
}

pub struct ProjectIndexService<'a> {
    database: &'a Database,
}

impl<'a> ProjectIndexService<'a> {
    pub const fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// A persisted incomplete source import can resume with the same project path.
    pub fn checkpoint(
        &self,
        project_id: &str,
    ) -> Result<Option<IndexCheckpoint>, IndexServiceError> {
        self.database
            .connection()
            .query_row(
                "SELECT r.project_id, r.run_id, COUNT(f.relative_path_identity),
                    r.updated_at, r.status
             FROM source_index_stream_runs r
             LEFT JOIN source_index_stream_files f ON f.project_id = r.project_id
             WHERE r.project_id = ?1
             GROUP BY r.project_id, r.run_id, r.updated_at, r.status",
                [project_id],
                |row| {
                    Ok(IndexCheckpoint {
                        project_id: row.get(0)?,
                        run_id: row.get(1)?,
                        staged_files: to_usize(row.get::<_, i64>(2)?),
                        updated_at: row.get(3)?,
                        status: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn open_project(&self, root: impl AsRef<Path>) -> Result<ProjectRecord, IndexServiceError> {
        open_project(self.database.connection(), root.as_ref())
    }

    pub fn index_project(&self, root: impl AsRef<Path>) -> Result<IndexSummary, IndexServiceError> {
        self.index_project_internal(root.as_ref(), None, false, None)
    }

    pub fn index_project_with_cancel(
        &self,
        root: impl AsRef<Path>,
        cancelled: &AtomicBool,
    ) -> Result<IndexSummary, IndexServiceError> {
        self.index_project_internal(root.as_ref(), Some(cancelled), false, None)
    }

    pub fn rebuild_project(
        &self,
        root: impl AsRef<Path>,
    ) -> Result<IndexSummary, IndexServiceError> {
        self.index_project_internal(root.as_ref(), None, true, None)
    }

    pub fn rebuild_project_with_cancel(
        &self,
        root: impl AsRef<Path>,
        cancelled: &AtomicBool,
    ) -> Result<IndexSummary, IndexServiceError> {
        self.index_project_internal(root.as_ref(), Some(cancelled), true, None)
    }

    pub fn index_project_with_progress(
        &self,
        root: impl AsRef<Path>,
        cancelled: &AtomicBool,
        progress: &dyn Fn(IndexProgress),
    ) -> Result<IndexSummary, IndexServiceError> {
        self.index_project_internal(root.as_ref(), Some(cancelled), false, Some(progress))
    }

    pub fn rebuild_project_with_progress(
        &self,
        root: impl AsRef<Path>,
        cancelled: &AtomicBool,
        progress: &dyn Fn(IndexProgress),
    ) -> Result<IndexSummary, IndexServiceError> {
        self.index_project_internal(root.as_ref(), Some(cancelled), true, Some(progress))
    }

    fn index_project_internal(
        &self,
        root: &Path,
        cancelled: Option<&AtomicBool>,
        full_rebuild: bool,
        progress: Option<&dyn Fn(IndexProgress)>,
    ) -> Result<IndexSummary, IndexServiceError> {
        if let (Some(cancelled), Some(notify)) = (cancelled, progress) {
            // A streamed import establishes an index snapshot; it does not
            // certify full security/coverage analysis across all source files.
            return streaming::index_streamed(self, root, cancelled, full_rebuild, notify);
        }
        let started = Instant::now();
        let project = self.open_project(root)?;
        let root = PathBuf::from(&project.root_path);
        let config_fingerprint = deterministic_id("config", &[DEFAULT_CONFIG_JSON]);
        let analysis_fingerprint = deterministic_id(
            "index-analysis",
            &[
                source_indexer::INDEXER_VERSION,
                source_indexer::QUERY_VERSION,
                &config_fingerprint,
            ],
        );
        let known_hashes = if full_rebuild {
            BTreeMap::new()
        } else {
            load_known_hashes(
                self.database.connection(),
                &project.id,
                &analysis_fingerprint,
            )?
        };
        let run_id = new_run_id(&project.id);
        let run_configuration = if full_rebuild {
            r#"{"index_mode":"full_rebuild"}"#
        } else {
            DEFAULT_CONFIG_JSON
        };

        self.database.connection().execute(
            "INSERT INTO analysis_runs( \
               id, project_id, status, analyzer_version, started_at, configuration_json, run_kind, query_version, config_fingerprint \
             ) VALUES (?1, ?2, 'running', ?3, CURRENT_TIMESTAMP, ?4, 'source_index', ?5, ?6)",
            params![
                run_id,
                project.id,
                source_indexer::INDEXER_VERSION,
                run_configuration,
                source_indexer::QUERY_VERSION,
                config_fingerprint,
            ],
        )?;

        // Index with a live progress callback. The indexer invokes it from real
        // execution points during the walk; we persist each event to
        // scan_progress_events (autocommit) so the desktop can page progress live
        // over WAL. A dummy cancel flag covers the no-cancel path.
        let local_cancel = AtomicBool::new(false);
        let cancel_flag = cancelled.unwrap_or(&local_cancel);
        let progress_seq = std::cell::Cell::new(0i64);
        let index_result = {
            let conn = self.database.connection();
            let mut recorder = |event: source_indexer::ScanProgress| {
                let seq = progress_seq.get() + 1;
                progress_seq.set(seq);
                // Progress is observability: a write failure never fails the scan.
                let _ = crate::scan_progress::record_indexer_event(
                    conn,
                    &project.id,
                    &run_id,
                    seq,
                    &event,
                );
            };
            source_indexer::index_project_with_cancel_and_progress(
                &root,
                &known_hashes,
                cancel_flag,
                &mut recorder,
            )
        };
        let result = match index_result {
            Ok(result) => result,
            Err(error) => {
                let conn = self.database.connection();
                let seq = progress_seq.get() + 1;
                let _ = crate::scan_progress::record_phase_event(
                    conn,
                    &project.id,
                    &run_id,
                    seq,
                    crate::scan_progress::PHASE_FAILED,
                    Some(&error.to_string()),
                    progress_seq.get().max(0) as u64,
                );
                let _ = mark_run_failed(conn, &run_id, started.elapsed().as_millis());
                return Err(error.into());
            }
        };

        match persist_index_result(
            self.database.connection(),
            &project,
            &run_id,
            &analysis_fingerprint,
            &result,
            started,
        ) {
            Ok(summary) => {
                // Atomic completion. `persist_index_result` has committed the
                // index rows but left the run in the non-terminal 'running' state
                // (it does NOT publish 'completed'). Completion is only published
                // after the full coverage pipeline — independent inventory, then
                // per-line ledger, then an integrity validation — has succeeded.
                //
                // Running -> Index persistence -> Inventory -> Ledger -> Validation
                //         -> Completed
                //
                // If any stage fails, the run is transitioned to 'failed' and the
                // error is returned. An observer reading the run during coverage
                // persistence sees 'running', never a transient 'completed', and a
                // failed pipeline is never published as a successful completion.
                let conn = self.database.connection();
                let files = summary.delta.files_scanned as u64;
                let mut seq = progress_seq.get();
                // Emit an orchestrator phase event and advance the run's sequence.
                macro_rules! phase {
                    ($p:expr, $detail:expr) => {{
                        seq += 1;
                        let _ = crate::scan_progress::record_phase_event(
                            conn,
                            &project.id,
                            &run_id,
                            seq,
                            $p,
                            $detail,
                            files,
                        );
                    }};
                }
                let coverage: Result<(), IndexServiceError> = (|| {
                    build_scan_inventory(conn, &project, &run_id, &result)?;
                    phase!(crate::scan_progress::PHASE_INVENTORY, None);
                    record_coverage_ledger(conn, &project, &run_id, &result, &known_hashes)?;
                    phase!(crate::scan_progress::PHASE_LEDGER, None);
                    record_route_snapshot(conn, &project.id, &run_id)?;
                    phase!(crate::scan_progress::PHASE_ROUTES, None);
                    validate_run_integrity(conn, &project.id, &run_id)?;
                    phase!(crate::scan_progress::PHASE_COVERAGE, None);
                    Ok(())
                })();
                if let Err(error) = coverage {
                    phase!(crate::scan_progress::PHASE_FAILED, Some(&error.to_string()));
                    let _ = mark_run_failed(conn, &run_id, started.elapsed().as_millis());
                    return Err(error);
                }
                // Additive cross-boundary observability (FFI / service / security
                // flows / authorization) runs BEFORE the run is finalized as
                // completed, so `run_completed` is the true terminal event of the
                // progress stream (a `latest()` poll sees completion, not a trailing
                // analysis phase). Each stage is best-effort: its failure is recorded
                // (a `*_failed` phase + its own durable run record) but never
                // propagates, so the scan still finalizes as completed below.
                // Cross-language / FFI edges are computed against this run's snapshot.
                match record_cross_language_edges(conn, &project, &run_id, &result) {
                    Ok(()) => phase!(crate::scan_progress::PHASE_FFI, None),
                    Err(error) => {
                        phase!(
                            crate::scan_progress::PHASE_FFI_FAILED,
                            Some(&error.to_string())
                        )
                    }
                }
                // Service-boundary (REST/gRPC/IPC) relationships: same best-effort,
                // additive, never-silent contract as FFI. Independent of the FFI
                // stage and of the completed scan.
                match record_service_boundary_edges(conn, &project, &run_id, &result) {
                    Ok(()) => phase!(crate::scan_progress::PHASE_SERVICE, None),
                    Err(error) => {
                        phase!(
                            crate::scan_progress::PHASE_SERVICE_FAILED,
                            Some(&error.to_string())
                        )
                    }
                }
                // Security source→sink flows: same best-effort, additive,
                // never-silent contract. Independent of the completed scan.
                match record_security_flows(conn, &project, &run_id, &result) {
                    Ok(()) => phase!(crate::scan_progress::PHASE_SECURITY, None),
                    Err(error) => {
                        phase!(
                            crate::scan_progress::PHASE_SECURITY_FAILED,
                            Some(&error.to_string())
                        )
                    }
                }
                // Authorization analysis (Stage 5.7): same best-effort, additive,
                // never-silent contract. Independent of the completed scan.
                match record_authz_findings(conn, &project, &run_id, &result) {
                    Ok(()) => phase!(crate::scan_progress::PHASE_AUTHZ, None),
                    Err(error) => {
                        phase!(
                            crate::scan_progress::PHASE_AUTHZ_FAILED,
                            Some(&error.to_string())
                        )
                    }
                }
                // All additive analysis attempted; finalize completion LAST so
                // `run_completed` is the terminal progress event for this run.
                finalize_run_completed(conn, &run_id, started.elapsed().as_millis())?;
                phase!(crate::scan_progress::PHASE_COMPLETED, None);
                Ok(summary)
            }
            Err(error) => {
                let conn = self.database.connection();
                let seq = progress_seq.get() + 1;
                let _ = crate::scan_progress::record_phase_event(
                    conn,
                    &project.id,
                    &run_id,
                    seq,
                    crate::scan_progress::PHASE_FAILED,
                    Some(&error.to_string()),
                    progress_seq.get().max(0) as u64,
                );
                let _ = mark_run_failed(conn, &run_id, started.elapsed().as_millis());
                Err(error)
            }
        }
    }
}

fn open_project(connection: &Connection, root: &Path) -> Result<ProjectRecord, IndexServiceError> {
    let canonical = fs::canonicalize(root)?;
    let root_path = canonical.to_string_lossy().into_owned();
    let path_identity = normalize_path_identity(&canonical);
    let display_name = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("Project")
        .to_string();
    let git_remote = read_origin_remote(&canonical);

    let existing_id: Option<String> = connection
        .query_row(
            "SELECT id FROM projects \
             WHERE path_identity = ?1 OR root_path = ?2 \
             ORDER BY CASE WHEN path_identity = ?1 THEN 0 ELSE 1 END LIMIT 1",
            params![path_identity, root_path],
            |row| row.get(0),
        )
        .optional()?;
    let id = existing_id.unwrap_or_else(|| project_id(&path_identity));

    cached_execute(connection,
        "INSERT INTO projects(id, root_path, display_name, path_identity, git_remote, last_opened_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, CURRENT_TIMESTAMP) \
         ON CONFLICT(id) DO UPDATE SET \
           root_path = excluded.root_path, display_name = excluded.display_name, \
           path_identity = excluded.path_identity, git_remote = excluded.git_remote, \
           last_opened_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP",
        params![id, root_path, display_name, path_identity, git_remote],
    )?;

    connection
        .query_row(
            "SELECT id, display_name, root_path, path_identity, git_remote, last_opened_at, last_indexed_at \
             FROM projects WHERE id = ?1",
            [&id],
            |row| {
                Ok(ProjectRecord {
                    id: row.get(0)?,
                    display_name: row.get(1)?,
                    root_path: row.get(2)?,
                    path_identity: row.get(3)?,
                    git_remote: row.get(4)?,
                    last_opened_at: row.get(5)?,
                    last_indexed_at: row.get(6)?,
                })
            },
        )
        .map_err(Into::into)
}

fn load_known_hashes(
    connection: &Connection,
    project_id: &str,
    analysis_fingerprint: &str,
) -> Result<BTreeMap<String, String>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT relative_path, content_hash FROM files \
         WHERE project_id = ?1 AND is_active = 1 AND analysis_fingerprint = ?2",
    )?;
    let rows = statement.query_map(params![project_id, analysis_fingerprint], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut hashes = BTreeMap::new();
    for row in rows {
        let (path, hash) = row?;
        hashes.insert(path, hash);
    }
    Ok(hashes)
}

/// `Connection::execute` re-parses its SQL on every call; indexing issues the same
/// statements once per file/symbol/import, so route them through the statement cache.
fn cached_execute(
    connection: &Connection,
    sql: &str,
    params: impl Params,
) -> rusqlite::Result<usize> {
    connection.prepare_cached(sql)?.execute(params)
}

fn persist_index_result(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    analysis_fingerprint: &str,
    result: &IndexResult,
    started: Instant,
) -> Result<IndexSummary, IndexServiceError> {
    let transaction = connection.unchecked_transaction()?;
    let case_insensitive = is_windows_path_identity(&project.path_identity);
    let mut delta = IndexDelta {
        files_scanned: result.indexed_files.len()
            + result.unchanged_files.len()
            + result.skipped_files.len()
            + result.inventoried_unparsed.len(),
        files_unchanged: result.unchanged_files.len(),
        parse_errors: result.parse_error_count(),
        skipped_files: result.skipped_files.len(),
        ..IndexDelta::default()
    };
    let existing_files = load_active_files(&transaction, &project.id, case_insensitive)?;
    let mut touched = BTreeSet::new();

    for indexed in &result.indexed_files {
        let identity = normalize_relative_path(&indexed.relative_path, case_insensitive)
            .ok_or_else(|| IndexServiceError::UnsafeRelativePath(indexed.relative_path.clone()))?;
        touched.insert(identity.clone());
        let existing = existing_files.get(&identity);
        let stable_file_id = existing
            .map(|file| file.id.clone())
            .unwrap_or_else(|| file_id(&project.id, &identity));
        match existing {
            None => delta.files_added += 1,
            Some(file) if file.content_hash == indexed.content_hash => delta.files_unchanged += 1,
            Some(_) => delta.files_modified += 1,
        }
        persist_file(
            &transaction,
            project,
            run_id,
            analysis_fingerprint,
            &stable_file_id,
            &identity,
            indexed,
        )?;
        persist_symbols(
            &transaction,
            &project.id,
            &stable_file_id,
            run_id,
            &indexed.symbols,
            &mut delta,
        )?;
        persist_handler_inputs(&transaction, &project.id, &stable_file_id, run_id, indexed)?;
        persist_routes(&transaction, &project.id, &stable_file_id, run_id, indexed)?;
        persist_route_mounts(&transaction, &project.id, &stable_file_id, run_id, indexed)?;
        persist_imports(&transaction, &project.id, &stable_file_id, run_id, indexed)?;
    }

    for unchanged in &result.unchanged_files {
        let identity = normalize_relative_path(unchanged, case_insensitive)
            .ok_or_else(|| IndexServiceError::UnsafeRelativePath(unchanged.clone()))?;
        touched.insert(identity);
    }
    for skipped in &result.skipped_files {
        if let Some(identity) = normalize_relative_path(&skipped.relative_path, case_insensitive) {
            touched.insert(identity);
        }
    }

    for (identity, file) in &existing_files {
        if touched.contains(identity) {
            continue;
        }
        if let Some(false) = regular_file_state(Path::new(&project.root_path), &file.relative_path)?
        {
            deactivate_file(&transaction, &file.id, run_id, &mut delta)?
        }
    }

    resolve_all_imports(&transaction, project, case_insensitive)?;
    resolve_imported_route_handlers(&transaction, &project.id)?;
    materialize_graph(&transaction, &project.id, run_id)?;
    let graph = graph_summary(&transaction, &project.id)?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    cached_execute(&transaction,
        "UPDATE projects SET last_indexed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?1",
        [&project.id],
    )?;
    record_index_stats(&transaction, run_id, &delta, duration_ms)?;
    transaction.commit()?;

    Ok(IndexSummary {
        project_id: project.id.clone(),
        run_id: run_id.to_string(),
        status: AnalysisStatus::Completed,
        delta,
        graph_node_count: graph.node_count,
        graph_edge_count: graph.edge_count,
        duration_ms,
    })
}

/// Maximum size of an unparsed file the lexical fallback will read into memory.
/// Larger files remain inventoried (counted in `files_scanned`) but are not
/// given a per-line ledger — a measurable, honest coverage limitation rather
/// than loading an arbitrarily large asset.
const MAX_LEXICAL_FALLBACK_BYTES: u64 = 2_000_000;

/// Write the independent, run-scoped file inventory for every file the indexer
/// walked (natively parsed and unparsed). This is the authoritative "expected"
/// set used to validate the coverage ledger; it is populated independently of
/// the ledger pass and re-hashes each file to detect content changes during the
/// scan. Best-effort and side-effect-only.
fn build_scan_inventory(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    let case_insensitive = is_windows_path_identity(&project.path_identity);
    let root = Path::new(&project.root_path);
    // Reconcile every file the walk represented, across all four categories,
    // with its exact discovery status. Database errors propagate so a failed
    // write cannot be mistaken for complete coverage.
    for indexed in &result.indexed_files {
        record_inventory_entry(
            connection,
            project,
            run_id,
            root,
            case_insensitive,
            &indexed.relative_path,
            "indexed",
            Some(&indexed.content_hash),
            None,
        )?;
    }
    for path in &result.unchanged_files {
        record_inventory_entry(
            connection,
            project,
            run_id,
            root,
            case_insensitive,
            path,
            "unchanged",
            None,
            None,
        )?;
    }
    for entry in &result.inventoried_unparsed {
        record_inventory_entry(
            connection,
            project,
            run_id,
            root,
            case_insensitive,
            &entry.relative_path,
            "inventoried_unparsed",
            None,
            None,
        )?;
    }
    for skipped in &result.skipped_files {
        record_inventory_entry(
            connection,
            project,
            run_id,
            root,
            case_insensitive,
            &skipped.relative_path,
            "skipped",
            None,
            Some(&skipped.reason),
        )?;
    }
    Ok(())
}

/// Record one file in `scan_file_inventory`, computing its content hash and
/// line count independently of the ledger. `expected_hash` (the hash the
/// indexer computed) lets us flag a file that changed during the scan.
/// `expected_line_count` is `None` whenever the count is genuinely unknown
/// (oversized / unreadable / binary / skipped) — never a misleading 0. A DB
/// write failure is returned, never swallowed.
#[allow(clippy::too_many_arguments)]
fn record_inventory_entry(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    root: &Path,
    case_insensitive: bool,
    relative_path: &str,
    discovery_status: &str,
    expected_hash: Option<&str>,
    skip_reason: Option<&str>,
) -> Result<(), IndexServiceError> {
    let Some(identity) = normalize_relative_path(relative_path, case_insensitive) else {
        // An unsafe/invalid path (traversal, absolute, non-UTF-8, etc.) is
        // reported explicitly as an un-analyzable inventory entry rather than
        // silently dropped, so it is visible in the accounting instead of
        // vanishing from the expected-file set.
        let file_identifier = file_id(&project.id, relative_path);
        let id = format!("{run_id}:{file_identifier}");
        connection.execute(
            "INSERT INTO scan_file_inventory( \
               id, project_id, run_id, file_id, relative_path, content_hash, expected_line_count, \
               byte_size, language, discovery_status, read_status, analyzer_capability, error \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT(project_id, run_id, file_id) DO UPDATE SET \
               discovery_status = excluded.discovery_status, read_status = excluded.read_status, \
               error = excluded.error",
            params![
                id,
                project.id,
                run_id,
                file_identifier,
                relative_path,
                "",
                Option::<i64>::None,
                0i64,
                "Unknown",
                discovery_status,
                "unsafe_path",
                "unresolved",
                "unsafe or invalid relative path",
            ],
        )?;
        return Ok(());
    };
    let file_identifier = file_id(&project.id, &identity);
    let detection = crate::language_registry::detect_by_path(relative_path);
    let full_path = root.join(relative_path);

    // expected_line_count is Option: None == unknown (not zero).
    let mut line_count: Option<i64> = None;
    let mut content_hash = expected_hash.unwrap_or("").to_string();

    let (byte_size, read_status, error): (u64, String, Option<String>) = if let Some(reason) =
        skip_reason
    {
        // Skipped files were deliberately not analysed; line count stays unknown.
        let size = fs::metadata(&full_path).map(|m| m.len()).unwrap_or(0);
        (size, "skipped".to_string(), Some(reason.to_string()))
    } else {
        match fs::metadata(&full_path) {
            Ok(metadata) if metadata.len() > MAX_LEXICAL_FALLBACK_BYTES => {
                (metadata.len(), "too_large".to_string(), None)
            }
            Ok(metadata) => match fs::read(&full_path) {
                Ok(bytes) => {
                    let hash = crate::collaboration::sha256_hex(&bytes);
                    content_hash = hash.clone();
                    let mut status = "read".to_string();
                    let mut err = None;
                    // Changed-during-scan: the indexer's hash no longer matches.
                    if let Some(expected) = expected_hash {
                        if expected != hash {
                            status = "changed_during_scan".to_string();
                            err = Some(format!(
                                "hash mismatch: indexer {expected}, inventory {hash}"
                            ));
                        }
                    }
                    if crate::language_registry::looks_binary(&bytes) {
                        // Binary content has no trustworthy source-line count.
                        if status == "read" {
                            status = "binary".to_string();
                        }
                    } else {
                        line_count = Some(String::from_utf8_lossy(&bytes).lines().count() as i64);
                    }
                    (metadata.len(), status, err)
                }
                Err(e) => (
                    metadata.len(),
                    "read_error".to_string(),
                    Some(e.to_string()),
                ),
            },
            Err(e) => (0, "read_error".to_string(), Some(e.to_string())),
        }
    };

    let id = format!("{run_id}:{file_identifier}");
    connection.execute(
        "INSERT INTO scan_file_inventory( \
           id, project_id, run_id, file_id, relative_path, content_hash, expected_line_count, \
           byte_size, language, discovery_status, read_status, analyzer_capability, error \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT(project_id, run_id, file_id) DO UPDATE SET \
           content_hash = excluded.content_hash, expected_line_count = excluded.expected_line_count, \
           byte_size = excluded.byte_size, language = excluded.language, \
           discovery_status = excluded.discovery_status, read_status = excluded.read_status, \
           analyzer_capability = excluded.analyzer_capability, error = excluded.error",
        params![
            id,
            project.id,
            run_id,
            file_identifier,
            relative_path,
            content_hash,
            line_count,
            byte_size as i64,
            detection.language,
            discovery_status,
            read_status,
            detection.tier.as_str(),
            error,
        ],
    )?;
    Ok(())
}

/// Persist a per-line coverage ledger for every in-scope file in the run:
/// natively-parsed files are classified at the structural tier (or partial, if
/// they parsed with errors), and files without a native parser are run through
/// the lexical fallback. Best-effort and side-effect-only: a single file
/// failing to *read* is a non-fatal coverage gap (reflected as lower coverage),
/// but a database *write* failure propagates so it can never be mistaken for
/// complete coverage.
fn record_coverage_ledger(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
    known_hashes: &BTreeMap<String, String>,
) -> Result<(), IndexServiceError> {
    let case_insensitive = is_windows_path_identity(&project.path_identity);
    let root = Path::new(&project.root_path);

    // Natively-parsed files: give each a per-line ledger at the structural tier
    // (tree-sitter extracted symbols/imports/routes) or the partial tier if the
    // parse reported errors. Content hash is reused from the index (no re-hash).
    for indexed in &result.indexed_files {
        let Some(identity) = normalize_relative_path(&indexed.relative_path, case_insensitive)
        else {
            continue;
        };
        let full_path = root.join(&indexed.relative_path);
        match fs::metadata(&full_path) {
            Ok(metadata) if metadata.len() > MAX_LEXICAL_FALLBACK_BYTES => continue,
            Ok(_) => {}
            Err(_) => continue,
        }
        let Ok(source) = fs::read_to_string(&full_path) else {
            continue;
        };
        let detection = crate::language_registry::detect_by_path(&indexed.relative_path);
        let analyzed = if indexed.parse_state == source_indexer::ParseState::ParsedWithErrors {
            crate::lexical_scan::LineDisposition::PartiallyAnalyzed
        } else {
            crate::lexical_scan::LineDisposition::StructurallyAnalyzed
        };
        let ledger =
            crate::lexical_scan::classify_lines(&source, detection.comment_style, false, analyzed);
        let context = crate::line_ledger::LedgerContext {
            project_id: project.id.clone(),
            run_id: run_id.to_string(),
            file_id: file_id(&project.id, &identity),
            relative_path: indexed.relative_path.clone(),
            content_hash: indexed.content_hash.clone(),
            language: indexed.language.clone(),
            analysis_tier: detection.tier,
            analyzer_id: "source_indexer".to_string(),
            analyzer_version: source_indexer::INDEXER_VERSION.to_string(),
        };
        crate::line_ledger::record_file_ledger(connection, &context, &ledger)?;

        // A language the registry still classifies at the lexical security tier is
        // parsed natively for symbols/routes but has NO native security analyzer
        // (e.g. Ruby, C#, Swift). It still gets the lexical security probes so a
        // command-injection or similar lead is not silently missed just because
        // the file now parses. Native-tier languages (handled by the taint / FFI
        // analyzers) are intentionally not re-probed here.
        if detection.tier == crate::language_registry::AnalysisTier::Lexical {
            let scan = crate::lexical_scan::scan_lexical(&source, &detection);
            if !scan.findings.is_empty() {
                crate::lexical_findings::persist_lexical_findings(
                    connection,
                    &project.id,
                    run_id,
                    None,
                    &indexed.relative_path,
                    &indexed.content_hash,
                    &scan.findings,
                )?;
            }
        }
    }

    // Files with no native parser: inspect with the lexical fallback.
    for entry in &result.inventoried_unparsed {
        let Some(identity) = normalize_relative_path(&entry.relative_path, case_insensitive) else {
            continue;
        };
        let full_path = root.join(&entry.relative_path);
        match fs::metadata(&full_path) {
            Ok(metadata) if metadata.len() > MAX_LEXICAL_FALLBACK_BYTES => continue,
            Ok(_) => {}
            Err(_) => continue,
        }
        let bytes = match fs::read(&full_path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let head_len = bytes.len().min(512);
        let detection = crate::language_registry::detect(&entry.relative_path, &bytes[..head_len]);
        let content_hash = crate::collaboration::sha256_hex(&bytes);
        let source = String::from_utf8_lossy(&bytes);
        let scan = crate::lexical_scan::scan_lexical(&source, &detection);
        let context = crate::line_ledger::LedgerContext {
            project_id: project.id.clone(),
            run_id: run_id.to_string(),
            file_id: file_id(&project.id, &identity),
            relative_path: entry.relative_path.clone(),
            content_hash: content_hash.clone(),
            language: detection.language.clone(),
            analysis_tier: detection.tier,
            analyzer_id: "lexical_scan".to_string(),
            analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        crate::line_ledger::record_file_ledger(connection, &context, &scan.ledger)?;

        // Surface the lexical security leads from this unsupported-language file
        // into the shared findings store (same DB, reports, and UI as native
        // findings). file_id is None because unparsed files have no inventory
        // row; the path and line travel with the finding and its evidence.
        crate::lexical_findings::persist_lexical_findings(
            connection,
            &project.id,
            run_id,
            None,
            &entry.relative_path,
            &content_hash,
            &scan.findings,
        )?;
    }

    // Unchanged files on an incremental rescan are NOT re-indexed, so without
    // this pass the current run would have no ledger for them and its coverage
    // would read as incomplete. Reuse the prior run's verified ledger when the
    // content hash AND analyzer version still match (the file being "unchanged"
    // already implies a matching analysis fingerprint), copying it forward with
    // explicit provenance so the run never claims the analyzer re-executed. When
    // no reusable ledger exists (e.g. a file first seen before the ledger
    // existed), analyze it fresh this run so it is still fully accounted.
    for path in &result.unchanged_files {
        let Some(identity) = normalize_relative_path(path, case_insensitive) else {
            continue;
        };
        let file_identifier = file_id(&project.id, &identity);
        let reusable = crate::line_ledger::find_reusable_ledger(
            connection,
            &project.id,
            &file_identifier,
            run_id,
        )?;
        let can_reuse = match (&reusable, known_hashes.get(path)) {
            (Some(prior), Some(current_hash)) => {
                prior.content_hash == *current_hash
                    && analyzer_version_current(&prior.analyzer_id, &prior.analyzer_version)
            }
            _ => false,
        };
        if let (true, Some(prior)) = (can_reuse, reusable) {
            crate::line_ledger::copy_file_ledger_forward(
                connection,
                &project.id,
                &file_identifier,
                &prior.source_run_id,
                run_id,
            )?;
        } else {
            analyze_unchanged_fresh(connection, project, run_id, path, &identity)?;
        }
    }

    Ok(())
}

/// Whether a prior ledger's analyzer version still matches the current build, so
/// its cached analysis may be reused rather than re-executed. Any unknown
/// analyzer id (or a stale version) forces a fresh analysis.
fn analyzer_version_current(analyzer_id: &str, version: &str) -> bool {
    match analyzer_id {
        "source_indexer" => version == source_indexer::INDEXER_VERSION,
        "lexical_scan" => version == env!("CARGO_PKG_VERSION"),
        _ => false,
    }
}

/// Fallback for an unchanged file with no reusable prior ledger: read and
/// classify it this run with the lexical fallback, so the file is still fully
/// accounted. Uses the lexical analyzer (not a native re-parse) because we are
/// not re-running the indexer here — an honest, conservative tier rather than a
/// claim the native parser executed. A read failure is a non-fatal coverage gap.
fn analyze_unchanged_fresh(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    relative_path: &str,
    identity: &str,
) -> Result<(), IndexServiceError> {
    let root = Path::new(&project.root_path);
    let full_path = root.join(relative_path);
    match fs::metadata(&full_path) {
        Ok(metadata) if metadata.len() > MAX_LEXICAL_FALLBACK_BYTES => return Ok(()),
        Ok(_) => {}
        Err(_) => return Ok(()),
    }
    let bytes = match fs::read(&full_path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(()),
    };
    let head_len = bytes.len().min(512);
    let detection = crate::language_registry::detect(relative_path, &bytes[..head_len]);
    let content_hash = crate::collaboration::sha256_hex(&bytes);
    let source = String::from_utf8_lossy(&bytes);
    let scan = crate::lexical_scan::scan_lexical(&source, &detection);
    let context = crate::line_ledger::LedgerContext {
        project_id: project.id.clone(),
        run_id: run_id.to_string(),
        file_id: file_id(&project.id, identity),
        relative_path: relative_path.to_string(),
        content_hash,
        language: detection.language.clone(),
        analysis_tier: detection.tier,
        analyzer_id: "lexical_scan".to_string(),
        analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    crate::line_ledger::record_file_ledger(connection, &context, &scan.ledger)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct ExistingFile {
    id: String,
    relative_path: String,
    content_hash: String,
}

fn load_active_files(
    connection: &Connection,
    project_id: &str,
    case_insensitive: bool,
) -> Result<BTreeMap<String, ExistingFile>, IndexServiceError> {
    let mut statement = connection.prepare(
        "SELECT id, relative_path, relative_path_identity, content_hash \
         FROM files WHERE project_id = ?1 AND is_active = 1",
    )?;
    let rows = statement.query_map([project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    let mut files = BTreeMap::new();
    for row in rows {
        let (id, relative_path, stored_identity, content_hash) = row?;
        let identity = match stored_identity {
            Some(identity) => identity,
            None => normalize_relative_path(&relative_path, case_insensitive)
                .ok_or_else(|| IndexServiceError::UnsafeRelativePath(relative_path.clone()))?,
        };
        files.insert(
            identity,
            ExistingFile {
                id,
                relative_path,
                content_hash,
            },
        );
    }
    Ok(files)
}

fn persist_file(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    analysis_fingerprint: &str,
    stable_file_id: &str,
    relative_identity: &str,
    indexed: &IndexedFile,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "INSERT INTO files( \
           id, project_id, relative_path, relative_path_identity, language, content_hash, byte_size, indexed_at, \
           ast_root_kind, parse_state, analysis_fingerprint, last_index_run_id, created_at, updated_at, is_active \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CURRENT_TIMESTAMP, ?8, ?9, ?10, ?11, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1) \
         ON CONFLICT(id) DO UPDATE SET \
           relative_path = excluded.relative_path, relative_path_identity = excluded.relative_path_identity, \
           language = excluded.language, content_hash = excluded.content_hash, byte_size = excluded.byte_size, \
           indexed_at = CURRENT_TIMESTAMP, ast_root_kind = excluded.ast_root_kind, parse_state = excluded.parse_state, \
           analysis_fingerprint = excluded.analysis_fingerprint, last_index_run_id = excluded.last_index_run_id, \
           updated_at = CURRENT_TIMESTAMP, is_active = 1",
        params![
            stable_file_id,
            project.id,
            indexed.relative_path,
            relative_identity,
            indexed.language,
            indexed.content_hash,
            i64::try_from(indexed.byte_size).unwrap_or(i64::MAX),
            indexed.ast_root_kind,
            parse_state_text(indexed.parse_state),
            analysis_fingerprint,
            run_id,
        ],
    )?;
    Ok(())
}

#[derive(Debug, Clone)]
struct PreparedSymbol<'a> {
    source: &'a IndexedSymbol,
    fingerprint: String,
    parent_id: Option<String>,
}

#[derive(Debug)]
struct ExistingSymbol {
    range: (usize, usize, usize, usize),
    signature: Option<String>,
    parent_id: Option<String>,
}

fn persist_symbols(
    connection: &Connection,
    project_id: &str,
    stable_file_id: &str,
    run_id: &str,
    symbols: &[IndexedSymbol],
    delta: &mut IndexDelta,
) -> Result<(), rusqlite::Error> {
    let previous = load_active_symbols(connection, stable_file_id)?;
    let prepared = prepare_symbols(project_id, stable_file_id, symbols);
    let current: BTreeSet<&str> = prepared
        .iter()
        .map(|symbol| symbol.fingerprint.as_str())
        .collect();

    cached_execute(
        connection,
        "UPDATE symbols SET is_active = 0, updated_at = CURRENT_TIMESTAMP \
         WHERE file_id = ?1 AND is_active = 1",
        [stable_file_id],
    )?;

    for symbol in &prepared {
        let source = symbol.source;
        match previous.get(&symbol.fingerprint) {
            None => delta.symbols_added += 1,
            Some(old)
                if old.range != symbol_range(source)
                    || old.signature != source.signature
                    || old.parent_id != symbol.parent_id =>
            {
                delta.symbols_updated += 1;
            }
            Some(_) => {}
        }
        cached_execute(connection,
            "INSERT INTO symbols( \
               id, file_id, project_id, kind, name, qualified_name, start_line, start_column, end_line, end_column, signature, \
               parent_symbol_id, fingerprint, last_index_run_id, created_at, updated_at, is_active \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?1, ?13, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1) \
             ON CONFLICT(id) DO UPDATE SET \
               file_id = excluded.file_id, project_id = excluded.project_id, kind = excluded.kind, name = excluded.name, \
               qualified_name = excluded.qualified_name, start_line = excluded.start_line, start_column = excluded.start_column, \
               end_line = excluded.end_line, end_column = excluded.end_column, signature = excluded.signature, \
               parent_symbol_id = excluded.parent_symbol_id, last_index_run_id = excluded.last_index_run_id, \
               updated_at = CURRENT_TIMESTAMP, is_active = 1",
            params![
                symbol.fingerprint,
                stable_file_id,
                project_id,
                source.kind,
                source.name,
                source.qualified_name,
                to_i64(source.start_line),
                to_i64(source.start_column),
                to_i64(source.end_line),
                to_i64(source.end_column),
                source.signature,
                symbol.parent_id,
                run_id,
            ],
        )?;
    }

    delta.symbols_removed += previous
        .keys()
        .filter(|fingerprint| !current.contains(fingerprint.as_str()))
        .count();
    Ok(())
}

fn prepare_symbols<'a>(
    project_id: &str,
    stable_file_id: &str,
    symbols: &'a [IndexedSymbol],
) -> Vec<PreparedSymbol<'a>> {
    let mut base_counts = BTreeMap::<String, usize>::new();
    let mut bases = Vec::with_capacity(symbols.len());
    for symbol in symbols {
        let semantic_name = symbol.qualified_name.as_deref().unwrap_or(&symbol.name);
        let base = symbol_fingerprint(
            project_id,
            stable_file_id,
            &symbol.kind,
            semantic_name,
            symbol.parent_scope.as_deref(),
        );
        *base_counts.entry(base.clone()).or_default() += 1;
        bases.push(base);
    }

    let mut duplicate_occurrence = BTreeMap::<String, usize>::new();
    let mut fingerprints = Vec::with_capacity(symbols.len());
    for (symbol, base) in symbols.iter().zip(&bases) {
        let fingerprint = if base_counts.get(base).copied().unwrap_or(0) <= 1 {
            base.clone()
        } else {
            let signature = symbol.signature.as_deref().unwrap_or("");
            let overload = deterministic_id("symbol-overload", &[base, signature]);
            let occurrence = duplicate_occurrence.entry(overload.clone()).or_default();
            let fingerprint = if *occurrence == 0 {
                overload
            } else {
                deterministic_id(
                    "symbol-overload-occurrence",
                    &[&overload, &occurrence.to_string()],
                )
            };
            *occurrence += 1;
            fingerprint
        };
        fingerprints.push(fingerprint);
    }

    let mut qualified = BTreeMap::<String, Vec<String>>::new();
    for (symbol, fingerprint) in symbols.iter().zip(&fingerprints) {
        if let Some(name) = symbol.qualified_name.as_ref() {
            qualified
                .entry(name.clone())
                .or_default()
                .push(fingerprint.clone());
        }
    }

    symbols
        .iter()
        .zip(fingerprints)
        .map(|(source, fingerprint)| {
            let parent_id = source.parent_scope.as_ref().and_then(|scope| {
                qualified
                    .get(scope)
                    .filter(|matches| matches.len() == 1)
                    .and_then(|matches| matches.first())
                    .filter(|candidate| candidate.as_str() != fingerprint)
                    .cloned()
            });
            PreparedSymbol {
                source,
                fingerprint,
                parent_id,
            }
        })
        .collect()
}

fn load_active_symbols(
    connection: &Connection,
    file_id: &str,
) -> Result<BTreeMap<String, ExistingSymbol>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT fingerprint, start_line, start_column, end_line, end_column, signature, parent_symbol_id \
         FROM symbols WHERE file_id = ?1 AND is_active = 1 AND fingerprint IS NOT NULL",
    )?;
    let rows = statement.query_map([file_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            ExistingSymbol {
                range: (
                    to_usize(row.get(1)?),
                    to_usize(row.get(2)?),
                    to_usize(row.get(3)?),
                    to_usize(row.get(4)?),
                ),
                signature: row.get(5)?,
                parent_id: row.get(6)?,
            },
        ))
    })?;
    let mut symbols = BTreeMap::new();
    for row in rows {
        let (fingerprint, symbol) = row?;
        symbols.insert(fingerprint, symbol);
    }
    Ok(symbols)
}

fn persist_handler_inputs(
    connection: &Connection,
    project_id: &str,
    source_file_id: &str,
    run_id: &str,
    indexed: &IndexedFile,
) -> Result<(), rusqlite::Error> {
    cached_execute(
        connection,
        "UPDATE source_handler_inputs
         SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP
         WHERE file_id = ?1 AND is_active = 1",
        params![source_file_id, run_id],
    )?;

    for handler in &indexed.handler_inputs {
        let id = deterministic_id(
            "source-handler-input",
            &[
                project_id,
                source_file_id,
                &handler.handler_name,
                &handler.start_line.to_string(),
            ],
        );
        let parameter_names = parameter_names_from_indexed(&handler.parameters);
        let parameter_locations = parameter_locations_from_indexed(&handler.parameters);
        cached_execute(
            connection,
            "INSERT INTO source_handler_inputs(
               id, project_id, file_id, handler_name, parameter_names_json,
               parameter_locations_json, start_line, end_line, last_index_run_id, is_active
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1)
             ON CONFLICT(id) DO UPDATE SET
               handler_name = excluded.handler_name,
               parameter_names_json = excluded.parameter_names_json,
               parameter_locations_json = excluded.parameter_locations_json,
               end_line = excluded.end_line,
               last_index_run_id = excluded.last_index_run_id,
               is_active = 1,
               updated_at = CURRENT_TIMESTAMP",
            params![
                id,
                project_id,
                source_file_id,
                handler.handler_name,
                serde_json::to_string(&parameter_names).unwrap_or_else(|_| "[]".to_string()),
                serde_json::to_string(&parameter_locations).unwrap_or_else(|_| "{}".to_string()),
                to_i64(handler.start_line),
                to_i64(handler.end_line),
                run_id,
            ],
        )?;
    }
    Ok(())
}

fn persist_routes(
    connection: &Connection,
    project_id: &str,
    source_file_id: &str,
    run_id: &str,
    indexed: &IndexedFile,
) -> Result<(), rusqlite::Error> {
    cached_execute(
        connection,
        "UPDATE source_routes
         SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP
         WHERE file_id = ?1 AND is_active = 1",
        params![source_file_id, run_id],
    )?;

    for route in &indexed.routes {
        let id = deterministic_id(
            "source-route",
            &[
                project_id,
                source_file_id,
                &route.http_method,
                &route.path_template,
                &route.start_line.to_string(),
            ],
        );
        let parameter_names = parameter_names_from_indexed(&route.parameters);
        let parameter_locations = parameter_locations_from_indexed(&route.parameters);
        let parameter_names_json =
            serde_json::to_string(&parameter_names).unwrap_or_else(|_| "[]".to_string());
        let parameter_locations_json =
            serde_json::to_string(&parameter_locations).unwrap_or_else(|_| "{}".to_string());
        let symbol_id: Option<String> = route.handler_name.as_deref().and_then(|handler| {
            connection
                .query_row(
                    "SELECT CASE WHEN COUNT(*) = 1 THEN MIN(id) ELSE NULL END
                     FROM symbols
                     WHERE file_id = ?1 AND is_active = 1 AND name = ?2",
                    params![source_file_id, handler],
                    |row| row.get(0),
                )
                .ok()
                .flatten()
        });

        cached_execute(
            connection,
            "INSERT INTO source_routes(
               id, project_id, file_id, symbol_id, handler_file_id, handler_symbol_id,
               framework, router_name, router_prefix, http_method, path_template, handler_name,
               declared_parameter_names_json, declared_parameter_locations_json,
               declared_request_content_type, parameter_names_json, parameter_locations_json,
               request_content_type, source_content_hash, start_line, end_line,
               last_index_run_id, is_active
             ) VALUES (
               ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
               ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, 1
             )
             ON CONFLICT(id) DO UPDATE SET
               symbol_id = excluded.symbol_id,
               handler_file_id = excluded.handler_file_id,
               handler_symbol_id = excluded.handler_symbol_id,
               framework = excluded.framework,
               router_name = excluded.router_name,
               router_prefix = excluded.router_prefix,
               handler_name = excluded.handler_name,
               declared_parameter_names_json = excluded.declared_parameter_names_json,
               declared_parameter_locations_json = excluded.declared_parameter_locations_json,
               declared_request_content_type = excluded.declared_request_content_type,
               parameter_names_json = excluded.parameter_names_json,
               parameter_locations_json = excluded.parameter_locations_json,
               request_content_type = excluded.request_content_type,
               source_content_hash = excluded.source_content_hash,
               end_line = excluded.end_line,
               last_index_run_id = excluded.last_index_run_id,
               is_active = 1,
               updated_at = CURRENT_TIMESTAMP",
            params![
                id,
                project_id,
                source_file_id,
                symbol_id,
                symbol_id.as_ref().map(|_| source_file_id),
                symbol_id,
                route.framework,
                route.router_name,
                route.router_prefix,
                route.http_method,
                route.path_template,
                route.handler_name,
                parameter_names_json,
                parameter_locations_json,
                route.request_content_type,
                parameter_names_json,
                parameter_locations_json,
                route.request_content_type,
                indexed.content_hash,
                to_i64(route.start_line),
                to_i64(route.end_line),
                run_id,
            ],
        )?;
    }

    Ok(())
}

fn persist_route_mounts(
    connection: &Connection,
    project_id: &str,
    source_file_id: &str,
    run_id: &str,
    indexed: &IndexedFile,
) -> Result<(), rusqlite::Error> {
    cached_execute(
        connection,
        "UPDATE source_route_mounts
         SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP
         WHERE source_file_id = ?1 AND is_active = 1",
        params![source_file_id, run_id],
    )?;

    for mount in &indexed.route_mounts {
        let id = deterministic_id(
            "source-route-mount",
            &[
                project_id,
                source_file_id,
                &mount.framework,
                &mount.parent_router,
                &mount.mounted_binding,
                &mount.prefix,
                &mount.start_line.to_string(),
            ],
        );
        cached_execute(
            connection,
            "INSERT INTO source_route_mounts(
               id, project_id, source_file_id, framework, parent_router, mounted_binding,
               prefix, prefix_mode, start_line, end_line, last_index_run_id, is_active
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1)
             ON CONFLICT(id) DO UPDATE SET
               framework = excluded.framework,
               parent_router = excluded.parent_router,
               mounted_binding = excluded.mounted_binding,
               prefix = excluded.prefix,
               prefix_mode = excluded.prefix_mode,
               end_line = excluded.end_line,
               last_index_run_id = excluded.last_index_run_id,
               is_active = 1,
               updated_at = CURRENT_TIMESTAMP",
            params![
                id,
                project_id,
                source_file_id,
                mount.framework,
                mount.parent_router,
                mount.mounted_binding,
                mount.prefix,
                mount.prefix_mode,
                to_i64(mount.start_line),
                to_i64(mount.end_line),
                run_id,
            ],
        )?;
    }
    Ok(())
}

fn persist_imports(
    connection: &Connection,
    project_id: &str,
    source_file_id: &str,
    run_id: &str,
    indexed: &IndexedFile,
) -> Result<(), rusqlite::Error> {
    cached_execute(
        connection,
        "DELETE FROM import_references WHERE source_file_id = ?1",
        [source_file_id],
    )?;
    for reference in &indexed.imports {
        let id = deterministic_id(
            "import",
            &[
                project_id,
                source_file_id,
                &reference.kind,
                &reference.raw_specifier,
                &reference.start_line.to_string(),
                &reference.start_column.to_string(),
                &reference.end_line.to_string(),
                &reference.end_column.to_string(),
            ],
        );
        let bindings_json =
            serde_json::to_string(&reference.bindings).unwrap_or_else(|_| "[]".to_string());
        cached_execute(connection,
            "INSERT INTO import_references( \
               id, project_id, source_file_id, raw_specifier, kind, start_line, start_column, end_line, end_column, \
               resolution_state, resolved_target_file_id, last_index_run_id, bindings_json \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'observed', NULL, ?10, ?11)",
            params![
                id,
                project_id,
                source_file_id,
                reference.raw_specifier,
                reference.kind,
                to_i64(reference.start_line),
                to_i64(reference.start_column),
                to_i64(reference.end_line),
                to_i64(reference.end_column),
                run_id,
                bindings_json,
            ],
        )?;
    }
    Ok(())
}

fn deactivate_file(
    connection: &Connection,
    file_id: &str,
    run_id: &str,
    delta: &mut IndexDelta,
) -> Result<(), rusqlite::Error> {
    let removed_symbols: i64 = connection.query_row(
        "SELECT COUNT(*) FROM symbols WHERE file_id = ?1 AND is_active = 1",
        [file_id],
        |row| row.get(0),
    )?;
    cached_execute(
        connection,
        "DELETE FROM import_references WHERE source_file_id = ?1",
        [file_id],
    )?;
    cached_execute(
        connection,
        "UPDATE source_routes
         SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP
         WHERE file_id = ?1 AND is_active = 1",
        params![file_id, run_id],
    )?;
    cached_execute(
        connection,
        "UPDATE source_route_mounts
         SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP
         WHERE source_file_id = ?1 AND is_active = 1",
        params![file_id, run_id],
    )?;
    cached_execute(
        connection,
        "UPDATE source_handler_inputs
         SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP
         WHERE file_id = ?1 AND is_active = 1",
        params![file_id, run_id],
    )?;
    cached_execute(
        connection,
        "UPDATE symbols SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP \
         WHERE file_id = ?1 AND is_active = 1",
        params![file_id, run_id],
    )?;
    cached_execute(
        connection,
        "UPDATE files SET is_active = 0, last_index_run_id = ?2, updated_at = CURRENT_TIMESTAMP \
         WHERE id = ?1 AND is_active = 1",
        params![file_id, run_id],
    )?;
    delta.files_deleted += 1;
    delta.symbols_removed += to_usize(removed_symbols);
    Ok(())
}

fn resolve_all_imports(
    connection: &Connection,
    project: &ProjectRecord,
    case_insensitive: bool,
) -> Result<(), IndexServiceError> {
    let file_map = load_file_identity_map(connection, &project.id, case_insensitive)?;
    let php_psr4_roots = load_composer_psr4_roots(Path::new(&project.root_path));
    let mut statement = connection.prepare(
        "SELECT i.id, f.relative_path, COALESCE(f.language, ''), i.raw_specifier \
         FROM import_references i JOIN files f ON f.id = i.source_file_id \
         WHERE i.project_id = ?1 AND f.is_active = 1",
    )?;
    let rows = statement.query_map([&project.id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    let mut updates = Vec::new();
    for row in rows {
        updates.push(row?);
    }
    drop(statement);

    for (id, source_path, language, raw_specifier) in updates {
        let resolved = resolve_import_with_php_psr4(
            &source_path,
            &language,
            &raw_specifier,
            &file_map,
            case_insensitive,
            &php_psr4_roots,
        );
        cached_execute(connection,
            "UPDATE import_references SET resolution_state = ?2, resolved_target_file_id = ?3, updated_at = CURRENT_TIMESTAMP \
             WHERE id = ?1",
            params![id, resolved.state.as_str(), resolved.target_file_id],
        )?;
    }
    Ok(())
}

fn load_composer_psr4_roots(root: &Path) -> Vec<PhpPsr4Root> {
    let path = root.join("composer.json");
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return Vec::new();
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_COMPOSER_JSON_BYTES {
        return Vec::new();
    }
    let Ok(source) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(document) = serde_json::from_str::<Value>(&source) else {
        return Vec::new();
    };

    let mut roots = Vec::new();
    for section in ["autoload", "autoload-dev"] {
        let Some(psr4) = document
            .get(section)
            .and_then(|value| value.get("psr-4"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (prefix, value) in psr4 {
            let prefix = prefix.trim().trim_start_matches('\\').trim();
            if prefix.is_empty() || prefix.len() > 512 {
                continue;
            }
            let directories: Vec<&str> = match value {
                Value::String(directory) => vec![directory.as_str()],
                Value::Array(values) => values.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            for directory in directories {
                let normalized_directory = directory.replace('\\', "/");
                let normalized_directory = normalized_directory.trim().trim_matches('/');
                if normalized_directory.is_empty() || normalized_directory.len() > 1024 {
                    continue;
                }
                let Some(directory) = normalize_relative_path(normalized_directory, false) else {
                    continue;
                };
                roots.push(PhpPsr4Root {
                    namespace_prefix: prefix.to_string(),
                    directory,
                });
                if roots.len() >= MAX_COMPOSER_PSR4_ROOTS {
                    break;
                }
            }
            if roots.len() >= MAX_COMPOSER_PSR4_ROOTS {
                break;
            }
        }
        if roots.len() >= MAX_COMPOSER_PSR4_ROOTS {
            break;
        }
    }

    roots.sort_by(|left, right| {
        (&left.namespace_prefix, &left.directory).cmp(&(&right.namespace_prefix, &right.directory))
    });
    roots.dedup();
    roots
}

fn resolve_imported_route_handlers(
    connection: &Connection,
    project_id: &str,
) -> Result<(), IndexServiceError> {
    cached_execute(
        connection,
        "UPDATE source_routes
         SET handler_file_id = CASE WHEN symbol_id IS NOT NULL THEN file_id ELSE NULL END,
             handler_symbol_id = symbol_id,
             parameter_names_json = declared_parameter_names_json,
             parameter_locations_json = declared_parameter_locations_json,
             request_content_type = declared_request_content_type,
             updated_at = CURRENT_TIMESTAMP
         WHERE project_id=?1 AND is_active=1",
        [project_id],
    )?;
    let mut import_statement = connection.prepare(
        "SELECT source_file_id, resolved_target_file_id, bindings_json
         FROM import_references
         WHERE project_id=?1
           AND resolution_state='resolved_local'
           AND resolved_target_file_id IS NOT NULL",
    )?;
    let import_rows = import_statement.query_map([project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    let mut bindings = Vec::<(String, String, IndexedImportBinding)>::new();
    for row in import_rows {
        let (source_file_id, target_file_id, bindings_json) = row?;
        let parsed: Vec<IndexedImportBinding> =
            serde_json::from_str(&bindings_json).unwrap_or_default();
        for binding in parsed {
            bindings.push((source_file_id.clone(), target_file_id.clone(), binding));
        }
    }
    drop(import_statement);

    let mut route_statement = connection.prepare(
        "SELECT id, file_id, handler_name, framework, parameter_locations_json, request_content_type
         FROM source_routes
         WHERE project_id=?1 AND is_active=1 AND handler_name IS NOT NULL",
    )?;
    let route_rows = route_statement.query_map([project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<String>>(5)?,
        ))
    })?;
    let mut routes = Vec::new();
    for row in route_rows {
        routes.push(row?);
    }
    drop(route_statement);

    for (
        route_id,
        route_file_id,
        handler_reference,
        framework,
        locations_json,
        current_content_type,
    ) in routes
    {
        let (binding_name, member_name) = split_handler_reference(&handler_reference);
        let Some((_, target_file_id, binding)) = bindings.iter().find(|(source, _, binding)| {
            source == &route_file_id && binding.local_name == binding_name
        }) else {
            continue;
        };

        let target_handler_name = if let Some(member) = member_name {
            member.to_string()
        } else if !matches!(binding.imported_name.as_str(), "default" | "*") {
            binding.imported_name.clone()
        } else {
            let mut statement = connection.prepare(
                "SELECT handler_name FROM source_handler_inputs
                 WHERE file_id=?1 AND is_active=1
                 ORDER BY start_line LIMIT 2",
            )?;
            let rows = statement.query_map([target_file_id], |row| row.get::<_, String>(0))?;
            let names = rows.collect::<Result<Vec<_>, _>>()?;
            if names.len() != 1 {
                continue;
            }
            names[0].clone()
        };

        let handler_locations_json = connection
            .query_row(
                "SELECT parameter_locations_json
                 FROM source_handler_inputs
                 WHERE file_id=?1 AND handler_name=?2 AND is_active=1
                 ORDER BY start_line LIMIT 1",
                params![target_file_id, target_handler_name],
                |row| row.get::<_, String>(0),
            )
            .optional()?;

        let mut symbol_statement = connection.prepare(
            "SELECT id, signature
             FROM symbols
             WHERE file_id=?1 AND is_active=1 AND name=?2
             ORDER BY start_line LIMIT 2",
        )?;
        let symbol_rows = symbol_statement
            .query_map(params![target_file_id, target_handler_name], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?;
        let symbols = symbol_rows.collect::<Result<Vec<_>, _>>()?;
        let (handler_symbol_id, handler_signature) = if symbols.len() == 1 {
            (Some(symbols[0].0.clone()), symbols[0].1.clone())
        } else {
            (None, None)
        };
        drop(symbol_statement);

        let mut locations = parse_parameter_locations_json(&locations_json);
        if let Some(handler_locations_json) = handler_locations_json {
            let handler_locations = parse_parameter_locations_json(&handler_locations_json);
            for (name, values) in handler_locations {
                for location in values {
                    insert_parameter_location(&mut locations, name.clone(), location);
                }
            }
        }

        if framework == "laravel" {
            if let Some(signature) = handler_signature.as_deref() {
                merge_laravel_form_request_inputs(
                    connection,
                    &bindings,
                    target_file_id,
                    signature,
                    current_content_type.as_deref(),
                    &mut locations,
                )?;
            }
        }

        let parameter_names: Vec<String> = locations.keys().cloned().collect();
        let inferred_content_type = if locations.values().flatten().any(|value| value == "json") {
            Some("application/json".to_string())
        } else if locations.values().flatten().any(|value| value == "form") {
            Some("application/x-www-form-urlencoded".to_string())
        } else {
            current_content_type.clone()
        };

        cached_execute(
            connection,
            "UPDATE source_routes
             SET handler_file_id=?2,
                 handler_symbol_id=?3,
                 parameter_names_json=?4,
                 parameter_locations_json=?5,
                 request_content_type=?6,
                 updated_at=CURRENT_TIMESTAMP
             WHERE id=?1",
            params![
                route_id,
                target_file_id,
                handler_symbol_id,
                serde_json::to_string(&parameter_names).unwrap_or_else(|_| "[]".to_string()),
                serde_json::to_string(&locations).unwrap_or_else(|_| "{}".to_string()),
                inferred_content_type,
            ],
        )?;
    }
    Ok(())
}

fn merge_laravel_form_request_inputs(
    connection: &Connection,
    bindings: &[(String, String, IndexedImportBinding)],
    controller_file_id: &str,
    handler_signature: &str,
    current_content_type: Option<&str>,
    locations: &mut ParameterLocations,
) -> Result<(), IndexServiceError> {
    let candidate_types = php_parameter_type_names(handler_signature);
    if candidate_types.is_empty() {
        return Ok(());
    }

    let has_json = locations
        .values()
        .flatten()
        .any(|location| location == "json")
        || current_content_type.is_some_and(|value| value.contains("application/json"));
    let has_form = locations
        .values()
        .flatten()
        .any(|location| location == "form")
        || current_content_type.is_some_and(|value| {
            value.contains("application/x-www-form-urlencoded")
                || value.contains("multipart/form-data")
        });
    let body_location = match (has_json, has_form) {
        (true, false) => "json",
        (false, true) => "form",
        _ => "body",
    };

    for candidate in candidate_types {
        let matches: Vec<&(String, String, IndexedImportBinding)> = bindings
            .iter()
            .filter(|(source_file_id, _, binding)| {
                source_file_id == controller_file_id && binding.local_name == candidate
            })
            .collect();
        if matches.len() != 1 {
            continue;
        }
        let (_, request_file_id, binding) = matches[0];
        let request_locations_json = connection
            .query_row(
                "SELECT parameter_locations_json
                 FROM source_handler_inputs
                 WHERE file_id=?1 AND handler_name=?2 AND is_active=1
                 ORDER BY start_line LIMIT 1",
                params![request_file_id, binding.imported_name],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(request_locations_json) = request_locations_json else {
            continue;
        };
        let request_locations = parse_parameter_locations_json(&request_locations_json);
        for (name, values) in request_locations {
            if values.iter().any(|location| location == "body") {
                insert_parameter_location(locations, name, body_location);
            }
        }
    }
    Ok(())
}

fn php_parameter_type_names(signature: &str) -> Vec<String> {
    let Some(open) = signature.find('(') else {
        return Vec::new();
    };
    let Some(close) = signature.rfind(')') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }

    let mut names = Vec::new();
    for parameter in signature[open + 1..close].split(',') {
        let Some(dollar) = parameter.rfind('$') else {
            continue;
        };
        let type_text = parameter[..dollar].trim();
        for token in type_text
            .split(|character: char| !(character == '_' || character.is_ascii_alphanumeric()))
            .filter(|token| is_php_type_identifier(token))
        {
            names.push(token.to_string());
        }
    }
    names.sort();
    names.dedup();
    names
}

fn is_php_type_identifier(value: &str) -> bool {
    if value.is_empty()
        || matches!(
            value,
            "array"
                | "bool"
                | "callable"
                | "false"
                | "float"
                | "int"
                | "iterable"
                | "mixed"
                | "never"
                | "null"
                | "object"
                | "parent"
                | "self"
                | "static"
                | "string"
                | "true"
                | "void"
        )
    {
        return false;
    }
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|character| character == '_' || character.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn split_handler_reference(value: &str) -> (&str, Option<&str>) {
    let trimmed = value.trim();
    if let Some((binding, member)) = trimmed.split_once('.') {
        if !binding.is_empty() && !member.is_empty() && !member.contains('.') {
            return (binding, Some(member));
        }
    }
    (trimmed, None)
}

fn load_file_identity_map(
    connection: &Connection,
    project_id: &str,
    case_insensitive: bool,
) -> Result<BTreeMap<String, String>, IndexServiceError> {
    let mut statement = connection.prepare(
        "SELECT id, relative_path, relative_path_identity FROM files \
         WHERE project_id = ?1 AND is_active = 1",
    )?;
    let rows = statement.query_map([project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    let mut files = BTreeMap::new();
    for row in rows {
        let (id, path, identity) = row?;
        let identity = match identity {
            Some(identity) => identity,
            None => normalize_relative_path(&path, case_insensitive)
                .ok_or_else(|| IndexServiceError::UnsafeRelativePath(path.clone()))?,
        };
        files.insert(identity, id);
    }
    Ok(files)
}

fn materialize_graph(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "UPDATE graph_edges SET is_active = 0, updated_at = CURRENT_TIMESTAMP \
         WHERE project_id = ?1 AND relationship IN ( \
           'PROJECT_CONTAINS_FILE','FILE_DEFINES_SYMBOL','SYMBOL_PARENT_OF_SYMBOL','FILE_IMPORTS_FILE' \
         )",
        [project_id],
    )?;
    cached_execute(
        connection,
        "UPDATE graph_nodes SET is_active = 0, updated_at = CURRENT_TIMESTAMP \
         WHERE project_id = ?1 AND node_type IN ('FILE','SYMBOL')",
        [project_id],
    )?;

    let project_node = graph_node_id(project_id, "PROJECT", project_id);
    upsert_graph_node(
        connection,
        &project_node,
        project_id,
        "PROJECT",
        project_id,
        project_id,
        &json!({"project_id": project_id}).to_string(),
        run_id,
    )?;

    let mut file_statement = connection.prepare(
        "SELECT id, relative_path, language FROM files \
         WHERE project_id = ?1 AND is_active = 1 ORDER BY relative_path",
    )?;
    let rows = file_statement.query_map([project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    let mut files = Vec::new();
    for row in rows {
        files.push(row?);
    }
    drop(file_statement);

    for (stable_file_id, relative_path, language) in files {
        let file_node = graph_node_id(project_id, "FILE", &stable_file_id);
        upsert_graph_node(
            connection,
            &file_node,
            project_id,
            "FILE",
            &stable_file_id,
            &relative_path,
            &json!({
                "file_id": stable_file_id,
                "relative_path": relative_path,
                "language": language,
            })
            .to_string(),
            run_id,
        )?;
        upsert_graph_edge(
            connection,
            project_id,
            &project_node,
            &file_node,
            "PROJECT_CONTAINS_FILE",
            run_id,
        )?;
    }

    let mut symbol_statement = connection.prepare(
        "SELECT id, file_id, name, kind, parent_symbol_id FROM symbols \
         WHERE project_id = ?1 AND is_active = 1 ORDER BY file_id, start_line, start_column, name",
    )?;
    let rows = symbol_statement.query_map([project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Option<String>>(4)?,
        ))
    })?;
    let mut symbols = Vec::new();
    for row in rows {
        symbols.push(row?);
    }
    drop(symbol_statement);

    let active_symbol_ids: BTreeSet<String> = symbols.iter().map(|row| row.0.clone()).collect();
    for (symbol_id, stable_file_id, name, kind, parent_id) in symbols {
        let symbol_node = graph_node_id(project_id, "SYMBOL", &symbol_id);
        let file_node = graph_node_id(project_id, "FILE", &stable_file_id);
        upsert_graph_node(
            connection,
            &symbol_node,
            project_id,
            "SYMBOL",
            &symbol_id,
            &name,
            &json!({"symbol_id": symbol_id, "file_id": stable_file_id, "kind": kind}).to_string(),
            run_id,
        )?;
        upsert_graph_edge(
            connection,
            project_id,
            &file_node,
            &symbol_node,
            "FILE_DEFINES_SYMBOL",
            run_id,
        )?;
        if let Some(parent_id) = parent_id.filter(|id| active_symbol_ids.contains(id)) {
            let parent_node = graph_node_id(project_id, "SYMBOL", &parent_id);
            upsert_graph_edge(
                connection,
                project_id,
                &parent_node,
                &symbol_node,
                "SYMBOL_PARENT_OF_SYMBOL",
                run_id,
            )?;
        }
    }

    let mut import_statement = connection.prepare(
        "SELECT source_file_id, resolved_target_file_id FROM import_references \
         WHERE project_id = ?1 AND resolution_state = 'resolved_local' AND resolved_target_file_id IS NOT NULL",
    )?;
    let rows = import_statement.query_map([project_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut imports = Vec::new();
    for row in rows {
        imports.push(row?);
    }
    drop(import_statement);
    for (source_file, target_file) in imports {
        let source_node = graph_node_id(project_id, "FILE", &source_file);
        let target_node = graph_node_id(project_id, "FILE", &target_file);
        upsert_graph_edge(
            connection,
            project_id,
            &source_node,
            &target_node,
            "FILE_IMPORTS_FILE",
            run_id,
        )?;
    }
    Ok(())
}

fn upsert_graph_node(
    connection: &Connection,
    id: &str,
    project_id: &str,
    node_type: &str,
    external_key: &str,
    label: &str,
    metadata_json: &str,
    run_id: &str,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "INSERT INTO graph_nodes( \
           id, project_id, node_type, external_key, label, metadata_json, last_index_run_id, created_at, updated_at, is_active \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1) \
         ON CONFLICT(project_id, node_type, external_key) DO UPDATE SET \
           label = excluded.label, metadata_json = excluded.metadata_json, last_index_run_id = excluded.last_index_run_id, \
           updated_at = CURRENT_TIMESTAMP, is_active = 1",
        params![id, project_id, node_type, external_key, label, metadata_json, run_id],
    )?;
    Ok(())
}

fn upsert_graph_edge(
    connection: &Connection,
    project_id: &str,
    source_node_id: &str,
    target_node_id: &str,
    relationship: &str,
    run_id: &str,
) -> Result<(), rusqlite::Error> {
    let id = graph_edge_id(project_id, source_node_id, target_node_id, relationship);
    cached_execute(connection,
        "INSERT INTO graph_edges( \
           id, project_id, source_node_id, target_node_id, relationship, metadata_json, last_index_run_id, created_at, updated_at, is_active \
         ) VALUES (?1, ?2, ?3, ?4, ?5, '{}', ?6, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1) \
         ON CONFLICT(project_id, source_node_id, target_node_id, relationship) DO UPDATE SET \
           last_index_run_id = excluded.last_index_run_id, updated_at = CURRENT_TIMESTAMP, is_active = 1",
        params![id, project_id, source_node_id, target_node_id, relationship, run_id],
    )?;
    Ok(())
}

fn graph_summary(
    connection: &Connection,
    project_id: &str,
) -> Result<GraphSummary, rusqlite::Error> {
    let node_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM graph_nodes WHERE project_id = ?1 AND is_active = 1",
        [project_id],
        |row| row.get(0),
    )?;
    let edge_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM graph_edges WHERE project_id = ?1 AND is_active = 1",
        [project_id],
        |row| row.get(0),
    )?;
    Ok(GraphSummary {
        node_count: to_usize(node_count),
        edge_count: to_usize(edge_count),
    })
}

/// Persist the index delta/stats for the run but keep it in the non-terminal
/// 'running' state — this does NOT publish 'completed'. Completion is published
/// only by [`finalize_run_completed`], after the coverage pipeline (inventory,
/// ledger, validation) has succeeded, so a run is never observably 'completed'
/// before its coverage exists. `finished_at` is left unset until finalization.
fn record_index_stats(
    connection: &Connection,
    run_id: &str,
    delta: &IndexDelta,
    duration_ms: u64,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "UPDATE analysis_runs SET \
           status = 'running', \
           files_scanned = ?2, files_added = ?3, files_modified = ?4, files_unchanged = ?5, files_deleted = ?6, \
           symbols_added = ?7, symbols_updated = ?8, symbols_removed = ?9, parse_errors = ?10, skipped_files = ?11, \
           duration_ms = ?12 WHERE id = ?1",
        params![
            run_id,
            to_i64(delta.files_scanned),
            to_i64(delta.files_added),
            to_i64(delta.files_modified),
            to_i64(delta.files_unchanged),
            to_i64(delta.files_deleted),
            to_i64(delta.symbols_added),
            to_i64(delta.symbols_updated),
            to_i64(delta.symbols_removed),
            to_i64(delta.parse_errors),
            to_i64(delta.skipped_files),
            i64::try_from(duration_ms).unwrap_or(i64::MAX),
        ],
    )?;
    Ok(())
}

/// Atomically publish successful completion — called only after coverage
/// persistence and integrity validation have both succeeded. Guarded on the run
/// still being 'running' so it can never overwrite a run already marked 'failed'
/// or 'cancelled'.
fn finalize_run_completed(
    connection: &Connection,
    run_id: &str,
    elapsed_ms: u128,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "UPDATE analysis_runs SET status = 'completed', finished_at = CURRENT_TIMESTAMP, duration_ms = ?2 \
         WHERE id = ?1 AND status = 'running'",
        params![run_id, i64::try_from(elapsed_ms).unwrap_or(i64::MAX)],
    )?;
    Ok(())
}

/// Analyze and persist this run's cross-language / FFI edges (Rust↔C/C++).
/// Reads the run's Rust/C/C++ source files, runs the pure FFI analyzer, and
/// stores the resulting edges snapshot-scoped to the run. A file that cannot be
/// read is a skipped source (non-fatal); a DB write failure propagates to the
/// caller, which treats this whole pass as best-effort.
/// Load the authoritative, run-pinned content hashes written by the independent
/// inventory pass, keyed by relative path. This is the verified snapshot the FFI
/// analyzer validates its own reads against. Only files the inventory read
/// cleanly (`read_status = 'read'`) carry a trustworthy pin; a file the inventory
/// could not read, found too large, detected as binary, or saw change during the
/// scan is deliberately absent from this map, so the FFI pass excludes it rather
/// than attaching evidence from an unverified snapshot.
fn load_inventory_hashes(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<BTreeMap<String, String>, IndexServiceError> {
    let mut statement = connection.prepare(
        "SELECT relative_path, content_hash FROM scan_file_inventory \
         WHERE project_id = ?1 AND run_id = ?2 AND read_status = 'read' AND content_hash <> ''",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut pinned = BTreeMap::new();
    for row in rows {
        let (path, hash) = row?;
        pinned.insert(path, hash);
    }
    Ok(pinned)
}

/// Record cross-language / FFI edges for this run, with an explicit execution
/// lifecycle so the outcome is never silently assumed completed.
///
/// `running` is published before any analysis; the terminal state is published
/// only after the edges and record commit together ([`crate::cross_language::persist_with_record`]).
/// Every FFI-relevant file — indexed AND unchanged — is validated against the
/// run-pinned inventory snapshot ([`load_inventory_hashes`]): a file that is not
/// in the pinned snapshot, or whose content now differs from it, is excluded and
/// the run is reported `partial`, never attaching evidence from a modified file
/// to this run. Any failure after `running` is published is turned into a
/// durable `failed` record rather than left stale.
fn record_cross_language_edges(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    // Publish the non-terminal `running` marker BEFORE any analysis, so an
    // interrupted process leaves a recoverable record, never a false completion.
    crate::cross_language::record_run(
        connection,
        &project.id,
        run_id,
        crate::cross_language::RUN_RUNNING,
        0,
        0,
        0,
        None,
    )?;

    let outcome = analyze_and_persist_ffi(connection, project, run_id, result);
    if let Err(error) = &outcome {
        // Never leave a stale `running` (or a false `completed`) behind: record
        // the failure explicitly. If even this write fails the record stays
        // `running` and is recovered at startup; the caller additionally surfaces
        // the failure in the durable scan-progress stream, so it is never lost.
        let _ = crate::cross_language::record_run(
            connection,
            &project.id,
            run_id,
            crate::cross_language::RUN_FAILED,
            0,
            0,
            0,
            Some(&error.to_string()),
        );
    }
    outcome
}

/// The analysis + persistence body of the FFI stage, run after `running` has
/// been published. Returns `Err` on any failure so the caller can record the
/// terminal `failed` state and surface it durably.
fn analyze_and_persist_ffi(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    let root = Path::new(&project.root_path);
    // The COMPLETE current snapshot of FFI-relevant files — indexed (new/changed)
    // AND unchanged. Cross-language resolution is cross-file (a changed C file
    // re-resolves callers in unchanged Rust files), so the whole snapshot must be
    // analyzed together, not only the changed files. Edges are persisted under
    // this run's id, so a rescan produces a fresh, complete, non-stale set.
    let mut candidates: Vec<(String, String)> = Vec::new();
    for indexed in &result.indexed_files {
        // Prefer the indexer's language; fall back to a path-based classification
        // so Node build metadata (e.g. package.json indexed as JSON) is included.
        let language = ffi_language_name(&indexed.language)
            .map(str::to_string)
            .or_else(|| ffi_language_for_path(&indexed.relative_path).map(str::to_string));
        if let Some(language) = language {
            candidates.push((indexed.relative_path.clone(), language));
        }
    }
    for path in &result.unchanged_files {
        if let Some(language) = ffi_language_for_path(path) {
            candidates.push((path.clone(), language.to_string()));
        }
    }
    // Files with no native parser (e.g. binding.gyp) are still FFI-relevant
    // metadata; include them, classified by path, so they are read + hash-pinned.
    for entry in &result.inventoried_unparsed {
        if let Some(language) = ffi_language_for_path(&entry.relative_path) {
            candidates.push((entry.relative_path.clone(), language.to_string()));
        }
    }

    if candidates.is_empty() {
        // No FFI-relevant files: the analyzer is unavailable for this snapshot.
        return crate::cross_language::record_run(
            connection,
            &project.id,
            run_id,
            crate::cross_language::RUN_UNAVAILABLE,
            0,
            0,
            0,
            Some("no FFI-relevant source files in this snapshot"),
        )
        .map_err(Into::into);
    }

    // The authoritative per-run snapshot hashes (indexed AND unchanged files),
    // written by the independent inventory pass that already ran for this run.
    let pinned = load_inventory_hashes(connection, &project.id, run_id)?;

    let mut owned: Vec<(String, String, String, String)> = Vec::new();
    let mut skipped = 0u64;
    for (path, language) in candidates {
        let Some(pinned_hash) = pinned.get(&path) else {
            // Not in the verified snapshot (unreadable / too large / binary /
            // changed during the inventory pass): cannot be validated, excluded.
            skipped += 1;
            continue;
        };
        let Ok(bytes) = fs::read(root.join(&path)) else {
            // Became unreadable after inventory: excluded from this snapshot.
            skipped += 1;
            continue;
        };
        // Hash the raw bytes exactly as the inventory pass did, so the comparison
        // is meaningful.
        let hash = crate::collaboration::sha256_hex(&bytes);
        if &hash != pinned_hash {
            // Changed between the pinned snapshot and now: never attach its edges
            // to this run.
            skipped += 1;
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            // Not UTF-8 text (its hash matched, but it is not analyzable source).
            skipped += 1;
            continue;
        };
        owned.push((path, language, content, hash));
    }
    let files: Vec<crate::cross_language::SourceFile> = owned
        .iter()
        .map(
            |(path, language, content, hash)| crate::cross_language::SourceFile {
                relative_path: path,
                language,
                content,
                content_hash: hash,
            },
        )
        .collect();
    let edges = crate::cross_language::analyze(&files);

    // `partial` when some files could not be validated against the pinned
    // snapshot and were excluded, else `completed`. The FFI record is honest
    // regardless of the index run's own (completed) status. Edges and the
    // terminal record commit atomically: a persistence failure rolls both back
    // and leaves the record `running`, never a false `completed`.
    let (state, reason) = if skipped > 0 {
        (
            crate::cross_language::RUN_PARTIAL,
            Some(format!(
                "{skipped} FFI-relevant file(s) could not be validated against the pinned \
                 snapshot (changed/unreadable); excluded from FFI evidence"
            )),
        )
    } else {
        (crate::cross_language::RUN_COMPLETED, None)
    };
    crate::cross_language::persist_with_record(
        connection,
        &project.id,
        run_id,
        &edges,
        state,
        owned.len() as u64,
        skipped,
        reason.as_deref(),
    )
    .map_err(Into::into)
}

/// The FFI analyzer's language name for a source language, or `None` if the
/// language has no cross-language adapter.
fn ffi_language_name(language: &str) -> Option<&'static str> {
    match language {
        "Rust" => Some("Rust"),
        "C" => Some("C"),
        "C++" => Some("C++"),
        "Python" => Some("Python"),
        "Go" => Some("Go"),
        "Java" => Some("Java"),
        "JavaScript" => Some("JavaScript"),
        "TypeScript" => Some("TypeScript"),
        _ => None,
    }
}

/// The FFI language for an unchanged file (classified by extension, since the
/// index result carries only its path).
fn ffi_language_for_path(relative_path: &str) -> Option<&'static str> {
    let ext = Path::new(relative_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    match ext.as_str() {
        "rs" => Some("Rust"),
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some("C++"),
        "py" => Some("Python"),
        "go" => Some("Go"),
        "java" => Some("Java"),
        "js" | "mjs" | "cjs" | "jsx" => Some("JavaScript"),
        "ts" | "mts" | "cts" | "tsx" => Some("TypeScript"),
        _ => {
            // Node native-build metadata is read as bounded metadata input (not
            // parsed as source), classified by basename.
            match Path::new(relative_path)
                .file_name()
                .and_then(|n| n.to_str())
            {
                Some("binding.gyp") => Some("NodeBuildMeta"),
                Some("package.json") => Some("NodeBuildMeta"),
                _ => None,
            }
        }
    }
}

/// The language of a file that may contain HTTP client calls (service-boundary
/// analysis), classified by extension. Distinct from the FFI set: here JS/TS,
/// Python, Go, Rust and Java are all client-call candidates.
fn service_client_language(relative_path: &str) -> Option<&'static str> {
    let ext = Path::new(relative_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" => Some("JavaScript"),
        "ts" | "mts" | "cts" | "tsx" => Some("TypeScript"),
        "py" => Some("Python"),
        "go" => Some("Go"),
        "rs" => Some("Rust"),
        "java" => Some("Java"),
        // Protobuf service definitions (no native parser → read via inventory).
        "proto" => Some("Protobuf"),
        _ => None,
    }
}

/// Load the run's server route snapshot as `ServerRoute`s (with each route's
/// owning file path resolved from the files table), the authoritative set of
/// endpoints REST clients are resolved against.
fn load_server_routes(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<crate::service_boundary::ServerRoute>, IndexServiceError> {
    let members = crate::route_snapshot::route_members(connection, project_id, run_id)?;
    let mut paths: BTreeMap<String, String> = BTreeMap::new();
    {
        let mut statement =
            connection.prepare("SELECT id, relative_path FROM files WHERE project_id = ?1")?;
        let rows = statement.query_map(params![project_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, path) = row?;
            paths.insert(id, path);
        }
    }
    Ok(members
        .into_iter()
        .map(|m| crate::service_boundary::ServerRoute {
            http_method: m.http_method,
            path_template: m.path_template,
            handler_name: m.handler_name,
            relative_path: paths.get(&m.file_id).cloned().unwrap_or_default(),
            content_hash: m.source_content_hash,
            framework: m.framework,
        })
        .collect())
}

/// Record service-boundary (currently REST) relationships for this run, with the
/// same explicit lifecycle as the FFI stage: `running` before analysis, terminal
/// only on success, any failure recorded durably (never a silent or false state).
/// Record service-boundary relationships (REST + gRPC) for this run. The shared,
/// snapshot-validated source set is collected once; each category then runs
/// independently with its own `running → terminal` lifecycle and per-category
/// execution record, so an incomplete gRPC analysis is never reported completed
/// merely because REST succeeded.
fn record_service_boundary_edges(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    let root = Path::new(&project.root_path);
    let mut candidates: Vec<(String, String)> = Vec::new();
    for indexed in &result.indexed_files {
        if let Some(language) = service_client_language(&indexed.relative_path) {
            candidates.push((indexed.relative_path.clone(), language.to_string()));
        }
    }
    for path in &result.unchanged_files {
        if let Some(language) = service_client_language(path) {
            candidates.push((path.clone(), language.to_string()));
        }
    }
    for entry in &result.inventoried_unparsed {
        if let Some(language) = service_client_language(&entry.relative_path) {
            candidates.push((entry.relative_path.clone(), language.to_string()));
        }
    }

    // Validate every candidate against the run-pinned inventory snapshot, so
    // evidence never comes from a changed/unreadable file (→ partial).
    let pinned = load_inventory_hashes(connection, &project.id, run_id)?;
    let mut owned: Vec<(String, String, String, String)> = Vec::new();
    let mut skipped = 0u64;
    for (path, language) in candidates {
        let Some(pinned_hash) = pinned.get(&path) else {
            skipped += 1;
            continue;
        };
        let Ok(bytes) = fs::read(root.join(&path)) else {
            skipped += 1;
            continue;
        };
        let hash = crate::collaboration::sha256_hex(&bytes);
        if &hash != pinned_hash {
            skipped += 1;
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            skipped += 1;
            continue;
        };
        owned.push((path, language, content, hash));
    }
    let files: Vec<crate::service_boundary::SourceFile> = owned
        .iter()
        .map(
            |(path, language, content, hash)| crate::service_boundary::SourceFile {
                relative_path: path,
                language,
                content,
                content_hash: hash,
            },
        )
        .collect();
    let routes = load_server_routes(connection, &project.id, run_id)?;

    let is_rest = |l: &str| {
        matches!(
            l,
            "JavaScript" | "TypeScript" | "Python" | "Go" | "Rust" | "Java"
        )
    };
    let is_grpc = |l: &str| {
        matches!(
            l,
            "Protobuf" | "JavaScript" | "TypeScript" | "Python" | "Go" | "Java"
        )
    };
    let is_ipc = |l: &str| {
        matches!(
            l,
            "JavaScript" | "TypeScript" | "Python" | "Go" | "Rust" | "Java"
        )
    };
    let has_rest = owned.iter().any(|(_, l, _, _)| is_rest(l));
    let has_grpc = owned.iter().any(|(_, l, _, _)| is_grpc(l));
    let has_ipc = owned.iter().any(|(_, l, _, _)| is_ipc(l));
    let analyzed = owned.len() as u64;

    let rest = run_service_category(
        connection,
        &project.id,
        run_id,
        crate::service_boundary::CATEGORY_REST,
        has_rest,
        skipped,
        analyzed,
        || crate::service_boundary::analyze_rest(&files, &routes),
    );
    let grpc = run_service_category(
        connection,
        &project.id,
        run_id,
        crate::service_boundary::CATEGORY_GRPC,
        has_grpc,
        skipped,
        analyzed,
        || crate::service_boundary::analyze_grpc(&files),
    );
    let ipc = run_service_category(
        connection,
        &project.id,
        run_id,
        crate::service_boundary::CATEGORY_IPC,
        has_ipc,
        skipped,
        analyzed,
        || crate::service_boundary::analyze_ipc(&files),
    );
    rest.and(grpc).and(ipc)
}

/// Record security source→sink flows (Stage 5) for this run, with the same
/// explicit lifecycle as the FFI/service stages: `running` before analysis,
/// terminal only on success, failure recorded durably. Analyzes the validated
/// Python files in the pinned snapshot (changed/unreadable → excluded → partial).
fn record_security_flows(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    crate::security_flow::record_run(
        connection,
        &project.id,
        run_id,
        crate::security_flow::RUN_RUNNING,
        0,
        0,
        0,
        None,
    )?;
    let outcome = analyze_and_persist_security(connection, project, run_id, result);
    if let Err(error) = &outcome {
        let _ = crate::security_flow::record_run(
            connection,
            &project.id,
            run_id,
            crate::security_flow::RUN_FAILED,
            0,
            0,
            0,
            Some(&error.to_string()),
        );
    }
    outcome
}

fn record_authz_findings(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    crate::authz_analysis::record_run(
        connection,
        &project.id,
        run_id,
        crate::authz_analysis::RUN_RUNNING,
        0,
        0,
        0,
        None,
    )?;
    let outcome = analyze_and_persist_authz(connection, project, run_id, result);
    if let Err(error) = &outcome {
        let _ = crate::authz_analysis::record_run(
            connection,
            &project.id,
            run_id,
            crate::authz_analysis::RUN_FAILED,
            0,
            0,
            0,
            Some(&error.to_string()),
        );
    }
    outcome
}

fn analyze_and_persist_authz(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    let root = Path::new(&project.root_path);
    let lang_of = |p: &str| -> Option<&'static str> {
        let ext = Path::new(p)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)?;
        match ext.as_str() {
            "py" => Some("Python"),
            "js" | "mjs" | "cjs" | "jsx" => Some("JavaScript"),
            "ts" | "mts" | "cts" | "tsx" => Some("TypeScript"),
            "go" => Some("Go"),
            "java" => Some("Java"),
            "cs" => Some("C#"),
            "rb" => Some("Ruby"),
            _ => None,
        }
    };
    let mut candidates: Vec<String> = Vec::new();
    for indexed in &result.indexed_files {
        if lang_of(&indexed.relative_path).is_some() {
            candidates.push(indexed.relative_path.clone());
        }
    }
    for path in &result.unchanged_files {
        if lang_of(path).is_some() {
            candidates.push(path.clone());
        }
    }
    for entry in &result.inventoried_unparsed {
        if lang_of(&entry.relative_path).is_some() {
            candidates.push(entry.relative_path.clone());
        }
    }
    if candidates.is_empty() {
        return crate::authz_analysis::record_run(
            connection,
            &project.id,
            run_id,
            crate::authz_analysis::RUN_UNAVAILABLE,
            0,
            0,
            0,
            Some("no files in a language this analyzer supports (Python/JS/TS/Go/Java/C#/Ruby)"),
        )
        .map_err(Into::into);
    }
    let pinned = load_inventory_hashes(connection, &project.id, run_id)?;
    let mut owned: Vec<(String, &'static str, String)> = Vec::new();
    let mut skipped = 0u64;
    for path in candidates {
        let (Some(language), Some(pinned_hash)) = (lang_of(&path), pinned.get(&path)) else {
            skipped += 1;
            continue;
        };
        let Ok(bytes) = fs::read(root.join(&path)) else {
            skipped += 1;
            continue;
        };
        if &crate::collaboration::sha256_hex(&bytes) != pinned_hash {
            skipped += 1;
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            skipped += 1;
            continue;
        };
        owned.push((path, language, content));
    }
    let files: Vec<crate::authz_analysis::SourceFile> = owned
        .iter()
        .map(
            |(path, language, content)| crate::authz_analysis::SourceFile {
                relative_path: path,
                language,
                content,
                content_hash: pinned.get(path).map(String::as_str).unwrap_or(""),
            },
        )
        .collect();
    let findings = crate::authz_analysis::analyze(&files);
    let (state, reason) = if skipped > 0 {
        (
            crate::authz_analysis::RUN_PARTIAL,
            Some(format!(
                "{skipped} file(s) could not be validated against the pinned snapshot; excluded"
            )),
        )
    } else {
        (crate::authz_analysis::RUN_COMPLETED, None)
    };
    crate::authz_analysis::persist_with_record(
        connection,
        &project.id,
        run_id,
        &findings,
        state,
        owned.len() as u64,
        skipped,
        reason.as_deref(),
    )?;
    let path_to_file_id = file_ids_by_path(connection, &project.id)?;
    write_authz_findings_to_store(connection, &project.id, run_id, &findings, &path_to_file_id)?;
    Ok(())
}

/// Write authorization findings into the shared `findings` + `finding_evidence`
/// tables (analyzer_key='authz'), anchored at the handler.
fn write_authz_findings_to_store(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    findings: &[crate::authz_analysis::AuthzFinding],
    path_to_file_id: &std::collections::BTreeMap<String, String>,
) -> Result<(), IndexServiceError> {
    use crate::identity::deterministic_id;
    if findings.is_empty() {
        return Ok(());
    }
    let tx = connection.unchecked_transaction()?;
    for f in findings {
        let fp = deterministic_id(
            "authz-store-finding",
            &[
                project_id,
                &f.relative_path,
                &f.handler_line.unwrap_or(0).to_string(),
                &f.finding_class,
                &f.sensitive_operation,
            ],
        );
        let finding_id = deterministic_id("security-finding-id", &[project_id, &fp]);
        let line = f.handler_line.unwrap_or(0);
        let file_id = path_to_file_id.get(&f.relative_path);
        let title = match f.finding_class.as_str() {
            "idor" => format!(
                "IDOR: {}() exposes an object by a user-controlled id without an ownership check",
                f.function_name.as_deref().unwrap_or("handler")
            ),
            "authentication_only" => format!(
                "Authentication without authorization: {} in {}()",
                f.sensitive_operation,
                f.function_name.as_deref().unwrap_or("handler")
            ),
            _ => format!(
                "Missing authorization: {} in {}()",
                f.sensitive_operation,
                f.function_name.as_deref().unwrap_or("handler")
            ),
        };
        tx.execute(
            "INSERT INTO findings( \
               id, project_id, run_id, category, sub_category, severity, confidence, title, description, \
               file_id, symbol_id, source_start_line, source_end_line, cwe, owasp, status, fingerprint, \
               rule_version, first_seen, last_seen, analyzer_key, last_run_id, resolved_at \
             ) VALUES (?1, ?2, ?3, 'security', ?4, 'high', 0.5, ?5, ?6, ?7, NULL, ?8, ?9, ?10, NULL, \
                       'open', ?11, 'authz-1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'authz', ?3, NULL) \
             ON CONFLICT(project_id, fingerprint) DO UPDATE SET \
               run_id = excluded.run_id, sub_category = excluded.sub_category, severity = excluded.severity, \
               confidence = excluded.confidence, title = excluded.title, description = excluded.description, \
               file_id = excluded.file_id, source_start_line = excluded.source_start_line, \
               source_end_line = excluded.source_end_line, cwe = excluded.cwe, status = 'open', \
               last_seen = CURRENT_TIMESTAMP, analyzer_key = excluded.analyzer_key, \
               last_run_id = excluded.last_run_id, resolved_at = NULL",
            params![
                finding_id,
                project_id,
                run_id,
                f.finding_class,
                title,
                f.evidence,
                file_id,
                line,
                line,
                f.cwe,
                fp,
            ],
        )?;
        tx.execute(
            "DELETE FROM finding_evidence WHERE finding_id = ?1",
            [&finding_id],
        )?;
        let ev_id = deterministic_id("authz-evidence", &[&finding_id, &f.relative_path]);
        let meta = serde_json::json!({
            "analyzer": "authz",
            "finding_class": f.finding_class,
            "guard_state": f.guard_state,
            "confidence_rung": f.confidence_rung,
            "confidence_label": "potential",
            "sensitive_operation": f.sensitive_operation,
            "route_template": f.route_template,
            "guards": f.guards_json,
        })
        .to_string();
        tx.execute(
            "INSERT INTO finding_evidence( \
               id, finding_id, evidence_type, uri, line_start, line_end, summary, metadata_json \
             ) VALUES (?1, ?2, 'source', ?3, ?4, ?5, ?6, ?7)",
            params![
                ev_id,
                finding_id,
                f.relative_path,
                line,
                line,
                f.evidence,
                meta
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn analyze_and_persist_security(
    connection: &Connection,
    project: &ProjectRecord,
    run_id: &str,
    result: &IndexResult,
) -> Result<(), IndexServiceError> {
    let root = Path::new(&project.root_path);
    // Python candidate files (the languages this slice analyzes).
    // Languages this analyzer supports (Python + JS/TS), by extension.
    let lang_of = |p: &str| -> Option<&'static str> {
        let ext = Path::new(p)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)?;
        match ext.as_str() {
            "py" => Some("Python"),
            "js" | "mjs" | "cjs" | "jsx" => Some("JavaScript"),
            "ts" | "mts" | "cts" | "tsx" => Some("TypeScript"),
            "go" => Some("Go"),
            "java" => Some("Java"),
            _ => None,
        }
    };
    let mut candidates: Vec<String> = Vec::new();
    for indexed in &result.indexed_files {
        if lang_of(&indexed.relative_path).is_some() {
            candidates.push(indexed.relative_path.clone());
        }
    }
    for path in &result.unchanged_files {
        if lang_of(path).is_some() {
            candidates.push(path.clone());
        }
    }
    for entry in &result.inventoried_unparsed {
        if lang_of(&entry.relative_path).is_some() {
            candidates.push(entry.relative_path.clone());
        }
    }
    if candidates.is_empty() {
        return crate::security_flow::record_run(
            connection,
            &project.id,
            run_id,
            crate::security_flow::RUN_UNAVAILABLE,
            0,
            0,
            0,
            Some("no files in a language this analyzer supports (Python/JS/TS) in this snapshot"),
        )
        .map_err(Into::into);
    }

    let pinned = load_inventory_hashes(connection, &project.id, run_id)?;
    let mut owned: Vec<(String, &'static str, String)> = Vec::new();
    let mut skipped = 0u64;
    for path in candidates {
        let Some(language) = lang_of(&path) else {
            skipped += 1;
            continue;
        };
        let Some(pinned_hash) = pinned.get(&path) else {
            skipped += 1;
            continue;
        };
        let Ok(bytes) = fs::read(root.join(&path)) else {
            skipped += 1;
            continue;
        };
        let hash = crate::collaboration::sha256_hex(&bytes);
        if &hash != pinned_hash {
            skipped += 1;
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            skipped += 1;
            continue;
        };
        owned.push((path, language, content));
    }
    let files: Vec<crate::security_flow::SourceFile> = owned
        .iter()
        .map(
            |(path, language, content)| crate::security_flow::SourceFile {
                relative_path: path,
                language,
                content,
                content_hash: pinned.get(path).map(String::as_str).unwrap_or(""),
            },
        )
        .collect();
    // Each analyzer filters to its own languages; run all and combine. The
    // intra-procedural analyzers emit direct source→sink flows; the
    // interprocedural stitcher adds source→call→sink flows tracked across
    // uniquely-resolved calls (Stage 5.4). Identities differ (interprocedural
    // sinks live in the callee file/line), and persistence upserts by a
    // deterministic id, so the two sets combine without duplication.
    let mut flows = crate::security_flow::analyze_python(&files);
    flows.extend(crate::security_flow::analyze_js(&files));
    flows.extend(crate::security_flow::analyze_go(&files));
    flows.extend(crate::security_flow::analyze_java(&files));
    flows.extend(crate::security_flow::interprocedural_flows(&files));
    flows.extend(crate::security_flow::return_propagated_flows(&files));
    // Cross-boundary (Stage 5.4 item 5): an untrusted value that reaches a
    // RESOLVED FFI / REST / gRPC / IPC boundary call site crosses a trust
    // boundary (rung-3 potential). The FFI edges (cross_language_edges) and the
    // service edges (service_boundary_edges) were persisted earlier in THIS run,
    // so we read them back, keep only the resolved ones, and never infer a value
    // transfer from a structural / candidate / ambiguous / unresolved edge.
    let boundaries = resolved_boundaries_for_run(connection, &project.id, run_id);
    flows.extend(crate::security_flow::cross_boundary_flows(
        &files,
        &boundaries,
    ));

    let (state, reason) = if skipped > 0 {
        (
            crate::security_flow::RUN_PARTIAL,
            Some(format!(
                "{skipped} file(s) could not be validated against the pinned snapshot; excluded"
            )),
        )
    } else {
        (crate::security_flow::RUN_COMPLETED, None)
    };
    crate::security_flow::persist_with_record(
        connection,
        &project.id,
        run_id,
        &flows,
        state,
        owned.len() as u64,
        skipped,
        reason.as_deref(),
    )?;
    // Stage 5.5: surface the rung-4 UNSANITIZED flows in the shared findings
    // store (findings + finding_evidence) so they reach reports, agents and the
    // desktop like every other finding. Sanitized flows and rung-1/2/3 leads
    // (including cross-boundary egress) are NOT auto-promoted.
    let path_to_file_id = file_ids_by_path(connection, &project.id)?;
    crate::security_flow_findings::persist_flow_findings(
        connection,
        &project.id,
        run_id,
        &flows,
        &path_to_file_id,
    )?;
    // Finding lifecycle (closure): only after a COMPLETE scan — every candidate
    // file validated against the pinned snapshot, none skipped — resolve the
    // security-flow findings whose flow is gone (the code was fixed), so the
    // shared findings list stops reporting a fixed vulnerability as open. On a
    // PARTIAL/failed scan an absent flow may be merely unanalyzed, not fixed, so
    // closure is skipped. Manual review states and historical evidence are
    // preserved by `reconcile_resolved_flow_findings` itself.
    if state == crate::security_flow::RUN_COMPLETED {
        crate::security_flow_findings::reconcile_resolved_flow_findings(
            connection,
            &project.id,
            run_id,
            &flows,
        )?;
    }
    Ok(())
}

/// Build a `relative_path → files.id` map for the project's active files, so a
/// finding can anchor at its sink file.
fn file_ids_by_path(
    connection: &Connection,
    project_id: &str,
) -> Result<std::collections::BTreeMap<String, String>, IndexServiceError> {
    let mut map = std::collections::BTreeMap::new();
    let mut statement = connection
        .prepare("SELECT relative_path, id FROM files WHERE project_id = ?1 AND is_active = 1")?;
    let rows = statement.query_map(params![project_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (path, id) = row?;
        map.insert(path, id);
    }
    Ok(map)
}

/// Load the RESOLVED boundaries for a run and project them into the DB-free
/// [`crate::security_flow::ResolvedBoundary`] shape the cross-boundary propagator
/// consumes. Only `resolution_state = 'resolved'` edges are kept — a candidate /
/// ambiguous / unresolved / unsupported edge never carries taint across. The edge
/// tables were written earlier in this same run; cross-boundary flows are additive
/// enrichment, so a read fault degrades to "no boundaries" rather than failing the
/// whole security run (the primary intra/inter-procedural flows still persist).
fn resolved_boundaries_for_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Vec<crate::security_flow::ResolvedBoundary> {
    use crate::security_flow::ResolvedBoundary;
    let mut out: Vec<ResolvedBoundary> = Vec::new();
    // FFI edges (cross_language_edges): the recorded line is the `extern`
    // declaration, not the call site, so match by the native target symbol.
    if let Ok(edges) = crate::cross_language::list_edges(connection, project_id, run_id) {
        for e in edges
            .into_iter()
            .filter(|e| e.resolution_state == crate::cross_language::STATE_RESOLVED)
        {
            let target_identity = e
                .target_symbol
                .clone()
                .or_else(|| e.source_symbol.clone())
                .unwrap_or_else(|| e.boundary_type.clone());
            out.push(ResolvedBoundary {
                category: "ffi".to_string(),
                source_relative_path: e.source_relative_path,
                source_line: None,
                call_symbol: e.target_symbol.clone(),
                target_relative_path: e.target_relative_path,
                target_identity,
                trust_boundary: e.trust_boundary,
            });
        }
    }
    // Service edges (service_boundary_edges): REST / gRPC / IPC. The client call
    // site line is exact, so match by line.
    if let Ok(edges) = crate::service_boundary::list_edges(connection, project_id, run_id) {
        for e in edges
            .into_iter()
            .filter(|e| e.resolution_state == crate::service_boundary::STATE_RESOLVED)
        {
            let target_identity = e
                .route_template
                .clone()
                .or_else(|| e.service_identity.clone())
                .or_else(|| e.target_symbol.clone())
                .unwrap_or_else(|| e.category.clone());
            out.push(ResolvedBoundary {
                category: e.category,
                source_relative_path: e.source_relative_path,
                source_line: e.source_start_line,
                call_symbol: None,
                target_relative_path: e.target_relative_path,
                target_identity,
                trust_boundary: e.trust_boundary,
            });
        }
    }
    out
}

/// Run one service-boundary category with the standard lifecycle: publish
/// `running`, then either record `unavailable` (no relevant files), persist the
/// edge set atomically with its terminal state, or (on any failure) record
/// `failed` — so each category's outcome is honest and independent of the others.
#[allow(clippy::too_many_arguments)]
fn run_service_category(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    category: &str,
    available: bool,
    skipped: u64,
    analyzed: u64,
    analyze: impl FnOnce() -> Vec<crate::service_boundary::ServiceEdge>,
) -> Result<(), IndexServiceError> {
    crate::service_boundary::record_run(
        connection,
        project_id,
        run_id,
        category,
        crate::service_boundary::RUN_RUNNING,
        0,
        0,
        0,
        None,
    )?;
    let res = (|| -> Result<(), IndexServiceError> {
        if !available {
            return crate::service_boundary::record_run(
                connection,
                project_id,
                run_id,
                category,
                crate::service_boundary::RUN_UNAVAILABLE,
                0,
                0,
                0,
                Some("no source files for this category in this snapshot"),
            )
            .map_err(Into::into);
        }
        let edges = analyze();
        let (state, reason) = if skipped > 0 {
            (
                crate::service_boundary::RUN_PARTIAL,
                Some(format!(
                    "{skipped} file(s) could not be validated against the pinned snapshot; excluded"
                )),
            )
        } else {
            (crate::service_boundary::RUN_COMPLETED, None)
        };
        crate::service_boundary::persist_with_record(
            connection,
            project_id,
            run_id,
            category,
            &edges,
            state,
            analyzed,
            skipped,
            reason.as_deref(),
        )
        .map_err(Into::into)
    })();
    if let Err(error) = &res {
        let _ = crate::service_boundary::record_run(
            connection,
            project_id,
            run_id,
            category,
            crate::service_boundary::RUN_FAILED,
            0,
            0,
            0,
            Some(&error.to_string()),
        );
    }
    res
}

/// Record this index run's route snapshot: the exact set of currently-active
/// routes that belong to the run's source revision, including routes carried
/// forward from unchanged files. `source_routes` is a mutable current-state
/// table (an unchanged route keeps its old run id), so without this pass an
/// incremental rescan's routes could not be counted by run id, and a historical
/// snapshot could not be reconstructed after later edits. Each route is
/// classified against its most recent earlier membership: `discovered` (never
/// seen), `unchanged` (same content hash), or `modified` (different hash) — a
/// carried-forward route is never claimed as freshly analyzed. A DB write
/// failure propagates so an incomplete snapshot cannot be mistaken for complete.
fn record_route_snapshot(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<(), IndexServiceError> {
    // The current snapshot = every active route for the project.
    let active: Vec<(
        String,
        String,
        Option<String>,
        String,
        String,
        Option<String>,
        String,
        i64,
        i64,
    )> = {
        let mut statement = connection.prepare(
            "SELECT id, file_id, handler_file_id, framework, http_method, handler_name, \
                    path_template, start_line, end_line \
             FROM source_routes WHERE project_id = ?1 AND is_active = 1",
        )?;
        let rows = statement.query_map([project_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    for (
        route_id,
        file_id,
        handler_file_id,
        framework,
        http_method,
        handler_name,
        path_template,
        start_line,
        end_line,
    ) in active
    {
        // The route's content hash this run: re-read from the live row (it holds
        // the latest source_content_hash whether written this run or carried).
        let content_hash: String = connection.query_row(
            "SELECT source_content_hash FROM source_routes WHERE id = ?1",
            [&route_id],
            |row| row.get(0),
        )?;
        // Classify against the most recent EARLIER snapshot membership.
        // Order by rowid (monotonic insertion order), not created_at: snapshot
        // rows for successive runs can share a second-resolution timestamp, and
        // the IMMEDIATE prior membership is the one most recently inserted.
        let prior_hash: Option<String> = connection
            .query_row(
                "SELECT source_content_hash FROM route_snapshot_members \
                 WHERE source_route_id = ?1 AND run_id != ?2 \
                 ORDER BY rowid DESC LIMIT 1",
                params![route_id, run_id],
                |row| row.get(0),
            )
            .optional()?;
        let membership = match &prior_hash {
            None => "discovered",
            Some(previous) if *previous == content_hash => "unchanged",
            Some(_) => "modified",
        };
        connection.execute(
            "INSERT INTO route_snapshot_members( \
               run_id, project_id, source_route_id, file_id, handler_file_id, framework, \
               http_method, path_template, handler_name, source_content_hash, membership, \
               start_line, end_line \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT(run_id, source_route_id) DO UPDATE SET \
               file_id = excluded.file_id, handler_file_id = excluded.handler_file_id, \
               framework = excluded.framework, http_method = excluded.http_method, \
               path_template = excluded.path_template, handler_name = excluded.handler_name, \
               source_content_hash = excluded.source_content_hash, membership = excluded.membership, \
               start_line = excluded.start_line, end_line = excluded.end_line",
            params![
                run_id,
                project_id,
                route_id,
                file_id,
                handler_file_id,
                framework,
                http_method,
                path_template,
                handler_name,
                content_hash,
                membership,
                start_line,
                end_line,
            ],
        )?;
    }
    Ok(())
}

/// Integrity gate run before a scan may be marked completed: every file that
/// received a per-line ledger must have every one of its lines accounted for
/// (the ledger's core invariant). A violation means the persistence pipeline
/// produced an inconsistent ledger, so the run is failed rather than published
/// as complete. Honest partial-depth coverage (lexical-only tiers, unknown line
/// counts) is NOT a violation — those lines are still accounted, just not deeply
/// analyzed — so this never turns a normal limited scan into a failure.
fn validate_run_integrity(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<(), IndexServiceError> {
    let unaccounted: i64 = connection.query_row(
        "SELECT COUNT(*) FROM source_line_ledger_file \
         WHERE project_id = ?1 AND run_id = ?2 AND accounted_lines != total_lines",
        params![project_id, run_id],
        |row| row.get(0),
    )?;
    if unaccounted > 0 {
        return Err(IndexServiceError::CoverageIntegrity(format!(
            "run {run_id}: {unaccounted} ledgered file(s) have unaccounted lines"
        )));
    }
    Ok(())
}

fn finish_run(
    connection: &Connection,
    run_id: &str,
    delta: &IndexDelta,
    duration_ms: u64,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "UPDATE analysis_runs SET \
           status = 'completed', finished_at = CURRENT_TIMESTAMP, \
           files_scanned = ?2, files_added = ?3, files_modified = ?4, files_unchanged = ?5, files_deleted = ?6, \
           symbols_added = ?7, symbols_updated = ?8, symbols_removed = ?9, parse_errors = ?10, skipped_files = ?11, \
           duration_ms = ?12 WHERE id = ?1",
        params![
            run_id,
            to_i64(delta.files_scanned),
            to_i64(delta.files_added),
            to_i64(delta.files_modified),
            to_i64(delta.files_unchanged),
            to_i64(delta.files_deleted),
            to_i64(delta.symbols_added),
            to_i64(delta.symbols_updated),
            to_i64(delta.symbols_removed),
            to_i64(delta.parse_errors),
            to_i64(delta.skipped_files),
            i64::try_from(duration_ms).unwrap_or(i64::MAX),
        ],
    )?;
    Ok(())
}

fn mark_run_failed(
    connection: &Connection,
    run_id: &str,
    elapsed_ms: u128,
) -> Result<(), rusqlite::Error> {
    cached_execute(connection,
        "UPDATE analysis_runs SET status = 'failed', finished_at = CURRENT_TIMESTAMP, duration_ms = ?2 WHERE id = ?1",
        params![run_id, i64::try_from(elapsed_ms).unwrap_or(i64::MAX)],
    )?;
    Ok(())
}

fn regular_file_state(root: &Path, relative_path: &str) -> Result<Option<bool>, IndexServiceError> {
    let normalized = normalize_relative_path(relative_path, false)
        .ok_or_else(|| IndexServiceError::UnsafeRelativePath(relative_path.to_string()))?;
    let mut candidate = root.to_path_buf();
    for segment in normalized.split('/') {
        candidate.push(segment);
    }
    match fs::symlink_metadata(candidate) {
        Ok(metadata) => Ok(Some(metadata.file_type().is_file())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Some(false)),
        Err(_) => Ok(None),
    }
}

fn read_origin_remote(root: &Path) -> Option<String> {
    let git_dir = root.join(".git");
    if !fs::symlink_metadata(&git_dir).ok()?.file_type().is_dir() {
        return None;
    }
    let config_path = git_dir.join("config");
    if !fs::symlink_metadata(&config_path)
        .ok()?
        .file_type()
        .is_file()
    {
        return None;
    }
    let config = fs::read_to_string(config_path).ok()?;
    let mut in_origin = false;
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_origin = line.eq_ignore_ascii_case("[remote \"origin\"]");
            continue;
        }
        if in_origin {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("url") {
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
    }
    None
}

fn new_run_id(project_id: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string();
    deterministic_id("run", &[project_id, &nanos])
}

fn parse_state_text(state: ParseState) -> &'static str {
    match state {
        ParseState::Parsed => "parsed",
        ParseState::ParsedWithErrors => "parsed_with_errors",
    }
}

fn symbol_range(symbol: &IndexedSymbol) -> (usize, usize, usize, usize) {
    (
        symbol.start_line,
        symbol.start_column,
        symbol.end_line,
        symbol.end_column,
    )
}

fn to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn to_usize(value: i64) -> usize {
    usize::try_from(value).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use crate::{Database, ImportResolutionState, ProjectQueryService};

    use super::{load_composer_psr4_roots, validate_run_integrity, ProjectIndexService};
    use rusqlite::params;

    #[test]
    fn loads_bounded_composer_psr4_roots_from_autoload_sections() {
        let repository = tempdir().expect("repository");
        fs::write(
            repository.path().join("composer.json"),
            r#"{
  "autoload": {
    "psr-4": {
      "Domain\\": ["missing-root/", "src/Domain/"]
    }
  },
  "autoload-dev": {
    "psr-4": {
      "Spec\\": "tests/Spec/"
    }
  }
}"#,
        )
        .expect("composer");

        let roots = load_composer_psr4_roots(repository.path());
        assert!(roots
            .iter()
            .any(|root| { root.namespace_prefix == "Domain\\" && root.directory == "src/Domain" }));
        assert!(roots.iter().any(|root| {
            root.namespace_prefix == "Domain\\" && root.directory == "missing-root"
        }));
        assert!(roots
            .iter()
            .any(|root| { root.namespace_prefix == "Spec\\" && root.directory == "tests/Spec" }));
    }

    #[test]
    fn reopening_project_reuses_stable_identity_without_running_git() {
        let repository = tempdir().expect("repository");
        fs::create_dir(repository.path().join(".git")).expect("git dir");
        fs::write(
            repository.path().join(".git/config"),
            "[remote \"origin\"]\n\turl = https://example.test/repository.git\n",
        )
        .expect("git config");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let first = service.open_project(repository.path()).expect("first open");
        let second = service
            .open_project(repository.path())
            .expect("second open");
        assert_eq!(first.id, second.id);
        assert_eq!(first.path_identity, second.path_identity);
        assert_eq!(
            first.git_remote.as_deref(),
            Some("https://example.test/repository.git")
        );
        let count: i64 = database
            .connection()
            .query_row("SELECT COUNT(*) FROM projects", [], |row| row.get(0))
            .expect("project count");
        assert_eq!(count, 1);
    }

    #[test]
    fn index_records_line_ledger_for_unparsed_files() {
        let repository = tempdir().expect("repository");
        fs::write(repository.path().join("app.ts"), "export const x = 1;").expect("ts");
        fs::write(
            repository.path().join("model.rb"),
            "class Account\n\n  # note\n  def charge; system(\"x\"); end\nend\n",
        )
        .expect("rb");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        // The Ruby file has no native parser but must still be line-accounted
        // via the lexical fallback, persisted to the coverage ledger.
        let coverage = crate::line_ledger::coverage_for_run(
            database.connection(),
            &summary.project_id,
            &summary.run_id,
        )
        .expect("coverage");
        assert!(coverage.files >= 1, "unparsed files should have a ledger");
        assert!(coverage.total_lines >= 5, "ruby file lines accounted");
        assert!(coverage.is_fully_accounted(), "every line accounted once");
        assert!(
            coverage.analyzed_lines >= 1,
            "code lines lexically analyzed"
        );
        assert!(coverage.comment_lines >= 1, "comment line accounted");
    }

    #[test]
    fn native_files_get_structural_line_ledger() {
        let repository = tempdir().expect("repository");
        fs::write(
            repository.path().join("app.ts"),
            "export const x = 1;\n// note\n\nexport function f() { return x; }\n",
        )
        .expect("ts");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        // The natively-parsed TS file's code lines are recorded at the
        // structural tier (tree-sitter extracted symbols), not lexical.
        let structural: i64 = database
            .connection()
            .query_row(
                "SELECT COALESCE(SUM(line_count), 0) FROM source_line_ledger \
                 WHERE project_id = ?1 AND run_id = ?2 AND disposition = 'structurally_analyzed'",
                rusqlite::params![summary.project_id, summary.run_id],
                |row| row.get(0),
            )
            .expect("structural lines");
        assert!(
            structural >= 1,
            "native code lines should be structurally analyzed"
        );

        let coverage = crate::line_ledger::coverage_for_run(
            database.connection(),
            &summary.project_id,
            &summary.run_id,
        )
        .expect("coverage");
        assert!(coverage.is_fully_accounted(), "every native line accounted");
        assert!(coverage.analyzed_lines >= 1);
    }

    #[test]
    fn lexical_finding_in_unsupported_file_reaches_findings_db() {
        let repository = tempdir().expect("repository");
        // Perl has no native parser; the lexical pass flags the command sink.
        fs::write(
            repository.path().join("runner.pl"),
            "sub run {\n  system(\"ls \" . $cmd);\n}\n",
        )
        .expect("pl");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        // The finding is in the shared findings DB, with its CWE and source path.
        let (count, cwe, path): (i64, String, String) = database
            .connection()
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(f.cwe), ''), COALESCE(MAX(e.uri), '') \
                 FROM findings f LEFT JOIN finding_evidence e ON e.finding_id = f.id \
                 WHERE f.project_id = ?1 AND f.analyzer_key = 'lexical_scan'",
                rusqlite::params![summary.project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("query findings");
        assert!(count >= 1, "lexical finding must reach the findings DB");
        assert_eq!(cwe, "CWE-78");
        assert_eq!(path, "runner.pl");

        // Low confidence marks it potential, not confirmed.
        let confidence: f64 = database
            .connection()
            .query_row(
                "SELECT confidence FROM findings \
                 WHERE project_id = ?1 AND analyzer_key = 'lexical_scan' LIMIT 1",
                rusqlite::params![summary.project_id],
                |row| row.get(0),
            )
            .expect("confidence");
        assert!(
            confidence < 0.5,
            "lexical findings are potential (low confidence)"
        );
    }

    #[test]
    fn incremental_lifecycle_materializes_and_cleans_graph() {
        let repository = tempdir().expect("repository");
        fs::write(
            repository.path().join("util.ts"),
            "export function util() { return 1; }",
        )
        .expect("util");
        fs::write(
            repository.path().join("main.ts"),
            "import { util } from './util';\nexport class Service { run() { return util(); } }",
        )
        .expect("main");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);

        let first = service
            .index_project(repository.path())
            .expect("first index");
        assert_eq!(first.delta.files_added, 2);
        assert!(first.delta.symbols_added >= 3);
        let import_edges: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE is_active = 1 AND relationship = 'FILE_IMPORTS_FILE'",
                [],
                |row| row.get(0),
            )
            .expect("import edges");
        let parent_edges: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE is_active = 1 AND relationship = 'SYMBOL_PARENT_OF_SYMBOL'",
                [],
                |row| row.get(0),
            )
            .expect("parent edges");
        assert_eq!(import_edges, 1);
        assert!(parent_edges >= 1);

        let second = service
            .index_project(repository.path())
            .expect("second index");
        assert_eq!(second.delta.files_unchanged, 2);
        assert_eq!(second.graph_node_count, first.graph_node_count);
        assert_eq!(second.graph_edge_count, first.graph_edge_count);

        fs::write(
            repository.path().join("main.ts"),
            "export class Service { execute() { return 2; } }",
        )
        .expect("modify");
        let third = service
            .index_project(repository.path())
            .expect("modified index");
        assert_eq!(third.delta.files_modified, 1);
        assert!(third.delta.symbols_added >= 1);
        assert!(third.delta.symbols_removed >= 1);
        let import_edges: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE is_active = 1 AND relationship = 'FILE_IMPORTS_FILE'",
                [],
                |row| row.get(0),
            )
            .expect("cleaned import edges");
        assert_eq!(import_edges, 0);

        fs::remove_file(repository.path().join("util.ts")).expect("delete util");
        let fourth = service
            .index_project(repository.path())
            .expect("delete index");
        assert_eq!(fourth.delta.files_deleted, 1);
        let active_util: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM files WHERE relative_path = 'util.ts' AND is_active = 1",
                [],
                |row| row.get(0),
            )
            .expect("active util");
        assert_eq!(active_util, 0);
    }

    #[test]
    fn symbol_identity_survives_line_movement() {
        let repository = tempdir().expect("repository");
        let path = repository.path().join("main.ts");
        fs::write(&path, "export function stable() { return 1; }\n").expect("source");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        service.index_project(repository.path()).expect("first");
        let first_id: String = database
            .connection()
            .query_row(
                "SELECT id FROM symbols WHERE name = 'stable' AND is_active = 1",
                [],
                |row| row.get(0),
            )
            .expect("first id");

        fs::write(&path, "\n\nexport function stable() { return 1; }\n").expect("move");
        service.index_project(repository.path()).expect("second");
        let second_id: String = database
            .connection()
            .query_row(
                "SELECT id FROM symbols WHERE name = 'stable' AND is_active = 1",
                [],
                |row| row.get(0),
            )
            .expect("second id");
        assert_eq!(first_id, second_id);
    }

    #[test]
    fn import_states_distinguish_local_external_unresolved_and_unsupported() {
        let repository = tempdir().expect("repository");
        fs::write(repository.path().join("local.ts"), "export const x = 1;").expect("local");
        fs::write(
            repository.path().join("main.ts"),
            "import './local'; import 'react'; import './missing';",
        )
        .expect("main");
        fs::write(repository.path().join("main.py"), "import os\n").expect("python");
        fs::write(repository.path().join("main.rs"), "use crate::local;\n").expect("rust");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");
        let files = ProjectQueryService::new(&database)
            .list_files(&summary.project_id, Some("main.ts"), 10)
            .expect("files");
        let references = ProjectQueryService::new(&database)
            .dependencies(&files[0].id, 20)
            .expect("dependencies");
        assert!(references.iter().any(|reference| {
            reference.raw_specifier == "./local"
                && reference.resolution_state == ImportResolutionState::ResolvedLocal
        }));
        assert!(references.iter().any(|reference| {
            reference.raw_specifier == "react"
                && reference.resolution_state == ImportResolutionState::External
        }));
        assert!(references.iter().any(|reference| {
            reference.raw_specifier == "./missing"
                && reference.resolution_state == ImportResolutionState::Unresolved
        }));
        let unsupported: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM import_references WHERE resolution_state = 'unsupported'",
                [],
                |row| row.get(0),
            )
            .expect("unsupported");
        assert!(unsupported >= 1);
    }

    #[test]
    fn grouped_php_imports_resolve_laravel_controller_and_form_request_aliases() {
        let repository = tempdir().expect("repository");
        fs::create_dir_all(repository.path().join("routes")).expect("routes dir");
        fs::create_dir_all(repository.path().join("app/Http/Controllers"))
            .expect("controllers dir");
        fs::create_dir_all(repository.path().join("app/Http/Requests")).expect("requests dir");

        fs::write(
            repository.path().join("routes/api.php"),
            r#"<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\{UserController as Users, AdminController};

Route::post('/users', [Users::class, 'store']);
"#,
        )
        .expect("routes source");

        fs::write(
            repository
                .path()
                .join("app/Http/Controllers/UserController.php"),
            r#"<?php
namespace App\Http\Controllers;

use App\Http\Requests\{StoreUserRequest as CreateUserRequest, UpdateUserRequest};

class UserController
{
    public function store(CreateUserRequest $request)
    {
        return response()->json(['ok' => true]);
    }
}
"#,
        )
        .expect("controller source");

        fs::write(
            repository
                .path()
                .join("app/Http/Controllers/AdminController.php"),
            r"<?php namespace App\Http\Controllers; class AdminController {}",
        )
        .expect("admin source");

        fs::write(
            repository
                .path()
                .join("app/Http/Requests/StoreUserRequest.php"),
            r#"<?php
namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StoreUserRequest extends FormRequest
{
    public function rules(): array
    {
        return [
            'email' => ['required', 'email'],
        ];
    }
}
"#,
        )
        .expect("request source");

        fs::write(
            repository
                .path()
                .join("app/Http/Requests/UpdateUserRequest.php"),
            r"<?php namespace App\Http\Requests; class UpdateUserRequest {}",
        )
        .expect("unused request source");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        for raw_specifier in [
            "App\\Http\\Controllers\\UserController",
            "App\\Http\\Controllers\\AdminController",
            "App\\Http\\Requests\\StoreUserRequest",
            "App\\Http\\Requests\\UpdateUserRequest",
        ] {
            let count: i64 = database
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM import_references
                     WHERE project_id=?1
                       AND raw_specifier=?2
                       AND resolution_state='resolved_local'",
                    rusqlite::params![summary.project_id, raw_specifier],
                    |row| row.get(0),
                )
                .expect("resolved grouped import");
            assert_eq!(count, 1, "missing resolved grouped import {raw_specifier}");
        }

        let (handler_name, locations_json): (Option<String>, String) = database
            .connection()
            .query_row(
                "SELECT handler_name, parameter_locations_json
                 FROM source_routes
                 WHERE project_id=?1
                   AND framework='laravel'
                   AND http_method='POST'
                   AND path_template='/users'
                   AND is_active=1",
                [&summary.project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("grouped-import route");
        assert_eq!(handler_name.as_deref(), Some("Users.store"));
        let locations = super::parse_parameter_locations_json(&locations_json);
        assert!(locations
            .get("email")
            .is_some_and(|values| values.iter().any(|value| value == "body")));
    }

    #[test]
    fn parameter_location_persistence_keeps_same_name_in_multiple_locations() {
        let parameters = vec![
            source_indexer::IndexedRouteParameter {
                name: "id".to_string(),
                location: "path".to_string(),
            },
            source_indexer::IndexedRouteParameter {
                name: "id".to_string(),
                location: "query".to_string(),
            },
        ];
        let names = super::parameter_names_from_indexed(&parameters);
        assert_eq!(names, vec!["id".to_string()]);

        let locations = super::parameter_locations_from_indexed(&parameters);
        assert_eq!(
            locations.get("id"),
            Some(&vec!["path".to_string(), "query".to_string()])
        );

        let encoded = serde_json::to_string(&locations).expect("locations json");
        let decoded = super::parse_parameter_locations_json(&encoded);
        assert_eq!(decoded, locations);

        let legacy = super::parse_parameter_locations_json(r#"{"id":"query"}"#);
        assert_eq!(legacy.get("id"), Some(&vec!["query".to_string()]));
    }

    #[test]
    fn laravel_form_request_rules_merge_across_controller_imports() {
        let repository = tempdir().expect("repository");
        fs::create_dir_all(repository.path().join("routes")).expect("routes dir");
        fs::create_dir_all(repository.path().join("app/Http/Controllers"))
            .expect("controllers dir");
        fs::create_dir_all(repository.path().join("app/Http/Requests")).expect("requests dir");

        fs::write(
            repository.path().join("routes/api.php"),
            r#"<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\UserController;

Route::post('/users', [UserController::class, 'store']);
Route::post('/users/json', [UserController::class, 'storeJson']);
"#,
        )
        .expect("routes source");

        fs::write(
            repository
                .path()
                .join("app/Http/Controllers/UserController.php"),
            r#"<?php
namespace App\Http\Controllers;

use App\Http\Requests\StoreUserRequest;

class UserController
{
    public function store(StoreUserRequest $request)
    {
        return response()->json(['ok' => true]);
    }

    public function storeJson(StoreUserRequest $request)
    {
        $email = $request->json('email');
        return response()->json(['email' => $email]);
    }
}
"#,
        )
        .expect("controller source");

        fs::write(
            repository
                .path()
                .join("app/Http/Requests/StoreUserRequest.php"),
            r#"<?php
namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StoreUserRequest extends FormRequest
{
    public function rules(): array
    {
        return [
            'email' => ['required', 'email'],
            'password' => ['required', 'min:12'],
            'profile.name' => ['nullable', 'string'],
        ];
    }
}
"#,
        )
        .expect("request source");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        let resolved_request_imports: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM import_references
                 WHERE project_id=?1
                   AND raw_specifier='App\\Http\\Requests\\StoreUserRequest'
                   AND resolution_state='resolved_local'",
                [&summary.project_id],
                |row| row.get(0),
            )
            .expect("resolved FormRequest import");
        assert_eq!(resolved_request_imports, 1);

        let (store_locations_json, store_content_type): (String, Option<String>) = database
            .connection()
            .query_row(
                "SELECT parameter_locations_json, request_content_type
                 FROM source_routes
                 WHERE project_id=?1
                   AND framework='laravel'
                   AND http_method='POST'
                   AND path_template='/users'
                   AND is_active=1",
                [&summary.project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("store route");
        let store_locations = super::parse_parameter_locations_json(&store_locations_json);
        for field in ["email", "password", "profile.name"] {
            assert!(store_locations
                .get(field)
                .is_some_and(|values| values.iter().any(|value| value == "body")));
        }
        assert!(store_content_type.is_none());

        let (json_locations_json, json_content_type): (String, Option<String>) = database
            .connection()
            .query_row(
                "SELECT parameter_locations_json, request_content_type
                 FROM source_routes
                 WHERE project_id=?1
                   AND framework='laravel'
                   AND http_method='POST'
                   AND path_template='/users/json'
                   AND is_active=1",
                [&summary.project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("JSON store route");
        let json_locations = super::parse_parameter_locations_json(&json_locations_json);
        for field in ["email", "password", "profile.name"] {
            assert!(json_locations
                .get(field)
                .is_some_and(|values| values.iter().any(|value| value == "json")));
        }
        assert_eq!(json_content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn laravel_route_resolves_controller_inputs_across_files() {
        let repository = tempdir().expect("repository");
        fs::create_dir_all(repository.path().join("routes")).expect("routes dir");
        fs::create_dir_all(repository.path().join("app/Http/Controllers"))
            .expect("controllers dir");
        fs::write(
            repository.path().join("routes/api.php"),
            r#"<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\UserController;

Route::prefix('api')->group(function () {
    Route::post('/users', [UserController::class, 'store']);
});
"#,
        )
        .expect("routes source");
        fs::write(
            repository
                .path()
                .join("app/Http/Controllers/UserController.php"),
            r#"<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class UserController
{
    public function store(Request $request)
    {
        $email = $request->json('email');
        $source = $request->query('source');
        $tenant = $request->header('X-Tenant');
    }
}
"#,
        )
        .expect("controller source");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        let resolved_imports: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM import_references
                 WHERE project_id=?1
                   AND raw_specifier='App\\Http\\Controllers\\UserController'
                   AND resolution_state='resolved_local'",
                [&summary.project_id],
                |row| row.get(0),
            )
            .expect("resolved Laravel controller import");
        assert_eq!(resolved_imports, 1);

        let (handler_name, handler_file_id, locations_json, content_type): (
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        ) = database
            .connection()
            .query_row(
                "SELECT handler_name, handler_file_id, parameter_locations_json, request_content_type
                 FROM source_routes
                 WHERE project_id=?1
                   AND framework='laravel'
                   AND http_method='POST'
                   AND path_template='/api/users'
                   AND is_active=1",
                [&summary.project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("resolved Laravel source route");
        assert_eq!(handler_name.as_deref(), Some("UserController.store"));
        assert!(handler_file_id.is_some());
        let locations = super::parse_parameter_locations_json(&locations_json);
        assert!(locations
            .get("email")
            .is_some_and(|values| values.iter().any(|value| value == "json")));
        assert!(locations
            .get("source")
            .is_some_and(|values| values.iter().any(|value| value == "query")));
        assert!(locations
            .get("X-Tenant")
            .is_some_and(|values| values.iter().any(|value| value == "header")));
        assert_eq!(content_type.as_deref(), Some("application/json"));
    }
    #[test]
    fn parse_errors_are_persisted_in_run_metrics() {
        let repository = tempdir().expect("repository");
        fs::write(
            repository.path().join("broken.ts"),
            "export function broken(",
        )
        .expect("broken");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");
        assert!(summary.delta.parse_errors >= 1);
    }

    #[test]
    fn persistence_failure_rolls_back_repository_state_and_marks_run_failed() {
        let repository = tempdir().expect("repository");
        let path = repository.path().join("main.ts");
        fs::write(&path, "export function before() { return 1; }").expect("source");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        service.index_project(repository.path()).expect("first");
        let old_hash: String = database
            .connection()
            .query_row(
                "SELECT content_hash FROM files WHERE is_active = 1",
                [],
                |row| row.get(0),
            )
            .expect("old hash");
        database
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_symbol_insert BEFORE INSERT ON symbols BEGIN SELECT RAISE(ABORT, 'forced persistence failure'); END;",
            )
            .expect("trigger");
        fs::write(&path, "export function after() { return 2; }").expect("modify");
        assert!(service.index_project(repository.path()).is_err());
        let current_hash: String = database
            .connection()
            .query_row(
                "SELECT content_hash FROM files WHERE is_active = 1",
                [],
                |row| row.get(0),
            )
            .expect("current hash");
        assert_eq!(current_hash, old_hash);
        let latest_status: String = database
            .connection()
            .query_row(
                "SELECT status FROM analysis_runs ORDER BY started_at DESC, rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("status");
        assert_eq!(latest_status, "failed");
    }

    #[test]
    fn validate_run_integrity_flags_unaccounted_lines() {
        let database = Database::open_in_memory().expect("database");
        let conn = database.connection();
        // A ledgered file whose lines are not fully accounted for is an internal
        // inconsistency: validation must reject it so the run is not completed.
        conn.execute(
            "INSERT INTO source_line_ledger_file \
               (id, project_id, run_id, file_id, relative_path, content_hash, language, \
                analysis_tier, total_lines, accounted_lines, analyzed_lines, blocked_lines) \
             VALUES ('r:f','p','r','f','a.rs','h','Rust','native', 10, 7, 7, 0)",
            [],
        )
        .expect("insert inconsistent roll-up");
        assert!(
            validate_run_integrity(conn, "p", "r").is_err(),
            "unaccounted lines must fail validation"
        );
        conn.execute(
            "UPDATE source_line_ledger_file SET accounted_lines = 10 WHERE id = 'r:f'",
            [],
        )
        .expect("make consistent");
        assert!(
            validate_run_integrity(conn, "p", "r").is_ok(),
            "a fully-accounted ledger passes validation"
        );
    }

    #[test]
    fn successful_scan_publishes_completed_only_with_coverage_persisted() {
        let repository = tempdir().expect("repository");
        fs::write(
            repository.path().join("app.ts"),
            "export const x = 1;\nexport const y = 2;\n",
        )
        .expect("source");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        // Completion is published only after coverage persists: a 'completed'
        // run always has both a finished_at and a persisted per-line ledger.
        let (status, finished): (String, Option<String>) = database
            .connection()
            .query_row(
                "SELECT status, finished_at FROM analysis_runs WHERE id = ?1",
                params![summary.run_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("run row");
        assert_eq!(status, "completed");
        assert!(finished.is_some(), "a completed run records finished_at");
        let ledger_files: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM source_line_ledger_file WHERE run_id = ?1",
                params![summary.run_id],
                |row| row.get(0),
            )
            .expect("ledger count");
        assert!(
            ledger_files >= 1,
            "a completed run has its coverage ledger persisted"
        );
    }

    /// Seed a project + completed source-index run and return a ProjectRecord
    /// rooted at `repo`. The FFI stage validates against `scan_file_inventory`,
    /// which these tests populate directly to pin a specific snapshot.
    fn seed_ffi_project(database: &Database, repo: &std::path::Path) -> crate::ProjectRecord {
        database
            .connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/ignored','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');",
            )
            .expect("seed");
        crate::ProjectRecord {
            id: "p".into(),
            display_name: "p".into(),
            root_path: repo.to_string_lossy().into_owned(),
            path_identity: repo.to_string_lossy().into_owned(),
            git_remote: None,
            last_opened_at: None,
            last_indexed_at: None,
        }
    }

    fn pin_inventory(conn: &rusqlite::Connection, path: &str, hash: &str, language: &str) {
        conn.execute(
            "INSERT INTO scan_file_inventory(id,project_id,run_id,file_id,relative_path,content_hash,\
               expected_line_count,byte_size,language,discovery_status,read_status,analyzer_capability,error) \
             VALUES (?1,'p','r',?2,?3,?4,1,16,?5,'unchanged','read','native',NULL)",
            params![format!("r:{path}"), format!("fid:{path}"), path, hash, language],
        )
        .expect("pin inventory");
    }

    #[test]
    fn ffi_detects_unchanged_file_changed_since_pinned_snapshot() {
        use crate::cross_language;
        let repository = tempdir().expect("repository");
        let rust = "extern \"C\" { fn encrypt(x: i32) -> i32; }\n";
        let c_src = "int encrypt(int x) { return x; }\n";
        fs::write(repository.path().join("lib.rs"), rust).expect("rs");
        fs::write(repository.path().join("crypto.c"), c_src).expect("c");

        let database = Database::open_in_memory().expect("database");
        let conn = database.connection();
        let project = seed_ffi_project(&database, repository.path());

        // Pin the Rust file to its real content, but pin the C file to a STALE
        // hash — i.e. the C file changed between indexing and FFI analysis.
        pin_inventory(
            conn,
            "lib.rs",
            &crate::collaboration::sha256_hex(rust.as_bytes()),
            "Rust",
        );
        let stale = crate::collaboration::sha256_hex(b"int encrypt(int x){return x+1;}// old\n");
        pin_inventory(conn, "crypto.c", &stale, "C");

        // Both files are "unchanged" from the index delta's perspective.
        let result = source_indexer::IndexResult {
            unchanged_files: vec!["lib.rs".to_string(), "crypto.c".to_string()],
            ..Default::default()
        };
        super::record_cross_language_edges(conn, &project, "r", &result).expect("ffi records");

        // The inconsistency is detected and reported honestly: the changed C file
        // is excluded (partial), and the Rust import cannot resolve to it.
        let run = cross_language::load_run(conn, "p", "r")
            .expect("load")
            .expect("run");
        assert_eq!(
            run.state,
            cross_language::RUN_PARTIAL,
            "a changed snapshot file yields partial"
        );
        assert_eq!(
            run.files_skipped, 1,
            "the stale C file is excluded from evidence"
        );
        assert_eq!(
            run.files_analyzed, 1,
            "only the validated Rust file is analyzed"
        );

        let edges = cross_language::list_edges(conn, "p", "r").expect("edges");
        let import = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("encrypt"))
            .expect("import edge");
        assert_eq!(
            import.resolution_state,
            cross_language::STATE_UNRESOLVED,
            "the excluded, unverified C file must never be used as a resolved target"
        );
        assert!(
            import.target_relative_path.is_none(),
            "no FFI evidence may come from the modified file"
        );
    }

    #[test]
    fn ffi_completes_when_every_file_matches_the_pinned_snapshot() {
        use crate::cross_language;
        let repository = tempdir().expect("repository");
        let rust = "extern \"C\" { fn encrypt(x: i32) -> i32; }\n";
        let c_src = "int encrypt(int x) { return x; }\n";
        fs::write(repository.path().join("lib.rs"), rust).expect("rs");
        fs::write(repository.path().join("crypto.c"), c_src).expect("c");

        let database = Database::open_in_memory().expect("database");
        let conn = database.connection();
        let project = seed_ffi_project(&database, repository.path());
        pin_inventory(
            conn,
            "lib.rs",
            &crate::collaboration::sha256_hex(rust.as_bytes()),
            "Rust",
        );
        pin_inventory(
            conn,
            "crypto.c",
            &crate::collaboration::sha256_hex(c_src.as_bytes()),
            "C",
        );

        let result = source_indexer::IndexResult {
            unchanged_files: vec!["lib.rs".to_string(), "crypto.c".to_string()],
            ..Default::default()
        };
        super::record_cross_language_edges(conn, &project, "r", &result).expect("ffi records");

        let run = cross_language::load_run(conn, "p", "r")
            .expect("load")
            .expect("run");
        assert_eq!(
            run.state,
            cross_language::RUN_COMPLETED,
            "all files validated → completed"
        );
        assert_eq!(run.files_skipped, 0);
        assert_eq!(run.files_analyzed, 2);
        let edges = cross_language::list_edges(conn, "p", "r").expect("edges");
        let import = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("encrypt"))
            .expect("import edge");
        assert_eq!(import.resolution_state, cross_language::STATE_RESOLVED);
        assert_eq!(import.target_relative_path.as_deref(), Some("crypto.c"));
    }

    #[test]
    fn ffi_node_metadata_changed_since_snapshot_yields_partial() {
        use crate::cross_language;
        let repository = tempdir().expect("repository");
        fs::create_dir_all(repository.path().join("src")).expect("src");
        let js = "const a = require('./build/Release/secure.node');\n";
        let c = "#include <node_api.h>\nnapi_value Init(napi_env e, napi_value ex){return ex;}\nNODE_API_MODULE(secure, Init)\n";
        let gyp = "{ \"targets\": [ { \"target_name\": \"secure\", \"sources\": [ \"src/secure.c\" ] } ] }\n";
        fs::write(repository.path().join("index.js"), js).expect("js");
        fs::write(repository.path().join("src/secure.c"), c).expect("c");
        fs::write(repository.path().join("binding.gyp"), gyp).expect("gyp");

        let database = Database::open_in_memory().expect("database");
        let conn = database.connection();
        let project = seed_ffi_project(&database, repository.path());
        pin_inventory(
            conn,
            "index.js",
            &crate::collaboration::sha256_hex(js.as_bytes()),
            "JavaScript",
        );
        pin_inventory(
            conn,
            "src/secure.c",
            &crate::collaboration::sha256_hex(c.as_bytes()),
            "C",
        );
        // binding.gyp is pinned to a STALE hash: it changed after the snapshot.
        let stale = crate::collaboration::sha256_hex(b"{ \"targets\": [] } // old\n");
        pin_inventory(conn, "binding.gyp", &stale, "NodeBuildMeta");

        let result = source_indexer::IndexResult {
            unchanged_files: vec!["index.js".to_string(), "src/secure.c".to_string()],
            inventoried_unparsed: vec![source_indexer::SkippedFile {
                relative_path: "binding.gyp".to_string(),
                reason: "no native parser".to_string(),
            }],
            ..Default::default()
        };
        super::record_cross_language_edges(conn, &project, "r", &result).expect("ffi records");

        // The changed metadata file is excluded → honest partial; the valid JS/C
        // files still resolve the native boundary.
        let run = cross_language::load_run(conn, "p", "r")
            .expect("load")
            .expect("run");
        assert_eq!(run.state, cross_language::RUN_PARTIAL);
        assert_eq!(run.files_skipped, 1, "the changed binding.gyp is excluded");
        let edges = cross_language::list_edges(conn, "p", "r").expect("edges");
        let node = edges
            .iter()
            .find(|e| e.boundary_type == "node_native")
            .expect("node edge");
        assert_eq!(node.resolution_state, cross_language::STATE_RESOLVED);
        assert_eq!(node.target_relative_path.as_deref(), Some("src/secure.c"));
    }

    #[test]
    fn ffi_is_unavailable_when_no_ffi_relevant_files() {
        use crate::cross_language;
        let repository = tempdir().expect("repository");
        // A non-FFI file (JS/TS are now FFI-relevant for Node).
        fs::write(repository.path().join("README.md"), "# docs\n").expect("md");
        let database = Database::open_in_memory().expect("database");
        let conn = database.connection();
        let project = seed_ffi_project(&database, repository.path());
        let result = source_indexer::IndexResult {
            unchanged_files: vec!["README.md".to_string()],
            ..Default::default()
        };
        super::record_cross_language_edges(conn, &project, "r", &result).expect("ffi records");
        let run = cross_language::load_run(conn, "p", "r")
            .expect("load")
            .expect("run");
        assert_eq!(run.state, cross_language::RUN_UNAVAILABLE);
    }

    #[test]
    fn per_project_excluded_dirs_round_trip() {
        let repository = tempdir().expect("repository");
        fs::write(repository.path().join("main.rs"), "fn main() {}").expect("src");
        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(repository.path())
            .expect("index");

        // New projects start with no remembered excludes.
        assert!(super::project_excluded_dirs(&database, &summary.project_id).is_empty());

        // Persisted selection reads back by id and by root path.
        let chosen = vec!["vendor".to_string(), "storage".to_string()];
        super::set_project_excluded_dirs(&database, &summary.project_id, &chosen).expect("save");
        assert_eq!(
            super::project_excluded_dirs(&database, &summary.project_id),
            chosen
        );

        let root: String = database
            .connection()
            .query_row(
                "SELECT root_path FROM projects WHERE id=?1",
                [&summary.project_id],
                |r| r.get(0),
            )
            .expect("root");
        assert_eq!(
            super::project_excluded_dirs_by_root(&database, &root),
            chosen
        );

        // Unknown project / path returns empty, never errors.
        assert!(super::project_excluded_dirs(&database, "nope").is_empty());
        assert!(super::project_excluded_dirs_by_root(&database, "/no/such").is_empty());
    }
}
