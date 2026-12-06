//! Workspace-first, crash-resumable passive SAST scheduling.
//!
//! All inventoried files are assigned to deterministic, bounded chunks. A
//! separate native worker claims one chunk with a lease, checks actual source
//! hashes, records durable per-file outcomes and hands verified work to the
//! existing finding-preserving SAST analyzer. Indexed != audited.
//!
//! No project-wide file count/time quota. Worker size and per-file parsing
//! memory remain bounded, and unsupported/stale inputs are explicit gaps.
use crate::{
    deterministic_id, CodeQualityService, CodeSecurityService, Database, SecretScanningService,
};
use rusqlite::{params, OptionalExtension};
use security_analyzer::{analyze_source, SecurityAnalyzerError};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const CHUNK_FILES: usize = 128;
const MAX_NATIVE_SOURCE_BYTES: u64 = 5 * 1024 * 1024;
const LEASE_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Serialize)]
pub struct ScanQueueStatus {
    pub id: String,
    pub project_id: String,
    pub index_run_id: String,
    pub status: String,
    pub total_files: u64,
    pub processed_files: u64,
    pub analyzed_files: u64,
    pub unsupported_files: u64,
    pub oversized_files: u64,
    pub stale_files: u64,
    pub error_files: u64,
    pub total_chunks: u64,
    pub completed_chunks: u64,
    pub leased_chunks: u64,
    pub security_run_id: Option<String>,
    pub secret_run_id: Option<String>,
    pub secret_coverage_complete: Option<bool>,
    pub quality_run_id: Option<String>,
    pub quality_complete: Option<bool>,
    pub quality_note: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeepScanEvent {
    pub seq: i64,
    pub kind: String,
    pub message: Option<String>,
    pub created_at: String,
}

#[derive(Debug)]
struct ScopeFile {
    id: String,
    path: String,
    hash: String,
    bytes: i64,
    language: String,
    parse_state: Option<String>,
    read_status: String,
}

#[derive(Debug)]
struct WorkFile {
    id: String,
    path: String,
    hash: String,
    bytes: u64,
    language: String,
    parse_state: Option<String>,
    read_status: String,
    status: String,
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

fn sql_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn as_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

pub struct ScanQueue<'a> {
    database: &'a Database,
}

impl<'a> ScanQueue<'a> {
    pub const fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Allocate every file in the immutable latest index inventory, including
    /// unsupported/oversized files. Fails closed if inventory is missing.
    pub fn plan(&self, project_id: &str) -> Result<ScanQueueStatus, String> {
        let conn = self.database.connection();
        let old: Option<String> = conn
            .query_row(
                "SELECT id FROM deep_scan_runs WHERE project_id=?1
                 AND status IN ('planned','running','paused','finalizing')",
                [project_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        if let Some(id) = old {
            return self.get(&id);
        }
        let stored_root: String = conn
            .query_row(
                "SELECT root_path FROM projects WHERE id=?1",
                [project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_error)?
            .ok_or("project not found")?;
        let root = fs::canonicalize(&stored_root).map_err(sql_error)?;
        if !root.is_dir() {
            return Err("project root is no longer a directory".into());
        }
        let latest: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT id, status, files_scanned FROM analysis_runs
                 WHERE project_id=?1 AND run_kind='source_index'
                 ORDER BY rowid DESC LIMIT 1",
                [project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sql_error)?;
        let (index_run_id, index_status, expected) =
            latest.ok_or("index this project before creating a deep scan")?;
        if index_status != "completed" {
            return Err("latest source indexing did not complete; resume importing first".into());
        }
        let actual: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM scan_file_inventory
                 WHERE project_id=?1 AND run_id=?2",
                params![project_id, index_run_id],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if actual <= 0 || actual != expected {
            return Err(format!(
                "incomplete source inventory: {actual} receipts for {expected} indexed entries"
            ));
        }

        let nonce = unix_ms().to_string();
        let run_id = deterministic_id(
            "deep-scan",
            &[
                project_id,
                &index_run_id,
                &nonce,
                &format!("{:?}", SystemTime::now()),
            ],
        );
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute(
            "INSERT INTO deep_scan_runs(id,project_id,index_run_id,root_path,status,total_files)
             VALUES (?1,?2,?3,?4,'planned',?5)",
            params![
                run_id,
                project_id,
                index_run_id,
                root.to_string_lossy(),
                actual
            ],
        )
        .map_err(sql_error)?;

        let mut cursor: Option<(String, String)> = None;
        let mut ordinal = 0i64;
        let mut count = 0i64;
        loop {
            let files: Vec<ScopeFile> =
                {
                    let mut statement = tx.prepare(
                    "SELECT i.file_id,i.relative_path,i.content_hash,i.byte_size,i.language,
                            f.parse_state,i.read_status
                     FROM scan_file_inventory i LEFT JOIN files f
                       ON f.id=i.file_id AND f.is_active=1
                     WHERE i.project_id=?1 AND i.run_id=?2
                       AND (?3 IS NULL OR i.relative_path>?3
                            OR (i.relative_path=?3 AND i.file_id>?4))
                     ORDER BY i.relative_path,i.file_id LIMIT ?5",
                ).map_err(sql_error)?;
                    let rows = statement
                        .query_map(
                            params![
                                project_id,
                                index_run_id,
                                cursor.as_ref().map(|v| v.0.as_str()),
                                cursor.as_ref().map(|v| v.1.as_str()),
                                CHUNK_FILES as i64
                            ],
                            |row| {
                                Ok(ScopeFile {
                                    id: row.get(0)?,
                                    path: row.get(1)?,
                                    hash: row.get(2)?,
                                    bytes: row.get(3)?,
                                    language: row.get(4)?,
                                    parse_state: row.get(5)?,
                                    read_status: row.get(6)?,
                                })
                            },
                        )
                        .map_err(sql_error)?;
                    rows.collect::<Result<_, _>>().map_err(sql_error)?
                };
            if files.is_empty() {
                break;
            }
            let chunk_id = deterministic_id("deep-scan-chunk", &[&run_id, &ordinal.to_string()]);
            tx.execute(
                "INSERT INTO deep_scan_chunks(id,run_id,ordinal,assigned_role,status)
                 VALUES(?1,?2,?3,'native_sast','queued')",
                params![chunk_id, run_id, ordinal],
            )
            .map_err(sql_error)?;
            for file in &files {
                tx.execute(
                    "INSERT INTO deep_scan_files(
                       chunk_id,file_id,relative_path,content_hash,byte_size,language,
                       parse_state,inventory_status
                     ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        chunk_id,
                        file.id,
                        file.path,
                        file.hash,
                        file.bytes,
                        file.language,
                        file.parse_state,
                        file.read_status
                    ],
                )
                .map_err(sql_error)?;
            }
            count += i64::try_from(files.len()).unwrap_or(i64::MAX);
            cursor = files
                .last()
                .map(|file| (file.path.clone(), file.id.clone()));
            ordinal += 1;
        }
        if count != actual {
            return Err(format!(
                "scope changed while planning: {actual} expected, {count} queued"
            ));
        }
        tx.execute(
            "UPDATE deep_scan_runs SET total_chunks=?2 WHERE id=?1",
            params![run_id, ordinal],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        let _ = self.event(
            &run_id,
            "planned",
            Some("All inventoried files assigned to native SAST chunks"),
        );
        self.get(&run_id)
    }

    /// Returns a summary derived from durable receipts, not a timer or a UI
    /// array whose oldest events have been truncated.
    pub fn get(&self, run_id: &str) -> Result<ScanQueueStatus, String> {
        // SQLite triggers update file/chunk counters atomically with each
        // receipt. Status reads remain O(1) even for millions of source files.
        self.database
            .connection()
            .query_row(
                "SELECT id,project_id,index_run_id,status,total_files,total_chunks,
                    security_run_id,message,processed_files,analyzed_files,
                    unsupported_files,oversized_files,stale_files,error_files,
                    completed_chunks,leased_chunks,secret_run_id,secret_coverage_complete,
                    quality_run_id,quality_complete,quality_note
             FROM deep_scan_runs WHERE id=?1",
                [run_id],
                |row| {
                    Ok(ScanQueueStatus {
                        id: row.get(0)?,
                        project_id: row.get(1)?,
                        index_run_id: row.get(2)?,
                        status: row.get(3)?,
                        total_files: as_u64(row.get(4)?),
                        total_chunks: as_u64(row.get(5)?),
                        security_run_id: row.get(6)?,
                        message: row.get(7)?,
                        processed_files: as_u64(row.get(8)?),
                        analyzed_files: as_u64(row.get(9)?),
                        unsupported_files: as_u64(row.get(10)?),
                        oversized_files: as_u64(row.get(11)?),
                        stale_files: as_u64(row.get(12)?),
                        error_files: as_u64(row.get(13)?),
                        completed_chunks: as_u64(row.get(14)?),
                        leased_chunks: as_u64(row.get(15)?),
                        secret_run_id: row.get(16)?,
                        secret_coverage_complete: row.get(17)?,
                        quality_run_id: row.get(18)?,
                        quality_complete: row.get(19)?,
                        quality_note: row.get(20)?,
                    })
                },
            )
            .optional()
            .map_err(sql_error)?
            .ok_or_else(|| "scan run not found".into())
    }

    fn event(&self, id: &str, kind: &str, message: Option<&str>) -> Result<(), String> {
        // A single INSERT serializes sequence assignment across connections,
        // even if a UI cancellation event races a chunk-completion event.
        self.database
            .connection()
            .execute(
                "INSERT INTO deep_scan_events(run_id,seq,kind,message)
             VALUES(?1,(SELECT COALESCE(MAX(seq),0)+1
                        FROM deep_scan_events WHERE run_id=?1),?2,?3)",
                params![id, kind, message],
            )
            .map_err(sql_error)?;
        Ok(())
    }

    pub fn events(&self, id: &str, after_seq: i64) -> Result<Vec<DeepScanEvent>, String> {
        let mut statement = self
            .database
            .connection()
            .prepare(
                "SELECT seq,kind,message,created_at FROM deep_scan_events
             WHERE run_id=?1 AND seq>?2 ORDER BY seq LIMIT 200",
            )
            .map_err(sql_error)?;
        let rows = statement
            .query_map(params![id, after_seq.max(0)], |row| {
                Ok(DeepScanEvent {
                    seq: row.get(0)?,
                    kind: row.get(1)?,
                    message: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .map_err(sql_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_error)
    }

    pub fn latest(&self, project_id: &str) -> Result<Option<ScanQueueStatus>, String> {
        let id: Option<String> = self
            .database
            .connection()
            .query_row(
                "SELECT id FROM deep_scan_runs WHERE project_id=?1
                 ORDER BY rowid DESC LIMIT 1",
                [project_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        id.map(|id| self.get(&id)).transpose()
    }

    pub fn pause(&self, id: &str) -> Result<ScanQueueStatus, String> {
        let changed = self
            .database
            .connection()
            .execute(
                "UPDATE deep_scan_runs SET status='paused',updated_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status='running'",
                [id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err("only a running scan can be paused".into());
        }
        let _ = self.event(id, "paused", Some("Scan paused by user"));
        self.get(id)
    }

    pub fn cancel(&self, id: &str) -> Result<ScanQueueStatus, String> {
        let changed = self
            .database
            .connection()
            .execute(
                "UPDATE deep_scan_runs SET status='cancelled',finished_at=CURRENT_TIMESTAMP,
                    updated_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status IN ('planned','running','paused')",
                [id],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err("scan is terminal, finalizing, or missing".into());
        }
        let _ = self.event(id, "cancelled", Some("Scan cancelled by user"));
        self.get(id)
    }

    /// Called once during desktop startup, before scheduling new workers.
    /// Leased chunks retain all per-file outcomes but are safe to retry.
    pub fn recover_interrupted(&self) -> Result<u64, String> {
        let conn = self.database.connection();
        let recovering: Vec<String> = {
            let mut statement = conn
                .prepare("SELECT id FROM deep_scan_runs WHERE status IN ('running','finalizing')")
                .map_err(sql_error)?;
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sql_error)?;
            rows.collect::<Result<_, _>>().map_err(sql_error)?
        };
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let count = tx
            .execute(
                "UPDATE deep_scan_runs SET status='paused',
                    message='Recovered after process interruption; resume to continue',
                    updated_at=CURRENT_TIMESTAMP
             WHERE status IN ('running','finalizing')",
                [],
            )
            .map_err(sql_error)?;
        tx.execute(
            "UPDATE deep_scan_chunks SET status='queued',lease_owner=NULL,
                lease_until_ms=NULL,updated_at=CURRENT_TIMESTAMP
             WHERE status='leased'",
            [],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        for id in recovering {
            let _ = self.event(
                &id,
                "recovered",
                Some("Unfinished worker returned to paused state; saved file receipts retained"),
            );
        }
        Ok(count as u64)
    }

    /// Run native passive SAST chunks and finalize findings. Can be called from
    /// Tauri spawn_blocking with a separate DB connection while polling occurs.
    /// Another worker cannot silently claim already leased work.
    pub fn run_until_stopped(&self, id: &str) -> Result<ScanQueueStatus, String> {
        let conn = self.database.connection();
        let claimed = conn
            .execute(
                "UPDATE deep_scan_runs SET status='running',updated_at=CURRENT_TIMESTAMP,
                message=NULL WHERE id=?1 AND status IN ('planned','paused')",
                [id],
            )
            .map_err(sql_error)?;
        if claimed != 1 {
            return Err("scan is already running, finalizing or terminal".into());
        }
        let _ = self.event(id, "started", Some("Native SAST worker started or resumed"));
        // Only this resumed worker may reclaim abandoned leases for this run.
        conn.execute(
            "UPDATE deep_scan_chunks SET status='queued',lease_owner=NULL,
                lease_until_ms=NULL WHERE run_id=?1 AND status='leased'",
            [id],
        )
        .map_err(sql_error)?;
        let run_result = (|| {
            // Backoff is pressure-driven and bounded; this never cancels the
            // worker, it only yields CPU time slices between chunks when the
            // process is measured to be over the configured CPU target. The run
            // loop itself re-checks the run status (and any cancellation) at the
            // top of `run_one`, so coverage and cancellation are unaffected.
            let no_cancel = std::sync::atomic::AtomicBool::new(false);
            loop {
                if !self.run_one(id)? {
                    break;
                }
                // Cede CPU cooperatively under measured load (no-op in Maximum
                // or when under target), keeping the UI responsive mid-scan.
                crate::cpu_scheduler::global().cooperative_backoff(&no_cancel);
            }
            self.finalize(id)
        })();
        if let Err(error) = &run_result {
            // Infrastructure or analyzer errors are recoverable. Preserve
            // per-file receipts and release the chunk rather than trapping
            // the project in a terminal failure with unfinished work.
            let _ = conn.execute(
                "UPDATE deep_scan_runs SET status='paused',message=?2,
                    updated_at=CURRENT_TIMESTAMP
                 WHERE id=?1 AND status IN ('running','finalizing')",
                params![id, error],
            );
            let _ = self.event(id, "worker_error", Some(error));
            let _ = conn.execute(
                "UPDATE deep_scan_chunks SET status='queued',lease_owner=NULL,
                    lease_until_ms=NULL,updated_at=CURRENT_TIMESTAMP
                 WHERE run_id=?1 AND status='leased'",
                [id],
            );
        }
        run_result
    }

    fn run_one(&self, id: &str) -> Result<bool, String> {
        let conn = self.database.connection();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let running: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM deep_scan_runs WHERE id=?1 AND status='running')",
                [id],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if !running {
            return Ok(false);
        }
        let chunk: Option<String> = tx
            .query_row(
                "SELECT id FROM deep_scan_chunks WHERE run_id=?1 AND status='queued'
             ORDER BY ordinal LIMIT 1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        let Some(chunk_id) = chunk else {
            return Ok(false);
        };
        let owner = deterministic_id("scan-lease", &[id, &chunk_id, &unix_ms().to_string()]);
        let count = tx
            .execute(
                "UPDATE deep_scan_chunks SET status='leased',lease_owner=?2,
                    lease_until_ms=?3,attempts=attempts+1,
                    updated_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status='queued'",
                params![chunk_id, owner, unix_ms().saturating_add(LEASE_MS)],
            )
            .map_err(sql_error)?;
        if count != 1 {
            return Err("scan task lease changed during acquisition".into());
        }
        tx.commit().map_err(sql_error)?;
        let _ = self.event(
            id,
            "chunk_assigned",
            Some(&format!("Native SAST leased chunk {}", chunk_id)),
        );
        self.work_chunk(id, &chunk_id, &owner)?;
        Ok(true)
    }

    fn work_chunk(&self, id: &str, chunk_id: &str, owner: &str) -> Result<(), String> {
        let conn = self.database.connection();
        let root: String = conn
            .query_row(
                "SELECT root_path FROM deep_scan_runs WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        let canonical_root = fs::canonicalize(&root).map_err(sql_error)?;
        if canonical_root != Path::new(&root) {
            return Err("project root identity changed since the scan was planned".into());
        }
        let root = canonical_root;
        let files: Vec<WorkFile> = {
            let mut stmt = conn
                .prepare(
                    "SELECT file_id,relative_path,content_hash,byte_size,language,
                        parse_state,inventory_status,status
                 FROM deep_scan_files WHERE chunk_id=?1 ORDER BY relative_path,file_id",
                )
                .map_err(sql_error)?;
            let rows = stmt
                .query_map([chunk_id], |row| {
                    Ok(WorkFile {
                        id: row.get(0)?,
                        path: row.get(1)?,
                        hash: row.get(2)?,
                        bytes: as_u64(row.get(3)?),
                        language: row.get(4)?,
                        parse_state: row.get(5)?,
                        read_status: row.get(6)?,
                        status: row.get(7)?,
                    })
                })
                .map_err(sql_error)?;
            rows.collect::<Result<_, _>>().map_err(sql_error)?
        };
        for file in files {
            let active = conn
                .query_row(
                    "SELECT status FROM deep_scan_runs WHERE id=?1",
                    [id],
                    |row| row.get::<_, String>(0),
                )
                .map_err(sql_error)?;
            if active != "running" {
                self.release_chunk(chunk_id, owner)?;
                return Ok(());
            }
            let heartbeat = conn
                .execute(
                    "UPDATE deep_scan_chunks SET lease_until_ms=?3
                 WHERE id=?1 AND lease_owner=?2 AND status='leased'",
                    params![chunk_id, owner, unix_ms().saturating_add(LEASE_MS)],
                )
                .map_err(sql_error)?;
            if heartbeat != 1 {
                return Err("scan worker lost ownership of its chunk".into());
            }
            if file.status != "pending" {
                continue;
            }
            let (status, findings, detail) = verify_and_analyze(&root, &file);
            let changed = conn
                .execute(
                    "UPDATE deep_scan_files SET status=?3,observations=?4,detail=?5,
                    updated_at=CURRENT_TIMESTAMP
                 WHERE chunk_id=?1 AND file_id=?2 AND status='pending'",
                    params![
                        chunk_id,
                        file.id,
                        status,
                        i64::try_from(findings).unwrap_or(i64::MAX),
                        detail
                    ],
                )
                .map_err(sql_error)?;
            if changed != 1 {
                return Err("file receipt was modified concurrently".into());
            }
        }
        // All 128 or fewer receipts are terminal before publishing chunk complete.
        let unfinished: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM deep_scan_files
             WHERE chunk_id=?1 AND status='pending'",
                [chunk_id],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if unfinished != 0 {
            return Err("chunk has pending files after worker pass".into());
        }
        let changed = conn
            .execute(
                "UPDATE deep_scan_chunks SET status='completed',lease_owner=NULL,
                lease_until_ms=NULL,updated_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND lease_owner=?2 AND status='leased'",
                params![chunk_id, owner],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err("scan chunk completion lost ownership".into());
        }
        let _ = self.event(
            id,
            "chunk_completed",
            Some(&format!("Native SAST finished chunk {}", chunk_id)),
        );
        Ok(())
    }

    fn release_chunk(&self, chunk_id: &str, owner: &str) -> Result<(), String> {
        self.database
            .connection()
            .execute(
                "UPDATE deep_scan_chunks SET status='queued',lease_owner=NULL,
                lease_until_ms=NULL,updated_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND lease_owner=?2 AND status='leased'",
                params![chunk_id, owner],
            )
            .map_err(sql_error)?;
        Ok(())
    }

    fn finalize(&self, id: &str) -> Result<ScanQueueStatus, String> {
        let conn = self.database.connection();
        let pending: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM deep_scan_chunks
             WHERE run_id=?1 AND status<>'completed'",
                [id],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if pending != 0 {
            return self.get(id);
        }
        let claimed = conn
            .execute(
                "UPDATE deep_scan_runs SET status='finalizing',
                updated_at=CURRENT_TIMESTAMP WHERE id=?1 AND status='running'",
                [id],
            )
            .map_err(sql_error)?;
        if claimed != 1 {
            return self.get(id);
        }
        let state = self.get(id)?;
        if state.processed_files != state.total_files {
            return Err("scan chunks ended without accounting for all pinned files".into());
        }
        let newest: Option<String> = conn
            .query_row(
                "SELECT id FROM analysis_runs WHERE project_id=?1
             AND run_kind='source_index' ORDER BY rowid DESC LIMIT 1",
                [&state.project_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        if newest.as_deref() != Some(&state.index_run_id) {
            conn.execute(
                "UPDATE deep_scan_runs SET status='partial',
                    message='Source index changed during scanning; replan and verify new scope',
                    finished_at=CURRENT_TIMESTAMP WHERE id=?1 AND status='finalizing'",
                [id],
            )
            .map_err(sql_error)?;
            let _ = self.event(
                id,
                "partial",
                Some("The pinned source index was superseded during scanning"),
            );
            return self.get(id);
        }

        // The existing SAST pipeline persists real findings with source/line
        // evidence and only resolves previously open findings on verified scope.
        let sast = CodeSecurityService::new(self.database)
            .analyze_project(&state.project_id)
            .map_err(sql_error)?;
        self.event(
            id,
            "secret_scan_started",
            Some("Scanning the full eligible source tree for secrets (redacted evidence only)"),
        )?;
        // Independent scanner: native SAST parser support does not substitute
        // for secret detection. Its own skipped/oversized lines block a fully
        // verified combined result.
        let secrets = SecretScanningService::new(self.database)
            .scan_project(&state.project_id)
            .map_err(sql_error)?;
        self.event(
            id,
            "secret_scan_completed",
            Some(if secrets.coverage_complete {
                "Secret scan covered the eligible working tree"
            } else {
                "Secret scan has unsupported/skipped/unreadable inputs"
            }),
        )?;
        self.event(
            id,
            "quality_scan_started",
            Some("Analyzing indexed source symbols, dependency fan-out and cross-file cycles"),
        )?;
        // This stage is independent: a clean native SAST scan does not
        // certify architecture quality or symbol-graph correlation.
        let quality = CodeQualityService::new(self.database).analyze_project(&state.project_id);
        let (quality_run_id, quality_complete, quality_note) = match quality {
            Ok(result) => {
                self.event(
                    id,
                    "quality_scan_completed",
                    Some("Code quality analysis and cross-file graph correlation committed"),
                )?;
                (Some(result.run_id), true, None)
            }
            Err(error) => {
                let note: String = error.to_string().chars().take(1_000).collect();
                self.event(id, "quality_scan_failed", Some(&note))?;
                // Never treat a failed specialist as complete; preserve
                // source/secret results and accurately report a partial scan.
                (None, false, Some(note))
            }
        };
        let latest_index: Option<String> = conn
            .query_row(
                "SELECT id FROM analysis_runs WHERE project_id=?1 AND run_kind='source_index'
             ORDER BY rowid DESC LIMIT 1",
                [&state.project_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        let verified = sast.coverage_complete
            && state.analyzed_files == state.total_files
            && secrets.coverage_complete
            && quality_complete
            && latest_index.as_deref() == Some(&state.index_run_id);
        let outcome = if verified { "verified" } else { "partial" };
        let message = if verified {
            "Native SAST, eligible-tree secrets and indexed graph-quality stages completed"
        } else {
            "Partial scan: incomplete SAST, secrets, quality analysis or updated source scope"
        };
        conn.execute(
            "UPDATE deep_scan_runs SET status=?2,security_run_id=?3,secret_run_id=?4,
                secret_coverage_complete=?5,quality_run_id=?6,quality_complete=?7,
                quality_note=?8,message=?9,
                updated_at=CURRENT_TIMESTAMP,finished_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status='finalizing'",
            params![
                id,
                outcome,
                sast.run_id,
                secrets.run_id,
                i64::from(secrets.coverage_complete),
                quality_run_id,
                i64::from(quality_complete),
                quality_note,
                message
            ],
        )
        .map_err(sql_error)?;
        let _ = self.event(id, outcome, Some(message));
        self.get(id)
    }
}

/// One bounded source file in the pinned run scope. Never follow a symlink or
/// parse from a path that escapes the originally canonicalized project root.
fn verify_and_analyze(root: &Path, file: &WorkFile) -> (&'static str, usize, Option<String>) {
    if file.read_status != "read" || file.hash.len() != 64 {
        return (
            "read_error",
            0,
            Some(format!(
                "source inventory not verified: {}",
                file.read_status
            )),
        );
    }
    if file.bytes > MAX_NATIVE_SOURCE_BYTES {
        return (
            "oversized",
            0,
            Some(format!(
                "native parser limit: {} bytes",
                MAX_NATIVE_SOURCE_BYTES
            )),
        );
    }
    if file.parse_state.as_deref() != Some("parsed") {
        return ("unsupported", 0, Some("no verified native parse".into()));
    }
    let relative = Path::new(&file.path);
    if relative.is_absolute()
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return ("read_error", 0, Some("unsafe relative path".into()));
    }
    let mut candidate = PathBuf::from(root);
    for part in relative.components() {
        candidate.push(part.as_os_str());
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return (
                    "read_error",
                    0,
                    Some("source symlink is not supported".into()),
                );
            }
            Err(error) => return ("read_error", 0, Some(error.to_string())),
            _ => {}
        }
    }
    let metadata = match fs::metadata(&candidate) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return ("read_error", 0, Some("source is not a regular file".into())),
        Err(error) => return ("read_error", 0, Some(error.to_string())),
    };
    if metadata.len() != file.bytes {
        return ("stale", 0, Some("indexed source size changed".into()));
    }
    let mut handle = match fs::File::open(&candidate) {
        Ok(handle) => handle,
        Err(error) => return ("read_error", 0, Some(error.to_string())),
    };
    let mut bytes = Vec::new();
    if let Err(error) = handle
        .by_ref()
        .take(MAX_NATIVE_SOURCE_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        return ("read_error", 0, Some(error.to_string()));
    }
    if bytes.len() as u64 != file.bytes {
        return ("stale", 0, Some("source mutated during scan".into()));
    }
    if format!("{:x}", Sha256::digest(&bytes)) != file.hash {
        return ("stale", 0, Some("indexed source digest changed".into()));
    }
    let source = match String::from_utf8(bytes) {
        Ok(source) => source,
        Err(_) => return ("unsupported", 0, Some("source is not valid UTF-8".into())),
    };
    match analyze_source(&file.language, &source) {
        Ok(result) if !result.parsed_with_errors => ("analyzed", result.observations.len(), None),
        Ok(_) => (
            "parse_error",
            0,
            Some("native security parser reported errors".into()),
        ),
        Err(SecurityAnalyzerError::UnsupportedLanguage(name)) => {
            ("unsupported", 0, Some(format!("no SAST rules for {name}")))
        }
        Err(error) => ("parse_error", 0, Some(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_project() -> (tempfile::TempDir, Database, String) {
        let folder = tempfile::tempdir().unwrap();
        fs::write(folder.path().join("test.js"), "export const test = 1;").unwrap();
        let db = Database::open_in_memory().unwrap();
        let project = crate::ProjectIndexService::new(&db)
            .index_project(folder.path())
            .unwrap()
            .project_id;
        (folder, db, project)
    }

    #[test]
    fn plans_all_20017_inventory_receipts_without_a_project_file_cap() {
        let (_folder, db, project) = test_project();
        let index_id: String = db
            .connection()
            .query_row(
                "SELECT id FROM analysis_runs WHERE project_id=?1
             AND run_kind='source_index' ORDER BY rowid DESC LIMIT 1",
                [&project],
                |row| row.get(0),
            )
            .unwrap();
        let tx = db.connection().unchecked_transaction().unwrap();
        tx.execute(
            "DELETE FROM scan_file_inventory WHERE project_id=?1 AND run_id=?2",
            params![project, index_id],
        )
        .unwrap();
        for i in 0..20_017 {
            let file_id = format!("virtual-{i:05}");
            let path = format!("src/module_{i:05}.js");
            tx.execute(
                "INSERT INTO scan_file_inventory(
                    id,project_id,run_id,file_id,relative_path,content_hash,
                    expected_line_count,byte_size,language,discovery_status,
                    read_status,analyzer_capability
                 ) VALUES(?1,?2,?3,?4,?5,?6,1,12,'JavaScript','indexed','read','native')",
                params![
                    format!("{index_id}:{file_id}"),
                    project,
                    index_id,
                    file_id,
                    path,
                    "a".repeat(64),
                ],
            )
            .unwrap();
        }
        tx.execute(
            "UPDATE analysis_runs SET files_scanned=20017 WHERE id=?1",
            [&index_id],
        )
        .unwrap();
        tx.commit().unwrap();
        let queue = ScanQueue::new(&db);
        let plan = queue.plan(&project).unwrap();
        assert_eq!(plan.total_files, 20_017);
        assert_eq!(plan.total_chunks, 157);
        assert_eq!(plan.processed_files, 0);
        assert_eq!(plan.completed_chunks, 0);
        let receipts: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM deep_scan_files f
             JOIN deep_scan_chunks c ON c.id=f.chunk_id WHERE c.run_id=?1",
                [&plan.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipts, 20_017);
    }

    #[test]
    fn unsupported_regular_file_never_reports_native_sast_verified() {
        let (folder, db, project) = test_project();
        fs::write(folder.path().join("legacy.lua"), "local value = true").unwrap();
        crate::ProjectIndexService::new(&db)
            .index_project(folder.path())
            .unwrap();
        let queue = ScanQueue::new(&db);
        let plan = queue.plan(&project).unwrap();
        assert_eq!(plan.total_files, 2);
        let outcome = queue.run_until_stopped(&plan.id).unwrap();
        assert_eq!(outcome.status, "partial");
        assert!(outcome.unsupported_files >= 1);
    }

    /// Real filesystem stress benchmark (not a fake SQLite-only inventory):
    /// 20,017 JavaScript files × 100 lines = 2,001,700 source lines.
    /// Run explicitly on a workstation:
    /// cargo test -p codetwin-core real_two_million_line_workspace_smoke -- --ignored --nocapture
    ///
    /// The test asserts persisted coverage outcomes, not a fixed speed/ETA.
    #[test]
    #[ignore = "heavy 20k-file/2-million-line end-to-end workstation test"]
    fn real_two_million_line_workspace_smoke() {
        let files = std::env::var("CODETWIN_BENCH_FILES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(20_017);
        let root = tempfile::tempdir().expect("workstation fixture");
        let lines = (0..100)
            .map(|i| format!("export const value_{i:03} = {i};\n"))
            .collect::<String>();
        for i in 0..files {
            let folder = root.path().join(format!("part-{:04}", i / 100));
            fs::create_dir_all(&folder).expect("test folder");
            fs::write(folder.join(format!("source_{i:06}.js")), &lines).expect("test source");
        }
        let database = Database::open_in_memory().expect("database");
        let started = std::time::Instant::now();
        let indexed = crate::ProjectIndexService::new(&database)
            .index_project_with_progress(
                root.path(),
                &std::sync::atomic::AtomicBool::new(false),
                &|_| {},
            )
            .expect("streamed source inventory");
        eprintln!("Indexed {files} files in {:?}", started.elapsed());
        let queue = ScanQueue::new(&database);
        let planned = queue.plan(&indexed.project_id).expect("durable plan");
        assert_eq!(planned.total_files, files as u64);
        let outcome = queue
            .run_until_stopped(&planned.id)
            .expect("native SAST + secrets + quality");
        eprintln!(
            "Scanned {} file receipts, {} chunks, outcome {}, in {:?}",
            outcome.processed_files,
            outcome.total_chunks,
            outcome.status,
            started.elapsed()
        );
        assert_eq!(outcome.processed_files, files as u64);
        assert_eq!(outcome.completed_chunks, outcome.total_chunks);
        assert_eq!(outcome.analyzed_files, files as u64);
        assert_eq!(outcome.secret_coverage_complete, Some(true));
        assert_eq!(outcome.quality_complete, Some(true));
        assert_eq!(outcome.status, "verified");
    }

    #[test]
    fn one_file_is_assigned_analyzed_and_verified_without_fake_agent_completion() {
        let (_folder, db, project) = test_project();
        let queue = ScanQueue::new(&db);
        let planned = queue.plan(&project).unwrap();
        assert_eq!(planned.total_files, 1);
        assert_eq!(planned.total_chunks, 1);
        assert_eq!(planned.analyzed_files, 0);
        let outcome = queue.run_until_stopped(&planned.id).unwrap();
        assert_eq!(outcome.status, "verified");
        assert_eq!(outcome.processed_files, 1);
        assert_eq!(outcome.analyzed_files, 1);
        assert!(outcome.security_run_id.is_some());
        assert!(outcome.secret_run_id.is_some());
        assert_eq!(outcome.secret_coverage_complete, Some(true));
        assert!(outcome.quality_run_id.is_some());
        assert_eq!(outcome.quality_complete, Some(true));
    }

    #[test]
    fn full_native_sast_with_oversized_secret_input_remains_partial() {
        let (folder, db, project) = test_project();
        let file = fs::File::create(folder.path().join("large.log")).unwrap();
        file.set_len(1_048_577).unwrap();
        let queue = ScanQueue::new(&db);
        // The native source index covers its own scope, but the secret
        // working-tree scanner sees a new oversized eligible path.
        let planned = queue.plan(&project).unwrap();
        let result = queue.run_until_stopped(&planned.id).unwrap();
        assert_eq!(result.status, "partial");
        assert_eq!(result.secret_coverage_complete, Some(false));
        assert!(result.secret_run_id.is_some());
    }

    #[test]
    fn failed_quality_stage_is_recorded_as_partial_without_undoing_sast() {
        let (_folder, db, project) = test_project();
        db.connection()
            .execute_batch(
                "CREATE TRIGGER fail_quality_stage BEFORE INSERT ON quality_run_metrics
             BEGIN SELECT RAISE(ABORT,'synthetic quality stage failure'); END;",
            )
            .expect("fault injection");
        let queue = ScanQueue::new(&db);
        let planned = queue.plan(&project).expect("plan");
        let result = queue.run_until_stopped(&planned.id).expect("partial run");
        assert_eq!(result.status, "partial");
        assert!(result.security_run_id.is_some());
        assert!(result.secret_run_id.is_some());
        assert_eq!(result.quality_complete, Some(false));
        assert!(result.quality_run_id.is_none());
        assert!(result
            .quality_note
            .as_deref()
            .unwrap_or("")
            .contains("synthetic"));
    }

    #[test]
    fn source_drift_blocks_verified_coverage() {
        let (folder, db, project) = test_project();
        let queue = ScanQueue::new(&db);
        let plan = queue.plan(&project).unwrap();
        fs::write(folder.path().join("test.js"), "export const test = 2;").unwrap();
        let finished = queue.run_until_stopped(&plan.id).unwrap();
        assert_eq!(finished.status, "partial");
        assert_eq!(finished.stale_files, 1);
    }

    #[test]
    fn crash_recovery_requeues_lease_and_resumes_incomplete_receipts() {
        let (_folder, db, project) = test_project();
        let queue = ScanQueue::new(&db);
        let plan = queue.plan(&project).unwrap();
        db.connection()
            .execute(
                "UPDATE deep_scan_runs SET status='running' WHERE id=?1",
                [&plan.id],
            )
            .unwrap();
        db.connection()
            .execute(
                "UPDATE deep_scan_chunks SET status='leased',lease_owner='crashed'
             WHERE run_id=?1",
                [&plan.id],
            )
            .unwrap();
        assert_eq!(queue.recover_interrupted().unwrap(), 1);
        assert_eq!(queue.get(&plan.id).unwrap().status, "paused");
        assert_eq!(queue.get(&plan.id).unwrap().leased_chunks, 0);
        assert_eq!(
            queue.run_until_stopped(&plan.id).unwrap().status,
            "verified"
        );
    }
}
