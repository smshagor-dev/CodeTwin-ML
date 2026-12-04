//! Persistence and read API for live scan progress events (migration 0066).
//!
//! The source-indexer emits [`source_indexer::ScanProgress`] from real execution
//! points; the orchestrator appends each one here (plus a few pipeline phases it
//! owns), assigning a per-run monotonic sequence and a real timestamp. Rows are
//! written incrementally so the desktop can page them live over WAL, and they
//! persist for an interrupted scan. Reads are run-scoped (and project-checked),
//! so one scan's progress never leaks into another's.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use source_indexer::ScanProgress;
use std::time::{SystemTime, UNIX_EPOCH};

/// Orchestrator phases (beyond the indexer's own `ScanPhase`) for the pipeline
/// stages `codetwin-core` owns after the walk.
pub const PHASE_INVENTORY: &str = "inventory_persisted";
pub const PHASE_LEDGER: &str = "ledger_persisted";
pub const PHASE_ROUTES: &str = "route_snapshot_persisted";
pub const PHASE_COVERAGE: &str = "coverage_validated";
pub const PHASE_COMPLETED: &str = "run_completed";
pub const PHASE_FAILED: &str = "run_failed";
/// The optional cross-language / FFI analysis stage, which runs after the scan
/// has already completed. `PHASE_FFI` marks a recorded outcome (completed /
/// partial / unavailable); `PHASE_FFI_FAILED` is the durable backstop that makes
/// an FFI failure observable even if its own execution record could not be
/// written. Neither un-completes the finished scan.
pub const PHASE_FFI: &str = "ffi_analysis";
pub const PHASE_FFI_FAILED: &str = "ffi_analysis_failed";
/// The optional service-boundary (REST/gRPC/IPC) analysis stage, also after the
/// scan has completed. Mirrors the FFI phase markers; neither un-completes the
/// finished scan.
pub const PHASE_SERVICE: &str = "service_analysis";
pub const PHASE_SERVICE_FAILED: &str = "service_analysis_failed";
/// The optional security source→sink flow analysis stage, after the scan has
/// completed. Mirrors the FFI/service markers; neither un-completes the scan.
pub const PHASE_SECURITY: &str = "security_flow_analysis";
pub const PHASE_SECURITY_FAILED: &str = "security_flow_analysis_failed";
/// The optional authorization analysis stage, after the scan has completed.
pub const PHASE_AUTHZ: &str = "authz_analysis";
pub const PHASE_AUTHZ_FAILED: &str = "authz_analysis_failed";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Append one indexer progress event for `run_id` at `seq`. Progress is
/// observability, so the caller treats a write failure as non-fatal (logs and
/// continues) rather than failing the scan. Returns `true` if the row was
/// inserted, `false` if a row already existed at `(run_id, seq)` — a sequence
/// conflict the caller can detect rather than have silently swallowed.
pub fn record_indexer_event(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    seq: i64,
    event: &ScanProgress,
) -> Result<bool, rusqlite::Error> {
    let inserted = connection.execute(
        "INSERT OR IGNORE INTO scan_progress_events( \
           project_id, run_id, seq, phase, relative_path, language, disposition, detail, \
           symbols, routes, files_processed, bytes_processed, created_ms \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            project_id,
            run_id,
            seq,
            event.phase.as_str(),
            event.relative_path,
            event.language,
            event.disposition,
            event.detail,
            event.symbols.map(|v| v as i64),
            event.routes.map(|v| v as i64),
            event.files_processed as i64,
            event.bytes_processed as i64,
            now_ms(),
        ],
    )?;
    Ok(inserted == 1)
}

/// Append one orchestrator phase event (inventory/ledger/coverage/completed/…).
/// Returns `true` if inserted, `false` on a `(run_id, seq)` conflict.
pub fn record_phase_event(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    seq: i64,
    phase: &str,
    detail: Option<&str>,
    files_processed: u64,
) -> Result<bool, rusqlite::Error> {
    let inserted = connection.execute(
        "INSERT OR IGNORE INTO scan_progress_events( \
           project_id, run_id, seq, phase, detail, files_processed, created_ms \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            project_id,
            run_id,
            seq,
            phase,
            detail,
            files_processed as i64,
            now_ms()
        ],
    )?;
    Ok(inserted == 1)
}

/// One persisted scan progress event, as read back for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanProgressEvent {
    pub seq: i64,
    pub phase: String,
    pub relative_path: Option<String>,
    pub language: Option<String>,
    pub disposition: Option<String>,
    pub detail: Option<String>,
    pub symbols: Option<i64>,
    pub routes: Option<i64>,
    pub files_processed: i64,
    pub bytes_processed: i64,
    pub created_ms: i64,
}

/// A page of events plus the cursor to resume incremental polling.
#[derive(Debug, Clone, Serialize)]
pub struct ScanProgressPage {
    pub run_id: String,
    pub events: Vec<ScanProgressEvent>,
    /// The highest `seq` returned (0 when empty) — pass back as `after_seq` to
    /// fetch only newer events on the next poll.
    pub next_cursor: i64,
    pub has_more: bool,
}

fn read_event(row: &rusqlite::Row<'_>) -> Result<ScanProgressEvent, rusqlite::Error> {
    Ok(ScanProgressEvent {
        seq: row.get(0)?,
        phase: row.get(1)?,
        relative_path: row.get(2)?,
        language: row.get(3)?,
        disposition: row.get(4)?,
        detail: row.get(5)?,
        symbols: row.get(6)?,
        routes: row.get(7)?,
        files_processed: row.get(8)?,
        bytes_processed: row.get(9)?,
        created_ms: row.get(10)?,
    })
}

const SELECT_COLS: &str = "seq, phase, relative_path, language, disposition, detail, symbols, \
                           routes, files_processed, bytes_processed, created_ms";

/// Page a run's events with `seq > after_seq`, ordered, up to `limit` (clamped
/// to [1, 2000]). Scoped by project AND run so progress is never cross-run.
pub fn page(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    after_seq: i64,
    limit: i64,
) -> Result<ScanProgressPage, rusqlite::Error> {
    let capped = limit.clamp(1, 2000);
    let mut statement = connection.prepare(&format!(
        "SELECT {SELECT_COLS} FROM scan_progress_events \
         WHERE project_id = ?1 AND run_id = ?2 AND seq > ?3 \
         ORDER BY seq LIMIT ?4"
    ))?;
    let rows = statement.query_map(params![project_id, run_id, after_seq, capped + 1], |row| {
        read_event(row)
    })?;
    let mut events: Vec<ScanProgressEvent> = rows.collect::<Result<_, _>>()?;
    let has_more = events.len() as i64 > capped;
    if has_more {
        events.truncate(capped as usize);
    }
    let next_cursor = events.last().map(|e| e.seq).unwrap_or(after_seq);
    Ok(ScanProgressPage {
        run_id: run_id.to_string(),
        events,
        next_cursor,
        has_more,
    })
}

/// The most recent source-index run for a project — lets the UI discover the
/// run to poll (the active one while a scan is in flight, or the last one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LatestScanRun {
    pub run_id: String,
    pub status: String,
}

/// The newest `source_index` run for a project, or `None` if never scanned.
pub fn latest_run(
    connection: &Connection,
    project_id: &str,
) -> Result<Option<LatestScanRun>, rusqlite::Error> {
    connection
        .query_row(
            "SELECT id, status FROM analysis_runs \
             WHERE project_id = ?1 AND run_kind = 'source_index' \
             ORDER BY rowid DESC LIMIT 1",
            [project_id],
            |row| {
                Ok(LatestScanRun {
                    run_id: row.get(0)?,
                    status: row.get(1)?,
                })
            },
        )
        .optional()
}

/// The latest single event for a run — the current progress snapshot.
pub fn latest(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Option<ScanProgressEvent>, rusqlite::Error> {
    connection
        .query_row(
            &format!(
                "SELECT {SELECT_COLS} FROM scan_progress_events \
                 WHERE project_id = ?1 AND run_id = ?2 ORDER BY seq DESC LIMIT 1"
            ),
            params![project_id, run_id],
            read_event,
        )
        .optional()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    fn run_row(db: &Database) {
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','running','v','source_index');",
            )
            .unwrap();
    }

    #[test]
    fn duplicate_sequence_is_detected_not_silently_ignored() {
        let db = Database::open_in_memory().unwrap();
        run_row(&db);
        let first =
            record_phase_event(db.connection(), "p", "r", 1, PHASE_INVENTORY, None, 3).unwrap();
        assert!(first, "first write at a sequence is inserted");
        // A second event re-using the same (run, seq) is a conflict — reported as
        // false, not silently applied over the existing row.
        let second =
            record_phase_event(db.connection(), "p", "r", 1, PHASE_LEDGER, None, 3).unwrap();
        assert!(!second, "a sequence conflict is detected (returns false)");
        // The original row is preserved (the conflicting write did not overwrite it).
        let latest = latest(db.connection(), "p", "r").unwrap().unwrap();
        assert_eq!(latest.phase, PHASE_INVENTORY);
    }
}
