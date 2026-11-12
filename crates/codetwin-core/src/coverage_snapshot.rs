//! Persisted, immutable coverage snapshots (migration 0065).
//!
//! When an assessment completes, its run-scoped coverage metrics are computed
//! once against the pinned index snapshot and stored verbatim here. A historical
//! assessment then reports exactly what it found by reading its stored snapshot,
//! instead of recomputing from mutable, current-state tables whose numbers drift
//! as the project is rescanned. Each snapshot records the exact identities it was
//! derived from (index run, assessment job, source hash, finding run scope).

use crate::coverage_metrics::{self, CoverageMetrics};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// A coverage snapshot as stored — the metrics plus the identities they were
/// computed from.
#[derive(Debug, Clone, Serialize)]
pub struct StoredCoverageSnapshot {
    pub id: String,
    pub project_id: String,
    pub index_run_id: String,
    pub assessment_job_id: Option<String>,
    pub source_snapshot_hash: String,
    pub finding_run_ids: Vec<String>,
    pub metrics: CoverageMetrics,
    pub created_at: String,
}

/// Compute the run-scoped coverage metrics for an assessment (or an ad-hoc
/// snapshot when `assessment_job_id` is `None`) and store them immutably. If a
/// snapshot already exists for the assessment it is kept (snapshots never
/// change), and the stored metrics are returned. Returns the metrics either way.
pub fn persist(
    connection: &Connection,
    project_id: &str,
    index_run_id: &str,
    assessment_job_id: Option<&str>,
    source_snapshot_hash: &str,
    finding_run_ids: &[&str],
) -> Result<CoverageMetrics, rusqlite::Error> {
    let metrics =
        coverage_metrics::compute_scoped(connection, project_id, index_run_id, finding_run_ids)?;
    let metrics_json = serde_json::to_string(&metrics).unwrap_or_else(|_| "{}".to_string());
    let finding_ids_json =
        serde_json::to_string(finding_run_ids).unwrap_or_else(|_| "[]".to_string());
    let id = match assessment_job_id {
        Some(job) => format!("cov:{job}"),
        None => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("cov:{index_run_id}:{nanos}")
        }
    };
    // OR IGNORE: a snapshot is written once and is immutable; a repeat call for
    // the same assessment keeps the original rather than rewriting history.
    connection.execute(
        "INSERT OR IGNORE INTO coverage_snapshots( \
           id, project_id, index_run_id, assessment_job_id, source_snapshot_hash, \
           finding_run_ids_json, metrics_json \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            project_id,
            index_run_id,
            assessment_job_id,
            source_snapshot_hash,
            finding_ids_json,
            metrics_json
        ],
    )?;
    // Return what is actually stored (the original, if one already existed).
    if let Some(job) = assessment_job_id {
        if let Some(stored) = load_for_assessment(connection, job)? {
            return Ok(stored.metrics);
        }
    }
    Ok(metrics)
}

fn row_to_snapshot(
    id: String,
    project_id: String,
    index_run_id: String,
    assessment_job_id: Option<String>,
    source_snapshot_hash: String,
    finding_run_ids_json: String,
    metrics_json: String,
    created_at: String,
) -> StoredCoverageSnapshot {
    let finding_run_ids = serde_json::from_str(&finding_run_ids_json).unwrap_or_default();
    let metrics = serde_json::from_str(&metrics_json).unwrap_or(CoverageMetrics {
        project_id: project_id.clone(),
        run_id: index_run_id.clone(),
        metrics: Vec::new(),
    });
    StoredCoverageSnapshot {
        id,
        project_id,
        index_run_id,
        assessment_job_id,
        source_snapshot_hash,
        finding_run_ids,
        metrics,
        created_at,
    }
}

const SELECT: &str = "SELECT id, project_id, index_run_id, assessment_job_id, source_snapshot_hash, \
                             finding_run_ids_json, metrics_json, created_at FROM coverage_snapshots";

/// The stored snapshot for an assessment, or `None` if it has none.
pub fn load_for_assessment(
    connection: &Connection,
    assessment_job_id: &str,
) -> Result<Option<StoredCoverageSnapshot>, rusqlite::Error> {
    connection
        .query_row(
            &format!("{SELECT} WHERE assessment_job_id = ?1"),
            [assessment_job_id],
            |r| {
                Ok(row_to_snapshot(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
}

/// The snapshot computed against a specific index run, but ONLY when the
/// association is unambiguous (exactly one snapshot pins that index run). Returns
/// `None` when there is no snapshot for the run or when several assessments share
/// the index run (so no single snapshot can be attributed to it). This is a
/// verified run→snapshot link — it never substitutes an unrelated snapshot.
pub fn load_unique_for_index_run(
    connection: &Connection,
    index_run_id: &str,
) -> Result<Option<StoredCoverageSnapshot>, rusqlite::Error> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM coverage_snapshots WHERE index_run_id = ?1",
        [index_run_id],
        |r| r.get(0),
    )?;
    if count != 1 {
        return Ok(None);
    }
    connection
        .query_row(
            &format!("{SELECT} WHERE index_run_id = ?1"),
            [index_run_id],
            |r| {
                Ok(row_to_snapshot(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
}

/// The most recent stored snapshot for a project (assessment or ad-hoc), or
/// `None` if the project has none. This is an explicit "latest project coverage"
/// view — NOT for resolving a specific historical run's report, where it would
/// risk attaching a newer, unrelated snapshot.
pub fn load_latest_for_project(
    connection: &Connection,
    project_id: &str,
) -> Result<Option<StoredCoverageSnapshot>, rusqlite::Error> {
    connection
        .query_row(
            &format!("{SELECT} WHERE project_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1"),
            [project_id],
            |r| {
                Ok(row_to_snapshot(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
}
