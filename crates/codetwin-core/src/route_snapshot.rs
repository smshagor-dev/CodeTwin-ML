//! Read API for per-index-run route snapshot membership (migration 0064).
//!
//! The indexer records, for every index run, the exact set of routes that
//! belonged to that run's source snapshot — including unchanged routes carried
//! forward from files that were not re-indexed. This module reads that snapshot
//! back so route coverage can be counted per run (incremental-safe) and a
//! historical assessment's routes can be reconstructed exactly as they were,
//! independent of the mutable, current-state `source_routes` table.

use rusqlite::{params, Connection};

/// One route as it existed in a specific index run's source snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshotMember {
    pub source_route_id: String,
    pub file_id: String,
    pub handler_file_id: Option<String>,
    pub framework: String,
    pub http_method: String,
    pub path_template: String,
    pub handler_name: Option<String>,
    pub source_content_hash: String,
    /// `discovered` | `unchanged` | `modified` relative to the prior snapshot.
    pub membership: String,
    pub start_line: i64,
    pub end_line: i64,
}

/// Number of routes in a specific index run's snapshot. Incremental-safe:
/// unchanged routes are counted because they are recorded as members of the run,
/// so a no-change rescan does not read as zero routes.
pub fn route_count(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<u64, rusqlite::Error> {
    Ok(connection.query_row(
        "SELECT COUNT(*) FROM route_snapshot_members WHERE project_id = ?1 AND run_id = ?2",
        params![project_id, run_id],
        |row| row.get::<_, i64>(0),
    )? as u64)
}

/// The full route snapshot for an index run, ordered deterministically. This is
/// the authoritative historical view — a route deleted in a later run is still
/// present here for the run it belonged to, and a route is never shown with a
/// later run's definition.
pub fn route_members(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<RouteSnapshotMember>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT source_route_id, file_id, handler_file_id, framework, http_method, \
                path_template, handler_name, source_content_hash, membership, start_line, end_line \
         FROM route_snapshot_members \
         WHERE project_id = ?1 AND run_id = ?2 \
         ORDER BY path_template, http_method, start_line",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok(RouteSnapshotMember {
            source_route_id: row.get(0)?,
            file_id: row.get(1)?,
            handler_file_id: row.get(2)?,
            framework: row.get(3)?,
            http_method: row.get(4)?,
            path_template: row.get(5)?,
            handler_name: row.get(6)?,
            source_content_hash: row.get(7)?,
            membership: row.get(8)?,
            start_line: row.get(9)?,
            end_line: row.get(10)?,
        })
    })?;
    rows.collect()
}

/// Count of routes in the snapshot grouped by membership kind
/// (`discovered`/`unchanged`/`modified`), for honest reporting of what a rescan
/// actually re-analyzed versus carried forward.
pub fn membership_breakdown(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<(String, u64)>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT membership, COUNT(*) FROM route_snapshot_members \
         WHERE project_id = ?1 AND run_id = ?2 GROUP BY membership ORDER BY membership",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
    })?;
    rows.collect()
}
