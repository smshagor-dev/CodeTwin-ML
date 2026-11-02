//! Persistent monitoring scheduler.
//!
//! Each collector is a task with an interval, last run/success timestamps,
//! a failure counter with exponential backoff and an optional cursor. State
//! lives in SQLite so a restarted agent continues where it stopped. Whoever
//! runs [`run_due`] (the background agent, or the desktop app while open)
//! does the work; the scheduler never claims monitoring it is not doing.
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};

use crate::collectors::{self, InventorySync};
use crate::schema::{RawEvent, Severity, SourceKind};
use crate::store::Soc;
use crate::util::{now_ms, truncate};
use crate::{alerting, feeds, fim, vuln, Result, SocError};

/// (task, default interval seconds, enabled by default)
pub const DEFAULT_TASKS: &[(&str, i64, bool)] = &[
    ("fim", 300, true),
    ("processes", 120, true),
    ("services", 900, true),
    ("startup", 600, true),
    ("packages", 21_600, true),
    ("auth", 120, true),
    ("posture", 3_600, true),
    ("vulnerabilities", 21_600, true),
    ("retention", 86_400, true),
    ("notifications", 60, true),
];

const MAX_BACKOFF_SECS: i64 = 6 * 3600;
/// Tasks marked running longer than this were interrupted by a crash.
const STALE_RUNNING_MS: i64 = 30 * 60 * 1000;

#[derive(Debug, Clone, Serialize)]
pub struct TaskState {
    pub task: String,
    pub enabled: bool,
    pub interval_secs: i64,
    pub running_since_ms: Option<i64>,
    pub last_run_ms: Option<i64>,
    pub last_success_ms: Option<i64>,
    pub last_error: Option<String>,
    pub consecutive_failures: i64,
    pub next_due_ms: i64,
    pub last_summary: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskRun {
    pub task: String,
    pub ok: bool,
    pub summary: Value,
    pub error: Option<String>,
}

pub(crate) fn install_default_tasks(conn: &Connection) -> Result<()> {
    for (task, interval, enabled) in DEFAULT_TASKS {
        conn.execute(
            "INSERT OR IGNORE INTO soc_monitor_state (task, enabled, interval_secs, next_due_ms) VALUES (?1, ?2, ?3, 0)",
            params![task, *enabled as i64, interval],
        )?;
    }
    Ok(())
}

pub fn tasks(conn: &Connection) -> Result<Vec<TaskState>> {
    let mut stmt = conn.prepare(
        "SELECT task, enabled, interval_secs, running_since_ms, last_run_ms, last_success_ms, last_error,
           consecutive_failures, next_due_ms, last_summary FROM soc_monitor_state ORDER BY task",
    )?;
    let rows = stmt.query_map([], |r| {
        let summary: Option<String> = r.get(9)?;
        Ok(TaskState {
            task: r.get(0)?,
            enabled: r.get::<_, i64>(1)? == 1,
            interval_secs: r.get(2)?,
            running_since_ms: r.get(3)?,
            last_run_ms: r.get(4)?,
            last_success_ms: r.get(5)?,
            last_error: r.get(6)?,
            consecutive_failures: r.get(7)?,
            next_due_ms: r.get(8)?,
            last_summary: summary.and_then(|s| serde_json::from_str(&s).ok()),
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn configure_task(
    conn: &Connection,
    task: &str,
    enabled: bool,
    interval_secs: i64,
) -> Result<()> {
    if !(10..=604_800).contains(&interval_secs) {
        return Err(SocError::Invalid(
            "interval must be 10 seconds to 7 days".into(),
        ));
    }
    let n = conn.execute(
        "UPDATE soc_monitor_state SET enabled = ?2, interval_secs = ?3, next_due_ms = MIN(next_due_ms, ?4) WHERE task = ?1",
        params![task, enabled as i64, interval_secs, now_ms() + interval_secs * 1000],
    )?;
    if n == 0 {
        return Err(SocError::NotFound(format!("monitor task {task}")));
    }
    Ok(())
}

/// Release tasks a crashed process left marked running.
pub fn recover_interrupted(conn: &Connection) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE soc_monitor_state SET running_since_ms = NULL, last_error = 'interrupted (process exited during run)',
           consecutive_failures = consecutive_failures + 1, next_due_ms = 0
         WHERE running_since_ms IS NOT NULL AND running_since_ms < ?1",
        [now_ms() - STALE_RUNNING_MS],
    )?)
}

pub struct MonitorContext<'a> {
    pub asset_id: &'a str,
    pub privileged: bool,
    pub cancel: &'a AtomicBool,
}

fn claim(conn: &Connection, task: &str, now: i64) -> Result<bool> {
    // Atomic claim so an agent and the desktop never run the same task at once.
    Ok(conn.execute(
        "UPDATE soc_monitor_state SET running_since_ms = ?2, last_run_ms = ?2
         WHERE task = ?1 AND (running_since_ms IS NULL OR running_since_ms < ?3)",
        params![task, now, now - STALE_RUNNING_MS],
    )? == 1)
}

/// Run one task now, regardless of schedule, recording the outcome.
pub fn run_task(soc: &Soc, ctx: &MonitorContext, task: &str) -> Result<TaskRun> {
    let now = now_ms();
    let state: Option<(i64, i64)> = soc
        .conn
        .query_row(
            "SELECT interval_secs, consecutive_failures FROM soc_monitor_state WHERE task = ?1",
            [task],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((interval, failures)) = state else {
        return Err(SocError::NotFound(format!("monitor task {task}")));
    };
    if !soc.is_enrolled(ctx.asset_id)? {
        return Err(SocError::Refused(format!(
            "asset {} is not enrolled",
            ctx.asset_id
        )));
    }
    if !claim(soc.conn, task, now)? {
        return Err(SocError::Refused(format!("task {task} is already running")));
    }
    let outcome = execute(soc, ctx, task);
    let done = now_ms();
    let run = match outcome {
        Ok(summary) => {
            soc.conn.execute(
                "UPDATE soc_monitor_state SET running_since_ms = NULL, last_success_ms = ?2, last_error = NULL,
                   consecutive_failures = 0, next_due_ms = ?3, last_summary = ?4 WHERE task = ?1",
                params![task, done, done + interval * 1000, truncate(&summary.to_string(), 16_000)],
            )?;
            TaskRun {
                task: task.into(),
                ok: true,
                summary,
                error: None,
            }
        }
        Err(e) => {
            let failures = failures + 1;
            let backoff = (interval * (1i64 << failures.min(10)))
                .min(MAX_BACKOFF_SECS)
                .max(interval);
            let message = e.to_string();
            soc.conn.execute(
                "UPDATE soc_monitor_state SET running_since_ms = NULL, last_error = ?2, consecutive_failures = ?3, next_due_ms = ?4
                 WHERE task = ?1",
                params![task, truncate(&message, 2000), failures, done + backoff * 1000],
            )?;
            // Unsupported sources are a capability gap, not a health failure.
            if failures == 3 && !matches!(e, SocError::Unsupported(_) | SocError::Cancelled) {
                let _ = soc.ingest(vec![RawEvent::new(
                    ctx.asset_id,
                    SourceKind::Agent,
                    "agent",
                    "agent",
                    "collector_failed",
                    done,
                    format!("Collector {task} failed {failures} times in a row"),
                )
                .severity(Severity::Low)
                .field("task", task)
                .field("error", truncate(&message, 500))]);
            }
            TaskRun {
                task: task.into(),
                ok: false,
                summary: Value::Null,
                error: Some(message),
            }
        }
    };
    Ok(run)
}

fn inventory_task(
    soc: &Soc,
    ctx: &MonitorContext,
    kind: &str,
    items: Vec<collectors::InventoryItem>,
) -> Result<Value> {
    let (sync, events): (InventorySync, Vec<RawEvent>) =
        collectors::sync_inventory(soc, ctx.asset_id, kind, items)?;
    let ingest = soc.ingest(events)?;
    Ok(
        json!({"inventory": sync, "accepted": ingest.accepted, "alerts_created": ingest.alerts_created.len()}),
    )
}

fn execute(soc: &Soc, ctx: &MonitorContext, task: &str) -> Result<Value> {
    if ctx.cancel.load(Ordering::Relaxed) {
        return Err(SocError::Cancelled);
    }
    match task {
        "fim" => {
            let reports = fim::scan_all(soc, ctx.asset_id, ctx.cancel)?;
            Ok(
                json!({"paths": reports.len(), "changes": reports.iter().map(|r| r.created + r.modified + r.deleted + r.permissions_changed).sum::<usize>(),
                      "reports": reports}),
            )
        }
        "processes" => inventory_task(soc, ctx, "process", collectors::collect_processes()?),
        "services" => inventory_task(soc, ctx, "service", collectors::collect_services()?),
        "startup" => inventory_task(soc, ctx, "startup", collectors::collect_startup()?),
        "packages" => inventory_task(soc, ctx, "package", collectors::collect_packages()?),
        "auth" => {
            let cursor: Option<String> = soc
                .conn
                .query_row(
                    "SELECT cursor FROM soc_monitor_state WHERE task = 'auth'",
                    [],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let (events, next) = collectors::collect_auth_events(ctx.asset_id, cursor.as_deref())?;
            let count = events.len();
            let ingest = soc.ingest(events)?;
            soc.conn.execute(
                "UPDATE soc_monitor_state SET cursor = ?1 WHERE task = 'auth'",
                [next],
            )?;
            Ok(
                json!({"events": count, "accepted": ingest.accepted, "duplicates": ingest.duplicates, "alerts_created": ingest.alerts_created.len()}),
            )
        }
        "posture" => {
            let results = collectors::posture_checks(ctx.privileged);
            let events = collectors::record_posture(soc, ctx.asset_id, &results)?;
            let ingest = soc.ingest(events)?;
            Ok(
                json!({"checks": results.len(), "failing": results.iter().filter(|r| r.status == "fail").count(),
                      "regressions": ingest.accepted}),
            )
        }
        "vulnerabilities" => {
            let os_release = std::fs::read_to_string("/etc/os-release").ok();
            let feed = feeds::refresh_if_due(soc, ctx.asset_id, os_release.as_deref())?;
            Ok(json!({"feed": feed, "correlation": vuln::correlate(soc, ctx.asset_id)?}))
        }
        "retention" => Ok(serde_json::to_value(soc.apply_retention()?)?),
        "notifications" => Ok(serde_json::to_value(alerting::deliver_pending(
            soc,
            &alerting::SystemSecrets,
        )?)?),
        other => Err(SocError::NotFound(format!("monitor task {other}"))),
    }
}

/// Run every enabled task that is due. Returns what ran.
pub fn run_due(soc: &Soc, ctx: &MonitorContext) -> Result<Vec<TaskRun>> {
    let now = now_ms();
    let due: Vec<String> = tasks(soc.conn)?
        .into_iter()
        .filter(|t| t.enabled && t.next_due_ms <= now && t.running_since_ms.is_none())
        .map(|t| t.task)
        .collect();
    let mut runs = Vec::new();
    for task in due {
        if ctx.cancel.load(Ordering::Relaxed) {
            break;
        }
        match run_task(soc, ctx, &task) {
            Ok(run) => runs.push(run),
            Err(SocError::Refused(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(runs)
}
