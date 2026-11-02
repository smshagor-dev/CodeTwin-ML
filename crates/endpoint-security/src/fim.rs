//! File integrity monitoring over explicitly configured paths.
//!
//! A scan walks each enabled path (bounded file count and per-file hash
//! size, symlinks recorded but never followed), compares against the stored
//! baseline and emits `file` events for created, modified, deleted and
//! permission-changed entries. The first scan of a path only records the
//! baseline. `realtime` re-checks individual files as the OS reports
//! changes; the periodic scan remains the reconciliation fallback for
//! anything a watcher missed (overflow, restart, unwatchable paths).
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::detect::IngestReport;
use crate::schema::{RawEvent, Severity, SourceKind};
use crate::store::Soc;
use crate::util::{new_id, now_ms};
use crate::{Result, SocError};

pub const COLLECTOR: &str = "fim";
pub const DEFAULT_MAX_FILES: i64 = 20_000;
pub const DEFAULT_MAX_FILE_BYTES: i64 = 64 * 1024 * 1024;
/// At most this many change events per path per scan; the rest are summarized.
const MAX_CHANGE_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimPath {
    pub id: String,
    pub path: String,
    pub recursive: bool,
    pub exclusions: Vec<String>,
    pub max_files: i64,
    pub max_file_bytes: i64,
    pub enabled: bool,
    pub added_by: String,
    pub added_ms: i64,
    pub last_scan_ms: Option<i64>,
    pub last_file_count: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileState {
    pub kind: &'static str,
    pub sha256: Option<String>,
    pub size: i64,
    pub mtime_ms: i64,
    pub readonly: bool,
    pub mode: Option<i64>,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FimScanReport {
    pub path_id: String,
    pub path: String,
    pub baseline_created: bool,
    pub files: usize,
    pub created: usize,
    pub modified: usize,
    pub deleted: usize,
    pub permissions_changed: usize,
    pub truncated: bool,
    pub errors: Vec<String>,
    pub ingest: Option<IngestReport>,
}

/// `/`, `C:\` and `\\?\C:\` have no parent.
fn is_drive_or_fs_root(path: &Path) -> bool {
    path.parent().is_none()
}

/// Validate and register a monitored path. Whole-drive roots are refused.
pub fn add_path(
    conn: &Connection,
    path: &str,
    recursive: bool,
    exclusions: Vec<String>,
    actor: &str,
) -> Result<FimPath> {
    let raw = PathBuf::from(path.trim());
    if !raw.is_absolute() {
        return Err(SocError::Invalid("monitored paths must be absolute".into()));
    }
    let canonical = fs::canonicalize(&raw)
        .map_err(|e| SocError::Invalid(format!("path is not accessible: {e}")))?;
    if is_drive_or_fs_root(&canonical) {
        return Err(SocError::Refused(
            "monitoring an entire drive or filesystem root is not allowed".into(),
        ));
    }
    if exclusions.len() > 64 || exclusions.iter().any(|e| e.is_empty() || e.len() > 256) {
        return Err(SocError::Invalid(
            "up to 64 exclusions of 1-256 characters".into(),
        ));
    }
    let display = display_path(&canonical);
    let id = new_id("fim", &display);
    conn.execute(
        "INSERT INTO soc_fim_paths (id, path, recursive, exclusions_json, max_files, max_file_bytes, enabled, added_by, added_ms)
         VALUES (?1,?2,?3,?4,?5,?6,1,?7,?8)",
        params![id, display, recursive as i64, serde_json::to_string(&exclusions)?, DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES, actor, now_ms()],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            SocError::Invalid("this path is already monitored".into())
        }
        other => other.into(),
    })?;
    get_path(conn, &id)
}

pub fn remove_path(conn: &Connection, id: &str) -> Result<()> {
    if conn.execute("DELETE FROM soc_fim_paths WHERE id = ?1", [id])? == 0 {
        return Err(SocError::NotFound(format!("monitored path {id}")));
    }
    Ok(())
}

pub fn set_enabled(conn: &Connection, id: &str, enabled: bool) -> Result<()> {
    if conn.execute(
        "UPDATE soc_fim_paths SET enabled = ?2 WHERE id = ?1",
        params![id, enabled as i64],
    )? == 0
    {
        return Err(SocError::NotFound(format!("monitored path {id}")));
    }
    Ok(())
}

fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
}

pub fn get_path(conn: &Connection, id: &str) -> Result<FimPath> {
    paths(conn)?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| SocError::NotFound(format!("monitored path {id}")))
}

pub fn paths(conn: &Connection) -> Result<Vec<FimPath>> {
    let mut stmt = conn.prepare(
        "SELECT id, path, recursive, exclusions_json, max_files, max_file_bytes, enabled, added_by, added_ms,
           last_scan_ms, last_file_count FROM soc_fim_paths ORDER BY added_ms",
    )?;
    let rows = stmt.query_map([], |r| {
        let excl: String = r.get(3)?;
        Ok(FimPath {
            id: r.get(0)?,
            path: r.get(1)?,
            recursive: r.get::<_, i64>(2)? == 1,
            exclusions: serde_json::from_str(&excl).unwrap_or_default(),
            max_files: r.get(4)?,
            max_file_bytes: r.get(5)?,
            enabled: r.get::<_, i64>(6)? == 1,
            added_by: r.get(7)?,
            added_ms: r.get(8)?,
            last_scan_ms: r.get(9)?,
            last_file_count: r.get(10)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn hash_file(path: &Path, max_bytes: i64) -> std::io::Result<Option<String>> {
    let meta = fs::metadata(path)?;
    if meta.len() as i64 > max_bytes {
        return Ok(None);
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    ))
}

fn mode_of(meta: &fs::Metadata) -> Option<i64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some((meta.permissions().mode() & 0o7777) as i64)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn excluded(rel: &str, exclusions: &[String]) -> bool {
    let rel = rel.replace('\\', "/").to_lowercase();
    exclusions.iter().any(|e| {
        let e = e.replace('\\', "/").to_lowercase();
        if let Some(suffix) = e.strip_prefix('*') {
            rel.ends_with(suffix)
        } else {
            rel == e
                || rel.starts_with(&format!("{}/", e.trim_end_matches('/')))
                || rel.split('/').any(|seg| seg == e)
        }
    })
}

type Observation = (HashMap<String, FileState>, bool, Vec<String>);

/// Observe the current state of a monitored path.
pub fn observe(cfg: &FimPath, cancel: &AtomicBool) -> Result<Observation> {
    observe_under(cfg, Path::new(&cfg.path), cfg.max_files, cancel)
}

/// Observe `start` (the monitored root or a file/folder inside it), with
/// exclusions evaluated relative to the root and at most `budget` files. A
/// missing `start` below the root is an empty observation (it was deleted).
fn observe_under(
    cfg: &FimPath,
    start: &Path,
    budget: i64,
    cancel: &AtomicBool,
) -> Result<Observation> {
    let root = PathBuf::from(&cfg.path);
    let mut out = HashMap::new();
    let mut errors = Vec::new();
    let mut truncated = false;
    let start_meta = match fs::symlink_metadata(start) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && start != root => {
            return Ok((out, false, errors))
        }
        Err(e) => return Err(e.into()),
    };
    let depth_below_root = start
        .strip_prefix(&root)
        .map(|r| r.components().count())
        .unwrap_or(0);
    let max_depth = if cfg.recursive { 64 } else { 1 };
    if depth_below_root > max_depth {
        return Ok((out, false, errors));
    }
    let walker = if start_meta.is_file() || start_meta.file_type().is_symlink() {
        walkdir::WalkDir::new(start).max_depth(0)
    } else {
        walkdir::WalkDir::new(start).max_depth(max_depth - depth_below_root)
    }
    .follow_links(false);
    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            return Err(SocError::Cancelled);
        }
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                if errors.len() < 20 {
                    errors.push(e.to_string());
                }
                continue;
            }
        };
        let ft = entry.file_type();
        if ft.is_dir() {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        if !cfg.exclusions.is_empty() && excluded(&rel, &cfg.exclusions) {
            continue;
        }
        if out.len() as i64 >= budget {
            truncated = true;
            break;
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                if errors.len() < 20 {
                    errors.push(format!("{}: {e}", path.display()));
                }
                continue;
            }
        };
        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let state = if ft.is_symlink() {
            FileState {
                kind: "symlink",
                sha256: None,
                size: 0,
                mtime_ms,
                readonly: meta.permissions().readonly(),
                mode: mode_of(&meta),
                link_target: fs::read_link(path)
                    .ok()
                    .map(|t| t.to_string_lossy().to_string()),
            }
        } else {
            let sha256 = match hash_file(path, cfg.max_file_bytes) {
                Ok(h) => h,
                Err(e) => {
                    if errors.len() < 20 {
                        errors.push(format!("{}: {e}", path.display()));
                    }
                    None
                }
            };
            FileState {
                kind: "file",
                sha256,
                size: meta.len() as i64,
                mtime_ms,
                readonly: meta.permissions().readonly(),
                mode: mode_of(&meta),
                link_target: None,
            }
        };
        out.insert(display_path(path), state);
    }
    Ok((out, truncated, errors))
}

fn load_baseline(conn: &Connection, path_id: &str) -> Result<HashMap<String, FileState>> {
    let mut stmt = conn.prepare(
        "SELECT file_path, kind, sha256, size, mtime_ms, readonly, mode, link_target FROM soc_fim_baseline WHERE path_id = ?1",
    )?;
    let rows = stmt.query_map([path_id], |r| {
        let kind: String = r.get(1)?;
        Ok((
            r.get::<_, String>(0)?,
            FileState {
                kind: if kind == "symlink" { "symlink" } else { "file" },
                sha256: r.get(2)?,
                size: r.get(3)?,
                mtime_ms: r.get(4)?,
                readonly: r.get::<_, i64>(5)? == 1,
                mode: r.get(6)?,
                link_target: r.get(7)?,
            },
        ))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn baseline(conn: &Connection, path_id: &str) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare(
        "SELECT file_path, kind, sha256, size, mtime_ms, readonly, mode, link_target, observed_ms
         FROM soc_fim_baseline WHERE path_id = ?1 ORDER BY file_path LIMIT 5000",
    )?;
    let rows = stmt.query_map([path_id], |r| {
        Ok(serde_json::json!({
            "file_path": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "sha256": r.get::<_, Option<String>>(2)?,
            "size": r.get::<_, i64>(3)?, "mtime_ms": r.get::<_, i64>(4)?, "readonly": r.get::<_, i64>(5)? == 1,
            "mode": r.get::<_, Option<i64>>(6)?, "link_target": r.get::<_, Option<String>>(7)?,
            "observed_ms": r.get::<_, i64>(8)?,
        }))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub(crate) fn write_baseline(
    conn: &Connection,
    path_id: &str,
    files: &HashMap<String, FileState>,
    now: i64,
) -> Result<()> {
    conn.execute("DELETE FROM soc_fim_baseline WHERE path_id = ?1", [path_id])?;
    let mut stmt = conn.prepare(
        "INSERT INTO soc_fim_baseline (path_id, file_path, kind, sha256, size, mtime_ms, readonly, mode, link_target, observed_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
    )?;
    for (file, s) in files {
        stmt.execute(params![
            path_id,
            file,
            s.kind,
            s.sha256,
            s.size,
            s.mtime_ms,
            s.readonly as i64,
            s.mode,
            s.link_target,
            now
        ])?;
    }
    Ok(())
}

fn change_event(
    asset_id: &str,
    action: &str,
    file: &str,
    root: &str,
    before: Option<&FileState>,
    after: Option<&FileState>,
    now: i64,
) -> RawEvent {
    let severity = match action {
        "deleted" | "modified" => Severity::Medium,
        "permissions_changed" => Severity::Medium,
        _ => Severity::Low,
    };
    let mut ev = RawEvent::new(
        asset_id,
        SourceKind::File,
        COLLECTOR,
        "file",
        action,
        now,
        format!("Monitored file {action}: {file}"),
    )
    .severity(severity)
    .field("path", file)
    .field("monitored_root", root);
    if let Some(b) = before {
        ev = ev
            .field(
                "sha256_before",
                b.sha256.clone().map(Value::String).unwrap_or(Value::Null),
            )
            .field("size_before", b.size)
            .field("readonly_before", b.readonly);
        if let Some(m) = b.mode {
            ev = ev.field("mode_before", format!("{m:o}"));
        }
    }
    if let Some(a) = after {
        ev = ev
            .field(
                "sha256_after",
                a.sha256.clone().map(Value::String).unwrap_or(Value::Null),
            )
            .field("size_after", a.size)
            .field("readonly_after", a.readonly)
            .field("mtime_ms", a.mtime_ms)
            .field("kind", a.kind);
        if let Some(m) = a.mode {
            ev = ev.field("mode_after", format!("{m:o}"));
        }
        if let Some(t) = &a.link_target {
            ev = ev.field("link_target", t.clone());
        }
    }
    ev
}

/// Compare the baseline with an observation. Pure, for testing.
pub fn diff(
    asset_id: &str,
    root: &str,
    baseline: &HashMap<String, FileState>,
    current: &HashMap<String, FileState>,
    now: i64,
) -> Vec<(String, RawEvent)> {
    let mut changes = Vec::new();
    let mut keys: Vec<&String> = current.keys().chain(baseline.keys()).collect();
    keys.sort();
    keys.dedup();
    for file in keys {
        match (baseline.get(file), current.get(file)) {
            (None, Some(a)) => changes.push((
                "created".into(),
                change_event(asset_id, "created", file, root, None, Some(a), now),
            )),
            (Some(b), None) => changes.push((
                "deleted".into(),
                change_event(asset_id, "deleted", file, root, Some(b), None, now),
            )),
            (Some(b), Some(a)) => {
                let content_changed = b.kind != a.kind
                    || b.link_target != a.link_target
                    || match (&b.sha256, &a.sha256) {
                        (Some(x), Some(y)) => x != y,
                        // Too large to hash: fall back to size and mtime.
                        _ => b.size != a.size || b.mtime_ms != a.mtime_ms,
                    };
                if content_changed {
                    changes.push((
                        "modified".into(),
                        change_event(asset_id, "modified", file, root, Some(b), Some(a), now),
                    ));
                } else if b.readonly != a.readonly || b.mode != a.mode {
                    changes.push((
                        "permissions_changed".into(),
                        change_event(
                            asset_id,
                            "permissions_changed",
                            file,
                            root,
                            Some(b),
                            Some(a),
                            now,
                        ),
                    ));
                }
            }
            (None, None) => {}
        }
    }
    changes
}

/// Scan every enabled monitored path for one asset and ingest the changes.
pub fn scan_all(soc: &Soc, asset_id: &str, cancel: &AtomicBool) -> Result<Vec<FimScanReport>> {
    let mut reports = Vec::new();
    for cfg in paths(soc.conn)?.into_iter().filter(|p| p.enabled) {
        reports.push(scan_path(soc, asset_id, &cfg, cancel)?);
    }
    Ok(reports)
}

pub fn scan_path(
    soc: &Soc,
    asset_id: &str,
    cfg: &FimPath,
    cancel: &AtomicBool,
) -> Result<FimScanReport> {
    if !soc.is_enrolled(asset_id)? {
        return Err(SocError::Refused(format!(
            "asset {asset_id} is not enrolled"
        )));
    }
    let now = now_ms();
    let mut report = FimScanReport {
        path_id: cfg.id.clone(),
        path: cfg.path.clone(),
        ..Default::default()
    };
    let (current, truncated, errors) = match observe(cfg, cancel) {
        Ok(v) => v,
        Err(SocError::Io(e)) => {
            // The monitored path itself vanished or became unreadable.
            let ev = RawEvent::new(
                asset_id,
                SourceKind::File,
                COLLECTOR,
                "file",
                "monitored_path_unavailable",
                now,
                format!("Monitored path unavailable: {}", cfg.path),
            )
            .severity(Severity::Medium)
            .field("path", cfg.path.clone())
            .field("error", e.to_string());
            report.errors.push(e.to_string());
            report.ingest = Some(soc.ingest(vec![ev])?);
            return Ok(report);
        }
        Err(e) => return Err(e),
    };
    report.files = current.len();
    report.truncated = truncated;
    report.errors = errors;
    let had_scan: Option<i64> = soc
        .conn
        .query_row(
            "SELECT last_scan_ms FROM soc_fim_paths WHERE id = ?1",
            [&cfg.id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let mut events = Vec::new();
    if had_scan.is_none() {
        report.baseline_created = true;
        events.push(
            RawEvent::new(
                asset_id,
                SourceKind::File,
                COLLECTOR,
                "file",
                "baseline_created",
                now,
                format!(
                    "FIM baseline created for {} ({} files)",
                    cfg.path,
                    current.len()
                ),
            )
            .field("path", cfg.path.clone())
            .field("files", current.len() as i64)
            .field("truncated", truncated),
        );
    } else {
        let baseline = load_baseline(soc.conn, &cfg.id)?;
        let changes = diff(asset_id, &cfg.path, &baseline, &current, now);
        let total = changes.len();
        for (action, ev) in changes.into_iter().take(MAX_CHANGE_EVENTS) {
            match action.as_str() {
                "created" => report.created += 1,
                "deleted" => report.deleted += 1,
                "modified" => report.modified += 1,
                _ => report.permissions_changed += 1,
            }
            events.push(ev);
        }
        if total > MAX_CHANGE_EVENTS {
            events.push(
                RawEvent::new(asset_id, SourceKind::File, COLLECTOR, "file", "mass_change", now,
                    format!("{total} files changed under {}; first {MAX_CHANGE_EVENTS} recorded individually", cfg.path))
                    .severity(Severity::High)
                    .field("path", cfg.path.clone())
                    .field("changes", total as i64),
            );
        }
    }
    if truncated {
        events.push(
            RawEvent::new(
                asset_id,
                SourceKind::Agent,
                COLLECTOR,
                "agent",
                "limit_reached",
                now,
                format!(
                    "FIM file limit {} reached for {}; files beyond it are not monitored",
                    cfg.max_files, cfg.path
                ),
            )
            .severity(Severity::Low)
            .field("path", cfg.path.clone())
            .field("task", "fim"),
        );
    }
    // Events and the new baseline are committed separately; if ingestion
    // fails the baseline is not advanced, so the change is re-detected.
    let ingest = soc.ingest(events)?;
    let tx = soc.conn.unchecked_transaction()?;
    write_baseline(&tx, &cfg.id, &current, now)?;
    tx.execute(
        "UPDATE soc_fim_paths SET last_scan_ms = ?2, last_file_count = ?3 WHERE id = ?1",
        params![cfg.id, now, current.len() as i64],
    )?;
    tx.commit()?;
    report.ingest = Some(ingest);
    Ok(report)
}

/// Re-check one file or folder inside a monitored path against its slice of
/// the baseline, emit change events tagged `observed_by` and advance only
/// that slice. Used by the real-time watcher; a path without a baseline
/// yet is left to the next full scan.
pub fn reconcile_subtree(
    soc: &Soc,
    asset_id: &str,
    cfg: &FimPath,
    target: &Path,
    observed_by: &str,
    cancel: &AtomicBool,
) -> Result<FimScanReport> {
    if !soc.is_enrolled(asset_id)? {
        return Err(SocError::Refused(format!(
            "asset {asset_id} is not enrolled"
        )));
    }
    let root = Path::new(&cfg.path);
    if target.strip_prefix(root).is_err() {
        return Err(SocError::Invalid(format!(
            "{} is outside monitored path {}",
            target.display(),
            cfg.path
        )));
    }
    let mut report = FimScanReport {
        path_id: cfg.id.clone(),
        path: display_path(target),
        ..Default::default()
    };
    let has_baseline: Option<i64> = soc
        .conn
        .query_row(
            "SELECT last_scan_ms FROM soc_fim_paths WHERE id = ?1 AND enabled = 1",
            [&cfg.id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if has_baseline.is_none() {
        return Ok(report);
    }
    let rel = target.strip_prefix(root).unwrap_or(target);
    if !rel.as_os_str().is_empty()
        && !cfg.exclusions.is_empty()
        && excluded(&rel.to_string_lossy(), &cfg.exclusions)
    {
        return Ok(report);
    }
    let key = display_path(target);
    let prefix = format!("{key}{}", std::path::MAIN_SEPARATOR);
    let slice: HashMap<String, FileState> = load_baseline(soc.conn, &cfg.id)?
        .into_iter()
        .filter(|(k, _)| *k == key || k.starts_with(&prefix))
        .collect();
    let total: i64 = soc.conn.query_row(
        "SELECT COUNT(*) FROM soc_fim_baseline WHERE path_id = ?1",
        [&cfg.id],
        |r| r.get(0),
    )?;
    let budget = (cfg.max_files - (total - slice.len() as i64)).max(0);
    let (current, truncated, errors) = observe_under(cfg, target, budget, cancel)?;
    report.files = current.len();
    report.truncated = truncated;
    report.errors = errors;
    let now = now_ms();
    let changes = diff(asset_id, &cfg.path, &slice, &current, now);
    let mut events = Vec::new();
    for (action, ev) in changes.into_iter().take(MAX_CHANGE_EVENTS) {
        match action.as_str() {
            "created" => report.created += 1,
            "deleted" => report.deleted += 1,
            "modified" => report.modified += 1,
            _ => report.permissions_changed += 1,
        }
        events.push(ev.field("observed_by", observed_by));
    }
    if truncated {
        events.push(
            RawEvent::new(
                asset_id,
                SourceKind::Agent,
                COLLECTOR,
                "agent",
                "limit_reached",
                now,
                format!(
                    "FIM file limit {} reached for {}; new files beyond it are not monitored",
                    cfg.max_files, cfg.path
                ),
            )
            .severity(Severity::Low)
            .field("path", cfg.path.clone())
            .field("task", "fim"),
        );
    }
    if events.is_empty() {
        return Ok(report);
    }
    let ingest = soc.ingest(events)?;
    let tx = soc.conn.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM soc_fim_baseline WHERE path_id = ?1 AND (file_path = ?2 OR substr(file_path, 1, length(?3)) = ?3)",
        params![cfg.id, key, prefix],
    )?;
    let mut stmt = tx.prepare(
        "INSERT INTO soc_fim_baseline (path_id, file_path, kind, sha256, size, mtime_ms, readonly, mode, link_target, observed_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
    )?;
    for (file, s) in &current {
        stmt.execute(params![
            cfg.id,
            file,
            s.kind,
            s.sha256,
            s.size,
            s.mtime_ms,
            s.readonly as i64,
            s.mode,
            s.link_target,
            now
        ])?;
    }
    drop(stmt);
    tx.commit()?;
    report.ingest = Some(ingest);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_match_segments_and_suffixes() {
        let ex = vec!["*.log".to_string(), "cache".to_string()];
        assert!(excluded("a/b/app.log", &ex));
        assert!(excluded("cache/x.bin", &ex));
        assert!(excluded("a/cache/x.bin", &ex));
        assert!(!excluded("a/cached.txt", &ex));
    }

    #[test]
    fn refuses_roots() {
        assert!(is_drive_or_fs_root(Path::new("/")));
        #[cfg(windows)]
        assert!(is_drive_or_fs_root(Path::new(r"C:\")));
        assert!(!is_drive_or_fs_root(Path::new(if cfg!(windows) {
            r"C:\Users\x"
        } else {
            "/home/x"
        })));
    }
}
