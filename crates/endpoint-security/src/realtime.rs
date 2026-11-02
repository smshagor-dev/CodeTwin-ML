//! Real-time file integrity monitoring.
//!
//! The OS change feed (ReadDirectoryChangesW on Windows, inotify on Linux,
//! through the `notify` crate) only says *which* paths changed. Each batch
//! is debounced and de-duplicated, then every changed file or folder is
//! re-checked against its slice of the stored baseline, so repeated or
//! no-op writes produce no events and nothing is reported that the file
//! system does not show. When the bounded queue overflows, the OS asks for
//! a rescan, or a batch is too large, the affected paths get a full
//! reconciliation scan instead. Paths that cannot be watched stay covered
//! by the periodic scan.
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::fim::{self, FimPath, FimScanReport};
use crate::store::Soc;
use crate::util::{now_ms, truncate};
use crate::{Result, SocError};

/// Pending OS notifications held between pumps; beyond this the batch is
/// treated as an overflow and reconciled by full scan.
pub const QUEUE_CAPACITY: usize = 4096;
/// Distinct changed paths handled individually per batch.
pub const MAX_TARGETS_PER_BATCH: usize = 256;
const DEBOUNCE: Duration = Duration::from_millis(250);
const MAX_BATCH_WINDOW: Duration = Duration::from_secs(2);
const RELOAD_EVERY: Duration = Duration::from_secs(30);
const STATUS_KEY: &str = "fim_realtime_status";

enum WatchMsg {
    Paths(Vec<PathBuf>),
    Rescan,
    Error(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealtimeStatus {
    pub owner: String,
    pub started_ms: i64,
    pub updated_ms: i64,
    pub watching: Vec<String>,
    pub unwatchable: Vec<String>,
    pub notifications: u64,
    pub batches: u64,
    pub changes: u64,
    pub overflows: u64,
    pub reconciliations: u64,
    pub last_change_ms: Option<i64>,
    pub errors: Vec<String>,
}

pub struct RealtimeFim {
    watcher: RecommendedWatcher,
    rx: Receiver<WatchMsg>,
    overflow: Arc<AtomicBool>,
    received: Arc<AtomicU64>,
    watched: HashMap<String, (FimPath, PathBuf)>,
    status: RealtimeStatus,
    last_reload: Instant,
}

fn push_error(errors: &mut Vec<String>, e: String) {
    if errors.len() >= 20 {
        errors.remove(0);
    }
    errors.push(truncate(&e, 300));
}

impl RealtimeFim {
    /// Start watching every enabled path that already has a baseline and
    /// reconcile them once, so changes made while nothing was watching
    /// (agent restart) are still reported.
    pub fn start(soc: &Soc, asset_id: &str, owner: &str) -> Result<Self> {
        let (tx, rx) = sync_channel(QUEUE_CAPACITY);
        let overflow = Arc::new(AtomicBool::new(false));
        let received = Arc::new(AtomicU64::new(0));
        let (flag, count) = (overflow.clone(), received.clone());
        let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            count.fetch_add(1, Ordering::Relaxed);
            let msg = match res {
                Ok(ev) if ev.need_rescan() => WatchMsg::Rescan,
                // Reads and opens do not change integrity state.
                Ok(ev) if matches!(ev.kind, EventKind::Access(_)) => return,
                Ok(ev) => WatchMsg::Paths(ev.paths),
                Err(e) => WatchMsg::Error(e.to_string()),
            };
            if let Err(TrySendError::Full(_)) = tx.try_send(msg) {
                flag.store(true, Ordering::Relaxed);
            }
        })
        .map_err(|e| SocError::Unsupported(format!("file system watcher: {e}")))?;
        let now = now_ms();
        let mut rt = Self {
            watcher,
            rx,
            overflow,
            received,
            watched: HashMap::new(),
            status: RealtimeStatus {
                owner: owner.to_string(),
                started_ms: now,
                updated_ms: now,
                ..Default::default()
            },
            last_reload: Instant::now(),
        };
        rt.reload(soc)?;
        let ids: Vec<String> = rt.watched.keys().cloned().collect();
        rt.reconcile(soc, asset_id, &ids)?;
        rt.save_status(soc)?;
        Ok(rt)
    }

    pub fn status(&self) -> &RealtimeStatus {
        &self.status
    }

    /// Watch newly configured paths and drop removed or disabled ones.
    pub fn reload(&mut self, soc: &Soc) -> Result<()> {
        self.last_reload = Instant::now();
        let wanted: HashMap<String, FimPath> = fim::paths(soc.conn)?
            .into_iter()
            .filter(|p| p.enabled && p.last_scan_ms.is_some())
            .map(|p| (p.id.clone(), p))
            .collect();
        let stale: Vec<String> = self
            .watched
            .keys()
            .filter(|id| !wanted.contains_key(*id))
            .cloned()
            .collect();
        for id in stale {
            if let Some((_, path)) = self.watched.remove(&id) {
                let _ = self.watcher.unwatch(&path);
            }
        }
        self.status.unwatchable.clear();
        for (id, cfg) in wanted {
            if let Some((old, _)) = self.watched.get_mut(&id) {
                *old = cfg; // exclusions or limits may have changed
                continue;
            }
            let path = PathBuf::from(&cfg.path);
            let mode = if cfg.recursive && path.is_dir() {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            };
            match self.watcher.watch(&path, mode) {
                Ok(()) => {
                    self.watched.insert(id, (cfg, path));
                }
                Err(e) => {
                    self.status.unwatchable.push(cfg.path.clone());
                    push_error(&mut self.status.errors, format!("{}: {e}", cfg.path));
                }
            }
        }
        let mut watching: Vec<String> =
            self.watched.values().map(|(c, _)| c.path.clone()).collect();
        watching.sort();
        self.status.watching = watching;
        Ok(())
    }

    /// The monitored path that owns `p` (longest matching root).
    fn owner_of(&self, p: &Path) -> Option<&FimPath> {
        self.watched
            .values()
            .filter(|(_, root)| p.starts_with(root))
            .max_by_key(|(_, root)| root.as_os_str().len())
            .map(|(cfg, _)| cfg)
    }

    fn reconcile(
        &mut self,
        soc: &Soc,
        asset_id: &str,
        ids: &[String],
    ) -> Result<Vec<FimScanReport>> {
        let cancel = AtomicBool::new(false);
        let mut reports = Vec::new();
        for id in ids {
            let Some((cfg, _)) = self.watched.get(id) else {
                continue;
            };
            // Re-read so the scan sees the latest baseline state.
            let cfg = fim::get_path(soc.conn, &cfg.id)?;
            match fim::scan_path(soc, asset_id, &cfg, &cancel) {
                Ok(r) => {
                    self.status.changes +=
                        (r.created + r.modified + r.deleted + r.permissions_changed) as u64;
                    reports.push(r);
                }
                Err(e) => push_error(&mut self.status.errors, format!("{}: {e}", cfg.path)),
            }
        }
        self.status.reconciliations += 1;
        Ok(reports)
    }

    /// Wait up to `wait` for change notifications, then process one
    /// debounced batch. Returns the per-target reports for changes found.
    pub fn pump(
        &mut self,
        soc: &Soc,
        asset_id: &str,
        wait: Duration,
    ) -> Result<Vec<FimScanReport>> {
        if self.last_reload.elapsed() >= RELOAD_EVERY {
            self.reload(soc)?;
        }
        let mut raw: Vec<PathBuf> = Vec::new();
        let mut rescan = false;
        match self.rx.recv_timeout(wait) {
            Ok(msg) => self.take(msg, &mut raw, &mut rescan),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(SocError::Unsupported("file system watcher stopped".into()))
            }
        }
        if raw.is_empty() && !rescan && !self.overflow.load(Ordering::Relaxed) {
            return Ok(Vec::new());
        }
        // Debounce: keep collecting until the burst goes quiet.
        let opened = Instant::now();
        while opened.elapsed() < MAX_BATCH_WINDOW {
            match self.rx.recv_timeout(DEBOUNCE) {
                Ok(msg) => self.take(msg, &mut raw, &mut rescan),
                Err(_) => break,
            }
        }
        self.status.batches += 1;
        self.status.notifications = self.received.load(Ordering::Relaxed);
        let overflowed = self.overflow.swap(false, Ordering::Relaxed);
        let mut by_root: HashMap<String, BTreeSet<PathBuf>> = HashMap::new();
        for p in raw {
            if let Some(cfg) = self.owner_of(&p) {
                by_root.entry(cfg.id.clone()).or_default().insert(p);
            }
        }
        let targets: usize = by_root.values().map(BTreeSet::len).sum();
        let reports = if overflowed || rescan || targets > MAX_TARGETS_PER_BATCH {
            self.status.overflows += 1;
            let ids: Vec<String> = if rescan || overflowed {
                self.watched.keys().cloned().collect()
            } else {
                by_root.keys().cloned().collect()
            };
            self.reconcile(soc, asset_id, &ids)?
        } else {
            let cancel = AtomicBool::new(false);
            let mut out = Vec::new();
            for (id, paths) in by_root {
                let Some((cfg, _)) = self.watched.get(&id) else {
                    continue;
                };
                let cfg = cfg.clone();
                // A changed folder covers changes reported inside it.
                let mut kept: Vec<PathBuf> = Vec::new();
                for p in paths {
                    if !kept.iter().any(|k| p.starts_with(k)) {
                        kept.push(p);
                    }
                }
                for target in kept {
                    match fim::reconcile_subtree(soc, asset_id, &cfg, &target, "realtime", &cancel)
                    {
                        Ok(r) => {
                            let n = r.created + r.modified + r.deleted + r.permissions_changed;
                            if n > 0 {
                                self.status.changes += n as u64;
                                self.status.last_change_ms = Some(now_ms());
                                out.push(r);
                            }
                        }
                        Err(e) => push_error(
                            &mut self.status.errors,
                            format!("{}: {e}", target.display()),
                        ),
                    }
                }
            }
            out
        };
        self.save_status(soc)?;
        Ok(reports)
    }

    fn take(&mut self, msg: WatchMsg, raw: &mut Vec<PathBuf>, rescan: &mut bool) {
        match msg {
            WatchMsg::Paths(p) => {
                if raw.len() < QUEUE_CAPACITY {
                    raw.extend(p);
                } else {
                    *rescan = true;
                }
            }
            WatchMsg::Rescan => *rescan = true,
            WatchMsg::Error(e) => {
                // Watch errors can mean lost notifications.
                *rescan = true;
                push_error(&mut self.status.errors, e);
            }
        }
    }

    /// Persist status for the dashboard and `codetwin-agent status`.
    pub fn save_status(&mut self, soc: &Soc) -> Result<()> {
        self.status.updated_ms = now_ms();
        self.status.notifications = self.received.load(Ordering::Relaxed);
        soc.conn.execute(
            "INSERT INTO soc_settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![STATUS_KEY, serde_json::to_string(&self.status)?],
        )?;
        Ok(())
    }
}

/// The last persisted real-time status, if any watcher has run.
pub fn last_status(soc: &Soc) -> Result<Option<RealtimeStatus>> {
    let raw: Option<String> = soc
        .conn
        .query_row(
            "SELECT value FROM soc_settings WHERE key = ?1",
            [STATUS_KEY],
            |r| r.get(0),
        )
        .ok();
    Ok(raw.and_then(|r| serde_json::from_str(&r).ok()))
}
