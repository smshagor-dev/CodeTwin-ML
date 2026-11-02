//! Real-time FIM against the real OS change feed (ReadDirectoryChangesW on
//! Windows, inotify on Linux) and a migrated CodeTwin database.
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use codetwin_core::Database;
use endpoint_security::realtime::{self, RealtimeFim, MAX_TARGETS_PER_BATCH};
use endpoint_security::store::{AlertFilter, EventFilter};
use endpoint_security::{fim, SecurityEvent, Soc};

const ASSET: &str = "asset-rt-host";

fn setup(db: &Database) -> Soc<'_> {
    let soc = Soc::new(db.connection());
    soc.bootstrap().unwrap();
    soc.enroll_local_asset("rt-host", "test", "test", "tester")
        .unwrap();
    soc
}

fn events(soc: &Soc, action: &str) -> Vec<SecurityEvent> {
    soc.events(&EventFilter {
        limit: Some(2000),
        ..Default::default()
    })
    .unwrap()
    .into_iter()
    .filter(|e| e.action == action)
    .collect()
}

fn path_of(e: &SecurityEvent) -> String {
    e.fields["path"].as_str().unwrap_or_default().to_string()
}

/// Pump until at least `want` changes were processed or the deadline passes.
fn pump_until(rt: &mut RealtimeFim, soc: &Soc, want: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut seen = 0;
    while Instant::now() < deadline && seen < want {
        for r in rt.pump(soc, ASSET, Duration::from_millis(500)).unwrap() {
            seen += r.created + r.modified + r.deleted + r.permissions_changed;
        }
    }
    seen
}

/// Process notifications until three quiet pumps in a row.
fn drain(rt: &mut RealtimeFim, soc: &Soc) -> usize {
    let mut seen = 0;
    let mut quiet = 0;
    while quiet < 3 {
        let reports = rt.pump(soc, ASSET, Duration::from_millis(700)).unwrap();
        if reports.is_empty() {
            quiet += 1;
        } else {
            quiet = 0;
        }
        for r in reports {
            seen += r.created + r.modified + r.deleted + r.permissions_changed;
        }
    }
    seen
}

fn monitored(
    db: &Database,
    soc: &Soc,
    dir: &Path,
    exclusions: Vec<String>,
) -> (fim::FimPath, PathBuf) {
    let cfg = fim::add_path(
        db.connection(),
        dir.to_str().unwrap(),
        true,
        exclusions,
        "tester",
    )
    .unwrap();
    fim::scan_path(soc, ASSET, &cfg, &AtomicBool::new(false)).unwrap();
    let root = PathBuf::from(&cfg.path);
    (cfg, root)
}

#[test]
fn realtime_change_reaches_alert_and_incident_without_duplicates() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.conf"), "port=80\n").unwrap();
    let (cfg, root) = monitored(&db, &soc, dir.path(), vec!["*.log".into()]);

    let mut rt = RealtimeFim::start(&soc, ASSET, "test").unwrap();
    assert_eq!(rt.status().watching, vec![cfg.path.clone()]);
    assert_eq!(drain(&mut rt, &soc), 0, "nothing changed yet");

    std::fs::write(root.join("app.conf"), "port=8080\n").unwrap();
    assert!(
        pump_until(&mut rt, &soc, 1) >= 1,
        "change seen in real time"
    );
    let modified = events(&soc, "modified");
    assert_eq!(modified.len(), 1, "one event for one change");
    assert_eq!(modified[0].fields["observed_by"], "realtime");
    assert_ne!(
        modified[0].fields["sha256_before"],
        modified[0].fields["sha256_after"]
    );
    let alerts = soc.alerts(&AlertFilter::default()).unwrap();
    assert!(alerts
        .iter()
        .any(|a| a.rule_id == "ct.fim.monitored_file_changed"));
    assert_eq!(soc.incidents(Some("active"), None, 10).unwrap().len(), 1);

    // Same content written again: notifications arrive, no new event.
    std::fs::write(root.join("app.conf"), "port=8080\n").unwrap();
    drain(&mut rt, &soc);
    assert_eq!(
        events(&soc, "modified").len(),
        1,
        "no-op write is not a change"
    );

    // Excluded files never produce events.
    std::fs::write(root.join("debug.log"), "noise").unwrap();
    drain(&mut rt, &soc);
    assert!(events(&soc, "created").is_empty());

    // Nested create and delete.
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub").join("new.txt"), "x").unwrap();
    std::fs::remove_file(root.join("app.conf")).unwrap();
    drain(&mut rt, &soc);
    assert!(events(&soc, "created")
        .iter()
        .any(|e| path_of(e).ends_with("new.txt")));
    assert_eq!(events(&soc, "deleted").len(), 1);

    // The periodic scan finds nothing new: real time already advanced the
    // baseline, so the two paths never double-report.
    let current = fim::get_path(db.connection(), &cfg.id).unwrap();
    let rescan = fim::scan_path(&soc, ASSET, &current, &AtomicBool::new(false)).unwrap();
    assert_eq!(
        rescan.created + rescan.modified + rescan.deleted + rescan.permissions_changed,
        0
    );

    let status = realtime::last_status(&soc).unwrap().unwrap();
    assert!(status.batches >= 1 && status.changes >= 3, "{status:?}");
}

#[test]
fn burst_falls_back_to_reconciliation_and_respects_file_limit() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let dir = tempfile::tempdir().unwrap();
    let (cfg, root) = monitored(&db, &soc, dir.path(), vec![]);
    let mut rt = RealtimeFim::start(&soc, ASSET, "test").unwrap();

    let burst = MAX_TARGETS_PER_BATCH + 50;
    for i in 0..burst {
        std::fs::write(root.join(format!("f{i:04}.dat")), format!("{i}")).unwrap();
    }
    drain(&mut rt, &soc);
    let status = rt.status().clone();
    assert!(
        status.overflows >= 1,
        "a burst above the batch limit reconciles: {status:?}"
    );
    assert_eq!(
        events(&soc, "created").len(),
        burst,
        "every file reported exactly once"
    );

    // File limit: cap at the current count, then add one more file.
    db.connection()
        .execute(
            "UPDATE soc_fim_paths SET max_files = ?1 WHERE id = ?2",
            rusqlite::params![burst as i64, cfg.id],
        )
        .unwrap();
    rt.reload(&soc).unwrap();
    std::fs::write(root.join("over-limit.dat"), "x").unwrap();
    drain(&mut rt, &soc);
    assert!(
        !events(&soc, "limit_reached").is_empty(),
        "limit is reported, not silently ignored"
    );
    assert!(!events(&soc, "created")
        .iter()
        .any(|e| path_of(e).ends_with("over-limit.dat")));
}

#[test]
fn changes_while_stopped_are_reconciled_on_restart() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hosts"), "127.0.0.1 localhost\n").unwrap();
    let (_cfg, root) = monitored(&db, &soc, dir.path(), vec![]);
    {
        let mut rt = RealtimeFim::start(&soc, ASSET, "test").unwrap();
        drain(&mut rt, &soc);
    }
    // Agent stopped: nothing is watching while the file changes.
    std::fs::write(root.join("hosts"), "203.0.113.9 bank.example\n").unwrap();
    let rt = RealtimeFim::start(&soc, ASSET, "test").unwrap();
    assert_eq!(
        events(&soc, "modified").len(),
        1,
        "start-up reconciliation reports the offline change"
    );
    assert!(rt.status().reconciliations >= 1);
}
