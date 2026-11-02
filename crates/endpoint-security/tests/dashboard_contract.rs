//! Scenario 7: the SOC dashboard renders records exactly as the backend
//! persists and serializes them. This test builds real state through the
//! public API, serializes it the way the desktop commands do, and checks
//! the JSON shape against the fixture the frontend tests render.
//!
//! Regenerate after an intentional contract change with
//! `SOC_FIXTURE_WRITE=1 cargo test -p endpoint-security --test dashboard_contract`.
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use codetwin_core::Database;
use endpoint_security::schema::{RawEvent, SourceKind};
use endpoint_security::store::AlertFilter;
use endpoint_security::util::now_ms;
use endpoint_security::{analyst, fim, monitor, Soc};
use serde_json::{json, Value};

const ASSET: &str = "asset-dashboard-host";

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../apps/desktop/src/workspace/security/__fixtures__/soc-dashboard.json")
}

/// Every object key path in the document, with array items merged.
fn shape(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                // Free-form maps keyed by data (event fields, severity counts).
                let dynamic = prefix.ends_with(".fields")
                    || prefix.ends_with("_by_severity")
                    || prefix.ends_with("_by_severity_24h")
                    || prefix.ends_with(".last_summary")
                    || prefix.ends_with(".preview")
                    || prefix.ends_with(".target");
                let path = format!("{prefix}.{}", if dynamic { "*" } else { k });
                out.insert(path.clone());
                shape(v, &path, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                shape(item, &format!("{prefix}[]"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn dashboard_records_come_from_persisted_state() {
    let db = Database::open_in_memory().unwrap();
    let soc = Soc::new(db.connection());
    soc.bootstrap().unwrap();
    soc.enroll_local_asset("dashboard-host", "linux", "fixture", "fixture-analyst")
        .unwrap();

    // File integrity change on an explicitly monitored folder.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.conf"), "a").unwrap();
    let cfg = fim::add_path(
        db.connection(),
        dir.path().to_str().unwrap(),
        true,
        vec![],
        "fixture-analyst",
    )
    .unwrap();
    fim::scan_path(&soc, ASSET, &cfg, &AtomicBool::new(false)).unwrap();
    std::fs::write(dir.path().join("app.conf"), "b").unwrap();
    let cfg = fim::get_path(db.connection(), &cfg.id).unwrap();
    fim::scan_path(&soc, ASSET, &cfg, &AtomicBool::new(false)).unwrap();

    // Brute force followed by success.
    let t0 = now_ms() - 120_000;
    let mut events: Vec<RawEvent> = (0..5)
        .map(|i| {
            RawEvent::new(
                ASSET,
                SourceKind::System,
                "auth",
                "auth",
                "login_failed",
                t0 + i * 1000,
                "Failed logon for svc-backup",
            )
            .field("user", "svc-backup")
            .field("source_ip", "198.51.100.23")
            .dedup(format!("fx-{i}"))
        })
        .collect();
    events.push(
        RawEvent::new(
            ASSET,
            SourceKind::System,
            "auth",
            "auth",
            "login_success",
            t0 + 9000,
            "Successful logon for svc-backup",
        )
        .field("user", "svc-backup")
        .field("source_ip", "198.51.100.23")
        .dedup("fx-success"),
    );
    soc.ingest(events).unwrap();

    let incident = soc.incidents(Some("active"), None, 10).unwrap().remove(0);
    let investigation = analyst::investigate(&soc, &incident.id, "fixture-analyst", None).unwrap();
    // The same composition the desktop `soc_overview` command returns.
    let overview = json!({
        "overview": soc.overview().unwrap(),
        "local_asset_id": ASSET,
        "hostname": "dashboard-host",
        "desktop_monitor_running": false,
        "tasks": monitor::tasks(db.connection()).unwrap(),
    });
    let alerts = soc.alerts(&AlertFilter::default()).unwrap();
    let detail = soc.incident_detail(&incident.id).unwrap();
    let document = json!({
        "overview": overview,
        "alerts": alerts,
        "incident": {"detail": detail, "investigations": [investigation], "responses": []},
    });

    // Sanity: the fixture reflects what was persisted.
    assert_eq!(
        document["overview"]["overview"]["open_incidents_by_severity"]["critical"],
        1
    );
    assert_eq!(
        document["incident"]["detail"]["timeline"]
            .as_array()
            .unwrap()
            .len(),
        7,
        "6 auth events + 1 FIM change on the same asset"
    );
    assert!(alerts
        .iter()
        .any(|a| a.rule_id == "ct.fim.monitored_file_changed"));

    let path = fixture_path();
    if std::env::var_os("SOC_FIXTURE_WRITE").is_some() {
        // Keep machine-specific temp paths (and user names) out of the repo.
        let mut text = serde_json::to_string_pretty(&document).unwrap() + "\n";
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        for p in [dir.path().to_path_buf(), canonical] {
            let raw = p.to_string_lossy().trim_start_matches(r"\\?\").to_string();
            let escaped = serde_json::to_string(&raw).unwrap();
            let escaped = &escaped[1..escaped.len() - 1];
            text = text
                .replace(escaped, "/srv/fixture")
                .replace(&escaped.to_lowercase(), "/srv/fixture");
        }
        assert!(
            !text.to_lowercase().contains("appdata") && !text.contains("/tmp/"),
            "fixture still contains a local path"
        );
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .expect("fixture exists; regenerate with SOC_FIXTURE_WRITE=1"),
    )
    .unwrap();
    let (mut now_shape, mut fixture_shape) = (BTreeSet::new(), BTreeSet::new());
    shape(&document, "", &mut now_shape);
    shape(&committed, "", &mut fixture_shape);
    let missing: Vec<_> = fixture_shape.difference(&now_shape).collect();
    let added: Vec<_> = now_shape.difference(&fixture_shape).collect();
    assert!(
        missing.is_empty() && added.is_empty(),
        "backend serialization drifted from the UI fixture; regenerate with SOC_FIXTURE_WRITE=1 and update socApi.ts types.\nmissing: {missing:?}\nadded: {added:?}"
    );
}
