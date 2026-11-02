//! Desktop commands for the native endpoint security workspace (P1): SOC
//! overview, events, detections, incidents, file integrity, inventory,
//! posture, vulnerabilities, evidence-bound investigation, approved
//! responses, notifications and monitoring.
//!
//! Monitoring started here runs only while the desktop app is open and is
//! labelled as such; continuous monitoring requires `codetwin-agent`.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use endpoint_security::analyst::{self, AnalystModel};
use endpoint_security::collectors::{self, capabilities, host_identity, is_privileged};
use endpoint_security::monitor::{self, MonitorContext};
use endpoint_security::response::{self, ResponseContext};
use endpoint_security::store::{AlertFilter, EventFilter};
use endpoint_security::{fim, vuln, RawEvent, Severity, Soc};
use model_gateway::{ChatMessage, ChatRequest};
use serde_json::{json, Value};
use tauri::{Emitter, Manager};

use crate::workflow_commands::{db, local_provider, operator};

type Out<T> = Result<T, String>;

/// Open the database on a worker thread and run `f` against it.
async fn with_soc<T, F>(app: tauri::AppHandle, f: F) -> Out<T>
where
    T: Send + 'static,
    F: FnOnce(&Soc, &tauri::AppHandle) -> Out<T> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || {
        let database = db(&app)?;
        let soc = Soc::new(database.connection());
        f(&soc, &app)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn err(e: endpoint_security::SocError) -> String {
    e.to_string()
}

/// The enrolled asset for this machine, if any.
fn local_asset_id(soc: &Soc) -> Out<Option<String>> {
    let hostname = host_identity().hostname;
    Ok(soc
        .assets()
        .map_err(err)?
        .into_iter()
        .find(|a| a.revoked_ms.is_none() && a.hostname.eq_ignore_ascii_case(&hostname))
        .map(|a| a.id))
}

fn require_local_asset(soc: &Soc) -> Out<String> {
    local_asset_id(soc)?
        .ok_or_else(|| "This machine is not enrolled for endpoint monitoring yet.".to_string())
}

fn quarantine_dir(app: &tauri::AppHandle) -> Out<PathBuf> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("soc-quarantine");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// Startup recovery: built-in rules, default tasks, stale agents and
/// interrupted responses.
pub fn bootstrap(conn: &rusqlite::Connection) -> Out<()> {
    let soc = Soc::new(conn);
    soc.bootstrap().map_err(err)?;
    monitor::recover_interrupted(conn).map_err(err)?;
    soc.recover_stale_agents().map_err(err)?;
    response::recover_interrupted(conn).map_err(err)?;
    Ok(())
}

// ------------------------------------------------------------ overview

#[tauri::command]
pub async fn soc_overview(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| {
        let overview = soc.overview().map_err(err)?;
        let local_asset = local_asset_id(soc)?;
        let tasks = monitor::tasks(soc.conn).map_err(err)?;
        Ok(json!({
            "overview": overview,
            "local_asset_id": local_asset,
            "hostname": host_identity().hostname,
            "desktop_monitor_running": desktop_monitor_running(),
            "tasks": tasks,
        }))
    })
    .await
}

#[tauri::command]
pub async fn soc_capabilities() -> Out<Value> {
    tauri::async_runtime::spawn_blocking(|| {
        let privileged = is_privileged();
        json!({"privileged": privileged, "os": std::env::consts::OS, "capabilities": capabilities(privileged)})
    })
    .await
    .map_err(|e| e.to_string())
}

// -------------------------------------------------------------- assets

#[tauri::command]
pub async fn soc_enroll_local(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| {
        let id = host_identity();
        let asset = soc
            .enroll_local_asset(&id.hostname, &id.os, &id.os_version, &operator())
            .map_err(err)?;
        Ok(json!(asset))
    })
    .await
}

#[tauri::command]
pub async fn soc_assets(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| {
        Ok(json!({"assets": soc.assets().map_err(err)?, "agents": soc.agents().map_err(err)?}))
    })
    .await
}

#[tauri::command]
pub async fn soc_asset_history(app: tauri::AppHandle, asset_id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        soc.asset_history(&asset_id, 200).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_set_asset_criticality(
    app: tauri::AppHandle,
    asset_id: String,
    criticality: String,
) -> Out<()> {
    with_soc(app, move |soc, _| {
        soc.set_asset_criticality(&asset_id, &criticality)
            .map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_revoke_asset(app: tauri::AppHandle, asset_id: String) -> Out<()> {
    with_soc(app, move |soc, _| {
        soc.revoke_asset(&asset_id, &operator()).map_err(err)
    })
    .await
}

// -------------------------------------------------------------- events

#[tauri::command]
pub async fn soc_events(app: tauri::AppHandle, filter: Value) -> Out<Value> {
    let filter: EventFilter =
        serde_json::from_value(filter).map_err(|e| format!("invalid filter: {e}"))?;
    with_soc(app, move |soc, _| {
        Ok(json!(soc.events(&filter).map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_import_events(app: tauri::AppHandle, text: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        let events: Vec<RawEvent> = Soc::parse_event_import(&text).map_err(err)?;
        Ok(json!(soc.ingest(events).map_err(err)?))
    })
    .await
}

// --------------------------------------------------------------- rules

#[tauri::command]
pub async fn soc_rules(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| {
        Ok(json!({"rules": soc.rules().map_err(err)?, "suppressions": soc.suppressions().map_err(err)?, "iocs": soc.iocs().map_err(err)?}))
    })
    .await
}

#[tauri::command]
pub async fn soc_save_rule(app: tauri::AppHandle, definition: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(soc
            .save_rule(&definition, &operator())
            .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_set_rule_enabled(
    app: tauri::AppHandle,
    rule_id: String,
    enabled: bool,
) -> Out<()> {
    with_soc(app, move |soc, _| {
        soc.set_rule_enabled(&rule_id, enabled).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_test_rule(
    app: tauri::AppHandle,
    definition: String,
    events: String,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        let fixtures = Soc::parse_event_import(&events).map_err(err)?;
        Ok(json!(soc.test_rule(&definition, fixtures).map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_add_ioc(
    app: tauri::AppHandle,
    kind: String,
    value: String,
    severity: String,
    description: String,
) -> Out<String> {
    let severity = Severity::parse(&severity).ok_or("unknown severity")?;
    with_soc(app, move |soc, _| {
        soc.add_ioc(&kind, &value, severity, &operator(), &description)
            .map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_remove_ioc(app: tauri::AppHandle, id: String) -> Out<bool> {
    with_soc(app, move |soc, _| soc.remove_ioc(&id).map_err(err)).await
}

// -------------------------------------------------------------- alerts

#[tauri::command]
pub async fn soc_alerts(app: tauri::AppHandle, filter: Value) -> Out<Value> {
    let filter: AlertFilter =
        serde_json::from_value(filter).map_err(|e| format!("invalid filter: {e}"))?;
    with_soc(app, move |soc, _| {
        Ok(json!(soc.alerts(&filter).map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_alert(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!({"alert": soc.alert(&id).map_err(err)?, "events": soc.alert_events(&id).map_err(err)?}))
    })
    .await
}

#[tauri::command]
pub async fn soc_ack_alert(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(soc
            .acknowledge_alert(&id, &operator())
            .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_false_positive(
    app: tauri::AppHandle,
    id: String,
    note: String,
    suppress_days: Option<i64>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(soc
            .mark_alert_false_positive(&id, &operator(), &note, suppress_days)
            .map_err(err)?))
    })
    .await
}

// ----------------------------------------------------------- incidents

#[tauri::command]
pub async fn soc_incidents(
    app: tauri::AppHandle,
    status: Option<String>,
    min_severity: Option<String>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        let sev = min_severity.as_deref().and_then(Severity::parse);
        Ok(json!(soc
            .incidents(status.as_deref(), sev, 500)
            .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_incident(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!({
            "detail": soc.incident_detail(&id).map_err(err)?,
            "investigations": analyst::investigations(soc.conn, &id).map_err(err)?,
            "responses": response::list(soc.conn, Some(&id)).map_err(err)?,
        }))
    })
    .await
}

#[tauri::command]
pub async fn soc_set_incident_status(
    app: tauri::AppHandle,
    id: String,
    status: String,
    note: Option<String>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(soc
            .set_incident_status(&id, &status, &operator(), note.as_deref())
            .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_incident_note(app: tauri::AppHandle, id: String, note: String) -> Out<()> {
    with_soc(app, move |soc, _| {
        soc.add_incident_note(&id, &operator(), &note).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_assign_incident(
    app: tauri::AppHandle,
    id: String,
    assignee: Option<String>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(soc
            .assign_incident(&id, assignee.as_deref(), &operator())
            .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_export_incident(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| soc.export_incident(&id).map_err(err)).await
}

/// Write the redacted, hash-stamped incident export to a user-chosen file.
#[tauri::command]
pub async fn soc_save_incident_report(
    app: tauri::AppHandle,
    id: String,
    path: String,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        let report = soc.export_incident(&id).map_err(err)?;
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        std::fs::write(&path, text.as_bytes()).map_err(|e| e.to_string())?;
        Ok(json!({"path": path, "sha256": report["sha256"], "bytes": text.len()}))
    })
    .await
}

// ------------------------------------------------------------- analyst

/// The loopback local model; security evidence never leaves the machine.
struct LocalAnalyst {
    provider: codetwin_core::workflow_platform::LocalProvider,
}

impl AnalystModel for LocalAnalyst {
    fn name(&self) -> String {
        format!("local:{}", self.provider.model)
    }
    fn complete(&self, system: &str, user: &str) -> Result<String, String> {
        let request = ChatRequest {
            model: self.provider.model.clone(),
            messages: vec![ChatMessage::system(system), ChatMessage::user(user)],
            tools: Vec::new(),
            max_tokens: Some(1200),
            temperature: Some(0.1),
        };
        let (result, _audit) = self
            .provider
            .client
            .chat(&request, None, &AtomicBool::new(false));
        result
            .map_err(|e| e.to_string())?
            .content
            .ok_or_else(|| "empty model response".to_string())
    }
}

#[tauri::command]
pub async fn soc_investigate(
    app: tauri::AppHandle,
    incident_id: String,
    use_local_model: bool,
) -> Out<Value> {
    with_soc(app, move |soc, app| {
        let model = if use_local_model {
            Some(LocalAnalyst {
                provider: local_provider(app)?
                    .ok_or("No local model is configured and enabled (Settings → Local model).")?,
            })
        } else {
            None
        };
        let record = analyst::investigate(
            soc,
            &incident_id,
            &operator(),
            model.as_ref().map(|m| m as &dyn AnalystModel),
        )
        .map_err(err)?;
        Ok(json!(record))
    })
    .await
}

#[tauri::command]
pub async fn soc_prioritize(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| {
        Ok(json!(analyst::prioritize(soc).map_err(err)?))
    })
    .await
}

// ----------------------------------------------------------------- FIM

#[tauri::command]
pub async fn soc_fim_paths(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| Ok(json!(fim::paths(soc.conn).map_err(err)?))).await
}

#[tauri::command]
pub async fn soc_fim_add(
    app: tauri::AppHandle,
    path: String,
    recursive: bool,
    exclusions: Vec<String>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(fim::add_path(
            soc.conn,
            &path,
            recursive,
            exclusions,
            &operator()
        )
        .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_fim_remove(app: tauri::AppHandle, id: String) -> Out<()> {
    with_soc(app, move |soc, _| {
        fim::remove_path(soc.conn, &id).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_fim_set_enabled(app: tauri::AppHandle, id: String, enabled: bool) -> Out<()> {
    with_soc(app, move |soc, _| {
        fim::set_enabled(soc.conn, &id, enabled).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_fim_baseline(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(fim::baseline(soc.conn, &id).map_err(err)?))
    })
    .await
}

// ------------------------------------------- inventory, posture, vulns

#[tauri::command]
pub async fn soc_inventory(
    app: tauri::AppHandle,
    asset_id: String,
    kind: String,
    query: Option<String>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(collectors::inventory(
            soc,
            &asset_id,
            &kind,
            query.as_deref(),
            2000
        )
        .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_posture(app: tauri::AppHandle, asset_id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(collectors::posture(soc, &asset_id).map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_vulnerabilities(
    app: tauri::AppHandle,
    asset_id: Option<String>,
    include_fixed: bool,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        let advisories: i64 = soc.conn.query_row("SELECT COUNT(*) FROM soc_advisories", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        Ok(json!({
            "observations": vuln::observations(soc, asset_id.as_deref(), include_fixed).map_err(err)?,
            "advisories": advisories,
        }))
    })
    .await
}

#[tauri::command]
pub async fn soc_import_advisories(app: tauri::AppHandle, path: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
        if meta.len() > 64 * 1024 * 1024 {
            return Err("advisory file exceeds 64 MiB".into());
        }
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let report = vuln::import_advisories(soc, &text).map_err(err)?;
        let correlation = match local_asset_id(soc)? {
            Some(asset) => Some(vuln::correlate(soc, &asset).map_err(err)?),
            None => None,
        };
        Ok(json!({"import": report, "correlation": correlation}))
    })
    .await
}

#[tauri::command]
pub async fn soc_set_vulnerability_status(
    app: tauri::AppHandle,
    id: String,
    status: String,
) -> Out<()> {
    with_soc(app, move |soc, _| {
        vuln::set_observation_status(soc, &id, &status).map_err(err)
    })
    .await
}

// ----------------------------------------------------------- responses

#[tauri::command]
pub async fn soc_responses(app: tauri::AppHandle, incident_id: Option<String>) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!({
            "responses": response::list(soc.conn, incident_id.as_deref()).map_err(err)?,
            "refusals": response::refusals(soc.conn, 50).map_err(err)?,
            "allowed_actions": response::ALLOWED_ACTIONS,
        }))
    })
    .await
}

#[tauri::command]
pub async fn soc_propose_response(
    app: tauri::AppHandle,
    action: String,
    target: Value,
    incident_id: Option<String>,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(response::propose(
            soc,
            &action,
            target,
            incident_id.as_deref(),
            &operator()
        )
        .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_approve_response(
    app: tauri::AppHandle,
    id: String,
    preview_sha256: String,
) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(response::approve(
            soc,
            &id,
            &operator(),
            &preview_sha256
        )
        .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_reject_response(app: tauri::AppHandle, id: String, reason: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(
            response::reject(soc, &id, &operator(), &reason).map_err(err)?
        ))
    })
    .await
}

#[tauri::command]
pub async fn soc_cancel_response(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(response::cancel(soc, &id, &operator()).map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_execute_response(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, app| {
        let ctx = ResponseContext {
            quarantine_dir: quarantine_dir(app)?,
        };
        Ok(json!(
            response::execute(soc, &ctx, &id, &operator()).map_err(err)?
        ))
    })
    .await
}

#[tauri::command]
pub async fn soc_rollback_response(app: tauri::AppHandle, id: String) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(
            response::rollback(soc, &id, &operator()).map_err(err)?
        ))
    })
    .await
}

// ------------------------------------------------------- notifications

#[tauri::command]
pub async fn soc_notifications(app: tauri::AppHandle, include_acknowledged: bool) -> Out<Value> {
    with_soc(app, move |soc, _| {
        Ok(json!(soc
            .notifications(include_acknowledged, 200)
            .map_err(err)?))
    })
    .await
}

#[tauri::command]
pub async fn soc_ack_notification(app: tauri::AppHandle, id: String) -> Out<()> {
    with_soc(app, move |soc, _| {
        soc.acknowledge_notification(&id, &operator()).map_err(err)
    })
    .await
}

// ---------------------------------------------------------- monitoring

#[tauri::command]
pub async fn soc_configure_task(
    app: tauri::AppHandle,
    task: String,
    enabled: bool,
    interval_secs: i64,
) -> Out<()> {
    with_soc(app, move |soc, _| {
        monitor::configure_task(soc.conn, &task, enabled, interval_secs).map_err(err)
    })
    .await
}

/// Run one collector now, in this process.
#[tauri::command]
pub async fn soc_run_task(app: tauri::AppHandle, task: String) -> Out<Value> {
    with_soc(app, move |soc, app| {
        let asset = require_local_asset(soc)?;
        let cancel = AtomicBool::new(false);
        let ctx = MonitorContext {
            asset_id: &asset,
            privileged: is_privileged(),
            cancel: &cancel,
        };
        let run = monitor::run_task(soc, &ctx, &task).map_err(err)?;
        deliver_notifications(soc, app);
        Ok(json!(run))
    })
    .await
}

#[tauri::command]
pub async fn soc_settings(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| Ok(json!(soc.settings().map_err(err)?))).await
}

#[tauri::command]
pub async fn soc_set_setting(app: tauri::AppHandle, key: String, value: String) -> Out<()> {
    with_soc(app, move |soc, _| {
        soc.set_setting(&key, &value).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn soc_apply_retention(app: tauri::AppHandle) -> Out<Value> {
    with_soc(app, |soc, _| {
        Ok(json!(soc.apply_retention().map_err(err)?))
    })
    .await
}

/// Emit undelivered notifications at or above the configured severity to
/// the window as in-app toasts and record each delivery attempt.
fn deliver_notifications(soc: &Soc, app: &tauri::AppHandle) {
    let min = soc
        .settings()
        .ok()
        .and_then(|s| {
            s.get("desktop_notification_min_severity")
                .and_then(|v| Severity::parse(v))
        })
        .unwrap_or(Severity::High);
    let Ok(pending) = soc.undelivered("in_app_toast", min) else {
        return;
    };
    for n in pending {
        let result = app
            .emit("soc://notification", &n)
            .map_err(|e| e.to_string());
        let _ = soc.record_delivery(&n.id, "in_app_toast", result.err().as_deref());
    }
}

struct DesktopMonitor {
    agent_id: String,
    cancel: Arc<AtomicBool>,
}

fn desktop_monitor() -> &'static Mutex<Option<DesktopMonitor>> {
    static M: OnceLock<Mutex<Option<DesktopMonitor>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(None))
}

fn desktop_monitor_running() -> bool {
    desktop_monitor()
        .lock()
        .map(|m| m.is_some())
        .unwrap_or(false)
}

/// Run the scheduler in this process while the app is open. Registered
/// as a `desktop` agent: it is never reported as background monitoring.
#[tauri::command]
pub async fn soc_desktop_monitor_start(app: tauri::AppHandle) -> Out<Value> {
    let mut guard = desktop_monitor()
        .lock()
        .map_err(|_| "monitor lock poisoned")?;
    if let Some(m) = guard.as_ref() {
        return Ok(json!({"running": true, "agent_id": m.agent_id}));
    }
    let database = db(&app)?;
    let soc = Soc::new(database.connection());
    let asset = require_local_asset(&soc)?;
    let privileged = is_privileged();
    let caps = serde_json::to_value(capabilities(privileged)).map_err(|e| e.to_string())?;
    let agent_id = soc
        .register_agent(
            &asset,
            "desktop",
            privileged,
            env!("CARGO_PKG_VERSION"),
            &caps,
        )
        .map_err(err)?;
    let cancel = Arc::new(AtomicBool::new(false));
    *guard = Some(DesktopMonitor {
        agent_id: agent_id.clone(),
        cancel: cancel.clone(),
    });
    drop(guard);
    let thread_agent = agent_id.clone();
    std::thread::spawn(move || {
        let mut failure = None;
        while !cancel.load(Ordering::Relaxed) {
            let database = match db(&app) {
                Ok(d) => d,
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            };
            let soc = Soc::new(database.connection());
            if let Err(e) = soc.heartbeat(&thread_agent) {
                failure = Some(e.to_string());
                break;
            }
            let ctx = MonitorContext {
                asset_id: &asset,
                privileged,
                cancel: &cancel,
            };
            if let Ok(runs) = monitor::run_due(&soc, &ctx) {
                if !runs.is_empty() {
                    let _ = app.emit("soc://monitor", &runs);
                }
            }
            deliver_notifications(&soc, &app);
            drop(database);
            for _ in 0..15 {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        if let Ok(database) = db(&app) {
            let _ = Soc::new(database.connection()).stop_agent(&thread_agent, failure.as_deref());
        }
        if let Ok(mut g) = desktop_monitor().lock() {
            if g.as_ref().is_some_and(|m| m.agent_id == thread_agent) {
                *g = None;
            }
        }
    });
    Ok(json!({"running": true, "agent_id": agent_id}))
}

#[tauri::command]
pub async fn soc_desktop_monitor_stop() -> Out<Value> {
    let guard = desktop_monitor()
        .lock()
        .map_err(|_| "monitor lock poisoned")?;
    if let Some(m) = guard.as_ref() {
        m.cancel.store(true, Ordering::Relaxed);
    }
    Ok(json!({"stopping": guard.is_some()}))
}
