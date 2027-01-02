//! P2.2 orchestration. Credentials remain in the short-lived in-process registry.
use crate::{with_database, AppState};
use codetwin_core::{
    autonomous_store::{AutonomousStore, Event, Session},
    Database,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
// Only the debug-assertions runtime path below builds paths from the manifest
// dir; in release the import would be unused, so gate it to match that block
// (mirrors the `#[cfg(not(debug_assertions))] use tauri::Manager` pattern).
#[cfg(debug_assertions)]
use std::path::PathBuf;
use tauri::Emitter;
#[cfg(not(debug_assertions))]
use tauri::Manager;
use web_security_testing::{
    adversarial::{self, Approval, Assessment, Plan},
    browser::{self, BrowserConfig, BrowserRuntime},
    AuthContext, ScopeConfig, ScopePolicy,
};
// Bound to the proof generation originally reviewed, never persisted or emitted.
struct BrowserProof {
    scope: ScopeConfig,
    generation: String,
}

struct Job {
    cancel: Arc<AtomicBool>,
    pending: Mutex<Option<(Assessment, Plan)>>,
    proof: Option<BrowserProof>,
}

impl Job {
    fn check(&self, db: &Database) -> Result<(), String> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err("Assessment cancelled; restart required.".into());
        }
        if let Some(proof) = &self.proof {
            let current =
                crate::scan_authorization_commands::active_scope_binding(db, &proof.scope);
            if current.as_deref() != Ok(proof.generation.as_str()) {
                self.cancel.store(true, Ordering::SeqCst);
                return Err(
                    "Authorization expired, changed or was revoked; restart required.".into(),
                );
            }
        }
        if self.cancel.load(Ordering::SeqCst) {
            return Err("Assessment cancelled; restart required.".into());
        }
        Ok(())
    }
}
fn jobs() -> &'static Mutex<BTreeMap<String, Arc<Job>>> {
    static JOBS: OnceLock<Mutex<BTreeMap<String, Arc<Job>>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
static SERIAL: AtomicU64 = AtomicU64::new(1);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub browser: BrowserConfig,
    pub contract: Option<Assessment>,
    pub environment: String,
    pub project_id: Option<String>,
    /// Explicit, anonymous-only Chromium → durable GET discovery handoff.
    #[serde(default)]
    pub durable_http_handoff: bool,
}
/// Browser and later HTTP phases must share an exact authorized origin.
/// Owner-provided synthetic contracts retain their separate mutation approval.
fn require_browser_scope(db: &Database, request: &Request) -> Result<(), String> {
    let scope = &request.browser.scope;
    let target = web_security_testing::normalize_url(&scope.target_url)
        .map_err(|error| error.to_string())?;
    if !scope.authorization_confirmed
        || !scope.allowed_subdomains.is_empty()
        || scope.allowed_hostnames.iter().any(|host| {
            !host
                .trim()
                .trim_matches('.')
                .eq_ignore_ascii_case(target.host_str().unwrap_or_default())
        })
    {
        return Err("Browser exploration requires one exact confirmed origin.".into());
    }
    if let Some(contract) = &request.contract {
        let environment_matches = matches!(
            (request.environment.as_str(), contract.environment),
            ("local", adversarial::SandboxEnvironment::Local)
                | ("staging", adversarial::SandboxEnvironment::Staging)
        );
        if !environment_matches || &contract.scope != scope || !contract.synthetic_data_confirmed {
            return Err("Browser and synthetic contract must share the exact confirmed environment and scope.".into());
        }
        crate::adversarial_commands::require_synthetic_target(db, contract)?;
    }
    match request.environment.as_str() {
        "local" => {
            if !target
                .host_str()
                .unwrap_or_default()
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            {
                return Err("Local browser assessments require a literal loopback origin.".into());
            }
        }
        "staging" if request.contract.is_some() => {}
        "staging" | "production_read_only" => {
            crate::scan_authorization_commands::require_fresh_active_scope(db, scope)?;
        }
        _ => return Err("Unsupported browser assessment environment.".into()),
    }
    Ok(())
}

fn capture_proof(db: &Database, request: &Request) -> Result<Option<BrowserProof>, String> {
    require_browser_scope(db, request)?;
    if request.environment == "local" {
        return Ok(None);
    }
    let mut scope = request.browser.scope.clone();
    if request.contract.is_some() {
        // The proof check is read-only; synthetic mutations still require
        // their separate reviewed contract approval.
        scope.allow_non_idempotent_methods = false;
    }
    let generation = crate::scan_authorization_commands::active_scope_binding(db, &scope)?;
    Ok(Some(BrowserProof { scope, generation }))
}

fn runtime(_app: &tauri::AppHandle) -> Result<BrowserRuntime, String> {
    #[cfg(not(debug_assertions))]
    let (directory, node) = {
        let name = if cfg!(windows) {
            "codetwin-browser.exe"
        } else {
            "codetwin-browser"
        };
        let node = std::env::current_exe()
            .map_err(|_| "desktop path unavailable")?
            .parent()
            .ok_or("desktop directory unavailable")?
            .join(name);
        let directory = _app
            .path()
            .resource_dir()
            .map_err(|_| "resource directory unavailable")?
            .join("resources/browser");
        (directory, node)
    };
    #[cfg(debug_assertions)]
    let (directory, node) = {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("browser-runtime");
        let suffix = if cfg!(windows) { ".exe" } else { "" };
        let node = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join(format!(
                "codetwin-browser-{}{suffix}",
                env!("TAURI_ENV_TARGET_TRIPLE")
            ));
        (directory, node)
    };
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(directory.join("manifest.json"))
            .map_err(|_| "bundled browser runtime missing; build browser sidecar")?,
    )
    .map_err(|_| "browser manifest invalid")?;
    let relative = manifest["executable"]
        .as_str()
        .ok_or("Chromium is absent from this compile-only bundle")?;
    let rel = std::path::Path::new(relative);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err("invalid Chromium bundle path".into());
    }
    let chromium = directory.join(rel);
    let engine = directory.join("engine.cjs");
    if !node.is_file() || !chromium.is_file() || !engine.is_file() {
        return Err("browser bundle is incomplete".into());
    }
    Ok(BrowserRuntime {
        node,
        engine,
        chromium: Some(chromium),
        unsandboxed_loopback_lab: false,
    })
}
fn event(
    db: &Database,
    app: &tauri::AppHandle,
    id: &str,
    kind: &str,
    data: &Value,
) -> Result<(), String> {
    let e = AutonomousStore(db).append(id, kind, data, adversarial::now_ms())?;
    let _ = app.emit("p22-event", &e);
    Ok(())
}
fn navigation_routes(report: &browser::BrowserReport) -> Vec<adversarial::InventoryRoute> {
    let mut urls = std::collections::BTreeSet::new();
    for state in &report.states {
        if let Some(url) = state["url"].as_str() {
            let route = if let Some(fragment) = state["spa_route"].as_str() {
                format!("{url}#{fragment}")
            } else {
                url.to_string()
            };
            urls.insert(route);
        }
    }
    urls.into_iter()
        .map(|url| adversarial::InventoryRoute {
            method: "BROWSER".into(),
            url,
            sources: vec!["navigation".into()],
            classifications: vec!["client_side_navigation".into()],
            observed_status: None,
        })
        .collect()
}
fn forget(id: &str) {
    if let Ok(mut j) = jobs().lock() {
        j.remove(id);
    }
}
#[tauri::command]
pub fn p22_sessions(state: tauri::State<'_, AppState>) -> Result<Vec<Session>, String> {
    with_database(&state, |db| AutonomousStore(db).list())
}
#[tauri::command]
pub fn p22_session(id: String, state: tauri::State<'_, AppState>) -> Result<Session, String> {
    with_database(&state, |db| {
        AutonomousStore(db)
            .get(&id)?
            .ok_or("assessment not found".into())
    })
}
#[tauri::command]
pub fn p22_events(
    id: String,
    after: i64,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<Event>, String> {
    with_database(&state, |db| AutonomousStore(db).events(&id, after))
}
#[tauri::command]
pub fn p22_start(
    mut request: Request,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    if !request.browser.scope.authorization_confirmed
        || !["local", "staging", "production_read_only"].contains(&request.environment.as_str())
        || serde_json::to_vec(&request.browser)
            .map_err(|e| e.to_string())?
            .len()
            > 16_384
    {
        return Err("explicit authorized browser scope required".into());
    }
    let proof = with_database(&state, |db| capture_proof(db, &request))?;
    let policy = ScopePolicy::new(request.browser.scope.clone()).map_err(|e| e.to_string())?;
    if let Some(contract) = request.contract.as_ref() {
        adversarial::assessment_digest(contract)?;
    }
    if request.durable_http_handoff {
        if request.contract.is_some()
            || !["anonymous", "logged-out"].contains(&request.browser.identity_id.as_str())
        {
            return Err("durable browser handoff is only for anonymous exploration without an identity contract".into());
        }
        crate::web_discovery_commands::strict_scope(&web_security_testing::ScanConfig {
            scope: request.browser.scope.clone(),
            checks: Default::default(),
        })?;
    }
    let runtime = runtime(&app)?;
    let auth = if let Some(a) = &request.contract {
        if request.environment == "production_read_only"
            || serde_json::to_value(&a.scope).ok()
                != serde_json::to_value(&request.browser.scope).ok()
            || serde_json::to_vec(a).map_err(|e| e.to_string())?.len() > 262_144
        {
            return Err("contract and browser must share an exact isolated scope".into());
        }
        a.identities
            .iter()
            .find(|i| i.id == request.browser.identity_id && i.synthetic)
            .ok_or("approved synthetic identity missing")?
            .auth
            .clone()
    } else {
        if !["anonymous", "logged-out"].contains(&request.browser.identity_id.as_str()) {
            return Err("authenticated exploration requires synthetic identity contract".into());
        }
        AuthContext::default()
    };
    let mut guard = jobs().lock().map_err(|_| "browser registry unavailable")?;
    if guard.len() >= 2 {
        return Err("at most two autonomous assessments may run".into());
    }
    let now = adversarial::now_ms();
    let id = format!("p22-{now}-{}", SERIAL.fetch_add(1, Ordering::SeqCst));
    let phase_budget = policy.config().max_requests / 3;
    if phase_budget < 10 {
        return Err("assessment needs a budget of at least 30 requests".into());
    }
    request.browser.scope.max_requests = phase_budget;
    if let Some(a) = &mut request.contract {
        a.scope.max_requests = phase_budget;
        a.project_id = request.project_id.clone();
    }
    let db = Database::open(&state.database_path).map_err(|e| e.to_string())?;
    AutonomousStore(&db).create(&id, &policy.target().origin().ascii_serialization(), now)?;
    let job = Arc::new(Job {
        cancel: Arc::new(AtomicBool::new(false)),
        pending: Mutex::new(None),
        proof,
    });
    guard.insert(id.clone(), job.clone());
    drop(guard);
    let weak = Arc::downgrade(&job);
    let expired_id = id.clone();
    let database_path = state.database_path.clone();
    // Independently observe proof revocation even when the browser is busy,
    // a plan is waiting for approval, or a request has not emitted progress.
    // The existing cooperative cancellation signal stops later work.
    std::thread::spawn(move || {
        let monitor_db = Database::open(database_path);
        let started = std::time::Instant::now();
        loop {
            let Some(job) = weak.upgrade() else {
                return;
            };
            let current = match &monitor_db {
                Ok(db) => job.check(db),
                Err(_) => {
                    job.cancel.store(true, Ordering::SeqCst);
                    Err("Authorization monitor unavailable.".into())
                }
            };
            if current.is_err() || started.elapsed().as_secs() >= 900 {
                if let Ok(mut pending) = job.pending.lock() {
                    if pending.take().is_some() {
                        job.cancel.store(true, Ordering::SeqCst);
                        let (status, reason) = if current.is_err() {
                            ("cancelled", "Pending plan authorization invalidated")
                        } else {
                            ("interrupted", "Synthetic identity contract expired")
                        };
                        if let Ok(db) = &monitor_db {
                            let _ = AutonomousStore(db).transition(
                                &expired_id,
                                "awaiting_approval",
                                status,
                                None,
                                None,
                                Some(reason),
                                adversarial::now_ms(),
                            );
                            let _ = AutonomousStore(db).append(
                                &expired_id,
                                status,
                                &json!({"reason":reason}),
                                adversarial::now_ms(),
                            );
                        }
                        forget(&expired_id);
                        return;
                    }
                }
                if current.is_err() {
                    return;
                }
            }
            drop(job);
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    });
    let worker_id = id.clone();
    let handoff_database_path = state.database_path.clone();
    let spawned=std::thread::Builder::new().name("codetwin-browser-supervisor".into()).spawn(move ||{
        let id=worker_id;
        let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->Result<(),String>{
            job.check(&db)?;
            require_browser_scope(&db, &request)?;
            event(&db,&app,&id,"started",&json!({"request_budget":phase_budget*3,"environment":request.environment,"identity_id":request.browser.identity_id,"remaining_budget":phase_budget*3}))?;
            let _=auth;
            let contexts=request.contract.as_ref().map(|a|a.identities.clone()).unwrap_or_default();
            job.check(&db)?;
            let mut report=browser::explore_identities(&request.browser,&runtime,&contexts,&id,job.cancel.clone(),&mut |e|event(&db,&app,&id,if e.kind=="terminal"{"browser_terminal"}else{&e.kind},&e.data))?;
            job.check(&db)?;
            AutonomousStore(&db).transition(&id,"running","running",None,Some(&json!({"browser":report})),None,adversarial::now_ms())?;
            if !["completed","partial"].contains(&report.status.as_str()) {
                AutonomousStore(&db).transition(&id,"running",&report.status,None,Some(&json!({"browser":report})),None,adversarial::now_ms())?;forget(&id);return Ok(())
            }
            job.check(&db)?;
            require_browser_scope(&db, &request)?;
            if let Some(mut assessment)=request.contract {
                assessment.browser_seeds.extend(report.seeds.iter().take(500).cloned());
                let source=crate::web_security_commands::source_endpoint_seeds_for_project(&db,assessment.project_id.as_deref(),&assessment.scope.target_url)?;
                let capacity=1000usize.saturating_sub(assessment.browser_seeds.len()+assessment.source_seeds.len());
                assessment.source_seeds.extend(source.into_iter().take(capacity));
                event(&db,&app,&id,"discovery",&json!({"action":"correlating browser, source, JavaScript and OpenAPI evidence"}))?;
                job.check(&db)?;
                let mut plan=adversarial::prepare(&assessment,job.cancel.clone())?;
                job.check(&db)?;
                for route in &mut plan.routes {
                    for source in route.sources.clone(){let canonical=if source.contains("openapi"){"openapi"}else if source.contains("javascript"){"javascript_reference"}else if source.contains("source"){"source_code"}else if source.contains("link")||source.contains("navigation"){"navigation"}else{continue};if !route.sources.iter().any(|s|s==canonical){route.sources.push(canonical.into());}}
                    if let Some(observation)=report.observations.iter().find(|o|o["status"].is_u64()&&o["method"]==route.method&&o["url"]==route.url) {route.observed_status=observation["status"].as_u64().map(|s|s as u16);}
                    route.classifications.push(if route.observed_status.is_some(){"confirmed_observable"}else{"unverified"}.into());
                }
                for hypothesis in &mut report.hypotheses {hypothesis["owner_confirmed"]=json!(assessment.workflows.iter().any(|w|w.invariants.iter().any(|i|Some(i.id.as_str())==hypothesis["rule"].as_str())));}
                plan.routes.extend(navigation_routes(&report));plan.coverage.insert("inventory/routes".into(),plan.routes.len());plan.coverage.insert("browser/navigation_states".into(),report.states.len());
                let mut stored=plan.clone();for w in &mut stored.workflows {for t in &mut w.transitions {t.body=Value::Null;}}
                let mut plan_json=serde_json::to_value(stored).map_err(|e|e.to_string())?;
                browser::sanitize_evidence(&mut plan_json,&assessment.identities.iter().map(|i|i.auth.clone()).collect::<Vec<_>>());
                let combined=json!({"browser":report,"remaining_budget":phase_budget,"hypotheses_require_confirmation":true});
                job.check(&db)?;
                if plan.tests.is_empty(){AutonomousStore(&db).transition(&id,"running",&report.status,Some(&plan_json),Some(&combined),None,adversarial::now_ms())?;forget(&id);}else{
                    let mut pending=job.pending.lock().map_err(|_|"contract registry unavailable")?;
                    job.check(&db)?;
                    *pending=Some((assessment,plan));
                    AutonomousStore(&db).transition(&id,"running","awaiting_approval",Some(&plan_json),Some(&combined),None,adversarial::now_ms())?;drop(pending);
                    event(&db,&app,&id,"approval_required",&json!({"action":"Review the discovered plan; synthetic state changes require explicit approval"}))?;
                }
            }else if request.durable_http_handoff {
                // No synthetic contract or auth context is allowed in this
                // branch. Only redaction-stable, response-backed GET seeds may
                // leave the ephemeral Chromium supervisor.
                let mut scope=request.browser.scope.clone();
                scope.active_testing=false;
                scope.allow_non_idempotent_methods=false;
                scope.enable_timing_probes=false;
                job.check(&db)?;
                let grant = match &job.proof {
                    Some(proof) => crate::web_discovery_commands::DiscoveryGrant::Public(proof.generation.clone()),
                    None => crate::web_discovery_commands::DiscoveryGrant::Loopback,
                };
                let handoff = crate::web_discovery_commands::start_browser_http_handoff(
                    &db,
                    &id,
                    &web_security_testing::ScanConfig { scope, checks: Default::default() },
                    request.project_id.as_deref(),
                    &report.seeds,
                    report.status != "completed" || !report.cleaned_up
                        || report.seeds.len() >= 500,
                    &grant,
                )?;
                if let Err(reason) = job.check(&db) {
                    let _ = codetwin_core::web_discovery_queue::WebDiscoveryQueue::new(&db)
                        .cancel(&handoff.scan_id);
                    return Err(reason);
                }
                event(&db,&app,&id,"browser_http_handoff",&json!({
                    "scan_id":handoff.scan_id,
                    "browser_candidates":handoff.browser_candidates,
                    "safe_browser_gets":handoff.browser_accepted,
                    "rejected_browser_gets":handoff.browser_rejected,
                    "mode":"anonymous_read_only_get_discovery",
                }))?;
                let terminal=report.status.clone();
                let handoff_scan_id=handoff.scan_id.clone();
                let plan=json!({
                    "digest":"","created_ms":adversarial::now_ms(),
                    "routes":[],"workflows":[],"tests":[],
                    "coverage":{
                        "browser_observed":report.observations.len(),
                        "browser_safe_get_seeds":handoff.browser_accepted,
                        "http_discovery_scan_id":handoff.scan_id
                    },
                    "uncertainty":report.uncertainty.clone(),
                });
                AutonomousStore(&db).transition(
                    &id,"running",&terminal,Some(&plan),
                    Some(&json!({
                        "browser":report,
                        "http_handoff":handoff,
                        "unverified":"Durable anonymous HTTP discovery is running separately; it does not verify active vulnerabilities or business logic."
                    })),
                    None,adversarial::now_ms(),
                )?;
                if job.check(&db).is_err() {
                    let _ = codetwin_core::web_discovery_queue::WebDiscoveryQueue::new(&db)
                        .cancel(&handoff_scan_id);
                    let _ = event(&db,&app,&id,"browser_http_handoff_cancelled",&json!({
                        "scan_id":handoff_scan_id,
                        "reason":"browser authorization or cancellation changed before launch"
                    }));
                } else {
                    crate::web_discovery_commands::launch(
                        handoff_database_path.clone(),handoff_scan_id,grant,
                    )?;
                }
                forget(&id);
            }else{
                let mut scope=request.browser.scope.clone();scope.active_testing=false;scope.allow_non_idempotent_methods=false;
                let mut seeds=report.seeds.clone();seeds.extend(crate::web_security_commands::source_endpoint_seeds_for_project(&db,request.project_id.as_deref(),&scope.target_url)?.into_iter().take(500));
                event(&db,&app,&id,"discovery",&json!({"action":"Correlating browser observations with source, JavaScript and OpenAPI; passive checks only"}))?;
                job.check(&db)?;
                let scan=web_security_testing::run_authorized_scan_with_seeds(&web_security_testing::ScanConfig {scope,checks:Default::default()},&AuthContext::default(),None,&seeds,job.cancel.clone(),|p|{let _=event(&db,&app,&id,"passive",&json!({"routes":p.endpoints_discovered,"requests_completed":p.requests_performed,"findings_observed":p.findings_observed}));}).map_err(|e|e.to_string())?;
                job.check(&db)?;
                let mut safe_findings=serde_json::to_value(&scan.findings).map_err(|e|e.to_string())?;
                if let Some(findings)=safe_findings.as_array_mut(){for finding in findings {if let Some(evidence)=finding["evidence"].as_array_mut(){for e in evidence{if let Some(metadata)=e["response_metadata"].as_object_mut(){metadata.remove("body_excerpt");}}}}}
                browser::sanitize_evidence(&mut safe_findings,&[]);
                let mut routes:Vec<_>=scan.endpoints.iter().map(|e|json!({"method":e.method,"url":e.url,"sources":[e.source],"classifications":[if e.status_code.is_some(){"confirmed_observable"}else{"unverified"}],"observed_status":e.status_code})).collect();
                routes.extend(navigation_routes(&report).into_iter().map(|r|serde_json::to_value(r).unwrap_or(Value::Null)));
                let mut plan=json!({"digest":"", "created_ms":adversarial::now_ms(),"routes":routes,"workflows":[],"tests":[],"coverage":{"browser_observed":report.observations.len(),"passive_requests":scan.requests_performed},"uncertainty":report.uncertainty});browser::sanitize_evidence(&mut plan,&[]);
                job.check(&db)?;
                AutonomousStore(&db).transition(&id,"running",&report.status,Some(&plan),Some(&json!({"browser":report,"scanner":{"findings":safe_findings,"requests_performed":scan.requests_performed},"unverified":"No owner authorization matrix or business invariants supplied; observed role/workflow hypotheses are not verified security findings"})),None,adversarial::now_ms())?;forget(&id);
            }
            Ok(())
        }));
        if !matches!(outcome,Ok(Ok(()))) {let terminal=if job.cancel.load(Ordering::SeqCst){"cancelled"}else{"failed"};let _=AutonomousStore(&db).transition(&id,"running",terminal,None,None,Some("Browser pipeline failed; inspect persisted events; no automatic replay"),adversarial::now_ms());let _=event(&db,&app,&id,terminal,&json!({"reason":"browser pipeline stopped"}));forget(&id);}
    });
    if spawned.is_err() {
        forget(&id);
        with_database(&state, |db| {
            AutonomousStore(db).transition(
                &id,
                "running",
                "failed",
                None,
                None,
                Some("Worker could not start"),
                adversarial::now_ms(),
            )
        })?;
        return Err("browser worker could not start".into());
    }
    Ok(id)
}
#[tauri::command]
pub fn p22_approve(
    id: String,
    approval: Approval,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let job = jobs()
        .lock()
        .map_err(|_| "registry unavailable")?
        .get(&id)
        .cloned()
        .ok_or("contract was discarded; restart assessment")?;
    let mut pending = job.pending.lock().map_err(|_| "contract unavailable")?;
    let (assessment, plan) = pending.as_ref().ok_or("no pending test plan")?;
    if approval.digest != plan.digest
        || approval.expires_ms <= adversarial::now_ms()
        || approval.expires_ms > adversarial::now_ms() + 900_000
    {
        return Err("stale or mismatched approval".into());
    }
    let db = Database::open(&state.database_path).map_err(|e| e.to_string())?;
    job.check(&db)?;
    crate::adversarial_commands::require_synthetic_target(&db, assessment)?;
    AutonomousStore(&db).transition(
        &id,
        "awaiting_approval",
        "testing",
        None,
        None,
        None,
        adversarial::now_ms(),
    )?;
    let (assessment, plan) = pending.take().unwrap();
    drop(pending);
    let worker_id = id.clone();
    let spawned=std::thread::Builder::new().name("codetwin-browser-test-worker".into()).spawn(move ||{
        let id=worker_id;let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->Result<(),String>{
            job.check(&db)?;
            crate::adversarial_commands::require_synthetic_target(&db, &assessment)?;
            let mut results=Vec::new();let mut findings_emitted=0;
            let report=adversarial::execute_with_progress(&assessment,&plan,&approval,&id,job.cancel.clone(),&mut |result,findings,requests_used|{
                job.check(&db)?;
                results.push(result.clone());
                for finding in findings.iter().skip(findings_emitted){event(&db,&app,&id,"finding",&serde_json::to_value(finding).map_err(|e|e.to_string())?)?;}findings_emitted=findings.len();
                event(&db,&app,&id,if plan.tests.iter().find(|t|t.id==result.test_id).is_some_and(|t|t.workflow_id.is_some()){"workflow"}else{"authorization"},&json!({"test_id":result.test_id,"status":result.status,"identity_id":result.identity_id,"requests_completed":requests_used,"findings_confirmed":findings.len(),"reason":result.reason}))?;
                let mut saved=AutonomousStore(&db).get(&id)?.and_then(|s|s.report).unwrap_or(json!({}));saved["tests"]=json!({"results":results,"findings":findings,"requests_used":requests_used});
                AutonomousStore(&db).transition(&id,"testing","testing",None,Some(&saved),None,adversarial::now_ms())
            })?;
            job.check(&db)?;
            let mut saved=AutonomousStore(&db).get(&id)?.and_then(|s|s.report).unwrap_or(json!({}));saved["tests"]=serde_json::to_value(&report).map_err(|e|e.to_string())?;
            let terminal=if report.status=="completed"&&saved.pointer("/browser/status").and_then(Value::as_str)==Some("partial"){"partial"}else{&report.status};
            AutonomousStore(&db).transition(&id,"testing",terminal,None,Some(&saved),None,adversarial::now_ms())?;event(&db,&app,&id,"completed",&json!({"status":terminal,"findings_confirmed":report.findings.len()}))?;Ok(())
        }));
        if !matches!(outcome,Ok(Ok(()))) {let terminal=if job.cancel.load(Ordering::SeqCst){"cancelled"}else{"failed"};let _=AutonomousStore(&db).transition(&id,"testing",terminal,None,None,Some("Adversarial test worker stopped; partial evidence retained"),adversarial::now_ms());let _=event(&db,&app,&id,terminal,&json!({"reason":"test worker stopped"}));}forget(&id);
    });
    if spawned.is_err() {
        forget(&id);
        with_database(&state, |db| {
            AutonomousStore(db).transition(
                &id,
                "testing",
                "failed",
                None,
                None,
                Some("Test worker could not start"),
                adversarial::now_ms(),
            )
        })?;
        return Err("test worker could not start".into());
    }
    Ok(())
}
#[tauri::command]
pub fn p22_cancel(id: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let job = jobs()
        .lock()
        .map_err(|_| "registry unavailable")?
        .get(&id)
        .cloned()
        .ok_or("assessment not running")?;
    job.cancel.store(true, Ordering::SeqCst);
    if let Ok(mut p) = job.pending.lock() {
        if p.take().is_some() {
            with_database(&state, |db| {
                AutonomousStore(db).transition(
                    &id,
                    "awaiting_approval",
                    "cancelled",
                    None,
                    None,
                    None,
                    adversarial::now_ms(),
                )
            })?;
            forget(&id);
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn p22_save_report(
    id: String,
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let database = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        use sha2::{Digest,Sha256};
        let db=Database::open(database).map_err(|e|e.to_string())?;
        let store=AutonomousStore(&db);let session=store.get(&id)?.ok_or("assessment missing")?;
        let mut events=Vec::new();let mut cursor=0;
        loop {let page=store.events(&id,cursor)?;if page.is_empty(){break}cursor=page.last().unwrap().seq;events.extend(page);}
        let findings=session.report.as_ref().and_then(|r|r.pointer("/tests/findings")).and_then(Value::as_array).cloned().unwrap_or_default();
        let remediation:Vec<_>=findings.iter().map(|f|{
            let rule=f["rule"].as_str().unwrap_or_default();
            let fix=if rule.contains("cashback")||rule.contains("payment"){ "Validate a settled synthetic transaction server-side before crediting cashback; commit state and reward atomically." }
                else if rule.contains("once")||rule.contains("replay"){ "Enforce an idempotency key and a unique reward-per-transaction constraint in the backend." }
                else if rule.contains("authorization")||rule.contains("admin"){ "Enforce role and tenant ownership on every backend operation independently of the frontend." }
                else { "Enforce the owner-confirmed workflow prerequisites and transaction state atomically, then retest the synthetic case." };
            json!({"finding_id":f["id"],"recommendation":fix,"requires_owner_review":true})
        }).collect();
        let evidence=json!({"schema":"codetwin-p22-evidence-v1","session":session,"events":events,"remediation":remediation});
        let bytes=serde_json::to_vec_pretty(&evidence).map_err(|e|e.to_string())?;
        let envelope=json!({"sha256":format!("{:x}",Sha256::digest(&bytes)),"assessment":evidence});
        std::fs::write(path,serde_json::to_vec_pretty(&envelope).map_err(|e|e.to_string())?).map_err(|_|"assessment report could not be saved".to_string())
    }).await.map_err(|_|"report export worker failed".to_string())?
}

#[cfg(test)]
mod browser_scope_tests {
    use super::*;
    use endpoint_security::util::now_ms;

    fn request() -> Request {
        let assessment: Assessment = serde_json::from_str(include_str!(
            "../../../../fixtures/p25-laravel-lab/contract-ownership.json"
        ))
        .unwrap();
        Request {
            browser: BrowserConfig {
                scope: assessment.scope,
                identity_id: "anonymous".into(),
                max_pages: 2,
                max_states: 2,
                duration_ms: 1000,
                headless: true,
            },
            contract: None,
            environment: "local".into(),
            project_id: None,
            durable_http_handoff: false,
        }
    }

    #[test]
    fn browser_requires_exact_origin_and_current_proof_for_public_phases() {
        let db = Database::open_in_memory().unwrap();
        let mut request = request();
        assert!(require_browser_scope(&db, &request).is_ok());
        request
            .browser
            .scope
            .allowed_hostnames
            .push("other.example.com".into());
        assert!(require_browser_scope(&db, &request).is_err());
        request.browser.scope.allowed_hostnames.clear();
        request.environment = "production_read_only".into();
        request.browser.scope.target_url = "https://example.com/api/".into();
        request.browser.scope.allow_private_networks = false;
        request.browser.scope.allow_non_idempotent_methods = false;
        assert!(require_browser_scope(&db, &request).is_err());
        let now = now_ms();
        db.connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms) VALUES('test','example.com','fixture','verified',?1,?1)",
                rusqlite::params![now],
            )
            .unwrap();
        assert!(require_browser_scope(&db, &request).is_ok());
        db.connection()
            .execute(
                "UPDATE scan_authorizations SET verified_ms=0 WHERE id='test'",
                [],
            )
            .unwrap();
        assert!(require_browser_scope(&db, &request).is_err());
    }

    fn public_request() -> Request {
        let mut request = request();
        request.environment = "production_read_only".into();
        request.browser.scope.target_url = "https://example.com/api/".into();
        request.browser.scope.allowed_hostnames.clear();
        request.browser.scope.allow_private_networks = false;
        request.browser.scope.allow_non_idempotent_methods = false;
        request
    }

    fn job(proof: Option<BrowserProof>) -> Job {
        Job {
            cancel: Arc::new(AtomicBool::new(false)),
            pending: Mutex::new(None),
            proof,
        }
    }

    #[test]
    fn browser_job_rejects_reverified_proof_generation() {
        let db = Database::open_in_memory().unwrap();
        let request = public_request();
        let now = now_ms();
        db.connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms) VALUES('test','example.com','fixture','verified',?1,?1)",
                rusqlite::params![now],
            )
            .unwrap();
        let running = job(capture_proof(&db, &request).unwrap());
        assert!(running.check(&db).is_ok());

        // Simulate revocation followed by verified renewal between polls.
        db.connection()
            .execute(
                "UPDATE scan_authorizations SET token='rotated' WHERE id='test'",
                [],
            )
            .unwrap();
        assert!(require_browser_scope(&db, &request).is_ok());
        assert!(running.check(&db).is_err());
        assert!(running.cancel.load(Ordering::SeqCst));
        let replacement = job(capture_proof(&db, &request).unwrap());
        assert!(replacement.check(&db).is_ok());
    }

    #[test]
    fn browser_job_cancellation_is_sticky_even_for_local_runs() {
        let db = Database::open_in_memory().unwrap();
        let proof = capture_proof(&db, &request()).unwrap();
        assert!(proof.is_none());
        let running = job(proof);
        assert!(running.check(&db).is_ok());
        running.cancel.store(true, Ordering::SeqCst);
        assert!(running.check(&db).is_err());
        assert!(running.check(&db).is_err());
    }

    #[test]
    fn browser_job_fails_closed_when_proof_expires() {
        let db = Database::open_in_memory().unwrap();
        let request = public_request();
        let now = now_ms();
        db.connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms) VALUES('test','example.com','fixture','verified',?1,?1)",
                rusqlite::params![now],
            )
            .unwrap();
        let running = job(capture_proof(&db, &request).unwrap());
        db.connection()
            .execute(
                "UPDATE scan_authorizations SET verified_ms=0 WHERE id='test'",
                [],
            )
            .unwrap();
        assert!(running.check(&db).is_err());
        assert!(running.cancel.load(Ordering::SeqCst));
    }
}
