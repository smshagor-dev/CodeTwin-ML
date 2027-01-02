use crate::{with_database, AppState};
use codetwin_core::adversarial_store::AdversarialEvent;
use codetwin_core::{
    adversarial_store::{AdversarialSession, AdversarialSessionSummary, AdversarialStore},
    security_trace::{
        ProjectTraces, RemediationPlan, RuntimeReport, SecurityTraceService, TraceOptions, TraceRun,
    },
    Database,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
use web_security_testing::{
    adversarial::{self, Approval, Assessment, ConcurrencySpec, Intelligence, Plan, Report},
    SourceEndpointSeed,
};

type Runs = Mutex<BTreeMap<String, Arc<AtomicBool>>>;
fn runs() -> &'static Runs {
    static RUNS: OnceLock<Runs> = OnceLock::new();
    RUNS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
static SERIAL: AtomicU64 = AtomicU64::new(1);

/// Staging network operations require both synthetic contract confirmation and
/// a current verified origin. The generic read-only gate is used only to
/// validate proof and scope here; state changes retain their separate approval.
pub(crate) fn require_synthetic_target(
    db: &Database,
    assessment: &Assessment,
) -> Result<(), String> {
    if !assessment.synthetic_data_confirmed || !assessment.scope.authorization_confirmed {
        return Err("Confirm isolated synthetic data and authorization.".into());
    }
    if matches!(
        assessment.environment,
        adversarial::SandboxEnvironment::Staging
    ) {
        let mut proof_scope = assessment.scope.clone();
        proof_scope.allow_non_idempotent_methods = false;
        crate::scan_authorization_commands::require_fresh_active_scope(db, &proof_scope)?;
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Prepared {
    pub session: AdversarialSession,
    pub effective_source_seeds: Vec<SourceEndpointSeed>,
}

#[tauri::command]
pub async fn p2_prepare(
    mut assessment: Assessment,
    state: tauri::State<'_, AppState>,
) -> Result<Prepared, String> {
    let seeds = with_database(&state, |d| {
        require_synthetic_target(d, &assessment)?;
        crate::web_security_commands::source_endpoint_seeds_for_project(
            d,
            assessment.project_id.as_deref(),
            &assessment.scope.target_url,
        )
    })?;
    let mut source_truncated = false;
    let mut bytes = serde_json::to_vec(&assessment)
        .map_err(|e| e.to_string())?
        .len();
    for seed in seeds {
        if !assessment.source_seeds.contains(&seed) {
            let extra = serde_json::to_vec(&seed).map_err(|e| e.to_string())?.len() + 1;
            if assessment.source_seeds.len() + assessment.browser_seeds.len() >= 1000
                || bytes + extra > 261_000
            {
                source_truncated = true;
                break;
            }
            bytes += extra;
            assessment.source_seeds.push(seed);
        }
    }
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let db = Database::open(path).map_err(|e| e.to_string())?;
        require_synthetic_target(&db, &assessment)?;
        let mut plan = adversarial::prepare(&assessment, Arc::new(AtomicBool::new(false)))?;
        if source_truncated {
            plan.uncertainty.push(
                "Indexed source-route seeds were truncated to the assessment size/count budget"
                    .into(),
            );
        }
        // Payloads and transport credentials stay in the owner's in-memory contract.
        // Reproduction uses that contract + the persisted deterministic case identifier.
        for w in &mut plan.workflows {
            for t in &mut w.transitions {
                t.body = Value::Null;
            }
        }
        let policy = web_security_testing::ScopePolicy::new(assessment.scope.clone())
            .map_err(|e| e.to_string())?;
        let now = adversarial::now_ms();
        let session = AdversarialSession {
            id: format!("p2-{now}-{}", SERIAL.fetch_add(1, Ordering::SeqCst)),
            project_id: assessment.project_id.clone(),
            target_origin: policy.target().origin().ascii_serialization(),
            plan_digest: plan.digest.clone(),
            status: "prepared".into(),
            created_ms: now,
            updated_ms: now,
            plan: serde_json::to_value(plan).map_err(|e| e.to_string())?,
            report: None,
            error: None,
        };
        AdversarialStore::new(&db).create(&session)?;
        Ok(Prepared {
            session,
            effective_source_seeds: assessment.source_seeds,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn p2_sessions(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<AdversarialSessionSummary>, String> {
    with_database(&state, |d| AdversarialStore::new(d).summaries())
}

#[tauri::command]
pub fn p2_session(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<AdversarialSession, String> {
    with_database(&state, |d| {
        let store = AdversarialStore::new(d);
        let session = store.get(&id)?.ok_or("P2 session not found")?;
        if session.status == "running"
            && !runs()
                .lock()
                .map_err(|_| "P2 registry unavailable")?
                .contains_key(&id)
        {
            store.finish(
                &id,
                "interrupted",
                None,
                Some("Worker ended before final evidence persistence; no automatic replay"),
                adversarial::now_ms(),
            )?;
            return store.get(&id)?.ok_or("P2 session not found".into());
        }
        Ok(session)
    })
}

#[tauri::command]
pub fn p2_cancel(id: String) -> Result<(), String> {
    let guard = runs().lock().map_err(|_| "P2 registry unavailable")?;
    let flag = guard
        .get(&id)
        .ok_or("session is not executing in this process")?;
    flag.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn p2_run(
    id: String,
    assessment: Assessment,
    approval: Approval,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let session = with_database(&state, |d| AdversarialStore::new(d).get(&id))?
        .ok_or("P2 session not found")?;
    if session.plan_digest != approval.digest || approval.expires_ms < adversarial::now_ms() {
        return Err("plan approval is stale".into());
    }
    let plan: Plan = serde_json::from_value(session.plan).map_err(|e| e.to_string())?;
    let worker_db = Database::open(&state.database_path).map_err(|e| e.to_string())?;
    require_synthetic_target(&worker_db, &assessment)?;
    let flag = Arc::new(AtomicBool::new(false));
    {
        let mut guard = runs().lock().map_err(|_| "P2 registry unavailable")?;
        if guard.len() >= 2 || guard.contains_key(&id) {
            return Err("at most two independent P2 sessions may run".into());
        }
        guard.insert(id.clone(), flag.clone());
    }
    if let Err(e) = with_database(&state, |d| {
        AdversarialStore::new(d).start(&id, &approval.digest, adversarial::now_ms())
    }) {
        if let Ok(mut g) = runs().lock() {
            g.remove(&id);
        }
        return Err(e);
    }
    let worker_id = id.clone();
    let spawned=std::thread::Builder::new().name("codetwin-p2-worker".into()).spawn(move || {
        let id=worker_id;
        {
            let store = AdversarialStore::new(&worker_db);
            let mut results = Vec::new();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                adversarial::execute_with_progress(
                    &assessment,
                    &plan,
                    &approval,
                    &id,
                    flag,
                    &mut |r, findings, requests_used| {
                        results.push(r.clone());
                        store.progress(&id,&json!({"results":results,"findings":findings,"requests_used":requests_used}),adversarial::now_ms())
                    },
                )
            }));
            match outcome {
                Ok(Ok(report)) => {
                    let value = serde_json::to_value(&report).ok();
                    let _ = store.finish(
                        &id,
                        &report.status,
                        value.as_ref(),
                        None,
                        adversarial::now_ms(),
                    );
                }
                Ok(Err(error)) => {
                    let _ = store.finish(&id, "failed", None, Some(&error), adversarial::now_ms());
                }
                Err(_) => {
                    let _ = store.finish(
                        &id,
                        "failed",
                        None,
                        Some("P2 worker stopped unexpectedly; no automatic replay"),
                        adversarial::now_ms(),
                    );
                }
            }
        }
        if let Ok(mut g) = runs().lock() {
            g.remove(&id);
        }
    });
    if spawned.is_err() {
        let _ = with_database(&state, |d| {
            AdversarialStore::new(d).finish(
                &id,
                "failed",
                None,
                Some("P2 worker could not be started"),
                adversarial::now_ms(),
            )
        });
        if let Ok(mut g) = runs().lock() {
            g.remove(&id);
        }
        return Err("P2 worker could not be started".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct P23View {
    pub intelligence: Option<Value>,
    pub verification: Option<Value>,
    pub concurrency: Vec<Value>,
}

fn session_inputs(
    path: &std::path::Path,
    id: &str,
    assessment: &Assessment,
) -> Result<(Plan, Option<Report>), String> {
    let db = Database::open(path).map_err(|e| e.to_string())?;
    let session = AdversarialStore::new(&db)
        .get(id)?
        .ok_or("P2 session not found")?;
    if adversarial::assessment_digest(assessment)? != session.plan_digest {
        return Err("owner contract does not match the prepared session".into());
    }
    let plan: Plan = serde_json::from_value(session.plan).map_err(|e| e.to_string())?;
    let report = match session.report {
        Some(r) if ["completed", "partial"].contains(&session.status.as_str()) => {
            Some(serde_json::from_value(r).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    Ok((plan, report))
}

/// Extends each remediation with source-index evidence: browser observation, route,
/// handler, data-operation candidates and table definitions, each with provenance.
fn attach_evidence(db: &Database, project_id: Option<&str>, plan: &Plan, intel: &mut Intelligence) {
    // Both sides are normalized absolute URLs from the same plan; compare their paths.
    let path_of = |u: &str| {
        u.split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
            .map(|p| p.split(['?', '#']).next().unwrap_or(p).to_string())
    };
    for r in &mut intel.remediation {
        let Some(record) = intel.records.iter().find(|x| x.test_id == r.test_id) else {
            continue;
        };
        let sources: Vec<String> = plan
            .routes
            .iter()
            .filter(|x| x.method == record.method && path_of(&x.url) == path_of(&record.route))
            .flat_map(|x| x.sources.clone())
            .collect();
        match codetwin_core::evidence_trail::evidence_trail(
            db,
            project_id,
            &record.method,
            &record.route,
            &sources,
        ) {
            Ok(trail) => {
                r.evidence = trail
                    .links
                    .into_iter()
                    .map(|l| adversarial::EvidenceLink {
                        kind: l.kind,
                        label: l.label,
                        location: l.location,
                        provenance: l.provenance,
                        confidence: l.confidence,
                    })
                    .collect();
                r.evidence_limitations = trail.limitations;
            }
            Err(e) => r.evidence_limitations = vec![format!("evidence trail unavailable: {e}")],
        }
    }
}

/// Registers a cancellable P2.3 worker under the session id; removed on drop.
struct Registration(String);
impl Registration {
    fn new(id: &str) -> Result<(Self, Arc<AtomicBool>), String> {
        let flag = Arc::new(AtomicBool::new(false));
        let mut guard = runs().lock().map_err(|_| "P2 registry unavailable")?;
        if guard.contains_key(id) {
            return Err("session is already executing".into());
        }
        guard.insert(id.to_string(), flag.clone());
        Ok((Self(id.to_string()), flag))
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut g) = runs().lock() {
            g.remove(&self.0);
        }
    }
}

/// Independently reproduces failed cases, then persists evidence-graded intelligence.
#[tauri::command]
pub async fn p23_verify(
    id: String,
    assessment: Assessment,
    approval: Approval,
    state: tauri::State<'_, AppState>,
) -> Result<Intelligence, String> {
    let path = state.database_path.clone();
    let (registration, flag) = Registration::new(&id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _registration = registration;
        let (plan, report) = session_inputs(&path, &id, &assessment)?;
        let report = report.ok_or("run the assessment to completion before verification")?;
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        require_synthetic_target(&db, &assessment)?;
        let store = AdversarialStore::new(&db);
        let failed = adversarial::failed_cases(&report);
        let verification = if failed.is_empty() {
            None
        } else {
            store.event(
                &id,
                "verify",
                &format!("independently reproducing {} failed cases", failed.len()),
                adversarial::now_ms(),
            )?;
            let v = adversarial::execute_selected(
                &assessment,
                &plan,
                &approval,
                &format!("{id}-verify"),
                flag,
                &failed,
            )?;
            store.event(
                &id,
                "verify",
                &format!(
                    "reproduction finished: {} findings, {} requests",
                    v.findings.len(),
                    v.requests_used
                ),
                adversarial::now_ms(),
            )?;
            Some(v)
        };
        let mut intel = adversarial::analyze(
            &assessment,
            &plan,
            Some(&report),
            verification.as_ref(),
            Vec::new(),
        );
        let project_id = store.get(&id)?.and_then(|s| s.project_id);
        attach_evidence(&db, project_id.as_deref(), &plan, &mut intel);
        let verification = verification
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        store.save_intelligence(
            &id,
            &serde_json::to_value(&intel).map_err(|e| e.to_string())?,
            verification.as_ref(),
            adversarial::now_ms(),
        )?;
        store.event(
            &id,
            "report",
            &format!(
                "verdicts {}",
                serde_json::to_string(&intel.verdicts).unwrap_or_default()
            ),
            adversarial::now_ms(),
        )?;
        Ok(intel)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn p23_intelligence(id: String, state: tauri::State<'_, AppState>) -> Result<P23View, String> {
    with_database(&state, |d| p23_view(&AdversarialStore::new(d), &id))
}

fn p23_view(store: &AdversarialStore<'_>, id: &str) -> Result<P23View, String> {
    let (intelligence, verification) = store
        .intelligence(id)?
        .map_or((None, None), |(i, v)| (Some(i), v));
    Ok(P23View {
        intelligence,
        verification,
        concurrency: store.concurrency_runs(id)?,
    })
}

#[cfg(test)]
mod p23_tests {
    use super::*;

    #[test]
    fn browser_session_choices_are_same_origin_with_observations_only() {
        let db = Database::open_in_memory().unwrap();
        let s = codetwin_core::autonomous_store::AutonomousStore(&db);
        let report = |n: usize| {
            json!({"browser": {"observations": (0..n)
                .map(|i| json!({"auth_context_id": if i % 2 == 0 { "regular" } else { "admin" }}))
                .collect::<Vec<_>>()}})
        };
        for (id, origin, obs) in [
            ("p22-match", "http://127.0.0.1:9", 3),
            ("p22-empty", "http://127.0.0.1:9", 0),
            ("p22-other", "http://127.0.0.1:8", 2),
        ] {
            s.create(id, origin, 1).unwrap();
            s.transition(
                id,
                "running",
                "completed",
                None,
                Some(&report(obs)),
                None,
                2,
            )
            .unwrap();
        }
        let choices = browser_session_choices(&db, "http://127.0.0.1:9").unwrap();
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].id, "p22-match");
        assert_eq!(choices[0].observations, 3);
        assert_eq!(choices[0].identities, vec!["admin", "regular"]);
        assert!(browser_session_choices(&db, "http://127.0.0.1:7")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn p23_view_always_serializes_every_section() {
        let db = Database::open_in_memory().unwrap();
        let store = AdversarialStore::new(&db);
        store
            .create(&AdversarialSession {
                id: "p2-shape".into(),
                project_id: None,
                target_origin: "http://127.0.0.1:1".into(),
                plan_digest: "d".into(),
                status: "prepared".into(),
                created_ms: 1,
                updated_ms: 1,
                plan: json!({"tests":[]}),
                report: None,
                error: None,
            })
            .unwrap();
        let empty = serde_json::to_value(p23_view(&store, "p2-shape").unwrap()).unwrap();
        assert_eq!(
            empty,
            json!({"intelligence": null, "verification": null, "concurrency": []})
        );
        store
            .save_intelligence("p2-shape", &json!({"records": []}), None, 2)
            .unwrap();
        let v = serde_json::to_value(p23_view(&store, "p2-shape").unwrap()).unwrap();
        assert_eq!(v["concurrency"], json!([]));
        assert!(v.get("verification").is_some_and(Value::is_null));
    }
}

#[tauri::command]
pub fn p23_events(
    id: String,
    after: i64,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<AdversarialEvent>, String> {
    with_database(&state, |d| AdversarialStore::new(d).events(&id, after))
}

#[tauri::command]
pub async fn p23_concurrency(
    id: String,
    assessment: Assessment,
    approval: Approval,
    spec: ConcurrencySpec,
    state: tauri::State<'_, AppState>,
) -> Result<Value, String> {
    let path = state.database_path.clone();
    let (registration, flag) = Registration::new(&id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _registration = registration;
        let (plan, _) = session_inputs(&path, &id, &assessment)?;
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        require_synthetic_target(&db, &assessment)?;
        let store = AdversarialStore::new(&db);
        let run_id = format!(
            "cc-{}-{}",
            adversarial::now_ms(),
            SERIAL.fetch_add(1, Ordering::SeqCst)
        );
        store.event(
            &id,
            "concurrency",
            &format!(
                "{run_id}: {} workers x {} rounds on {}/{}",
                spec.workers, spec.rounds, spec.workflow_id, spec.transition_id
            ),
            adversarial::now_ms(),
        )?;
        let result =
            adversarial::run_concurrency(&assessment, &plan, &approval, &run_id, &spec, flag)?;
        let value = serde_json::to_value(&result).map_err(|e| e.to_string())?;
        let verdict = value["verdict"]
            .as_str()
            .unwrap_or("inconclusive")
            .to_string();
        store.save_concurrency(&run_id, &id, &verdict, &value, adversarial::now_ms())?;
        store.event(
            &id,
            "concurrency",
            &format!(
                "{run_id}: verdict {verdict} ({} requests)",
                result.requests_used
            ),
            adversarial::now_ms(),
        )?;
        Ok(value)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Plans a session's P2.7 relationship policy: effective-permission matrix, graph,
/// cases and lifecycle probes. Read-only; nothing is sent to the target.
#[tauri::command]
pub fn p27_access_plan(
    id: String,
    assessment: Assessment,
    state: tauri::State<'_, AppState>,
) -> Result<adversarial::AccessPlan, String> {
    session_inputs(&state.database_path, &id, &assessment)?;
    adversarial::access_plan(&assessment, adversarial::now_ms())
}

/// Executes an approved access plan for a prepared session and persists the plan, report
/// and coverage (or the error) so the evidence survives restarts.
#[tauri::command]
pub async fn p27_access_run(
    id: String,
    assessment: Assessment,
    plan: adversarial::AccessPlan,
    approval: Approval,
    state: tauri::State<'_, AppState>,
) -> Result<Value, String> {
    let path = state.database_path.clone();
    session_inputs(&path, &id, &assessment)?;
    let (registration, flag) = Registration::new(&id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _registration = registration;
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        require_synthetic_target(&db, &assessment)?;
        let store = AdversarialStore::new(&db);
        let run_id = format!(
            "ac-{}-{}",
            adversarial::now_ms(),
            SERIAL.fetch_add(1, Ordering::SeqCst)
        );
        let plan_value = serde_json::to_value(&plan).map_err(|e| e.to_string())?;
        store.event(
            &id,
            "access",
            &format!(
                "{run_id}: {} policy cases, {} lifecycle changes",
                plan.cases.len(),
                plan.lifecycle.len()
            ),
            adversarial::now_ms(),
        )?;
        let mut done = 0usize;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            adversarial::execute_access(&assessment, &plan, &approval, &id, flag, &mut |r, _| {
                done += 1;
                if r.status == "failed" || done.is_multiple_of(25) {
                    store.event(
                        &id,
                        "access",
                        &format!("{run_id}: {done} results; {} {} on {}", r.case_id, r.status, r.resource),
                        adversarial::now_ms(),
                    )?;
                }
                Ok(())
            })
        }));
        let (status, report, error) = match outcome {
            Ok(Ok(report)) => {
                let coverage = adversarial::access_coverage(&assessment, &plan, Some(&report));
                let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                value["coverage"] = serde_json::to_value(coverage).map_err(|e| e.to_string())?;
                (report.status.clone(), Some(value), None)
            }
            Ok(Err(e)) => ("failed".to_string(), None, Some(e)),
            Err(_) => (
                "failed".to_string(),
                None,
                Some("access worker stopped unexpectedly; no automatic replay".to_string()),
            ),
        };
        let findings = report
            .as_ref()
            .and_then(|r| r["findings"].as_array().map(Vec::len))
            .unwrap_or(0);
        let error = error.map(|e| e.chars().take(2048).collect::<String>());
        store.save_access_run(
            &run_id,
            &id,
            &status,
            findings,
            &plan_value,
            report.as_ref(),
            error.as_deref(),
            adversarial::now_ms(),
        )?;
        store.event(
            &id,
            "access",
            &format!("{run_id}: {status}, {findings} finding(s)"),
            adversarial::now_ms(),
        )?;
        Ok(json!({"id": run_id, "status": status, "findings": findings, "plan": plan_value, "report": report, "error": error}))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn p27_access_runs(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<Value>, String> {
    with_database(&state, |d| AdversarialStore::new(d).access_runs(&id))
}

/// Authorization coverage for a session, optionally enriched with a P2.2 browser session's
/// per-identity observations of the same origin.
#[tauri::command]
pub fn p23_coverage(
    id: String,
    assessment: Assessment,
    browser_session: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<adversarial::CoverageReport, String> {
    let (plan, report) = session_inputs(&state.database_path, &id, &assessment)?;
    with_database(&state, |d| {
        let store = AdversarialStore::new(d);
        let session = store.get(&id)?.ok_or("P2 session not found")?;
        let verification: Option<Report> = store
            .intelligence(&id)?
            .and_then(|(_, v)| v)
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| e.to_string())?;
        let concurrency: Vec<adversarial::ConcurrencyResult> = store
            .concurrency_runs(&id)?
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        let observations = match browser_session {
            Some(browser_id) => {
                let browser = codetwin_core::autonomous_store::AutonomousStore(d)
                    .get(&browser_id)?
                    .ok_or("browser session not found")?;
                if browser.target_origin != session.target_origin {
                    return Err("browser session targets a different origin".into());
                }
                browser
                    .report
                    .as_ref()
                    .and_then(|r| r["browser"]["observations"].as_array().cloned())
                    .unwrap_or_default()
            }
            None => Vec::new(),
        };
        Ok(adversarial::coverage(
            &assessment,
            &plan,
            report.as_ref(),
            verification.as_ref(),
            &observations,
            &concurrency,
        ))
    })
}

fn resolve_project_root(root: &str) -> Result<std::path::PathBuf, String> {
    let p = std::path::Path::new(root);
    if !p.is_absolute() {
        return Err("project root must be an absolute path".into());
    }
    let resolved = p
        .canonicalize()
        .map_err(|_| "project root does not exist".to_string())?;
    if !resolved.is_dir() {
        return Err("project root must be a directory".into());
    }
    Ok(resolved)
}

/// The remediation root comes from the indexed project linked to the (digest-bound)
/// assessment. A typed path is accepted only for unlinked sessions, and must match the index
/// when both are present.
fn trusted_project_root(
    db: &Database,
    assessment: &Assessment,
    typed: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    let typed = typed.map(str::trim).filter(|t| !t.is_empty());
    match assessment.project_id.as_deref() {
        Some(project_id) => {
            let root = SecurityTraceService::new(db).root(project_id)?;
            if let Some(t) = typed {
                if resolve_project_root(t)? != root {
                    return Err("the typed project root does not match the indexed project linked to this assessment".into());
                }
            }
            Ok(root)
        }
        None => resolve_project_root(
            typed
                .ok_or("link an indexed project to this assessment or provide the project root")?,
        ),
    }
}

/// Previews a patch for failing cases of a completed session; nothing is written.
#[tauri::command]
pub fn p23_patch_preview(
    id: String,
    assessment: Assessment,
    project_root: Option<String>,
    test_ids: Vec<String>,
    edits: Vec<adversarial::FileEdit>,
    state: tauri::State<'_, AppState>,
) -> Result<adversarial::PatchProposal, String> {
    let (_, report) = session_inputs(&state.database_path, &id, &assessment)?;
    let report = report.ok_or("run the assessment to completion before remediation")?;
    let failing = adversarial::failed_cases(&report);
    if test_ids.iter().any(|t| !failing.contains(t)) {
        return Err("a patch may only target cases that failed in this session".into());
    }
    let mut rules: Vec<String> = report
        .findings
        .iter()
        .filter(|f| test_ids.contains(&f.test_id))
        .map(|f| f.rule.clone())
        .collect();
    rules.sort();
    rules.dedup();
    let root = with_database(&state, |d| {
        trusted_project_root(d, &assessment, project_root.as_deref())
    })?;
    let proposal = adversarial::preview_patch(&root, test_ids, rules, edits)?;
    with_database(&state, |d| {
        AdversarialStore::new(d).save_patch_preview(
            &id,
            &proposal.id,
            &proposal.preview_sha256,
            &serde_json::to_value(&proposal).map_err(|e| e.to_string())?,
            adversarial::now_ms(),
        )
    })?;
    Ok(proposal)
}

/// Applies a previously previewed patch with a recorded human approval, runs the project's
/// tests, re-executes the targeted cases and records the evidence-derived verdict.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn p23_patch_apply_verify(
    id: String,
    assessment: Assessment,
    approval: Approval,
    project_root: Option<String>,
    patch_id: String,
    patch_approval: adversarial::PatchApproval,
    test_command: Vec<String>,
    state: tauri::State<'_, AppState>,
) -> Result<adversarial::RemediationOutcome, String> {
    let path = state.database_path.clone();
    let (registration, flag) = Registration::new(&id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _registration = registration;
        let (plan, report) = session_inputs(&path, &id, &assessment)?;
        let report = report.ok_or("run the assessment to completion before remediation")?;
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        require_synthetic_target(&db, &assessment)?;
        let root = trusted_project_root(&db, &assessment, project_root.as_deref())?;
        let store = AdversarialStore::new(&db);
        let (status, proposal) = store
            .patch_proposal(&id, &patch_id)?
            .ok_or("patch preview not found")?;
        if status != "previewed" {
            return Err(format!("patch is already {status}; preview a new patch"));
        }
        let proposal: adversarial::PatchProposal =
            serde_json::from_value(proposal).map_err(|e| e.to_string())?;
        let who = patch_approval.approved_by.trim().to_string();
        let audit = |event: &str, file: Option<(&str, &str, &str)>, detail: Option<&str>| {
            store.audit(
                &id,
                &patch_id,
                &proposal.preview_sha256,
                event,
                Some(&who),
                file,
                detail,
                adversarial::now_ms(),
            )
        };
        // Validates the approval and drift before any write; nothing is recorded as applied
        // unless the files were actually changed.
        let applied = match adversarial::apply_patch(&root, &proposal, &patch_approval) {
            Ok(a) => a,
            Err(e) => {
                audit("failed", None, Some(&e))?;
                return Err(e);
            }
        };
        audit(
            "approved",
            None,
            Some(&format!("approved digest {}", proposal.preview_sha256)),
        )?;
        for f in &applied.files {
            audit(
                "file_written",
                Some((&f.path, &f.before_sha256, &f.after_sha256)),
                None,
            )?;
        }
        store.mark_patch_applied(
            &id,
            &patch_id,
            &proposal.preview_sha256,
            &serde_json::to_value(&patch_approval).map_err(|e| e.to_string())?,
            adversarial::now_ms(),
        )?;
        store.event(
            &id,
            "remediate",
            &format!(
                "{patch_id} applied with approval by {}",
                patch_approval.approved_by.trim()
            ),
            adversarial::now_ms(),
        )?;
        let finish = |result: Result<adversarial::RemediationOutcome, String>| {
            match &result {
                Ok(o) => {
                    audit(
                        "verdict",
                        None,
                        Some(&format!(
                            "{} (accepted: {}); {}",
                            o.verdict,
                            o.accepted,
                            o.reasons.join("; ")
                        )),
                    )?;
                    let value = serde_json::to_value(o).map_err(|e| e.to_string())?;
                    store.finish_patch(
                        &id,
                        &patch_id,
                        Some(&o.verdict),
                        Some(&value),
                        None,
                        adversarial::now_ms(),
                    )?;
                    store.event(
                        &id,
                        "remediate",
                        &format!(
                            "{patch_id} verdict {} (accepted: {})",
                            o.verdict, o.accepted
                        ),
                        adversarial::now_ms(),
                    )?;
                }
                Err(e) => {
                    audit("failed", None, Some(e))?;
                    store.finish_patch(
                        &id,
                        &patch_id,
                        None,
                        None,
                        Some(e),
                        adversarial::now_ms(),
                    )?;
                }
            }
            result
        };
        let tests = if test_command.is_empty() {
            None
        } else {
            match adversarial::run_project_tests(
                &root,
                &test_command,
                std::time::Duration::from_secs(300),
            ) {
                Ok(t) => {
                    audit(
                        "tests",
                        None,
                        Some(&format!(
                            "{} exit {:?} timed_out {} in {} ms",
                            if t.passed { "passed" } else { "failed" },
                            t.exit_code,
                            t.timed_out,
                            t.duration_ms
                        )),
                    )?;
                    Some(t)
                }
                Err(e) => return finish(Err(e)),
            }
        };
        finish(adversarial::verify_remediation(
            &assessment,
            &plan,
            &approval,
            &report,
            &proposal,
            &patch_approval,
            tests,
            &format!("{id}-fix-{}", adversarial::now_ms()),
            flag,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn p24_remediation_audit(
    id: String,
    patch_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<Value>, String> {
    with_database(&state, |d| {
        AdversarialStore::new(d).audit_trail(&id, &patch_id)
    })
}

/// Re-extracts call-site facts for changed files of an indexed project (cancellable).
#[tauri::command]
pub async fn p24_trace_refresh(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<TraceRun, String> {
    let path = state.database_path.clone();
    let (registration, flag) = Registration::new(&format!("trace:{project_id}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        let _registration = registration;
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        SecurityTraceService::new(&db).refresh(&project_id, &flag)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn p24_trace_cancel(project_id: String) -> Result<(), String> {
    p2_cancel(format!("trace:{project_id}"))
}

/// Route -> handler -> service -> repository -> data traces for an indexed project.
#[tauri::command]
pub async fn p24_traces(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<ProjectTraces, String> {
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        SecurityTraceService::new(&db).traces(
            &project_id,
            None,
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

fn investigation(
    path: &std::path::Path,
    id: &str,
    assessment: &Assessment,
) -> Result<(Database, adversarial::Investigation), String> {
    let (plan, report) = session_inputs(path, id, assessment)?;
    let db = Database::open(path).map_err(|e| e.to_string())?;
    let inv = adversarial::investigate(
        &db,
        assessment.project_id.as_deref(),
        &plan,
        report.as_ref(),
        &AtomicBool::new(false),
    )?;
    Ok((db, inv))
}

/// Deterministic runtime-to-source investigation of a P2 session (no model required).
#[tauri::command]
pub async fn p24_investigate(
    id: String,
    assessment: Assessment,
    state: tauri::State<'_, AppState>,
) -> Result<adversarial::Investigation, String> {
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (db, inv) = investigation(&path, &id, &assessment)?;
        let linked = inv
            .root_causes
            .iter()
            .filter(|c| c.status == "candidate_root_cause")
            .count();
        AdversarialStore::new(&db).event(
            &id,
            "investigate",
            &format!(
                "traced {} route(s); {} runtime finding(s) linked to a source candidate, {} without",
                inv.traces.len(),
                linked,
                inv.root_causes.len() - linked
            ),
            adversarial::now_ms(),
        )?;
        Ok(inv)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A multi-file remediation plan for one confirmed finding; contains no edits.
#[tauri::command]
pub async fn p24_remediation_plan(
    id: String,
    assessment: Assessment,
    finding_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<RemediationPlan, String> {
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (db, inv) = investigation(&path, &id, &assessment)?;
        let project_id = inv
            .project_id
            .clone()
            .ok_or("link an indexed project to plan remediation")?;
        let cause = inv
            .root_causes
            .iter()
            .find(|c| c.finding_id == finding_id)
            .ok_or("finding not found in this session's investigation")?;
        let trace = inv
            .traces
            .iter()
            .find(|t| Some(format!("{} {}", t.route.method, t.route.path_template)) == cause.route)
            .ok_or("the finding's route has no source trace")?;
        SecurityTraceService::new(&db).remediation_plan(&project_id, cause, trace)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// P2.5 assurance view of a P2 session: the coverage ledger over the linked project's
/// source inventory and, when the owner names one, the application's own runtime trace
/// (a `.jsonl` file inside the indexed project root).
#[derive(Serialize)]
pub struct P25Assurance {
    pub ledger: adversarial::CoverageLedger,
    pub runtime: Option<RuntimeReport>,
    pub runtime_diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

#[tauri::command]
pub async fn p25_assurance(
    id: String,
    assessment: Assessment,
    runtime_trace: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<P25Assurance, String> {
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (plan, report) = session_inputs(&path, &id, &assessment)?;
        let db = Database::open(&path).map_err(|e| e.to_string())?;
        let cancel = AtomicBool::new(false);
        let mut limitations = Vec::new();
        let (source, runtime, runtime_diagnostics) = match assessment.project_id.as_deref() {
            Some(project) => {
                let svc = SecurityTraceService::new(&db);
                let all = svc.traces(project, None, TraceOptions::default(), &cancel)?;
                limitations.extend(all.limitations);
                match runtime_trace.as_deref().filter(|p| !p.trim().is_empty()) {
                    Some(rel) => {
                        let (records, diagnostics) = svc.read_runtime_trace(project, rel.trim())?;
                        let rt = svc.correlate_runtime(project, &records, &cancel)?;
                        (all.traces, Some(rt), diagnostics)
                    }
                    None => (all.traces, None, Vec::new()),
                }
            }
            None if runtime_trace
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty()) =>
            {
                return Err("link an indexed project before reading a runtime trace".into());
            }
            None => {
                limitations.push(
                    "No source project is linked; the ledger covers contract routes only.".into(),
                );
                (Vec::new(), None, Vec::new())
            }
        };
        if report.is_none() {
            limitations.push("The session has no report yet; nothing counts as tested.".into());
        }
        let ledger = adversarial::coverage_ledger(
            &assessment,
            &plan,
            report.as_ref(),
            &source,
            &[],
            runtime.as_ref(),
        );
        AdversarialStore::new(&db).event(
            &id,
            "assurance",
            &format!(
                "coverage ledger: {} route(s), {} gap(s){}",
                ledger.routes.len(),
                ledger.gaps.len(),
                runtime
                    .as_ref()
                    .map(|r| format!(", {} runtime request(s)", r.records))
                    .unwrap_or_default()
            ),
            adversarial::now_ms(),
        )?;
        Ok(P25Assurance {
            ledger,
            runtime,
            runtime_diagnostics,
            limitations,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn p23_remediations(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<Value>, String> {
    with_database(&state, |d| AdversarialStore::new(d).remediations(&id))
}

#[derive(Serialize)]
pub struct BrowserSessionChoice {
    pub id: String,
    pub status: String,
    pub created_ms: u64,
    pub observations: usize,
    pub identities: Vec<String>,
}

/// P2.2 browser sessions usable as coverage evidence for this P2 session: same origin and
/// carrying per-identity observations. Only summaries are returned.
fn browser_session_choices(
    db: &Database,
    origin: &str,
) -> Result<Vec<BrowserSessionChoice>, String> {
    let mut out = Vec::new();
    let store = codetwin_core::autonomous_store::AutonomousStore(db);
    // list() returns summaries without reports; load full records for same-origin sessions.
    for summary in store.list()? {
        if summary.target_origin != origin {
            continue;
        }
        let Some(s) = store.get(&summary.id)? else {
            continue;
        };
        let observations = s
            .report
            .as_ref()
            .and_then(|r| r["browser"]["observations"].as_array().cloned())
            .unwrap_or_default();
        let mut identities: Vec<String> = observations
            .iter()
            .filter_map(|o| o["auth_context_id"].as_str().map(str::to_string))
            .collect();
        identities.sort();
        identities.dedup();
        if observations.is_empty() {
            continue;
        }
        out.push(BrowserSessionChoice {
            id: s.id,
            status: s.status,
            created_ms: s.created_ms,
            observations: observations.len(),
            identities,
        });
    }
    Ok(out)
}

#[tauri::command]
pub fn p23_browser_sessions(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<BrowserSessionChoice>, String> {
    with_database(&state, |d| {
        let session = AdversarialStore::new(d)
            .get(&id)?
            .ok_or("P2 session not found")?;
        browser_session_choices(d, &session.target_origin)
    })
}

/// Merges untrusted local-model suggestions as unverified hypotheses; nothing is executed.
#[tauri::command]
pub fn p23_model_hypotheses(
    id: String,
    assessment: Assessment,
    raw: String,
    state: tauri::State<'_, AppState>,
) -> Result<Value, String> {
    let (plan, _) = session_inputs(&state.database_path, &id, &assessment)?;
    let (accepted, rejected) = adversarial::validate_model_hypotheses(&assessment, &plan, &raw);
    with_database(&state, |d| {
        let store = AdversarialStore::new(d);
        let (intel, verification) = store
            .intelligence(&id)?
            .ok_or("verify the session before adding hypotheses")?;
        let mut intel: Intelligence = serde_json::from_value(intel).map_err(|e| e.to_string())?;
        intel.hypotheses.retain(|h| h.origin != "local_model");
        intel.hypotheses.extend(accepted.clone());
        store.save_intelligence(
            &id,
            &serde_json::to_value(&intel).map_err(|e| e.to_string())?,
            verification.as_ref(),
            adversarial::now_ms(),
        )?;
        Ok(json!({"accepted": accepted.len(), "rejected": rejected}))
    })
}

#[cfg(test)]
mod synthetic_authorization_tests {
    use super::*;
    use endpoint_security::util::now_ms;

    fn staging() -> Assessment {
        let mut assessment: Assessment = serde_json::from_str(include_str!(
            "../../../../fixtures/p25-laravel-lab/contract-ownership.json"
        ))
        .unwrap();
        assessment.environment = adversarial::SandboxEnvironment::Staging;
        assessment.scope.target_url = "https://example.com/api/".into();
        assessment.scope.allowed_hostnames.clear();
        assessment.scope.allow_private_networks = false;
        assessment.sandbox_origin = "https://example.com".into();
        assessment
    }

    #[test]
    fn staging_proof_is_required_and_state_change_approval_is_separate() {
        let db = Database::open_in_memory().unwrap();
        let assessment = staging();
        assert!(require_synthetic_target(&db, &assessment).is_err());
        let now = now_ms();
        db.connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms) VALUES('test','example.com','fixture','verified',?1,?1)",
                rusqlite::params![now],
            )
            .unwrap();
        assert!(assessment.scope.allow_non_idempotent_methods);
        assert!(require_synthetic_target(&db, &assessment).is_ok());
        db.connection()
            .execute(
                "UPDATE scan_authorizations SET verified_ms=0 WHERE id='test'",
                [],
            )
            .unwrap();
        assert!(require_synthetic_target(&db, &assessment).is_err());
    }
}
