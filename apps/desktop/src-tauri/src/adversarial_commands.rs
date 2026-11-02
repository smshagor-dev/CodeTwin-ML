use crate::{with_database, AppState};
use codetwin_core::{
    adversarial_store::{AdversarialSession, AdversarialSessionSummary, AdversarialStore},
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
    adversarial::{self, Approval, Assessment, Plan},
    SourceEndpointSeed,
};

type Runs = Mutex<BTreeMap<String, Arc<AtomicBool>>>;
fn runs() -> &'static Runs {
    static RUNS: OnceLock<Runs> = OnceLock::new();
    RUNS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
static SERIAL: AtomicU64 = AtomicU64::new(1);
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
        let db = Database::open(path).map_err(|e| e.to_string())?;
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
