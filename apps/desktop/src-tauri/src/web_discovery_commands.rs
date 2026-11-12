//! Explicit opt-in, resumable anonymous HTTP discovery. This is separate
//! from the existing active security scanner and does not claim vulnerability
//! testing or Chromium coverage. Only GETs are replayed across restarts.
use std::{path::PathBuf, sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc}, time::Duration};

use codetwin_core::{
    web_discovery_queue::{
        WebDiscoveryQueue, WebDiscoveryStatus, WebDiscoveryReceipt, WebDiscoveryLink,
    },
    AuthorizedWebSecurityStore, Database, WebEndpointInput, WebScanCreate, WebScanRecord,
};
use web_security_testing::{
    browser::potentially_mutating_navigation, extract_links_for_queue,
    AuthContext, RequestBudget, ScopePolicy, ScopedRequester, ScanConfig,
};
use crate::{with_database, AppState};
use crate::web_security_commands::WebScanStartRequest;

static WORKER_SERIAL: AtomicU64 = AtomicU64::new(1);

fn strict_scope(config: &ScanConfig) -> Result<ScopePolicy,String> {
    if config.scope.active_testing || config.scope.allow_non_idempotent_methods {
        return Err("resumable discovery is GET-only; active tests use the normal scan".into());
    }
    let policy = ScopePolicy::new(config.scope.clone()).map_err(|e|e.to_string())?;
    // This slice intentionally handles the target origin only; do not silently
    // claim coverage for configured sibling hosts or subdomains.
    let target_host = policy.target().host_str().ok_or("target host missing")?;
    if !config.scope.allowed_subdomains.is_empty()
        || config.scope.allowed_hostnames.iter().any(|s| !s.eq_ignore_ascii_case(target_host))
    {
        return Err("resumable discovery currently requires one exact target hostname".into());
    }
    if policy.target().query_pairs().any(|(name,_)| matches!(
        name.to_ascii_lowercase().as_str(),
        "token"|"access_token"|"api_key"|"apikey"|"password"|"secret"
            |"session"|"authorization"|"auth"
    )) {
        return Err("target URL contains a sensitive query parameter".into());
    }
    if potentially_mutating_navigation(policy.target()) {
        return Err("the starting URL resembles a state-changing navigation".into());
    }
    Ok(policy)
}

fn launch(database_path: PathBuf, id: String) {
    tauri::async_runtime::spawn_blocking(move || {
        let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || run_worker(&database_path, &id)
        ));
        let failure=match outcome {
            Ok(Ok(())) => return,
            Ok(Err(reason)) => reason,
            Err(_) => "Discovery worker panicked; pending work preserved".into(),
        };
        if let Ok(db) = Database::open(&database_path) {
            let _ = WebDiscoveryQueue::new(&db).pause(&id, &format!("Worker stopped: {failure}"));
        }
    });
}

#[tauri::command]
pub fn start_resumable_web_discovery(
    request: WebScanStartRequest,
    state: tauri::State<'_, AppState>,
) -> Result<WebScanRecord,String> {
    let _policy = strict_scope(&request.config)?;
    if request.primary_auth != AuthContext::default()
        || request.secondary_auth.is_some()
        || request.object_access_policy.is_some()
        || request.guided_session_id.is_some()
    { return Err("resumable discovery is anonymous GET-only; remove credentials and workflow contracts".into()); }
    let scope_json = serde_json::to_string(&request.config.scope).map_err(|e|e.to_string())?;
    let config_json = serde_json::to_string(&request.config).map_err(|e|e.to_string())?;
    let scan = with_database(&state, |db| {
        let store = AuthorizedWebSecurityStore::new(db);
        let scan = store.create_scan(&WebScanCreate {
            website_id:request.website_id.clone(),
            project_id:request.project_id.clone(),
            target_url:request.config.scope.target_url.clone(),
            authorization_confirmed:true,
            scope_json, config_json,
            auth_metadata_json:"{\"mode\":\"anonymous_resumable_discovery\"}".into(),
        }).map_err(|e|e.to_string())?;
        WebDiscoveryQueue::new(db).start(&scan.id)?;
        Ok(scan)
    })?;
    launch(state.database_path.clone(),scan.id.clone());
    Ok(scan)
}

#[tauri::command]
pub fn get_resumable_web_discovery(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<WebDiscoveryStatus>,String> {
    with_database(&state,|db| match WebDiscoveryQueue::new(db).get(&scan_id) {
        Ok(job)=>Ok(Some(job)),
        Err(error) if error=="discovery run not found"=>Ok(None),
        Err(error)=>Err(error),
    })
}

#[tauri::command]
pub fn pause_resumable_web_discovery(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<WebDiscoveryStatus,String> {
    with_database(&state,|db| WebDiscoveryQueue::new(db).pause(&scan_id,"Paused by operator"))
}

#[tauri::command]
pub fn resume_resumable_web_discovery(
    scan_id: String,
    reauthorized: bool,
    state: tauri::State<'_, AppState>,
) -> Result<WebDiscoveryStatus,String> {
    let result = with_database(&state,|db| {
        let scan = AuthorizedWebSecurityStore::new(db).get_scan(&scan_id)
            .map_err(|e|e.to_string())?.ok_or("scan not found")?;
        let config: ScanConfig = serde_json::from_str(&scan.config_json).map_err(|e|e.to_string())?;
        strict_scope(&config)?;
        WebDiscoveryQueue::new(db).resume(&scan_id,reauthorized)
    })?;
    launch(state.database_path.clone(),scan_id);
    Ok(result)
}

#[tauri::command]
pub fn cancel_resumable_web_discovery(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<WebDiscoveryStatus,String> {
    with_database(&state,|db| WebDiscoveryQueue::new(db).cancel(&scan_id))
}

fn run_worker(database_path: &PathBuf, id: &str) -> Result<(),String> {
    let db=Database::open(database_path).map_err(|e|e.to_string())?;
    let store=AuthorizedWebSecurityStore::new(&db);
    let job=WebDiscoveryQueue::new(&db);
    let scan=store.get_scan(id).map_err(|e|e.to_string())?.ok_or("scan missing")?;
    let config: ScanConfig=serde_json::from_str(&scan.config_json).map_err(|e|e.to_string())?;
    let policy=strict_scope(&config)?;
    let max_requests=policy.config().max_requests;
    let requester=ScopedRequester::new(
        policy.clone(), AuthContext::default(),
        RequestBudget::new(max_requests),
        Arc::new(AtomicBool::new(false)),
    );
    let worker=format!("{id}-{}-{}",std::process::id(),WORKER_SERIAL.fetch_add(1,Ordering::SeqCst));
    let running=job.get(id)?;
    if running.status!="running" { return Ok(()); }
    store.update_progress(id,"running","crawling",
        usize::try_from(running.known_urls()).unwrap_or(usize::MAX),
        usize::try_from(running.requests_observed).unwrap_or(usize::MAX),0
    ).map_err(|e|e.to_string())?;
    loop {
        let status=job.get(id)?;
        if status.status!="running" { return Ok(()); }
        if status.queued==0 && status.leased==0 {
            job.finalize_if_drained(id)?;
            return Ok(());
        }
        if requester.budget().used()>=max_requests {
            job.pause(id,"Per-run HTTP request budget reached; remaining URLs retained for explicit resume")?;
            return Ok(());
        }
        let Some(lease)=job.claim(id,&worker)? else {
            let current=job.get(id)?;
            if current.status!="running" { return Ok(()); }
            if current.queued==0 && current.leased==0 {
                job.finalize_if_drained(id)?;
                return Ok(());
            }
            // Reclaim a dead worker's expired lease without allowing its stale
            // result to commit. Live, bounded requests keep their own lease.
            if current.leased>0 { job.release_expired(id)?; }
            std::thread::sleep(Duration::from_millis(900));
            continue;
        };
        let url=policy.normalize_and_assert(&lease.url).map_err(|e|e.to_string())?;
        if potentially_mutating_navigation(&url) {
            job.acknowledge(&lease,&worker,WebDiscoveryReceipt {
                status_code:None,response_bytes:0,truncated:false,
                failure:Some("unsafe navigation declined".into()),
                links:vec![],omitted_links:0,
            })?;
            continue;
        }
        match requester.get(&url) {
            Ok(response)=>{
                let status_code=response.status;
                let content_type=response.content_type.clone();
                let bytes=response.body.len();
                let mut links=Vec::new();
                if !response.truncated && content_type.as_deref().unwrap_or("").to_ascii_lowercase().contains("text/html") {
                    let html=String::from_utf8_lossy(&response.body);
                    links=extract_links_for_queue(&url,&html);
                }
                if (300..400).contains(&status_code) {
                    if let Some(location)=response.location.as_ref() {
                        if let Ok(target)=url.join(location) { links.push(target); }
                    }
                }
                links.sort_by(|a,b|a.as_str().cmp(b.as_str()));
                links.dedup_by(|a,b|a.as_str()==b.as_str());
                let mut approved=Vec::new();
                for candidate in links {
                    // External origins and excluded paths are NOT queued.
                    let Ok(candidate)=policy.normalize_and_assert(candidate.as_str()) else { continue };
                    if candidate.origin()!=policy.target().origin() { continue; }
                    if candidate.query_pairs().any(|(name,_)| matches!(
                        name.to_ascii_lowercase().as_str(),
                        "token"|"access_token"|"api_key"|"apikey"|"password"|"secret"
                            |"session"|"authorization"|"auth"
                    )) { continue; }
                    let next_depth=lease.depth.saturating_add(1);
                    approved.push(WebDiscoveryLink {
                        url:candidate.to_string(),depth:next_depth,
                        skipped:next_depth>policy.config().max_crawl_depth
                            || potentially_mutating_navigation(&candidate),
                    });
                }
                let omitted=approved.len().saturating_sub(2048);
                approved.truncate(2048);
                store.record_endpoint(id,&WebEndpointInput {
                    url:url.to_string(),route_template:None,method:"GET".into(),
                    depth:lease.depth,source:"resumable_http_discovery".into(),
                    parameter_names:url.query_pairs().map(|(key,_)|key.into_owned()).collect(),
                    parameter_locations:Default::default(),
                    response_header_names:response.headers.iter().map(|(name,_)|name.to_ascii_lowercase()).collect(),
                    cookie_names:Vec::new(),content_type,
                    status_code:Some(status_code),
                    redirect_to:response.location.as_ref()
                        .and_then(|location| url.join(location).ok())
                        .filter(|next| next.origin()==policy.target().origin())
                        .map(|next| next.to_string()),
                }).map_err(|e|e.to_string())?;
                job.acknowledge(&lease,&worker,WebDiscoveryReceipt {
                    status_code:Some(status_code),response_bytes:bytes,
                    truncated:response.truncated,failure:None,
                    links:approved,omitted_links:omitted,
                })?;
            }
            Err(error)=>{
                job.acknowledge(&lease,&worker,WebDiscoveryReceipt {
                    status_code:None,response_bytes:0,truncated:false,
                    failure:Some(error.to_string()),
                    links:vec![],omitted_links:0,
                })?;
            }
        }
        let current=job.get(id)?;
        if current.status=="running" {
            store.update_progress(id,"running","crawling",
                usize::try_from(current.known_urls()).unwrap_or(usize::MAX),
                usize::try_from(current.requests_observed).unwrap_or(usize::MAX),0
            ).map_err(|e|e.to_string())?;
        }
    }
}
