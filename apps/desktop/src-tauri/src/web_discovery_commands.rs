//! Explicit opt-in, resumable anonymous HTTP discovery. This is separate
//! from the existing active security scanner and does not claim vulnerability
//! testing or Chromium coverage. Only GETs are replayed across restarts.
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use crate::web_security_commands::WebScanStartRequest;
use crate::{with_database, AppState};
use codetwin_core::{
    web_discovery_queue::{
        passive_report_url, WebDiscoveryLink, WebDiscoveryPassiveEvidence,
        WebDiscoveryPassiveFinding, WebDiscoveryQueue, WebDiscoveryReceipt, WebDiscoveryStatus,
    },
    AuthorizedWebSecurityStore, Database, WebEndpointInput, WebEvidenceInput, WebFindingInput,
    WebScanCreate, WebScanRecord,
};
use rusqlite::OptionalExtension;
use web_security_testing::{
    analyze_passive_response, browser::potentially_mutating_navigation, extract_links_for_queue,
    AuthContext, EndpointObservation, RequestBudget, ScanConfig, ScopePolicy, ScopedRequester,
    SourceEndpointSeed,
};

static WORKER_SERIAL: AtomicU64 = AtomicU64::new(1);

/// In-memory only. A durable queue never persists a proof token or generation.
/// Each explicit start/resume obtains a new reviewed authorization grant.
#[derive(PartialEq, Eq)]
pub(crate) enum DiscoveryGrant {
    Loopback,
    Public(String),
}

fn capture_grant(db: &Database, config: &ScanConfig) -> Result<DiscoveryGrant, String> {
    let scope = &config.scope;
    if !scope.authorization_confirmed {
        return Err("Explicit discovery authorization required.".into());
    }
    let url = web_security_testing::normalize_url(&scope.target_url).map_err(|e| e.to_string())?;
    if url
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
    {
        return Ok(DiscoveryGrant::Loopback);
    }
    let generation = crate::scan_authorization_commands::active_scope_binding(db, scope)?;
    Ok(DiscoveryGrant::Public(generation))
}

fn require_grant(
    db: &Database,
    config: &ScanConfig,
    expected: &DiscoveryGrant,
) -> Result<(), String> {
    if capture_grant(db, config).as_ref() != Ok(expected) {
        return Err("Discovery authorization expired, changed or was revoked.".into());
    }
    Ok(())
}

fn worker_gate(
    db: &Database,
    id: &str,
    config: &ScanConfig,
    grant: &DiscoveryGrant,
) -> Result<bool, String> {
    let queue = WebDiscoveryQueue::new(db);
    if queue.get(id)?.status != "running" {
        return Ok(false);
    }
    if require_grant(db, config, grant).is_err() {
        queue.pause(id, "Authorization invalidated; explicit resume required")?;
        return Ok(false);
    }
    Ok(true)
}

// Keep the reservation until the previous blocking worker has fully exited,
// including its error handling. Pausing does not release the reservation.
fn worker_registry() -> &'static Mutex<BTreeSet<String>> {
    static REGISTRY: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeSet::new()))
}

struct WorkerRegistration(String);

impl WorkerRegistration {
    fn reserve(id: &str) -> Result<Self, String> {
        let mut registry = worker_registry()
            .lock()
            .map_err(|_| "Discovery worker registry unavailable.")?;
        if !registry.insert(id.to_string()) {
            return Err("Previous discovery worker is still stopping; retry resume.".into());
        }
        Ok(Self(id.to_string()))
    }
}

impl Drop for WorkerRegistration {
    fn drop(&mut self) {
        if let Ok(mut registry) = worker_registry().lock() {
            registry.remove(&self.0);
        }
    }
}

/// Explicitly safe, bounded passive response metadata. An analyzer's future
/// extra fields must never silently enter the persistent finding/evidence
/// tables (or downloadable scan reports). No response body/header is stored.
fn safe_passive_response_metadata(value: &serde_json::Value) -> serde_json::Value {
    let mime = value
        .get("content_type")
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| raw.split(';').next())
        .map(str::trim)
        .filter(|raw| {
            !raw.is_empty()
                && raw.len() <= 96
                && raw.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'+' | b'-' | b'.')
                })
        });
    let hash = value
        .get("body_sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|raw| raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit()));
    serde_json::json!({
        "status":value.get("status").and_then(serde_json::Value::as_u64),
        "elapsed_ms":value.get("elapsed_ms").and_then(serde_json::Value::as_u64),
        "content_type":mime,
        "body_sha256":hash,
        "body_bytes":value.get("body_bytes").and_then(serde_json::Value::as_u64),
        "truncated":value.get("truncated").and_then(serde_json::Value::as_bool),
        "analysis_mode":"passive_get_only",
        "redacted":true
    })
}

pub(crate) fn strict_scope(config: &ScanConfig) -> Result<ScopePolicy, String> {
    if !config.scope.authorization_confirmed {
        return Err("Explicit discovery authorization required.".into());
    }
    if config.scope.active_testing
        || config.scope.allow_non_idempotent_methods
        || config.scope.enable_timing_probes
    {
        return Err("resumable discovery is GET-only; active tests use the normal scan".into());
    }
    let policy = ScopePolicy::new(config.scope.clone()).map_err(|e| e.to_string())?;
    // This slice intentionally handles the target origin only; do not silently
    // claim coverage for configured sibling hosts or subdomains.
    let target_host = policy.target().host_str().ok_or("target host missing")?;
    if !config.scope.allowed_subdomains.is_empty()
        || config
            .scope
            .allowed_hostnames
            .iter()
            .any(|s| !s.eq_ignore_ascii_case(target_host))
    {
        return Err("resumable discovery currently requires one exact target hostname".into());
    }
    if policy.target().query_pairs().any(|(name, _)| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "token"
                | "access_token"
                | "api_key"
                | "apikey"
                | "password"
                | "secret"
                | "session"
                | "authorization"
                | "auth"
        )
    }) {
        return Err("target URL contains a sensitive query parameter".into());
    }
    if potentially_mutating_navigation(policy.target()) {
        return Err("the starting URL resembles a state-changing navigation".into());
    }
    Ok(policy)
}

pub(crate) fn launch(
    database_path: PathBuf,
    id: String,
    grant: DiscoveryGrant,
) -> Result<(), String> {
    let registration = WorkerRegistration::reserve(&id)?;
    launch_reserved(database_path, id, grant, registration);
    Ok(())
}

fn launch_reserved(
    database_path: PathBuf,
    id: String,
    grant: DiscoveryGrant,
    registration: WorkerRegistration,
) {
    tauri::async_runtime::spawn_blocking(move || {
        let _registration = registration;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_worker(&database_path, &id, &grant)
        }));
        let failure = match outcome {
            Ok(Ok(())) => return,
            Ok(Err(reason)) => reason,
            Err(_) => "Discovery worker panicked; pending work preserved".into(),
        };
        if let Ok(db) = Database::open(&database_path) {
            let _ = WebDiscoveryQueue::new(&db).pause(&id, &format!("Worker stopped: {failure}"));
        }
    });
}

/// Handoff from a just-finished anonymous browser into the *durable* GET
/// queue. The input is the browser supervisor's ephemeral, actual-response
/// seed inventory, NOT an IPC-supplied arbitrary URL list.
pub(crate) fn start_browser_http_handoff(
    db: &Database,
    browser_session_id: &str,
    config: &ScanConfig,
    project_id: Option<&str>,
    seeds: &[SourceEndpointSeed],
    browser_incomplete: bool,
    grant: &DiscoveryGrant,
) -> Result<codetwin_core::web_discovery_queue::WebDiscoveryStatus, String> {
    let policy = strict_scope(config)?;
    require_grant(db, config, grant)?;
    if !config.scope.authorization_confirmed || seeds.len() > 500 {
        return Err("browser handoff requires approved scope and bounded observed seeds".into());
    }
    let mut safe = Vec::new();
    let mut rejected = 0usize;
    for seed in seeds {
        if seed.method != "GET" || seed.source_label != "browser_observed" {
            rejected += 1;
            continue;
        }
        let Some(normalized) =
            web_security_testing::browser::safe_anonymous_get_handoff_url(&seed.url)
        else {
            rejected += 1;
            continue;
        };
        match policy.normalize_and_assert(&normalized) {
            Ok(url) if url.origin() == policy.target().origin() => safe.push(url.to_string()),
            _ => rejected += 1,
        }
    }

    let store = AuthorizedWebSecurityStore::new(db);
    let scan = store
        .create_scan(&WebScanCreate {
            website_id: None,
            project_id: project_id.map(str::to_string),
            target_url: config.scope.target_url.clone(),
            authorization_confirmed: true,
            scope_json: serde_json::to_string(&config.scope).map_err(|e| e.to_string())?,
            config_json: serde_json::to_string(config).map_err(|e| e.to_string())?,
            auth_metadata_json: serde_json::json!({
                "mode": "anonymous_browser_http_handoff",
                "browser_session_id": browser_session_id,
            })
            .to_string(),
        })
        .map_err(|e| e.to_string())?;
    let queue = WebDiscoveryQueue::new(db);
    let attached = (|| {
        queue.start(&scan.id)?;
        queue.attach_anonymous_browser_gets(
            &scan.id,
            browser_session_id,
            &safe,
            rejected,
            browser_incomplete,
        )
    })();
    match attached {
        Ok(status) => Ok(status),
        Err(error) => {
            let _ = queue.pause(&scan.id, "Browser seed handoff validation failed");
            let _ = store.fail_scan(&scan.id, &format!("Browser handoff rejected: {error}"));
            Err(error)
        }
    }
}

#[tauri::command]
pub fn start_resumable_web_discovery(
    request: WebScanStartRequest,
    state: tauri::State<'_, AppState>,
) -> Result<WebScanRecord, String> {
    let _policy = strict_scope(&request.config)?;
    if request.primary_auth != AuthContext::default()
        || request.secondary_auth.is_some()
        || request.object_access_policy.is_some()
        || request.guided_session_id.is_some()
    {
        return Err(
            "resumable discovery is anonymous GET-only; remove credentials and workflow contracts"
                .into(),
        );
    }
    let scope_json = serde_json::to_string(&request.config.scope).map_err(|e| e.to_string())?;
    let config_json = serde_json::to_string(&request.config).map_err(|e| e.to_string())?;
    let (scan, grant) = with_database(&state, |db| {
        let grant = capture_grant(db, &request.config)?;
        let store = AuthorizedWebSecurityStore::new(db);
        let scan = store
            .create_scan(&WebScanCreate {
                website_id: request.website_id.clone(),
                project_id: request.project_id.clone(),
                target_url: request.config.scope.target_url.clone(),
                authorization_confirmed: true,
                scope_json,
                config_json,
                auth_metadata_json: "{\"mode\":\"anonymous_resumable_discovery\"}".into(),
            })
            .map_err(|e| e.to_string())?;
        WebDiscoveryQueue::new(db).start(&scan.id)?;
        Ok((scan, grant))
    })?;
    launch(state.database_path.clone(), scan.id.clone(), grant)?;
    Ok(scan)
}

#[tauri::command]
pub fn get_resumable_web_discovery(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<WebDiscoveryStatus>, String> {
    with_database(&state, |db| {
        match WebDiscoveryQueue::new(db).get(&scan_id) {
            Ok(job) => Ok(Some(job)),
            Err(error) if error == "discovery run not found" => Ok(None),
            Err(error) => Err(error),
        }
    })
}

/// UI-only bounded inventory browser; the privileged worker still holds
/// exact target URLs and no network request is performed by listing rows.
#[tauri::command]
pub fn list_resumable_web_inventory(
    scan_id: String,
    cursor: Option<String>,
    limit: Option<usize>,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::web_discovery_queue::WebInventoryPage, String> {
    with_database(&state, |db| {
        WebDiscoveryQueue::new(db).inventory_page(&scan_id, cursor.as_deref(), limit)
    })
}

#[tauri::command]
pub fn pause_resumable_web_discovery(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<WebDiscoveryStatus, String> {
    with_database(&state, |db| {
        WebDiscoveryQueue::new(db).pause(&scan_id, "Paused by operator")
    })
}

#[tauri::command]
pub fn resume_resumable_web_discovery(
    scan_id: String,
    reauthorized: bool,
    state: tauri::State<'_, AppState>,
) -> Result<WebDiscoveryStatus, String> {
    if !reauthorized {
        return Err("Renewed owner authorization required.".into());
    }
    let registration = WorkerRegistration::reserve(&scan_id)?;
    let (result, grant) = with_database(&state, |db| {
        let scan = AuthorizedWebSecurityStore::new(db)
            .get_scan(&scan_id)
            .map_err(|e| e.to_string())?
            .ok_or("scan not found")?;
        let config: ScanConfig =
            serde_json::from_str(&scan.config_json).map_err(|e| e.to_string())?;
        strict_scope(&config)?;
        let grant = capture_grant(db, &config)?;
        let result = WebDiscoveryQueue::new(db).resume(&scan_id, reauthorized)?;
        Ok((result, grant))
    })?;
    launch_reserved(state.database_path.clone(), scan_id, grant, registration);
    Ok(result)
}

#[tauri::command]
pub fn cancel_resumable_web_discovery(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<WebDiscoveryStatus, String> {
    with_database(&state, |db| WebDiscoveryQueue::new(db).cancel(&scan_id))
}

fn run_worker(database_path: &PathBuf, id: &str, grant: &DiscoveryGrant) -> Result<(), String> {
    let db = Database::open(database_path).map_err(|e| e.to_string())?;
    let store = AuthorizedWebSecurityStore::new(&db);
    let job = WebDiscoveryQueue::new(&db);
    let scan = store
        .get_scan(id)
        .map_err(|e| e.to_string())?
        .ok_or("scan missing")?;
    let mut config: ScanConfig =
        serde_json::from_str(&scan.config_json).map_err(|e| e.to_string())?;
    // Queue retries must pass the same authorization gate as a new claim.
    // Do not let the transport silently retry inside one gated dispatch.
    config.scope.retry_limit = 0;
    let policy = strict_scope(&config)?;
    let max_requests = policy.config().max_requests;
    let requester = ScopedRequester::new(
        policy.clone(),
        AuthContext::default(),
        RequestBudget::new(max_requests),
        Arc::new(AtomicBool::new(false)),
    );
    let worker = format!(
        "{id}-{}-{}",
        std::process::id(),
        WORKER_SERIAL.fetch_add(1, Ordering::SeqCst)
    );
    if !worker_gate(&db, id, &config, grant)? {
        return Ok(());
    }
    let running = job.get(id)?;
    // This is still passive GET-only: no active payload probes are enabled.
    // Mark legacy completed pages as unchecked if this scanner is resumed
    // after an upgrade, rather than silently certifying those old receipts.
    job.enable_passive_analysis(id)?;
    store
        .update_progress(
            id,
            "running",
            "crawling",
            usize::try_from(running.known_urls()).unwrap_or(usize::MAX),
            usize::try_from(running.requests_observed).unwrap_or(usize::MAX),
            usize::try_from(running.findings).unwrap_or(usize::MAX),
        )
        .map_err(|e| e.to_string())?;
    loop {
        if !worker_gate(&db, id, &config, grant)? {
            return Ok(());
        }
        let status = job.get(id)?;
        if status.queued == 0 && status.leased == 0 {
            job.finalize_if_drained(id)?;
            return Ok(());
        }
        if requester.budget().used() >= max_requests {
            job.pause(
                id,
                "Per-run HTTP request budget reached; remaining URLs retained for explicit resume",
            )?;
            return Ok(());
        }
        let Some(lease) = job.claim(id, &worker)? else {
            let current = job.get(id)?;
            if current.status != "running" {
                return Ok(());
            }
            if current.queued == 0 && current.leased == 0 {
                job.finalize_if_drained(id)?;
                return Ok(());
            }
            // Reclaim a dead worker's expired lease without allowing its stale
            // result to commit. Live, bounded requests keep their own lease.
            if current.leased > 0 {
                job.release_expired(id)?;
            }
            std::thread::sleep(Duration::from_millis(900));
            continue;
        };
        if !worker_gate(&db, id, &config, grant)? {
            return Ok(());
        }
        let url = policy
            .normalize_and_assert(&lease.url)
            .map_err(|e| e.to_string())?;
        if potentially_mutating_navigation(&url) {
            job.acknowledge(
                &lease,
                &worker,
                WebDiscoveryReceipt {
                    status_code: None,
                    response_bytes: 0,
                    truncated: false,
                    failure: Some("unsafe navigation declined".into()),
                    links: vec![],
                    omitted_links: 0,
                },
            )?;
            continue;
        }
        if !worker_gate(&db, id, &config, grant)? {
            return Ok(());
        }
        let response = requester.get(&url);
        // An in-flight blocking request may finish after invalidation, but
        // its response must not be used to advance a stopped queue.
        if !worker_gate(&db, id, &config, grant)? {
            return Ok(());
        }
        match response {
            Ok(response) => {
                let status_code = response.status;
                let content_type = response.content_type.clone();
                let bytes = response.body.len();
                let mut links = Vec::new();
                if !response.truncated
                    && content_type
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains("text/html")
                {
                    let html = String::from_utf8_lossy(&response.body);
                    links = extract_links_for_queue(&url, &html);
                }
                if (300..400).contains(&status_code) {
                    if let Some(location) = response.location.as_ref() {
                        if let Ok(target) = url.join(location) {
                            links.push(target);
                        }
                    }
                }
                links.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                links.dedup_by(|a, b| a.as_str() == b.as_str());
                let mut approved = Vec::new();
                let mut withheld_sensitive = 0usize;
                // Match the privileged queue's byte/resource limit so a
                // bounded HTTP response cannot fail its entire receipt after
                // analyzing thousands of safe links. Omitted candidates are
                // recorded honestly instead.
                let mut queued_link_bytes = 0usize;
                const MAX_RESPONSE_LINK_BYTES: usize = 32 * 1024 * 1024;
                const MAX_STORED_URL_BYTES: usize = 16_384;
                for candidate in links {
                    // External origins and excluded paths are NOT queued.
                    let Ok(candidate) = policy.normalize_and_assert(candidate.as_str()) else {
                        continue;
                    };
                    if candidate.origin() != policy.target().origin() {
                        continue;
                    }
                    if candidate.query_pairs().any(|(name, _)| {
                        matches!(
                            name.to_ascii_lowercase().as_str(),
                            "token"
                                | "access_token"
                                | "api_key"
                                | "apikey"
                                | "password"
                                | "secret"
                                | "session"
                                | "authorization"
                                | "auth"
                        )
                    }) {
                        // Never persist secret-bearing query URLs, but report
                        // them as unexamined rather than claiming full coverage.
                        withheld_sensitive += 1;
                        continue;
                    }
                    let next_depth = lease.depth.saturating_add(1);
                    let next_url = candidate.to_string();
                    if next_url.len() > MAX_STORED_URL_BYTES
                        || queued_link_bytes.saturating_add(next_url.len())
                            > MAX_RESPONSE_LINK_BYTES
                    {
                        withheld_sensitive += 1;
                        continue;
                    }
                    queued_link_bytes += next_url.len();
                    approved.push(WebDiscoveryLink {
                        url: next_url,
                        depth: next_depth,
                        skipped: next_depth > policy.config().max_crawl_depth
                            || potentially_mutating_navigation(&candidate),
                    });
                }
                // No fixed 2048-URL truncation: every scoped candidate that
                // fits this response's byte budget is inserted in bounded
                // SQLite batches. Per-run request/depth limits remain.
                let omitted = withheld_sensitive;
                // Correlate a persisted browser-observed GET with its HTTP
                // analysis without carrying any cookies or browser payloads.
                let browser_source: Option<String> = db
                    .connection()
                    .query_row(
                        "SELECT browser_session_id FROM web_discovery_browser_sources
                     WHERE scan_id=?1 AND url=?2",
                        rusqlite::params![id, url.as_str()],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                let source_label = if browser_source.is_some() {
                    "browser_observed_then_resumable_http"
                } else {
                    "resumable_http_discovery"
                };
                let redirect_to = response
                    .location
                    .as_ref()
                    .and_then(|location| url.join(location).ok())
                    .filter(|next| {
                        next.origin() == policy.target().origin()
                            && !next.query_pairs().any(|(name, _)| {
                                matches!(
                                    name.to_ascii_lowercase().as_str(),
                                    "token"
                                        | "access_token"
                                        | "api_key"
                                        | "apikey"
                                        | "password"
                                        | "secret"
                                        | "session"
                                        | "authorization"
                                        | "auth"
                                )
                            })
                    })
                    .map(|next| next.to_string());
                let parameter_names: Vec<String> =
                    url.query_pairs().map(|(key, _)| key.into_owned()).collect();
                let response_header_names: Vec<String> = response
                    .headers
                    .iter()
                    .map(|(name, _)| name.to_ascii_lowercase())
                    .collect();
                let observation = EndpointObservation {
                    url: url.to_string(),
                    route_template: None,
                    method: "GET".into(),
                    depth: lease.depth,
                    source: source_label.into(),
                    parameter_names: parameter_names.clone(),
                    parameter_locations: Default::default(),
                    response_header_names: response_header_names.clone(),
                    cookie_names: Vec::new(),
                    content_type: content_type.clone(),
                    status_code: Some(status_code),
                    redirect_to: redirect_to.clone(),
                };
                // Existing non-destructive passive analyzer. All results,
                // including zero-finding pages, receive an atomic checked
                // receipt; there is no active payload generation here.
                let observed_findings =
                    analyze_passive_response(&url, &observation, &response, &config.checks);
                // Do not persist raw bodies, body excerpts, headers (including
                // potential Set-Cookie), query values or browser DOM content.
                let safe_url = passive_report_url(url.as_str())?;
                let findings = observed_findings
                    .into_iter()
                    .map(|finding| {
                        let fingerprint = finding.stable_fingerprint();
                        let mut safe_evidence = Vec::new();
                        for evidence in finding.evidence {
                            // Allowlist instead of removing two known unsafe
                            // keys: new analyzer metadata cannot accidentally
                            // persist a response body, cookie or header value.
                            let response_meta =
                                safe_passive_response_metadata(&evidence.response_metadata);
                            safe_evidence.push(WebEvidenceInput {
                                summary: format!("Passive GET observation: {}", finding.category),
                                request_metadata_json: serde_json::json!({
                                    "method":"GET","url":safe_url,"source":source_label,
                                    "browser_session_id":browser_source.as_deref(),
                                })
                                .to_string(),
                                response_metadata_json: response_meta.to_string(),
                            });
                        }
                        WebDiscoveryPassiveFinding {
                            finding: WebFindingInput {
                                fingerprint,
                                category: finding.category,
                                severity: finding.severity,
                                confidence: finding.confidence,
                                target: safe_url.clone(),
                                endpoint_url: safe_url.clone(),
                                method: finding.method,
                                parameter_name: finding.parameter,
                                title: finding.title,
                                description: finding.description,
                                reproduction_summary: finding.reproduction_summary,
                                impact: finding.impact,
                                remediation: finding.remediation,
                                references: finding.references,
                                source: None,
                            },
                            evidence: safe_evidence,
                        }
                    })
                    .collect();
                if !worker_gate(&db, id, &config, grant)? {
                    return Ok(());
                }
                job.acknowledge_with_passive_evidence(
                    &lease,
                    &worker,
                    WebDiscoveryReceipt {
                        status_code: Some(status_code),
                        response_bytes: bytes,
                        truncated: response.truncated,
                        failure: None,
                        links: approved,
                        omitted_links: omitted,
                    },
                    Some(WebDiscoveryPassiveEvidence {
                        endpoint: WebEndpointInput {
                            url: url.to_string(),
                            route_template: None,
                            method: "GET".into(),
                            depth: lease.depth,
                            source: source_label.into(),
                            parameter_names,
                            parameter_locations: Default::default(),
                            response_header_names,
                            cookie_names: Vec::new(),
                            content_type,
                            status_code: Some(status_code),
                            redirect_to,
                        },
                        findings,
                    }),
                )?;
            }
            Err(error) => {
                if !worker_gate(&db, id, &config, grant)? {
                    return Ok(());
                }
                job.acknowledge(
                    &lease,
                    &worker,
                    WebDiscoveryReceipt {
                        status_code: None,
                        response_bytes: 0,
                        truncated: false,
                        failure: Some(error.to_string()),
                        links: vec![],
                        omitted_links: 0,
                    },
                )?;
            }
        }
        if !worker_gate(&db, id, &config, grant)? {
            return Ok(());
        }
        let current = job.get(id)?;
        if current.status == "running" {
            store
                .update_progress(
                    id,
                    "running",
                    "crawling",
                    usize::try_from(current.known_urls()).unwrap_or(usize::MAX),
                    usize::try_from(current.requests_observed).unwrap_or(usize::MAX),
                    usize::try_from(current.findings).unwrap_or(usize::MAX),
                )
                .map_err(|e| e.to_string())?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::atomic::Ordering,
        thread,
    };
    use web_security_testing::{CheckConfig, ScopeConfig};

    #[test]
    fn passive_metadata_allowlist_excludes_unknown_sensitive_fields() {
        let raw = serde_json::json!({
            "status":200,
            "elapsed_ms":17,
            "content_type":"text/html; charset=UTF-8; private=EXPOSE_ME",
            "body_sha256":"a".repeat(64),
            "body_bytes":2048,
            "truncated":false,
            "body_excerpt":"EXPOSE_ME",
            "headers":{"Set-Cookie":"session=EXPOSE_ME"},
            "future_response_snapshot":"EXPOSE_ME",
            "request_tokens":"EXPOSE_ME"
        });
        let sanitized = safe_passive_response_metadata(&raw);
        let serialized = sanitized.to_string();
        assert!(!serialized.contains("EXPOSE_ME"));
        assert!(!serialized.contains("body_excerpt"));
        assert!(!serialized.contains("headers"));
        assert_eq!(sanitized["content_type"], "text/html");
        assert_eq!(sanitized["body_sha256"], "a".repeat(64));
        assert_eq!(sanitized["analysis_mode"], "passive_get_only");
        assert_eq!(sanitized["redacted"], true);
    }

    #[test]
    fn malformed_passive_metadata_does_not_persist_unvalidated_strings() {
        let raw = serde_json::json!({
            "status":"200 confidential",
            "elapsed_ms":"EXPOSE_ME",
            "content_type":"text/html\r\nAuthorization: EXPOSE_ME",
            "body_sha256":"EXPOSE_ME",
            "body_bytes":"EXPOSE_ME",
            "truncated":"EXPOSE_ME"
        });
        let sanitized = safe_passive_response_metadata(&raw);
        let serialized = sanitized.to_string();
        assert!(!serialized.contains("EXPOSE_ME"));
        assert!(sanitized["content_type"].is_null());
        assert!(sanitized["body_sha256"].is_null());
        assert!(sanitized["status"].is_null());
    }

    fn public_config() -> ScanConfig {
        ScanConfig {
            scope: ScopeConfig {
                target_url: "https://example.com/".into(),
                allowed_hostnames: vec!["example.com".into()],
                allowed_subdomains: vec![],
                allowed_paths: vec!["/".into()],
                excluded_paths: vec![],
                max_crawl_depth: 2,
                max_requests: 20,
                concurrency: 1,
                timeout_ms: 2000,
                response_limit_bytes: 128_000,
                redirect_limit: 0,
                retry_limit: 0,
                active_testing: false,
                allow_non_idempotent_methods: false,
                allow_private_networks: false,
                enable_timing_probes: false,
                authorization_confirmed: true,
            },
            checks: CheckConfig::default(),
        }
    }

    fn seed_proof(db: &Database) {
        let now = endpoint_security::util::now_ms();
        db.connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms)
                 VALUES('fixture','example.com','fixture','verified',?1,?1)",
                rusqlite::params![now],
            )
            .unwrap();
    }

    #[test]
    fn discovery_public_grant_requires_exact_current_https_proof() {
        let db = Database::open_in_memory().unwrap();
        let mut config = public_config();
        assert!(capture_grant(&db, &config).is_err());
        seed_proof(&db);
        let grant = capture_grant(&db, &config).unwrap();
        assert!(matches!(grant, DiscoveryGrant::Public(_)));
        config.scope.target_url = "https://example.com:8443/".into();
        assert!(capture_grant(&db, &config).is_err());
        config.scope.target_url = "http://example.com/".into();
        assert!(capture_grant(&db, &config).is_err());
        config.scope.target_url = "https://example.com/".into();
        config.scope.authorization_confirmed = false;
        assert!(capture_grant(&db, &config).is_err());
    }

    #[test]
    fn discovery_grant_rotation_and_expiry_stop_queue_before_dispatch() {
        let db = Database::open_in_memory().unwrap();
        let config = public_config();
        seed_proof(&db);
        let original = capture_grant(&db, &config).unwrap();
        let scan = AuthorizedWebSecurityStore::new(&db)
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: config.scope.target_url.clone(),
                authorization_confirmed: true,
                scope_json: serde_json::to_string(&config.scope).unwrap(),
                config_json: serde_json::to_string(&config).unwrap(),
                auth_metadata_json: "{}".into(),
            })
            .unwrap();
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&scan.id).unwrap();
        assert!(worker_gate(&db, &scan.id, &config, &original).unwrap());

        db.connection()
            .execute(
                "UPDATE scan_authorizations SET token='rotated' WHERE id='fixture'",
                [],
            )
            .unwrap();
        assert!(!worker_gate(&db, &scan.id, &config, &original).unwrap());
        let paused = queue.get(&scan.id).unwrap();
        assert_eq!(paused.status, "paused");
        assert_eq!(paused.requests_observed, 0);
        assert!(require_grant(&db, &config, &original).is_err());
        assert!(queue.resume(&scan.id, false).is_err());

        let renewed = capture_grant(&db, &config).unwrap();
        queue.resume(&scan.id, true).unwrap();
        assert!(worker_gate(&db, &scan.id, &config, &renewed).unwrap());
        db.connection()
            .execute(
                "UPDATE scan_authorizations SET verified_ms=0 WHERE id='fixture'",
                [],
            )
            .unwrap();
        assert!(!worker_gate(&db, &scan.id, &config, &renewed).unwrap());
        assert_eq!(queue.get(&scan.id).unwrap().status, "paused");
        assert!(capture_grant(&db, &config).is_err());

        queue.cancel(&scan.id).unwrap();
        assert!(!worker_gate(&db, &scan.id, &config, &renewed).unwrap());
        assert_eq!(queue.get(&scan.id).unwrap().status, "cancelled");
        assert!(queue.resume(&scan.id, true).is_err());
    }

    #[test]
    fn discovery_worker_reservation_prevents_overlapping_resume() {
        let id = "fixture-resume-reservation";
        let first = WorkerRegistration::reserve(id).unwrap();
        assert!(WorkerRegistration::reserve(id).is_err());
        drop(first);
        assert!(WorkerRegistration::reserve(id).is_ok());
    }

    struct LocalSite {
        url: String,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }
    impl LocalSite {
        fn start() -> Self {
            Self::start_with_links(1)
        }
        fn start_with_links(link_count: usize) -> Self {
            let mut index_page = String::from("<html>");
            if link_count == 1 {
                index_page.push_str("<a href=\"/next\">Continue</a>");
            } else if link_count == 2 {
                index_page.push_str("<a href=\"/next?campaign=PRIVATE_QUERY_VALUE\">Continue</a>");
            } else {
                for index in 0..link_count {
                    index_page.push_str(&format!("<a href=\"/catalog/{index}\">Item</a>"));
                }
            }
            index_page.push_str("</html>");
            let server = TcpListener::bind("127.0.0.1:0").expect("loopback fixture");
            let addr = server.local_addr().unwrap();
            server.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let handle = thread::spawn(move || {
                while !flag.load(Ordering::SeqCst) {
                    match server.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
                            let mut bytes = [0u8; 4096];
                            let read = stream.read(&mut bytes).unwrap_or(0);
                            let request = String::from_utf8_lossy(&bytes[..read]);
                            let body = if request.starts_with("GET / ") {
                                index_page.as_str()
                            } else {
                                "<html>SENSITIVE_PROOF_DO_NOT_SAVE</html>"
                            };
                            let response=format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),body
                            );
                            stream.write_all(response.as_bytes()).unwrap();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                url: format!("http://127.0.0.1:{}/", addr.port()),
                stop,
                handle: Some(handle),
            }
        }
    }
    impl Drop for LocalSite {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            // Unblock an accept loop if the server's platform requires it.
            let _ =
                TcpStream::connect(self.url.trim_end_matches('/').trim_start_matches("http://"));
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn supervised_browser_handoff_filters_post_queries_private_ids_and_foreign_origins() {
        let db = Database::open_in_memory().unwrap();
        codetwin_core::autonomous_store::AutonomousStore(&db)
            .create("p22-anonymous", "http://127.0.0.1:8057", 1)
            .unwrap();
        let config = ScanConfig {
            scope: ScopeConfig {
                target_url: "http://127.0.0.1:8057/".into(),
                allowed_hostnames: vec!["127.0.0.1".into()],
                allowed_subdomains: vec![],
                allowed_paths: vec!["/".into()],
                excluded_paths: vec![],
                max_crawl_depth: 2,
                max_requests: 20,
                concurrency: 1,
                timeout_ms: 2000,
                response_limit_bytes: 128_000,
                redirect_limit: 1,
                retry_limit: 0,
                active_testing: false,
                allow_non_idempotent_methods: false,
                allow_private_networks: true,
                enable_timing_probes: false,
                authorization_confirmed: true,
            },
            checks: CheckConfig::default(),
        };
        let seed = |method: &str, url: &str| SourceEndpointSeed {
            method: method.into(),
            url: url.into(),
            discovery_url: None,
            parameter_names: vec![],
            parameter_locations: Default::default(),
            content_type: Some("text/html".into()),
            source_label: "browser_observed".into(),
        };
        let result = start_browser_http_handoff(
            &db,
            "p22-anonymous",
            &config,
            None,
            &[
                seed("GET", "http://127.0.0.1:8057/catalog"),
                seed("POST", "http://127.0.0.1:8057/refund"),
                seed("GET", "http://127.0.0.1:8057/users/alice"),
                seed("GET", "http://127.0.0.1:8057/catalog?access_token=secret"),
                seed("GET", "https://foreign.test/catalog"),
            ],
            false,
            &DiscoveryGrant::Loopback,
        )
        .unwrap();
        assert_eq!(result.queued, 2); // root and approved browser catalog
        assert_eq!(result.browser_accepted, 1);
        assert_eq!(result.browser_rejected, 4);
        assert_eq!(result.omitted_links, 4);
        assert!(!result.coverage_complete());
        let rows: String = db
            .connection()
            .query_row(
                "SELECT group_concat(url,'|') FROM web_discovery_items WHERE scan_id=?1",
                [&result.scan_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(rows.contains("/catalog"));
        assert!(!rows.contains("alice"));
        assert!(!rows.contains("secret"));
        assert!(!rows.contains("foreign.test"));
        assert!(!rows.contains("refund"));
    }

    #[test]
    fn large_real_loopback_page_keeps_all_scoped_links_not_just_first_2048() {
        let site = LocalSite::start_with_links(4096);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("codetwin.sqlite3");
        let config = ScanConfig {
            scope: ScopeConfig {
                target_url: site.url.clone(),
                allowed_hostnames: vec!["127.0.0.1".into()],
                allowed_subdomains: vec![],
                allowed_paths: vec!["/".into()],
                excluded_paths: vec![],
                max_crawl_depth: 2,
                max_requests: 1,
                concurrency: 1,
                timeout_ms: 2000,
                response_limit_bytes: 512_000,
                redirect_limit: 1,
                retry_limit: 0,
                active_testing: false,
                allow_non_idempotent_methods: false,
                allow_private_networks: true,
                enable_timing_probes: false,
                authorization_confirmed: true,
            },
            checks: CheckConfig::default(),
        };
        let db = Database::open(&path).unwrap();
        let store = AuthorizedWebSecurityStore::new(&db);
        let scan = store
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: site.url.clone(),
                authorization_confirmed: true,
                scope_json: serde_json::to_string(&config.scope).unwrap(),
                config_json: serde_json::to_string(&config).unwrap(),
                auth_metadata_json: "{}".into(),
            })
            .unwrap();
        let id = scan.id;
        WebDiscoveryQueue::new(&db).start(&id).unwrap();
        drop(db);
        run_worker(&path, &id, &DiscoveryGrant::Loopback).expect("loopback GET with 4096 links");
        let db = Database::open(&path).unwrap();
        let status = WebDiscoveryQueue::new(&db).get(&id).unwrap();
        assert_eq!(status.status, "paused"); // 1 GET budget; explicit resume required
        assert_eq!(status.completed, 1);
        assert_eq!(status.queued, 4096);
        assert_eq!(status.known_urls(), 4097);
        assert_eq!(status.candidate_links, 4096);
        assert_eq!(status.inserted_links, 4096);
        assert_eq!(status.duplicate_links, 0);
        assert_eq!(status.ingestion_batches, 16);
        assert_eq!(status.omitted_links, 0);
        assert_eq!(status.passive_checked, 1);
        assert!(status.findings > 0);
        assert!(!status.coverage_complete());
    }

    #[test]
    fn real_loopback_passive_finding_and_evidence_redact_query_values() {
        let site = LocalSite::start_with_links(2);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("codetwin.sqlite3");
        let config = ScanConfig {
            scope: ScopeConfig {
                target_url: site.url.clone(),
                allowed_hostnames: vec!["127.0.0.1".into()],
                allowed_subdomains: vec![],
                allowed_paths: vec!["/".into()],
                excluded_paths: vec![],
                max_crawl_depth: 2,
                max_requests: 2,
                concurrency: 1,
                timeout_ms: 2000,
                response_limit_bytes: 128_000,
                redirect_limit: 1,
                retry_limit: 0,
                active_testing: false,
                allow_non_idempotent_methods: false,
                allow_private_networks: true,
                enable_timing_probes: false,
                authorization_confirmed: true,
            },
            checks: CheckConfig::default(),
        };
        let db = Database::open(&path).unwrap();
        let scan = AuthorizedWebSecurityStore::new(&db)
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: site.url.clone(),
                authorization_confirmed: true,
                scope_json: serde_json::to_string(&config.scope).unwrap(),
                config_json: serde_json::to_string(&config).unwrap(),
                auth_metadata_json: "{}".into(),
            })
            .unwrap();
        let id = scan.id;
        WebDiscoveryQueue::new(&db).start(&id).unwrap();
        drop(db);
        run_worker(&path, &id, &DiscoveryGrant::Loopback).unwrap();
        let db = Database::open(&path).unwrap();
        let queue = WebDiscoveryQueue::new(&db);
        let status = queue.get(&id).unwrap();
        assert_eq!(status.completed, 2);
        assert_eq!(status.passive_checked, 2);
        assert_eq!(status.status, "completed");
        let store = AuthorizedWebSecurityStore::new(&db);
        let findings = store.list_findings(&id, &Default::default(), 100).unwrap();
        assert!(!findings.is_empty());
        let mut saw_query_page = false;
        for finding in &findings {
            assert!(!finding.target.contains("PRIVATE_QUERY_VALUE"));
            assert!(!finding.endpoint_url.contains("PRIVATE_QUERY_VALUE"));
            if finding.endpoint_url.ends_with("/next") {
                saw_query_page = true;
            }
            for proof in store.finding_evidence(&finding.id, 20).unwrap() {
                assert!(!proof.request_metadata_json.contains("PRIVATE_QUERY_VALUE"));
                assert!(!proof.response_metadata_json.contains("PRIVATE_QUERY_VALUE"));
                assert!(!proof
                    .response_metadata_json
                    .contains("SENSITIVE_PROOF_DO_NOT_SAVE"));
                assert!(!proof.response_metadata_json.contains("headers"));
                assert!(!proof.response_metadata_json.contains("body_excerpt"));
                assert!(proof.response_metadata_json.contains("passive_get_only"));
            }
        }
        assert!(saw_query_page);
        // Scoped request/retry identity still retains the original URL.
        let exact: String = db
            .connection()
            .query_row(
                "SELECT url FROM web_discovery_items WHERE scan_id=?1 AND depth=1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(exact.contains("PRIVATE_QUERY_VALUE"));
    }

    #[test]
    fn real_loopback_http_resumes_after_budget_pause_and_preserves_receipts() {
        let site = LocalSite::start();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("codetwin.sqlite3");
        let config = ScanConfig {
            scope: ScopeConfig {
                target_url: site.url.clone(),
                allowed_hostnames: vec!["127.0.0.1".into()],
                allowed_subdomains: vec![],
                allowed_paths: vec!["/".into()],
                excluded_paths: vec![],
                max_crawl_depth: 2,
                max_requests: 1,
                concurrency: 1,
                timeout_ms: 2000,
                response_limit_bytes: 128_000,
                redirect_limit: 1,
                retry_limit: 0,
                active_testing: false,
                allow_non_idempotent_methods: false,
                allow_private_networks: true,
                enable_timing_probes: false,
                authorization_confirmed: true,
            },
            checks: CheckConfig::default(),
        };
        let db = Database::open(&path).unwrap();
        let store = AuthorizedWebSecurityStore::new(&db);
        let record = store
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: site.url.clone(),
                authorization_confirmed: true,
                scope_json: serde_json::to_string(&config.scope).unwrap(),
                config_json: serde_json::to_string(&config).unwrap(),
                auth_metadata_json: "{}".into(),
            })
            .unwrap();
        let scan_id = record.id;
        WebDiscoveryQueue::new(&db).start(&scan_id).unwrap();
        drop(db);

        run_worker(&path, &scan_id, &DiscoveryGrant::Loopback).expect("real first HTTP request");
        let db = Database::open(&path).unwrap();
        let queue = WebDiscoveryQueue::new(&db);
        let paused = queue.get(&scan_id).unwrap();
        assert_eq!(paused.status, "paused");
        assert_eq!(paused.completed, 1);
        assert_eq!(paused.queued, 1);
        assert_eq!(paused.requests_observed, 1);
        assert_eq!(
            AuthorizedWebSecurityStore::new(&db)
                .list_endpoints(&scan_id, 10)
                .unwrap()
                .len(),
            1
        );
        // Simulate a previously accepted browser seed for the second page:
        // only its non-secret session ID is allowed into HTTP evidence.
        codetwin_core::autonomous_store::AutonomousStore(&db)
            .create("p22-loopback", site.url.trim_end_matches('/'), 1)
            .unwrap();
        db.connection()
            .execute(
                "INSERT INTO web_discovery_browser_sources(
                scan_id,url,browser_session_id,method,identity_kind)
             VALUES(?1,?2,'p22-loopback','GET','anonymous')",
                rusqlite::params![scan_id, format!("{}next", site.url)],
            )
            .unwrap();
        queue.resume(&scan_id, true).unwrap();
        drop(db);

        run_worker(&path, &scan_id, &DiscoveryGrant::Loopback).expect("real resumed HTTP request");
        let db = Database::open(&path).unwrap();
        let queue = WebDiscoveryQueue::new(&db);
        let done = queue.get(&scan_id).unwrap();
        assert_eq!(done.status, "completed");
        assert_eq!(done.completed, 2);
        assert_eq!(done.queued, 0);
        assert_eq!(done.requests_observed, 2);
        assert_eq!(done.passive_checked, 2);
        assert_eq!(done.passive_missing, 0);
        assert!(done.findings > 0);
        assert!(done.evidence >= done.findings);
        let store = AuthorizedWebSecurityStore::new(&db);
        assert_eq!(store.list_endpoints(&scan_id, 10).unwrap().len(), 2);
        assert_eq!(
            store.get_scan(&scan_id).unwrap().unwrap().findings_count as u64,
            done.findings
        );
        for finding in store
            .list_findings(&scan_id, &Default::default(), 50)
            .unwrap()
        {
            let proofs = store.finding_evidence(&finding.id, 10).unwrap();
            assert!(!proofs.is_empty());
            for proof in proofs {
                assert!(!proof.response_metadata_json.contains("body_excerpt"));
                assert!(!proof.response_metadata_json.contains("headers"));
                assert!(!proof
                    .response_metadata_json
                    .contains("SENSITIVE_PROOF_DO_NOT_SAVE"));
                assert!(!proof.summary.contains("SENSITIVE_PROOF_DO_NOT_SAVE"));
                assert!(!proof.request_metadata_json.contains("secret"));
                if finding.endpoint_url.ends_with("/next") {
                    assert!(proof.request_metadata_json.contains("p22-loopback"));
                    assert!(proof
                        .request_metadata_json
                        .contains("browser_observed_then_resumable_http"));
                } else {
                    assert!(!proof.request_metadata_json.contains("p22-loopback"));
                }
            }
        }
        assert!(
            store
                .scan_coverage(&scan_id)
                .unwrap()
                .unwrap()
                .coverage_complete
        );
    }
}
