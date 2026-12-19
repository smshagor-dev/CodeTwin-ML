use std::{
    fs,
    io::{BufWriter, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use codetwin_core::{
    AuthorizedWebSecurityStore, Database, GuidedSecurityStore, SourceRouteRecord, WebEndpointInput,
    WebEndpointRecord, WebEvidenceInput, WebEvidenceRecord, WebFindingFilter, WebFindingInput,
    WebFindingRecord, WebScanCoverageRecord, WebScanCreate, WebScanRecord,
    WebSourceEndpointLinkRecord,
};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use web_security_testing::{
    apply_approved_execution_policy, run_authorized_scan_with_seeds, source_endpoint_seed,
    ApprovedExecutionPolicy, AuthContext, ObjectAccessPolicy, ScanConfig, ScanError, ScanPhase,
    ScopePolicy, SourceEndpointSeed,
};

use crate::{with_database, AppState};

#[derive(Clone, Deserialize)]
pub struct WebScanStartRequest {
    pub website_id: Option<String>,
    pub project_id: Option<String>,
    pub config: ScanConfig,
    #[serde(default)]
    pub primary_auth: AuthContext,
    pub secondary_auth: Option<AuthContext>,
    #[serde(default)]
    pub object_access_policy: Option<ObjectAccessPolicy>,
    #[serde(default)]
    pub guided_session_id: Option<String>,
}

pub(crate) fn source_endpoint_seeds_for_project(
    database: &Database,
    project_id: Option<&str>,
    target_url: &str,
) -> Result<Vec<SourceEndpointSeed>, String> {
    let Some(project_id) = project_id else {
        return Ok(Vec::new());
    };
    let routes = AuthorizedWebSecurityStore::new(database)
        .list_source_routes(project_id, 1_000)
        .map_err(|error| error.to_string())?;
    let seeds = routes
        .into_iter()
        .filter_map(|route| {
            source_endpoint_seed(
                target_url,
                &route.http_method,
                &route.path_template,
                &route.parameter_names,
                &route.parameter_locations,
                route.request_content_type.as_deref(),
                &format!(
                    "source_route:{}:{}:{}",
                    route.framework, route.relative_path, route.start_line
                ),
            )
        })
        .collect();
    Ok(seeds)
}

/// Bare lowercase `host[:port]` for the `.well-known` authorization check.
fn authorization_host(target_url: &str) -> Option<String> {
    let s = target_url.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let authority = s.split('/').next().unwrap_or("").trim();
    if authority.is_empty()
        || !authority
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    {
        return None;
    }
    Some(authority.to_lowercase())
}

#[tauri::command]
pub fn start_web_security_scan(
    request: WebScanStartRequest,
    state: tauri::State<'_, AppState>,
) -> Result<WebScanRecord, String> {
    ScopePolicy::new(request.config.scope.clone()).map_err(|error| error.to_string())?;

    // Authorization gate: active testing (attack payloads) is only permitted
    // against a host whose ownership was proven via the .well-known flow
    // (scan_authorizations.status = 'verified'). Passive-only scans are exempt.
    if request.config.scope.active_testing {
        let host = authorization_host(&request.config.scope.target_url)
            .ok_or_else(|| "Invalid target URL for the authorization check.".to_string())?;
        let authorized = with_database(&state, |database| {
            let found: Option<i64> = database
                .connection()
                .query_row(
                    "SELECT 1 FROM scan_authorizations WHERE host=?1 AND status='verified'",
                    rusqlite::params![host],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|error| error.to_string())?;
            Ok(found.is_some())
        })?;
        if !authorized {
            return Err(format!(
                "Active scanning of '{host}' is not authorized. Prove ownership first in \
                 Scan Authorization: publish codetwin-verification.html at your site root and verify."
            ));
        }
    }
    if request.object_access_policy.is_some()
        && (request.secondary_auth.is_none()
            || !request.config.scope.active_testing
            || !request.config.checks.access_control
            || request.guided_session_id.is_some())
    {
        return Err("Object policy checks require active access-control testing, two sessions and a standalone scan.".into());
    }

    let scope_json =
        serde_json::to_string(&request.config.scope).map_err(|error| error.to_string())?;
    let config_json = serde_json::to_string(&request.config).map_err(|error| error.to_string())?;
    let auth_metadata_json = serde_json::to_string(&serde_json::json!({
        "primary": request.primary_auth.metadata(),
        "secondary": request.secondary_auth.as_ref().map(AuthContext::metadata),
    }))
    .map_err(|error| error.to_string())?;

    if let Some(session_id) = request.guided_session_id.as_deref() {
        with_database(&state, |database| {
            GuidedSecurityStore::new(database)
                .assert_execution_allowed(
                    session_id,
                    &request.config.scope.target_url,
                    &config_json,
                )
                .map(|_| ())
                .map_err(|error| error.to_string())
        })?;
    }

    let scan = with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .create_scan(&WebScanCreate {
                website_id: request.website_id.clone(),
                project_id: request.project_id.clone(),
                target_url: request.config.scope.target_url.clone(),
                authorization_confirmed: request.config.scope.authorization_confirmed,
                scope_json,
                config_json,
                auth_metadata_json,
            })
            .map_err(|error| error.to_string())
    })?;

    if let Some(session_id) = request.guided_session_id.as_deref() {
        if let Err(error) = with_database(&state, |database| {
            GuidedSecurityStore::new(database)
                .link_scan(session_id, &scan.id)
                .map(|_| ())
                .map_err(|error| error.to_string())
        }) {
            let message = format!("guided security scan link failed: {error}");
            let _ = with_database(&state, |database| {
                AuthorizedWebSecurityStore::new(database)
                    .fail_scan(&scan.id, &message)
                    .map_err(|store_error| store_error.to_string())?;
                let _ = GuidedSecurityStore::new(database).update_from_scan(
                    session_id,
                    "failed",
                    "failed",
                    Some(&message),
                );
                Ok(())
            });
            return Err(message);
        }
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    {
        let mut registry = match state.web_security_cancellations.lock() {
            Ok(registry) => registry,
            Err(_) => {
                let message = "web security cancellation registry lock is poisoned".to_string();
                let _ = with_database(&state, |database| {
                    AuthorizedWebSecurityStore::new(database)
                        .fail_scan(&scan.id, &message)
                        .map_err(|store_error| store_error.to_string())?;
                    if let Some(session_id) = request.guided_session_id.as_deref() {
                        let _ = GuidedSecurityStore::new(database).update_from_scan(
                            session_id,
                            "failed",
                            "failed",
                            Some(&message),
                        );
                    }
                    Ok(())
                });
                return Err(message);
            }
        };
        registry.insert(scan.id.clone(), Arc::clone(&cancelled));
    }

    let database_path = state.database_path.clone();
    let scan_id = scan.id.clone();
    let registry = Arc::clone(&state.web_security_cancellations);
    tauri::async_runtime::spawn_blocking(move || {
        let result = run_scan_background(database_path, &scan_id, request, Arc::clone(&cancelled));
        if let Ok(mut entries) = registry.lock() {
            entries.remove(&scan_id);
        }
        result
    });

    Ok(scan)
}

/// The complete set of NON-DESTRUCTIVE detection categories understood by
/// `apply_approved_execution_policy`. Used to force a full check on a verified
/// authorized-production target. This list intentionally contains no destructive
/// or state-changing capability (no data deletion/mutation, no DoS, no server
/// takeover) — those are never performed, regardless of verification.
fn all_detection_categories() -> std::collections::BTreeSet<String> {
    [
        "sql_injection",
        "xss",
        "csrf",
        "open_redirect",
        "path_traversal",
        "ssrf",
        "template_injection",
        "api_validation",
        "access_control",
        "http_policy",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn run_scan_background(
    database_path: PathBuf,
    scan_id: &str,
    request: WebScanStartRequest,
    cancelled: Arc<AtomicBool>,
) -> Result<(), String> {
    let database = Database::open(database_path).map_err(|error| error.to_string())?;
    let store = AuthorizedWebSecurityStore::new(&database);
    let guided = GuidedSecurityStore::new(&database);
    let guided_session_id = request.guided_session_id.clone();
    let mut last_guided_phase = String::new();
    let mut execution_config = request.config.clone();

    let preparation_result =
        (|| -> Result<Vec<web_security_testing::SourceEndpointSeed>, String> {
            if let Some(session_id) = guided_session_id.as_deref() {
                // A VERIFIED authorized-production target gets a full check: every
                // non-destructive detection category runs across the whole crawl,
                // not just the categories the bounded planning map happened to
                // surface. Other environments keep the operator's selective plan.
                // (Destructive/state-changing methods stay disabled regardless —
                // enforced by the environment policy; `state_changing_selected`
                // remains driven by the plan, which never selects them here.)
                let is_verified_production = guided
                    .get_session(session_id)
                    .map_err(|error| error.to_string())?
                    .map(|session| session.environment == "authorized_production")
                    .unwrap_or(false);
                let selected_categories = if is_verified_production {
                    all_detection_categories()
                } else {
                    guided
                        .selected_plan_categories(session_id)
                        .map_err(|error| error.to_string())?
                };
                let state_changing_selected = guided
                    .has_selected_state_changing(session_id)
                    .map_err(|error| error.to_string())?;
                execution_config = apply_approved_execution_policy(
                    &execution_config,
                    &ApprovedExecutionPolicy {
                        selected_categories,
                        state_changing_selected,
                    },
                );
            }

            source_endpoint_seeds_for_project(
                &database,
                request.project_id.as_deref(),
                &execution_config.scope.target_url,
            )
        })();
    let source_seeds = match preparation_result {
        Ok(source_seeds) => source_seeds,
        Err(error) => {
            let message = format!("scan preparation failed: {error}");
            mark_scan_failed(
                &store,
                &guided,
                guided_session_id.as_deref(),
                scan_id,
                &message,
            )?;
            return Err(message);
        }
    };

    let outcome = if let Some(expected) = request.object_access_policy.as_ref() {
        let _ = store.update_progress(scan_id, "running", "active_testing", 0, 0, 0);
        crate::web_policy_commands::run_policy_scan(
            &database,
            scan_id,
            &execution_config,
            &request.primary_auth,
            request
                .secondary_auth
                .as_ref()
                .expect("validated secondary session"),
            expected,
            Arc::clone(&cancelled),
        )
    } else {
        run_authorized_scan_with_seeds(
            &execution_config,
            &request.primary_auth,
            request.secondary_auth.as_ref(),
            &source_seeds,
            Arc::clone(&cancelled),
            |progress| {
                if cancelled.load(Ordering::SeqCst) {
                    let _ = store.cancel_scan(scan_id);
                    return;
                }
                let phase = if progress.phase == ScanPhase::Completed {
                    "correlating"
                } else {
                    progress.phase.as_str()
                };
                let _ = store.update_progress(
                    scan_id,
                    "running",
                    phase,
                    progress.endpoints_discovered,
                    progress.requests_performed,
                    progress.findings_observed,
                );
                if let Some(session_id) = guided_session_id.as_deref() {
                    if last_guided_phase != phase {
                        last_guided_phase = phase.to_string();
                        let _ = guided.append_activity(
                            session_id,
                            "phase_changed",
                            phase,
                            &format!(
                                "Guided security execution entered phase {}.",
                                phase.replace('_', " ")
                            ),
                            &serde_json::json!({
                                "endpoints_discovered": progress.endpoints_discovered,
                                "requests_performed": progress.requests_performed,
                                "findings_observed": progress.findings_observed,
                            })
                            .to_string(),
                        );
                    }
                }
            },
        )
    };

    match outcome {
        Ok(outcome) => {
            if cancelled.load(Ordering::SeqCst) {
                mark_scan_cancelled(&store, &guided, guided_session_id.as_deref(), scan_id)?;
                return Ok(());
            }

            let endpoints_total = outcome.endpoints.len();
            let requests_total = outcome.requests_performed;
            let persistence_result = (|| -> Result<usize, String> {
                for endpoint in &outcome.endpoints {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err("scan cancelled while persisting endpoint results".to_string());
                    }
                    let persisted_endpoint = store
                        .record_endpoint(
                            scan_id,
                            &WebEndpointInput {
                                url: endpoint.url.clone(),
                                route_template: endpoint.route_template.clone(),
                                method: endpoint.method.clone(),
                                depth: endpoint.depth,
                                source: endpoint.source.clone(),
                                parameter_names: endpoint.parameter_names.clone(),
                                parameter_locations: endpoint.parameter_locations.clone(),
                                response_header_names: endpoint.response_header_names.clone(),
                                cookie_names: endpoint.cookie_names.clone(),
                                content_type: endpoint.content_type.clone(),
                                status_code: endpoint.status_code,
                                redirect_to: endpoint.redirect_to.clone(),
                            },
                        )
                        .map_err(|error| error.to_string())?;
                    store
                        .link_endpoint_to_source_route(
                            request.project_id.as_deref(),
                            &persisted_endpoint,
                        )
                        .map_err(|error| error.to_string())?;
                }

                let mut persisted_findings = 0usize;
                for finding in outcome.findings {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err("scan cancelled while persisting finding results".to_string());
                    }
                    let source = store
                        .correlate_source_for_request(
                            request.project_id.as_deref(),
                            &finding.endpoint,
                            Some(&finding.method),
                            finding.parameter.as_deref(),
                        )
                        .map_err(|error| error.to_string())?;
                    let persisted = store
                        .record_finding(
                            scan_id,
                            &WebFindingInput {
                                fingerprint: finding.stable_fingerprint(),
                                category: finding.category,
                                severity: finding.severity,
                                confidence: finding.confidence,
                                target: finding.target,
                                endpoint_url: finding.endpoint,
                                method: finding.method,
                                parameter_name: finding.parameter,
                                title: finding.title,
                                description: finding.description,
                                reproduction_summary: finding.reproduction_summary,
                                impact: finding.impact,
                                remediation: finding.remediation,
                                references: finding.references,
                                source,
                            },
                        )
                        .map_err(|error| error.to_string())?;
                    persisted_findings += 1;
                    if let Some(session_id) = guided_session_id.as_deref() {
                        let _ =
                            guided.set_finding_lifecycle(&persisted.id, Some(session_id), "open");
                        let _ = guided.correlate_source_candidates(&persisted.id, 5);
                        let _ = guided.append_activity(
                            session_id,
                            "anomaly_observed",
                            "verification",
                            "Security-relevant behavior was observed and recorded for verification.",
                            &serde_json::json!({
                                "finding_id": &persisted.id,
                                "category": &persisted.category,
                                "endpoint": &persisted.endpoint_url,
                                "method": &persisted.method,
                            })
                            .to_string(),
                        );
                        if matches!(persisted.confidence.as_str(), "Likely" | "Confirmed") {
                            let _ = guided.append_activity(
                                session_id,
                                "verification_performed",
                                "verification",
                                "Control/reproduction evidence supported classification above Potential.",
                                &serde_json::json!({
                                    "finding_id": &persisted.id,
                                    "confidence": &persisted.confidence,
                                })
                                .to_string(),
                            );
                        }
                        let _ = guided.append_activity(
                            session_id,
                            "finding_classified",
                            "verification",
                            &format!("Finding classified as {} confidence.", persisted.confidence),
                            &serde_json::json!({
                                "finding_id": &persisted.id,
                                "severity": &persisted.severity,
                                "confidence": &persisted.confidence,
                            })
                            .to_string(),
                        );
                    }
                    for evidence in finding.evidence {
                        if cancelled.load(Ordering::SeqCst) {
                            return Err(
                                "scan cancelled while persisting finding evidence".to_string()
                            );
                        }
                        store
                            .record_evidence(
                                &persisted.id,
                                &WebEvidenceInput {
                                    summary: evidence.summary,
                                    request_metadata_json: evidence.request_metadata.to_string(),
                                    response_metadata_json: evidence.response_metadata.to_string(),
                                },
                            )
                            .map_err(|error| error.to_string())?;
                    }
                }

                if cancelled.load(Ordering::SeqCst) {
                    return Err("scan cancelled before completion was committed".to_string());
                }
                // Terminal status and coverage are one SQLite transaction.
                store
                    .complete_with_coverage(
                        scan_id,
                        endpoints_total,
                        requests_total,
                        persisted_findings,
                        &WebScanCoverageRecord {
                            scan_id: scan_id.to_string(),
                            execution_finished: true,
                            coverage_complete: outcome.coverage.coverage_complete,
                            discovered_urls: outcome.coverage.discovered_urls,
                            visited_urls: outcome.coverage.visited_urls,
                            failed_urls: outcome.coverage.failed_urls,
                            skipped_urls: outcome.coverage.skipped_urls,
                            pending_urls: outcome.coverage.pending_urls,
                            truncated_responses: outcome.coverage.truncated_responses,
                            request_budget_exhausted: outcome.coverage.request_budget_exhausted,
                            limitation_reason: outcome.coverage.limitation_reason.clone(),
                        },
                    )
                    .map_err(|error| error.to_string())?;
                Ok(persisted_findings)
            })();

            match persistence_result {
                Ok(_) => {
                    if let Some(session_id) = guided_session_id.as_deref() {
                        guided
                            .update_from_scan(session_id, "completed", "completed", None)
                            .map_err(|error| error.to_string())?;
                    }
                    Ok(())
                }
                Err(_) if cancelled.load(Ordering::SeqCst) => {
                    mark_scan_cancelled(&store, &guided, guided_session_id.as_deref(), scan_id)?;
                    Ok(())
                }
                Err(error) => {
                    let message = format!("scan result persistence failed: {error}");
                    mark_scan_failed(
                        &store,
                        &guided,
                        guided_session_id.as_deref(),
                        scan_id,
                        &message,
                    )?;
                    Err(message)
                }
            }
        }
        Err(ScanError::Cancelled) => {
            mark_scan_cancelled(&store, &guided, guided_session_id.as_deref(), scan_id)?;
            Ok(())
        }
        Err(error) => {
            let message = error.to_string();
            mark_scan_failed(
                &store,
                &guided,
                guided_session_id.as_deref(),
                scan_id,
                &message,
            )?;
            Err(message)
        }
    }
}

fn mark_scan_cancelled(
    store: &AuthorizedWebSecurityStore<'_>,
    guided: &GuidedSecurityStore<'_>,
    guided_session_id: Option<&str>,
    scan_id: &str,
) -> Result<(), String> {
    store
        .cancel_scan(scan_id)
        .map_err(|error| error.to_string())?;
    if let Some(session_id) = guided_session_id {
        guided
            .update_from_scan(session_id, "cancelled", "cancelled", None)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn mark_scan_failed(
    store: &AuthorizedWebSecurityStore<'_>,
    guided: &GuidedSecurityStore<'_>,
    guided_session_id: Option<&str>,
    scan_id: &str,
    error: &str,
) -> Result<(), String> {
    store
        .fail_scan(scan_id, error)
        .map_err(|store_error| store_error.to_string())?;
    if let Some(session_id) = guided_session_id {
        guided
            .update_from_scan(session_id, "failed", "failed", Some(error))
            .map_err(|guided_error| guided_error.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub fn cancel_web_security_scan(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    let cancelled = {
        let registry = state
            .web_security_cancellations
            .lock()
            .map_err(|_| "web security cancellation registry lock is poisoned".to_string())?;
        registry.get(&scan_id).cloned()
    };
    if let Some(cancelled) = cancelled {
        cancelled.store(true, Ordering::SeqCst);
        with_database(&state, |database| {
            AuthorizedWebSecurityStore::new(database)
                .cancel_scan(&scan_id)
                .map_err(|error| error.to_string())
        })?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub fn get_web_security_scan(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<WebScanRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .get_scan(&scan_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn list_web_security_scans(
    website_id: Option<String>,
    project_id: Option<String>,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<WebScanRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .list_scans(website_id.as_deref(), project_id.as_deref(), limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn get_web_security_coverage(
    scan_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<WebScanCoverageRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .scan_coverage(&scan_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn list_web_security_endpoints(
    scan_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<WebEndpointRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .list_endpoints(&scan_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn list_source_routes(
    project_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SourceRouteRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .list_source_routes(&project_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn list_web_source_endpoint_links(
    scan_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<WebSourceEndpointLinkRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .list_source_endpoint_links(&scan_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn list_web_security_findings(
    scan_id: String,
    filter: WebFindingFilter,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<WebFindingRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .list_findings(&scan_id, &filter, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn list_web_security_evidence(
    finding_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<WebEvidenceRecord>, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .finding_evidence(&finding_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn update_web_security_finding_status(
    finding_id: String,
    status: String,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .update_finding_status(&finding_id, &status)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
pub fn generate_web_security_report(
    scan_id: String,
    format: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    with_database(&state, |database| {
        AuthorizedWebSecurityStore::new(database)
            .generate_report(&scan_id, &format)
            .map_err(|error| error.to_string())
    })
}

/// Large exports run off the UI event loop on an independent SQLite
/// connection. No giant report String crosses Tauri IPC.
#[tauri::command]
pub async fn export_full_web_security_jsonl(
    scan_id: String,
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let db_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        write_full_security_jsonl_file(&db_path, &scan_id, &path)
    })
    .await
    .map_err(|e| format!("export worker stopped: {e}"))?
}

/// Write to a new same-directory partial file; rename only after the
/// JSONL completion record, flush and fsync all succeed.
fn write_full_security_jsonl_file(
    db_path: &PathBuf,
    scan_id: &str,
    path: &str,
) -> Result<String, String> {
    let destination = PathBuf::from(path);
    if destination
        .extension()
        .and_then(|v| v.to_str())
        .is_none_or(|v| !v.eq_ignore_ascii_case("jsonl"))
    {
        return Err("full report path must end in .jsonl".into());
    }
    let parent = destination
        .parent()
        .ok_or_else(|| "report destination has no parent directory".to_string())?;
    if !parent.is_dir() {
        return Err("report destination directory does not exist".into());
    }
    if destination.exists() {
        return Err("full JSONL export destination exists; choose a new path".into());
    }
    let name = destination
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| "invalid report filename".to_string())?;
    let temp = parent.join(format!(
        ".{name}.{}.{}.partial",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos()
    ));
    let operation = (|| -> Result<(), String> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| e.to_string())?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        let db = Database::open(db_path).map_err(|e| e.to_string())?;
        AuthorizedWebSecurityStore::new(&db)
            .write_full_report_jsonl(scan_id, &mut writer)
            .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let file = writer.into_inner().map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        if destination.exists() {
            return Err("report destination appeared during export".into());
        }
        fs::rename(&temp, &destination).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if operation.is_err() {
        let _ = fs::remove_file(&temp);
    }
    operation?;
    Ok(destination.to_string_lossy().to_string())
}

#[tauri::command]
pub fn export_web_security_report(
    scan_id: String,
    format: String,
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let expected_extension = if format.eq_ignore_ascii_case("json") {
        "json"
    } else if format.eq_ignore_ascii_case("markdown") {
        "md"
    } else {
        return Err("report format must be markdown or json".into());
    };
    let destination = PathBuf::from(path);
    if destination
        .extension()
        .and_then(|v| v.to_str())
        .is_some_and(|v| !v.eq_ignore_ascii_case(expected_extension))
    {
        return Err(format!("report path must use .{expected_extension}"));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| "report destination has no parent directory".to_string())?;
    if !parent.is_dir() {
        return Err("report destination directory does not exist".into());
    }
    let report = generate_web_security_report(scan_id, format, state)?;
    fs::write(&destination, report).map_err(|e| e.to_string())?;
    Ok(destination.to_string_lossy().to_string())
}
