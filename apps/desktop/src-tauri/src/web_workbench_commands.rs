//! Human-approved, one-shot HTTP and modern TLS inspection. This is intentionally
//! not a replay proxy, arbitrary request sender, or vulnerability exploit runner.
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
};

use codetwin_core::{
    web_workbench_history::{HistoryObservation, HistoryRow, WorkbenchHistory},
    Database,
};
use endpoint_security::util::{new_id, now_ms, sha256_hex};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use web_security_testing::{
    body_hash, browser::potentially_mutating_navigation, normalize_url, redact_url, AuthContext,
    RequestBudget, ScopeConfig, ScopePolicy, ScopedRequester,
};

use crate::{scan_authorization_commands::active_scope_binding, with_database, AppState};

const TTL_MS: i64 = 5 * 60 * 1_000;
const MAX_PENDING: usize = 32;
const MAX_RESPONSE: usize = 262_144;
static PENDING: OnceLock<Mutex<HashMap<String, PendingRequest>>> = OnceLock::new();
static RUNNING: OnceLock<Mutex<Option<ActiveRequest>>> = OnceLock::new();

#[derive(Deserialize)]
pub struct WorkbenchRequest {
    url: String,
    method: String,
    accept: String,
    authorization_confirmed: bool,
    profile: String,
    #[serde(default)]
    bearer_token: Option<String>,
    #[serde(default)]
    jwt_fixture: Option<JwtFixture>,
    #[serde(default)]
    save_history: bool,
}

#[derive(Deserialize)]
pub struct JwtFixture {
    negative_token: String,
    fixture_marker: String,
}

struct PendingRequest {
    scope: ScopeConfig,
    method: Method,
    accept: String,
    profile: String,
    digest: String,
    expires_ms: i64,
    bearer_digest: Option<String>,
    jwt_digest: Option<String>,
    authorization_binding: Option<String>,
    save_history: bool,
    exact_tls: Option<reqwest::tls::Version>,
}

#[derive(Serialize)]
pub struct WorkbenchPlan {
    id: String,
    digest: String,
    method: String,
    url: String,
    accept: String,
    profile: String,
    expires_ms: i64,
    request_limit: usize,
    response_limit_bytes: usize,
    credential_mode: &'static str,
    save_history: bool,
}

#[derive(Serialize)]
pub struct WorkbenchResponse {
    status: u16,
    elapsed_ms: u64,
    body_bytes: usize,
    body_sha256: Option<String>,
    truncated: bool,
    header_names: Vec<String>,
    redirects_followed: bool,
    oidc_metadata: Option<web_security_testing::oidc_metadata::OidcMetadataReview>,
    graphql_metadata: Option<web_security_testing::graphql_metadata::GraphqlMetadataReview>,
    tls_version_observed: Option<&'static str>,
    jwt_runtime: Option<web_security_testing::jwt_runtime::JwtRuntimeReview>,
    history_state: &'static str,
}

fn pending() -> &'static Mutex<HashMap<String, PendingRequest>> {
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

fn compact_jwt(token: &str) -> bool {
    token.len() <= 8_192
        && token.split('.').count() == 3
        && token.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn jwt_fixture_digest(fixture: &JwtFixture, valid_token: Option<&str>) -> Result<String, String> {
    let valid = valid_token.ok_or("Supply a valid synthetic JWT.")?;
    if !compact_jwt(valid)
        || !compact_jwt(&fixture.negative_token)
        || valid == fixture.negative_token.as_str()
        || !fixture.fixture_marker.starts_with("codetwin-fixture-")
        || fixture.fixture_marker.len() < 18
        || fixture.fixture_marker.len() > 80
        || !fixture
            .fixture_marker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(
            "Supply distinct compact synthetic JWTs and a bounded codetwin-fixture marker.".into(),
        );
    }
    let bytes = serde_json::to_vec(&(&fixture.negative_token, &fixture.fixture_marker))
        .map_err(|_| "Invalid fixture input.")?;
    Ok(sha256_hex(&bytes))
}

fn validate_request(request: WorkbenchRequest, now: i64) -> Result<PendingRequest, String> {
    if !request.authorization_confirmed || request.url.len() > 2_048 {
        return Err("Confirm authorization and provide a bounded URL.".into());
    }
    let method = match request.method.as_str() {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        "OPTIONS" => Method::OPTIONS,
        _ => return Err("Only GET, HEAD and OPTIONS are supported.".into()),
    };
    if !matches!(
        request.accept.as_str(),
        "application/json" | "text/html" | "*/*"
    ) {
        return Err("Unsupported Accept header.".into());
    }
    let mut url = normalize_url(&request.url).map_err(|error| error.to_string())?;
    if url.scheme() != "https" || potentially_mutating_navigation(&url) {
        return Err("Only non-mutating HTTPS navigation is supported.".into());
    }
    if !matches!(
        request.profile.as_str(),
        "http" | "oidc_metadata" | "graphql_metadata" | "tls_1_2" | "tls_1_3" | "jwt_runtime"
    ) {
        return Err("Unsupported inspection profile.".into());
    }
    let exact_tls = match request.profile.as_str() {
        "tls_1_2" => Some(reqwest::tls::Version::TLS_1_2),
        "tls_1_3" => Some(reqwest::tls::Version::TLS_1_3),
        _ => None,
    };
    if exact_tls.is_some()
        && (method != Method::HEAD || request.accept != "*/*" || url.query().is_some())
    {
        return Err("TLS profiles require a query-free HEAD request without credentials.".into());
    }
    if matches!(
        request.profile.as_str(),
        "oidc_metadata" | "graphql_metadata" | "jwt_runtime"
    ) && (method != Method::GET || request.accept != "application/json" || url.query().is_some())
    {
        return Err("Metadata profiles require a query-free GET URL and JSON Accept.".into());
    }
    if request.profile == "oidc_metadata"
        && !url.path().ends_with("/.well-known/openid-configuration")
    {
        return Err("OIDC review requires the exact issuer discovery URL.".into());
    }

    // The operator may supply an ephemeral test bearer credential only for a
    // query-free ordinary HTTPS GET or HEAD. A private digest binds approval;
    // no plaintext bearer token is kept in the plan registry or receipt.
    let bearer_token = request.bearer_token.filter(|token| !token.is_empty());
    if let Some(token) = &bearer_token {
        if !matches!(request.profile.as_str(), "http" | "jwt_runtime")
            || (method != Method::GET && method != Method::HEAD)
            || url.query().is_some()
            || token.len() > 8_192
            || !token.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
            })
        {
            return Err(
                "Bearer credentials require a query-free GET or HEAD and valid token syntax."
                    .into(),
            );
        }
    }
    let bearer_digest = bearer_token
        .as_ref()
        .map(|token| sha256_hex(token.as_bytes()));
    let jwt_digest = match (request.profile.as_str(), request.jwt_fixture.as_ref()) {
        ("jwt_runtime", Some(fixture)) => {
            Some(jwt_fixture_digest(fixture, bearer_token.as_deref())?)
        }
        ("jwt_runtime", None) => return Err("Supply the synthetic JWT fixture controls.".into()),
        (_, Some(_)) => return Err("JWT fixture controls require the JWT profile.".into()),
        (_, None) => None,
    };
    let request_limit = if jwt_digest.is_some() { 3 } else { 1 };
    // This workbench accepts ordinary scalar query values, not
    // raw payloads, embedded URLs, credential or arbitrary-header replay.
    for (name, value) in url.query_pairs() {
        if name.is_empty()
            || name.len() > 64
            || value.len() > 256
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'.'))
        {
            return Err("Only bounded scalar query parameters are supported.".into());
        }
    }
    if redact_url(&url).contains("redacted") {
        return Err("Credentials and sensitive query parameters are not supported.".into());
    }
    if request.profile == "graphql_metadata" {
        // This fixed shallow GraphQL query contains no user-generated operation,
        // arguments, mutation, subscription or depth/alias expansion.
        url.query_pairs_mut().append_pair(
            "query",
            web_security_testing::graphql_metadata::ROOT_SCHEMA_QUERY,
        );
    }
    let expires_ms = now.saturating_add(TTL_MS);
    let digest = sha256_hex(
        serde_json::to_vec(&(
            method.as_str(),
            url.as_str(),
            &request.accept,
            &request.profile,
            bearer_digest.is_some(),
            request_limit,
            request.save_history,
            expires_ms,
        ))
        .map_err(|error| error.to_string())?
        .as_slice(),
    );
    let scope = ScopeConfig {
        target_url: url.to_string(),
        allowed_hostnames: Vec::new(),
        allowed_subdomains: Vec::new(),
        allowed_paths: vec!["/".into()],
        excluded_paths: Vec::new(),
        max_crawl_depth: 0,
        max_requests: request_limit,
        concurrency: 1,
        timeout_ms: 10_000,
        response_limit_bytes: MAX_RESPONSE,
        redirect_limit: 0,
        retry_limit: 0,
        active_testing: false,
        allow_non_idempotent_methods: false,
        allow_private_networks: false,
        enable_timing_probes: false,
        authorization_confirmed: true,
    };
    Ok(PendingRequest {
        scope,
        method,
        accept: request.accept,
        profile: request.profile,
        digest,
        expires_ms,
        bearer_digest,
        jwt_digest,
        authorization_binding: None,
        save_history: request.save_history,
        exact_tls,
    })
}

fn bind_authorization(entry: &mut PendingRequest, database: &Database) -> Result<(), String> {
    let binding = active_scope_binding(database, &entry.scope)?;
    let reviewed = format!("{}:{binding}", entry.digest);
    entry.digest = sha256_hex(reviewed.as_bytes());
    entry.authorization_binding = Some(binding);
    Ok(())
}

fn require_execution_authorization(
    database: &Database,
    scope: &ScopeConfig,
    expected: Option<&str>,
    expires_ms: i64,
    cancelled: &AtomicBool,
) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) {
        return Err("Manual request cancelled.".into());
    }
    if now_ms() >= expires_ms {
        return Err("Reviewed request expired; create a new review.".into());
    }
    let current = active_scope_binding(database, scope)?;
    if expected != Some(current.as_str()) {
        return Err("Authorization changed after review; create a new review.".into());
    }
    Ok(())
}

fn consume(
    entries: &mut HashMap<String, PendingRequest>,
    id: &str,
    digest: &str,
    now: i64,
) -> Result<PendingRequest, String> {
    let entry = entries
        .remove(id)
        .ok_or("Plan not found or already consumed.")?;
    if entry.digest != digest || entry.expires_ms <= now {
        return Err("Plan expired or does not match the reviewed request.".into());
    }
    Ok(entry)
}

#[tauri::command]
pub fn prepare_web_workbench_request(
    request: WorkbenchRequest,
    state: tauri::State<'_, AppState>,
) -> Result<WorkbenchPlan, String> {
    let now = now_ms();
    let mut entry = validate_request(request, now)?;
    with_database(&state, |database| bind_authorization(&mut entry, database))?;
    let id = new_id("web-request", "manual");
    let url = normalize_url(&entry.scope.target_url).map_err(|error| error.to_string())?;
    let plan = WorkbenchPlan {
        id: id.clone(),
        digest: entry.digest.clone(),
        method: entry.method.as_str().into(),
        url: redact_url(&url),
        accept: entry.accept.clone(),
        profile: entry.profile.clone(),
        expires_ms: entry.expires_ms,
        request_limit: entry.scope.max_requests,
        response_limit_bytes: MAX_RESPONSE,
        credential_mode: if entry.bearer_digest.is_some() {
            "test_bearer"
        } else {
            "anonymous"
        },
        save_history: entry.save_history,
    };
    let mut entries = pending()
        .lock()
        .map_err(|_| "Plan registry is unavailable.")?;
    entries.retain(|_, candidate| candidate.expires_ms > now);
    if entries.len() >= MAX_PENDING {
        return Err("Too many pending requests; wait for prior plans to expire.".into());
    }
    entries.insert(id, entry);
    Ok(plan)
}

#[tauri::command]
pub fn discard_web_workbench_request(id: String) -> Result<(), String> {
    let mut entries = pending()
        .lock()
        .map_err(|_| "Plan registry is unavailable.")?;
    entries.remove(&id);
    Ok(())
}

#[tauri::command]
pub fn list_web_workbench_history(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<HistoryRow>, String> {
    with_database(&state, |database| WorkbenchHistory(database).list())
}

#[tauri::command]
pub fn clear_web_workbench_history(
    confirmed: bool,
    state: tauri::State<'_, AppState>,
) -> Result<usize, String> {
    if !confirmed {
        return Err("Explicit confirmation is required to clear history.".into());
    }
    with_database(&state, |database| WorkbenchHistory(database).clear())
}

struct ActiveRequest {
    id: String,
    cancelled: Arc<AtomicBool>,
}

fn running() -> &'static Mutex<Option<ActiveRequest>> {
    RUNNING.get_or_init(|| Mutex::new(None))
}

struct RunGuard {
    id: String,
    cancelled: Arc<AtomicBool>,
}

impl RunGuard {
    fn start(id: &str) -> Result<Self, String> {
        let mut active = running()
            .lock()
            .map_err(|_| "Manual request registry is unavailable.")?;
        if active.is_some() {
            return Err("Another manual request is running.".into());
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        *active = Some(ActiveRequest {
            id: id.into(),
            cancelled: cancelled.clone(),
        });
        Ok(Self {
            id: id.into(),
            cancelled,
        })
    }

    fn owns(&self, request: &ActiveRequest) -> bool {
        request.id == self.id && Arc::ptr_eq(&request.cancelled, &self.cancelled)
    }

    // Linearize completion against cancellation. Once this returns, a later
    // cancellation cannot claim to have stopped a finished request.
    fn finish(&self) -> Result<(), String> {
        let mut active = running()
            .lock()
            .map_err(|_| "Manual request registry is unavailable.")?;
        if active.as_ref().is_none_or(|request| !self.owns(request)) {
            return Err("Manual request no longer owns its execution slot.".into());
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err("Manual request cancelled.".into());
        }
        *active = None;
        Ok(())
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        let Ok(mut active) = running().lock() else {
            return;
        };
        if active.as_ref().is_some_and(|request| self.owns(request)) {
            *active = None;
        }
    }
}

/// Cancellation is scoped to the current reviewed request. A blocking HTTP
/// send may finish before noticing cancellation, but its result is discarded
/// and no subsequent JWT control is started.
#[tauri::command]
pub fn cancel_web_workbench_request(id: String) -> Result<bool, String> {
    let active = running()
        .lock()
        .map_err(|_| "Manual request registry is unavailable.")?;
    if let Some(request) = active.as_ref().filter(|request| request.id == id) {
        request.cancelled.store(true, Ordering::Release);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub async fn execute_web_workbench_request(
    id: String,
    digest: String,
    approved: bool,
    bearer_token: Option<String>,
    jwt_fixture: Option<JwtFixture>,
    state: tauri::State<'_, AppState>,
) -> Result<WorkbenchResponse, String> {
    if !approved {
        return Err("Explicit approval of the reviewed request is required.".into());
    }
    let guard = RunGuard::start(&id)?;
    let cancelled = guard.cancelled.clone();
    let entry = {
        let mut entries = pending()
            .lock()
            .map_err(|_| "Plan registry is unavailable.")?;
        consume(&mut entries, &id, &digest, now_ms())?
    };
    let bearer_token = bearer_token.filter(|token| !token.is_empty());
    if bearer_token
        .as_ref()
        .is_some_and(|token| token.len() > 8_192)
        || bearer_token
            .as_ref()
            .map(|token| sha256_hex(token.as_bytes()))
            != entry.bearer_digest
    {
        return Err("Credential does not match the reviewed request.".into());
    }
    let submitted_jwt_digest = jwt_fixture
        .as_ref()
        .map(|fixture| jwt_fixture_digest(fixture, bearer_token.as_deref()))
        .transpose()?;
    if submitted_jwt_digest != entry.jwt_digest {
        return Err("JWT fixture does not match the reviewed request.".into());
    }
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let database = Database::open(database_path).map_err(|error| error.to_string())?;
        require_execution_authorization(
            &database,
            &entry.scope,
            entry.authorization_binding.as_deref(),
            entry.expires_ms,
            &cancelled,
        )?;
        let policy = ScopePolicy::new(entry.scope).map_err(|error| error.to_string())?;
        let url = policy.target().clone();
        let authenticated = bearer_token.is_some();
        let auth = AuthContext {
            bearer_token,
            ..AuthContext::default()
        };
        let budget = RequestBudget::new(policy.config().max_requests);
        let mut requester =
            ScopedRequester::new(policy.clone(), auth, budget.clone(), cancelled.clone());
        if let Some(version) = entry.exact_tls {
            requester = requester.with_exact_tls_version(version);
        }
        let method = entry.method.clone();
        let response = requester.send(method, &url, None, &[("accept", &entry.accept)]);
        require_execution_authorization(
            &database,
            policy.config(),
            entry.authorization_binding.as_deref(),
            entry.expires_ms,
            &cancelled,
        )?;
        let response = response.map_err(|_| {
            if entry.exact_tls.is_some() {
                "TLS version not verified; transport failure does not establish protocol rejection."
            } else {
                "Scoped request could not be completed."
            }
        })?;
        let jwt_runtime = jwt_fixture.map(|fixture| {
            use web_security_testing::jwt_runtime::{baseline_usable, inspect, review};
            let valid = inspect(&response, &fixture.fixture_marker);
            let send_control = |auth: AuthContext| {
                if require_execution_authorization(
                    &database,
                    policy.config(),
                    entry.authorization_binding.as_deref(),
                    entry.expires_ms,
                    &cancelled,
                )
                .is_err()
                {
                    return None;
                }
                let sender =
                    ScopedRequester::new(policy.clone(), auth, budget.clone(), cancelled.clone());
                sender
                    .send(Method::GET, &url, None, &[("accept", "application/json")])
                    .ok()
                    .map(|observed| inspect(&observed, &fixture.fixture_marker))
            };
            let anonymous = baseline_usable(&valid)
                .then(|| send_control(AuthContext::default()))
                .flatten();
            // The negative control is supplied by the owner; never manufacture
            // variants of a credential or attempt to infer cryptographic keys.
            let negative = anonymous
                .as_ref()
                .filter(|control| {
                    control.complete
                        && matches!(control.http_status, 401 | 403)
                        && !control.fixture_observed
                })
                .and_then(|_| {
                    send_control(AuthContext {
                        bearer_token: Some(fixture.negative_token.clone()),
                        ..AuthContext::default()
                    })
                });
            review(valid, anonymous, negative)
        });
        let mut header_names: Vec<_> = response
            .headers
            .iter()
            .map(|(key, _)| key.clone())
            .collect();
        header_names.sort();
        header_names.dedup();
        // Keep only non-secret response metadata. Never expose or persist
        // response bodies, response header values or cookies from this command.
        let oidc_metadata = (entry.profile == "oidc_metadata").then(|| {
            web_security_testing::oidc_metadata::review_oidc_metadata(
                url.as_str(),
                response.status,
                &response.body,
                response.truncated,
            )
        });
        let graphql_metadata = (entry.profile == "graphql_metadata").then(|| {
            web_security_testing::graphql_metadata::review_graphql_metadata(
                response.status,
                &response.body,
                response.truncated,
            )
        });
        require_execution_authorization(
            &database,
            policy.config(),
            entry.authorization_binding.as_deref(),
            entry.expires_ms,
            &cancelled,
        )?;
        guard.finish()?;
        // Save only a completed observation after the final authorization and
        // cancellation gates. A history write error must not misrepresent the
        // network request, and the UI receives a distinct persistence status.
        let history_state = if entry.save_history {
            let observation = HistoryObservation {
                id: &id,
                observed_ms: now_ms(),
                target: &url,
                method: entry.method.as_str(),
                profile: &entry.profile,
                authenticated,
                http_status: response.status,
                elapsed_ms: response.elapsed_ms,
                body_bytes: response.body.len(),
                truncated: response.truncated,
                requests_used: budget.used(),
            };
            if WorkbenchHistory(&database).record(observation).is_ok() {
                "saved"
            } else {
                "save_failed"
            }
        } else {
            "not_requested"
        };
        Ok(WorkbenchResponse {
            status: response.status,
            elapsed_ms: response.elapsed_ms,
            body_bytes: response.body.len(),
            body_sha256: (!authenticated).then(|| body_hash(&response.body)),
            truncated: response.truncated,
            header_names,
            redirects_followed: false,
            oidc_metadata,
            graphql_metadata,
            tls_version_observed: match entry.profile.as_str() {
                "tls_1_2" => Some("TLS 1.2"),
                "tls_1_3" => Some("TLS 1.3"),
                _ => None,
            },
            jwt_runtime,
            history_state,
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str, method: &str) -> WorkbenchRequest {
        WorkbenchRequest {
            url: url.into(),
            method: method.into(),
            accept: "application/json".into(),
            authorization_confirmed: true,
            profile: "http".into(),
            bearer_token: None,
            jwt_fixture: None,
            save_history: false,
        }
    }

    #[test]
    fn history_opt_in_is_bound_to_the_reviewed_digest() {
        let input = request("https://example.com/", "GET");
        let ephemeral = validate_request(input, 10).unwrap();
        assert!(!ephemeral.save_history);
        let mut input = request("https://example.com/", "GET");
        input.save_history = true;
        let retained = validate_request(input, 10).unwrap();
        assert!(retained.save_history);
        assert_ne!(ephemeral.digest, retained.digest);
    }

    #[test]
    fn only_bounded_read_only_https_requests_are_prepared() {
        assert!(validate_request(request("https://example.com/items?page=1", "GET"), 10).is_ok());
        assert!(validate_request(request("https://example.com/", "HEAD"), 10).is_ok());
        assert!(validate_request(request("https://example.com/", "POST"), 10).is_err());
        assert!(validate_request(request("http://example.com/", "GET"), 10).is_err());
        assert!(validate_request(request("https://example.com/logout", "GET"), 10).is_err());
        assert!(validate_request(request("https://example.com/?token=sample", "GET"), 10).is_err());
        let mut unapproved = request("https://example.com/", "GET");
        unapproved.authorization_confirmed = false;
        assert!(validate_request(unapproved, 10).is_err());
    }

    #[test]
    fn graphql_profile_constructs_only_the_fixed_query() {
        let mut input = request("https://example.com/graphql", "GET");
        input.profile = "graphql_metadata".into();
        let entry = validate_request(input, 10).expect("fixed query");
        let url = normalize_url(&entry.scope.target_url).unwrap();
        let pairs: Vec<_> = url.query_pairs().collect();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "query");
        assert_eq!(
            pairs[0].1,
            web_security_testing::graphql_metadata::ROOT_SCHEMA_QUERY
        );
        let mut input = request("https://example.com/graphql?query=custom", "GET");
        input.profile = "graphql_metadata".into();
        assert!(validate_request(input, 10).is_err());
    }

    #[test]
    fn bearer_is_only_available_for_query_free_read_only_http() {
        let mut input = request("https://example.com/api/me", "GET");
        input.bearer_token = Some("fixture-test-token".into());
        let entry = validate_request(input, 10).unwrap();
        assert_eq!(
            entry.bearer_digest.as_deref(),
            Some(sha256_hex(b"fixture-test-token").as_str())
        );
        assert!(!entry.digest.contains("fixture-test-token"));

        let mut input = request("https://example.com/api/me?x=1", "GET");
        input.bearer_token = Some("fixture-test-token".into());
        assert!(validate_request(input, 10).is_err());
        let mut input = request("https://example.com/api/me", "GET");
        input.bearer_token = Some("bad\r\nheader".into());
        assert!(validate_request(input, 10).is_err());
        let mut input = request("https://example.com/graphql", "GET");
        input.profile = "graphql_metadata".into();
        input.bearer_token = Some("fixture-test-token".into());
        assert!(validate_request(input, 10).is_err());
    }

    #[test]
    fn jwt_controls_require_query_free_get_and_distinct_fixture_tokens() {
        let mut input = request("https://example.com/api/fixture", "GET");
        input.profile = "jwt_runtime".into();
        input.bearer_token = Some("fixture.valid.signature".into());
        input.jwt_fixture = Some(JwtFixture {
            negative_token: "fixture.negative.signature".into(),
            fixture_marker: "codetwin-fixture-demo".into(),
        });
        let entry = validate_request(input, 10).unwrap();
        assert_eq!(entry.scope.max_requests, 3);
        assert!(entry.jwt_digest.is_some());
        assert!(!entry.digest.contains("fixture.valid.signature"));

        let mut input = request("https://example.com/api/fixture", "GET");
        input.profile = "jwt_runtime".into();
        input.bearer_token = Some("fixture.valid.signature".into());
        input.jwt_fixture = Some(JwtFixture {
            negative_token: "fixture.valid.signature".into(),
            fixture_marker: "codetwin-fixture-demo".into(),
        });
        assert!(validate_request(input, 10).is_err());
    }

    #[test]
    fn tls_versions_are_explicit_and_never_relax_verification() {
        for profile in ["tls_1_2", "tls_1_3"] {
            let mut input = request("https://example.com/", "HEAD");
            input.accept = "*/*".into();
            input.profile = profile.into();
            assert!(validate_request(input, 10).unwrap().exact_tls.is_some());
            let mut input = request("https://example.com/", "GET");
            input.profile = profile.into();
            assert!(validate_request(input, 10).is_err());
        }
    }

    #[test]
    fn reviewed_proof_binding_rejects_revocation_and_new_authorization() {
        let database = Database::open_in_memory().unwrap();
        let now = now_ms();
        database
            .connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms)
                 VALUES('fixture','example.com','old-token','verified',?1,?1)",
                rusqlite::params![now],
            )
            .unwrap();
        let mut entry = validate_request(request("https://example.com/", "GET"), now).unwrap();
        let original_digest = entry.digest.clone();
        let cancelled = AtomicBool::new(false);
        assert!(require_execution_authorization(
            &database,
            &entry.scope,
            entry.authorization_binding.as_deref(),
            entry.expires_ms,
            &cancelled,
        )
        .is_err());
        bind_authorization(&mut entry, &database).unwrap();
        assert_ne!(original_digest, entry.digest);
        let authorized = || {
            require_execution_authorization(
                &database,
                &entry.scope,
                entry.authorization_binding.as_deref(),
                entry.expires_ms,
                &cancelled,
            )
        };
        assert!(authorized().is_ok());
        database
            .connection()
            .execute(
                "UPDATE scan_authorizations SET status='pending', verified_ms=NULL WHERE id='fixture'",
                [],
            )
            .unwrap();
        assert!(authorized().is_err());
        database
            .connection()
            .execute(
                "UPDATE scan_authorizations SET token='new-token', status='verified', verified_ms=?1
                 WHERE id='fixture'",
                rusqlite::params![now],
            )
            .unwrap();
        assert!(authorized().is_err());
        let mut fresh = validate_request(request("https://example.com/", "GET"), now).unwrap();
        bind_authorization(&mut fresh, &database).unwrap();
        assert_ne!(entry.digest, fresh.digest);
        assert!(require_execution_authorization(
            &database,
            &fresh.scope,
            fresh.authorization_binding.as_deref(),
            fresh.expires_ms,
            &cancelled,
        )
        .is_ok());
        assert!(require_execution_authorization(
            &database,
            &fresh.scope,
            fresh.authorization_binding.as_deref(),
            now,
            &cancelled,
        )
        .is_err());
        cancelled.store(true, Ordering::Release);
        assert!(require_execution_authorization(
            &database,
            &fresh.scope,
            fresh.authorization_binding.as_deref(),
            fresh.expires_ms,
            &cancelled,
        )
        .is_err());
        cancelled.store(false, Ordering::Release);
        database
            .connection()
            .execute(
                "UPDATE scan_authorizations SET verified_ms=?1 WHERE id='fixture'",
                rusqlite::params![now - 1],
            )
            .unwrap();
        assert!(require_execution_authorization(
            &database,
            &fresh.scope,
            fresh.authorization_binding.as_deref(),
            fresh.expires_ms,
            &cancelled,
        )
        .is_err());
    }

    #[test]
    fn cancellation_is_bound_to_the_active_request_and_does_not_leak() {
        let first = RunGuard::start("first").unwrap();
        assert!(RunGuard::start("second").is_err());
        assert!(!cancel_web_workbench_request("second".into()).unwrap());
        assert!(!first.cancelled.load(Ordering::Acquire));
        assert!(cancel_web_workbench_request("first".into()).unwrap());
        assert!(first.cancelled.load(Ordering::Acquire));
        assert!(first.finish().is_err());
        drop(first);
        let second = RunGuard::start("second").unwrap();
        assert!(!cancel_web_workbench_request("first".into()).unwrap());
        assert!(!second.cancelled.load(Ordering::Acquire));
        second.finish().unwrap();
        assert!(!cancel_web_workbench_request("second".into()).unwrap());
        let next = RunGuard::start("second").unwrap();
        drop(second);
        assert!(cancel_web_workbench_request("second".into()).unwrap());
        assert!(next.cancelled.load(Ordering::Acquire));
        drop(next);
    }

    #[test]
    fn plans_are_single_use_expiring_and_digest_bound() {
        let mut entries = HashMap::new();
        let entry = validate_request(request("https://example.com/", "GET"), 10).unwrap();
        let digest = entry.digest.clone();
        entries.insert("once".into(), entry);
        assert!(consume(&mut entries, "once", &digest, 11).is_ok());
        assert!(consume(&mut entries, "once", &digest, 12).is_err());

        let entry = validate_request(request("https://example.com/", "GET"), 10).unwrap();
        entries.insert("different".into(), entry);
        assert!(consume(&mut entries, "different", "wrong", 11).is_err());

        let entry = validate_request(request("https://example.com/", "HEAD"), 10).unwrap();
        let digest = entry.digest.clone();
        entries.insert("expired".into(), entry);
        assert!(consume(&mut entries, "expired", &digest, 10 + TTL_MS).is_err());
    }
}
