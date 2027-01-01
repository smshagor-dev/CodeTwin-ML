use std::{
    io::Read,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use reqwest::{
    blocking::{Client, RequestBuilder},
    header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, LOCATION},
    Method,
};
use thiserror::Error;
use url::Url;

use crate::scope::{ScopeError, ScopePolicy};
use crate::{redact_url, AuthContext, ObservedResponse};

#[derive(Debug, Error)]
pub enum RequestError {
    #[error("{0}")]
    Scope(#[from] ScopeError),
    #[error("scan cancelled")]
    Cancelled,
    #[error("request budget exhausted")]
    BudgetExhausted,
    #[error("invalid request header: {0}")]
    Header(String),
    #[error("active payload rejected by safety policy: {0}")]
    PayloadRejected(String),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("response body could not be read")]
    Body,
}

#[derive(Clone)]
pub struct RequestBudget {
    used: Arc<AtomicUsize>,
    responses_observed: Arc<AtomicUsize>,
    max: usize,
    rate_per_second: f64,
    burst: usize,
    rate_state: Arc<Mutex<RateState>>,
}

#[derive(Debug)]
struct RateState {
    tokens: f64,
    last_refill: Instant,
}

impl RequestBudget {
    pub fn new(max: usize) -> Self {
        Self::with_rate(max, 4.0, 2)
    }

    pub fn with_rate(max: usize, rate_per_second: f64, burst: usize) -> Self {
        let rate_per_second = rate_per_second.clamp(0.25, 20.0);
        let burst = burst.clamp(1, 16);
        Self {
            used: Arc::new(AtomicUsize::new(0)),
            responses_observed: Arc::new(AtomicUsize::new(0)),
            max,
            rate_per_second,
            burst,
            rate_state: Arc::new(Mutex::new(RateState {
                tokens: burst as f64,
                last_refill: Instant::now(),
            })),
        }
    }

    pub fn wait_for_rate_slot(&self, cancelled: &AtomicBool) -> Result<(), RequestError> {
        loop {
            if cancelled.load(Ordering::SeqCst) {
                return Err(RequestError::Cancelled);
            }
            let wait = {
                let mut state = self.rate_state.lock().map_err(|_| {
                    RequestError::Http("request rate limiter lock is poisoned".to_string())
                })?;
                let now = Instant::now();
                let elapsed = now.duration_since(state.last_refill).as_secs_f64();
                if elapsed > 0.0 {
                    state.tokens =
                        (state.tokens + elapsed * self.rate_per_second).min(self.burst as f64);
                    state.last_refill = now;
                }
                if state.tokens >= 1.0 {
                    state.tokens -= 1.0;
                    return Ok(());
                }
                Duration::from_secs_f64(
                    ((1.0 - state.tokens) / self.rate_per_second).clamp(0.001, 0.25),
                )
            };
            thread::sleep(wait);
        }
    }

    pub fn claim(&self) -> Result<usize, RequestError> {
        let next = self.used.fetch_add(1, Ordering::SeqCst) + 1;
        if next > self.max {
            self.used.fetch_sub(1, Ordering::SeqCst);
            return Err(RequestError::BudgetExhausted);
        }
        Ok(next)
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::SeqCst)
    }

    pub fn responses_observed(&self) -> usize {
        self.responses_observed.load(Ordering::SeqCst)
    }

    fn record_response(&self) {
        self.responses_observed.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct ScopedRequester {
    policy: ScopePolicy,
    auth: AuthContext,
    budget: RequestBudget,
    cancelled: Arc<AtomicBool>,
    exact_tls: Option<reqwest::tls::Version>,
}

impl ScopedRequester {
    pub fn new(
        policy: ScopePolicy,
        auth: AuthContext,
        budget: RequestBudget,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            policy,
            auth,
            budget,
            cancelled,
            exact_tls: None,
        }
    }

    /// Limit negotiation to a modern TLS version without weakening certificate
    /// or hostname verification. A transport failure is not proof of rejection.
    pub fn with_exact_tls_version(mut self, version: reqwest::tls::Version) -> Self {
        self.exact_tls = Some(version);
        self
    }

    pub(crate) fn without_auth(&self) -> Self {
        let mut requester = self.clone();
        requester.auth = AuthContext::default();
        requester
    }

    pub(crate) fn auth(&self) -> &AuthContext {
        &self.auth
    }

    pub fn budget(&self) -> &RequestBudget {
        &self.budget
    }

    pub fn get(&self, url: &Url) -> Result<ObservedResponse, RequestError> {
        self.send(Method::GET, url, None, &[])
    }

    pub fn send(
        &self,
        method: Method,
        url: &Url,
        body: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> Result<ObservedResponse, RequestError> {
        self.send_with_redaction_secrets(method, url, body, extra_headers, &[])
    }

    /// Same scope, budget and pinning checks as `send`, but the request leaves only at
    /// `start_at`, after client setup, so bounded concurrent checks start together.
    pub fn send_at(
        &self,
        method: Method,
        url: &Url,
        body: Option<&str>,
        extra_headers: &[(&str, &str)],
        start_at: Instant,
    ) -> Result<ObservedResponse, RequestError> {
        self.send_inner(method, url, body, extra_headers, &[], Some(start_at))
    }

    pub(crate) fn send_with_redaction_secrets(
        &self,
        method: Method,
        url: &Url,
        body: Option<&str>,
        extra_headers: &[(&str, &str)],
        additional_redaction_secrets: &[String],
    ) -> Result<ObservedResponse, RequestError> {
        self.send_inner(
            method,
            url,
            body,
            extra_headers,
            additional_redaction_secrets,
            None,
        )
    }

    fn send_inner(
        &self,
        method: Method,
        url: &Url,
        body: Option<&str>,
        extra_headers: &[(&str, &str)],
        additional_redaction_secrets: &[String],
        start_at: Option<Instant>,
    ) -> Result<ObservedResponse, RequestError> {
        self.policy.assert_url(url)?;
        let attach_credentials = self.policy.credentials_allowed_for(url);
        let mut redaction_secrets = if attach_credentials {
            self.auth.redaction_values()
        } else {
            Vec::new()
        };
        redaction_secrets.extend(
            additional_redaction_secrets
                .iter()
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_string),
        );
        redaction_secrets.sort();
        redaction_secrets.dedup();
        let custom_headers = if attach_credentials {
            parse_headers(&self.auth.custom_headers)?
        } else {
            Vec::new()
        };
        let extra_headers = parse_borrowed_headers(extra_headers)?;
        let retry_safe =
            method == Method::GET || method == Method::HEAD || method == Method::OPTIONS;
        let attempts = if retry_safe {
            self.policy.config().retry_limit + 1
        } else {
            1
        };

        for attempt in 0..attempts {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(RequestError::Cancelled);
            }
            // Resolve again for every attempt and pin the checked address into reqwest.
            // This prevents redirects/DNS changes from bypassing the authorized network scope.
            let pinned = self.policy.resolve_and_pin(url)?;
            self.budget.wait_for_rate_slot(&self.cancelled)?;
            self.budget.claim()?;
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(RequestError::Cancelled);
            }

            let client = client_for(&self.policy, url, pinned, self.exact_tls)?;
            let request = build_request(
                &client,
                method.clone(),
                url,
                body,
                attach_credentials.then_some(&self.auth),
                &custom_headers,
                &extra_headers,
            );
            if let Some(at) = start_at {
                thread::sleep(at.saturating_duration_since(Instant::now()));
                if self.cancelled.load(Ordering::SeqCst) {
                    return Err(RequestError::Cancelled);
                }
            }

            let started = Instant::now();
            let response = match request.send() {
                Ok(response) => response,
                Err(_) if attempt + 1 < attempts => continue,
                Err(_) => {
                    return Err(RequestError::Http(format!(
                        "transport failure for {}",
                        redact_url(url)
                    )));
                }
            };
            let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            let observed = read_response(
                response,
                elapsed_ms,
                self.policy.config().response_limit_bytes,
                redaction_secrets.clone(),
            );
            if observed.is_ok() {
                self.budget.record_response();
            }
            return observed;
        }

        Err(RequestError::Http(format!(
            "transport failure for {}",
            redact_url(url)
        )))
    }
}

fn build_request(
    client: &Client,
    method: Method,
    url: &Url,
    body: Option<&str>,
    auth: Option<&AuthContext>,
    custom_headers: &[(HeaderName, HeaderValue)],
    extra_headers: &[(HeaderName, HeaderValue)],
) -> RequestBuilder {
    let mut request = client.request(method, url.clone());
    if let Some(token) = auth
        .and_then(|auth| auth.bearer_token.as_deref())
        .filter(|value| !value.trim().is_empty())
    {
        request = request.bearer_auth(token.trim());
    }
    if let Some(cookie) = auth
        .and_then(|auth| auth.cookie_header.as_deref())
        .filter(|value| !value.trim().is_empty())
    {
        request = request.header("Cookie", cookie.trim());
    }
    for (name, value) in custom_headers {
        request = request.header(name.clone(), value.clone());
    }
    for (name, value) in extra_headers {
        request = request.header(name.clone(), value.clone());
    }
    if let Some(body) = body {
        request = request.body(body.to_string());
    }
    request
}

fn read_response(
    response: reqwest::blocking::Response,
    elapsed_ms: u64,
    max: usize,
    redaction_secrets: Vec<String>,
) -> Result<ObservedResponse, RequestError> {
    let status = response.status().as_u16();
    let headers = copy_headers(response.headers());
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let mut body_bytes = Vec::with_capacity(max.min(65_536));
    let mut limited = response.take(max as u64 + 1);
    limited
        .read_to_end(&mut body_bytes)
        .map_err(|_| RequestError::Body)?;
    let truncated = body_bytes.len() > max;
    if truncated {
        body_bytes.truncate(max);
    }
    Ok(ObservedResponse {
        status,
        headers,
        content_type,
        location,
        body: body_bytes,
        elapsed_ms,
        truncated,
        redaction_secrets,
    })
}

fn client_for(
    policy: &ScopePolicy,
    url: &Url,
    pinned: SocketAddr,
    exact_tls: Option<reqwest::tls::Version>,
) -> Result<Client, RequestError> {
    let host = url
        .host_str()
        .ok_or_else(|| RequestError::Http("URL host is missing".to_string()))?;
    if exact_tls.is_some() && url.scheme() != "https" {
        return Err(RequestError::Http("TLS inspection requires HTTPS".into()));
    }
    let mut builder = Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(policy.config().timeout_ms))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("CodeTwin-Authorized-Security-Test/1.0")
        .resolve(host, pinned);
    if let Some(version) = exact_tls {
        builder = builder.min_tls_version(version).max_tls_version(version);
    }
    builder
        .build()
        .map_err(|_| RequestError::Http("HTTP client initialization failed".to_string()))
}

fn parse_headers(
    values: &[(String, String)],
) -> Result<Vec<(HeaderName, HeaderValue)>, RequestError> {
    values
        .iter()
        .map(|(name, value)| parse_header(name, value))
        .collect()
}

fn parse_borrowed_headers(
    values: &[(&str, &str)],
) -> Result<Vec<(HeaderName, HeaderValue)>, RequestError> {
    values
        .iter()
        .map(|(name, value)| parse_header(name, value))
        .collect()
}

fn parse_header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), RequestError> {
    if forbidden_user_header(name) {
        return Err(RequestError::Header(format!(
            "header {} cannot be overridden",
            name.trim()
        )));
    }
    let name = HeaderName::from_bytes(name.trim().as_bytes())
        .map_err(|_| RequestError::Header("invalid header name".to_string()))?;
    let value = HeaderValue::from_str(value)
        .map_err(|_| RequestError::Header("invalid header value".to_string()))?;
    Ok((name, value))
}

fn copy_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<non-utf8>").to_string(),
            )
        })
        .collect()
}

fn forbidden_user_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection"
    )
}

#[cfg(test)]
mod tests {
    use super::{RequestBudget, RequestError};

    #[test]
    fn request_budget_never_exceeds_limit() {
        let budget = RequestBudget::new(2);
        assert_eq!(budget.claim().expect("first"), 1);
        assert_eq!(budget.claim().expect("second"), 2);
        assert!(matches!(budget.claim(), Err(RequestError::BudgetExhausted)));
        assert_eq!(budget.used(), 2);
        assert_eq!(budget.responses_observed(), 0);
    }
}
