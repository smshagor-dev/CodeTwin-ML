//! Browser execution is a capability-limited child, never a second HTTP client.
//! All Chromium traffic is fulfilled through the existing DNS-pinned requester.
use crate::{
    AuthContext, RequestBudget, ScopeConfig, ScopePolicy, ScopedRequester, SourceEndpointSeed,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct BrowserConfig {
    pub scope: ScopeConfig,
    pub identity_id: String,
    pub max_pages: usize,
    pub max_states: usize,
    pub duration_ms: u64,
    #[serde(default)]
    pub headless: bool,
}
pub struct BrowserRuntime {
    pub node: PathBuf,
    pub engine: PathBuf,
    pub chromium: Option<PathBuf>,
    /// Explicit loopback-only CI container exception, never enabled by desktop IPC.
    pub unsandboxed_loopback_lab: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserEvent {
    pub timestamp_ms: u64,
    pub kind: String,
    pub data: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserReport {
    pub status: String,
    pub requests_completed: usize,
    pub pages_visited: usize,
    pub observations: Vec<Value>,
    pub states: Vec<Value>,
    #[serde(skip_serializing, default)]
    pub seeds: Vec<SourceEndpointSeed>,
    pub uncertainty: Vec<String>,
    pub cleaned_up: bool,
    pub hypotheses: Vec<Value>,
    #[serde(default)]
    pub contexts: Vec<Value>,
    /// Why the run is not "completed" (bounded budget, time, interruption, no document).
    #[serde(default)]
    pub status_reason: Option<String>,
}
/// Explains an engine-bounded run from its exploration summary.
fn bounded_reason(summary: Option<&Value>) -> String {
    let Some(s) = summary else {
        return "engine reported bounded coverage without a summary".into();
    };
    let n = |k: &str| s[k].as_u64().unwrap_or(0);
    let mut parts = Vec::new();
    if let Some(left) = s["unvisited"].as_array().filter(|l| !l.is_empty()) {
        parts.push(format!(
            "page budget {}/{} used with {} queued URL(s) unvisited {:?}; visited {:?}",
            n("pages_visited"),
            n("max_pages"),
            left.len(),
            left.iter().filter_map(Value::as_str).collect::<Vec<_>>(),
            s["visited"]
                .as_array()
                .map(|v| v.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                .unwrap_or_default(),
        ));
    }
    if n("states_visited") >= n("max_states") && n("max_states") > 0 {
        parts.push(format!(
            "state budget {}/{} reached",
            n("states_visited"),
            n("max_states")
        ));
    }
    if n("requests_observed") > n("max_requests") && n("max_requests") > 0 {
        parts.push(format!(
            "request budget exceeded ({}/{})",
            n("requests_observed"),
            n("max_requests")
        ));
    }
    if parts.is_empty() {
        "engine reported bounded coverage".into()
    } else {
        parts.join("; ")
    }
}
fn combined_status(current: &str, next: &str) -> &'static str {
    if current == "cancelled" || next == "cancelled" {
        "cancelled"
    } else if current == "completed" && next == "completed" {
        "completed"
    } else {
        "partial"
    }
}
/// Sequential ephemeral contexts discover role-specific navigation without
/// sharing cookies or expanding the single approved origin/budget.
pub fn explore_identities(
    config: &BrowserConfig,
    runtime: &BrowserRuntime,
    identities: &[crate::adversarial::Identity],
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    on_event: &mut impl FnMut(&BrowserEvent) -> Result<(), String>,
) -> Result<BrowserReport, String> {
    let redaction_contexts: Vec<_> = identities.iter().map(|i| i.auth.clone()).collect();
    let mut chosen = Vec::new();
    if let Some(i) = identities
        .iter()
        .find(|i| i.id == config.identity_id && i.synthetic)
    {
        chosen.push(i.clone());
    } else if ["anonymous", "logged-out"].contains(&config.identity_id.as_str()) {
        chosen.push(crate::adversarial::Identity {
            id: config.identity_id.clone(),
            role: "anonymous".into(),
            tenant: String::new(),
            synthetic: true,
            auth: AuthContext::default(),
        });
    } else {
        return Err("approved synthetic browser identity missing".into());
    }
    for role in ["anonymous", "user", "admin", "cross_tenant"] {
        if let Some(i) = identities
            .iter()
            .find(|i| i.synthetic && i.role == role && !chosen.iter().any(|c| c.id == i.id))
        {
            chosen.push(i.clone());
        }
    }
    if !identities.is_empty() && !chosen.iter().any(|i| i.id == "logged-out") {
        chosen.push(crate::adversarial::Identity {
            id: "logged-out".into(),
            role: "anonymous".into(),
            tenant: String::new(),
            synthetic: true,
            auth: AuthContext::default(),
        });
    }
    chosen.truncate(5);
    if config.max_pages < chosen.len()
        || config.max_states < chosen.len()
        || config.duration_ms < chosen.len() as u64 * 1000
        || config.scope.max_requests < chosen.len()
    {
        return Err("budget too small for the approved browser identity contexts".into());
    }
    let mut combined: Option<BrowserReport> = None;
    for (index, identity) in chosen.iter().enumerate() {
        if cancelled.load(Ordering::SeqCst) {
            if let Some(r) = &mut combined {
                r.status = "cancelled".into();
            }
            break;
        }
        let mut c = config.clone();
        c.identity_id = identity.id.clone();
        c.scope.max_requests = config.scope.max_requests.min(500) / chosen.len();
        c.max_pages = config.max_pages / chosen.len();
        c.max_states = config.max_states / chosen.len();
        c.duration_ms = config.duration_ms / chosen.len() as u64;
        on_event(&BrowserEvent {
            timestamp_ms: now(),
            kind: "identity_context".into(),
            data: json!({"auth_context_id":identity.id,"role":identity.role,"requests_budget":c.scope.max_requests}),
        })?;
        let mut report = explore(
            &c,
            runtime,
            identity.auth.clone(),
            &format!("{session_id}-context-{index}"),
            cancelled.clone(),
            &mut |event| {
                let mut safe = event.clone();
                sanitize_evidence(&mut safe.data, &redaction_contexts);
                on_event(&safe)
            },
        )?;
        // A page in one role may contain identifiers belonging to another role.
        // Redact every approved identity before persisting combined evidence.
        for value in report
            .observations
            .iter_mut()
            .chain(&mut report.states)
            .chain(&mut report.hypotheses)
        {
            sanitize_evidence(value, &redaction_contexts);
        }
        let context = json!({"identity_id":identity.id,"role":identity.role,"status":report.status,"status_reason":report.status_reason,"cleaned_up":report.cleaned_up,"requests_completed":report.requests_completed});
        report.contexts.push(context);
        if let Some(reason) = report.status_reason.take() {
            report.status_reason = Some(format!("{}: {reason}", identity.id));
        }
        if let Some(all) = &mut combined {
            if let Some(reason) = report.status_reason.take() {
                all.status_reason = Some(match all.status_reason.take() {
                    Some(prev) => format!("{prev}; {reason}"),
                    None => reason,
                });
            }
            all.requests_completed += report.requests_completed;
            all.pages_visited += report.pages_visited;
            all.cleaned_up &= report.cleaned_up;
            all.status = combined_status(&all.status, &report.status).into();
            all.uncertainty.extend(report.uncertainty);
            all.contexts.extend(report.contexts);
            all.seeds.extend(report.seeds);
            all.observations.extend(report.observations);
            all.states.extend(report.states);
            all.hypotheses.extend(report.hypotheses);
        } else {
            combined = Some(report);
        }
    }
    let mut report = combined.ok_or("browser cancelled before any identity context started")?;
    let hypotheses: BTreeMap<String, Value> = report
        .hypotheses
        .into_iter()
        .filter_map(|h| h["rule"].as_str().map(str::to_string).map(|key| (key, h)))
        .collect();
    report.hypotheses = hypotheses.into_values().collect();
    report.seeds.truncate(500);
    report.observations.truncate(500);
    report.states.truncate(150);
    if report.contexts.iter().any(|c| c["status"] != "completed") {
        report.uncertainty.push("Some identity contexts were inaccessible, bounded, cancelled or interrupted; inspect their individual status before interpreting coverage".into());
    }
    Ok(report)
}
struct Process(Child);
impl std::ops::Deref for Process {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}
impl std::ops::DerefMut for Process {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            #[cfg(unix)]
            {
                let _ = Command::new("/bin/kill")
                    .args(["-KILL", "--", &format!("-{}", self.0.id())])
                    .status();
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &self.0.id().to_string()])
                    .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
struct Profile(PathBuf);
impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct DenyProxy {
    address: String,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl DenyProxy {
    fn start() -> Result<Self, String> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|_| "browser deny proxy unavailable")?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "browser proxy configuration failed")?;
        let address = format!(
            "http://{}",
            listener
                .local_addr()
                .map_err(|_| "browser proxy address unavailable")?
        );
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_write_timeout(Some(Duration::from_millis(100)));
                        let _=socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Ok(Self {
            address,
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for DenyProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
/// Redact all known identity secrets, including nested workflow and DOM metadata.
pub fn sanitize_evidence(value: &mut Value, identities: &[AuthContext]) {
    let secrets: Vec<_> = identities
        .iter()
        .flat_map(AuthContext::redaction_values)
        .collect();
    fn visit(value: &mut Value, secrets: &[String]) {
        match value {
            Value::String(s) => {
                if s.starts_with("http://") || s.starts_with("https://") {
                    *s = location(s, secrets);
                }
                for secret in secrets {
                    if !secret.is_empty() {
                        *s = s.replace(secret, "[redacted]");
                    }
                }
            }
            Value::Array(a) => {
                for v in a {
                    visit(v, secrets)
                }
            }
            Value::Object(o) => {
                for v in o.values_mut() {
                    visit(v, secrets)
                }
            }
            _ => {}
        }
    }
    visit(value, &secrets);
}
fn now() -> u64 {
    crate::adversarial::now_ms()
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
fn location(value: &str, secrets: &[String]) -> String {
    let Ok(mut u) = url::Url::parse(value) else {
        return "[invalid-url]".into();
    };
    let keys: Vec<_> = u.query_pairs().map(|(k, _)| k.to_string()).collect();
    u.set_query(None);
    if !keys.is_empty() {
        let mut q = u.query_pairs_mut();
        for k in keys.into_iter().take(30) {
            q.append_pair(&k, "[redacted]");
        }
    }
    u.set_fragment(None);
    let parts: Vec<_> = u.path().split('/').collect();
    let path = parts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let previous = i
                .checked_sub(1)
                .and_then(|n| parts.get(n))
                .copied()
                .unwrap_or_default();
            if p.parse::<u64>().is_ok()
                || p.len() > 60
                || p.contains('@')
                || p.to_ascii_lowercase().contains("%40")
                || (p.len() > 20 && p.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
                || ([
                    "users",
                    "profiles",
                    "accounts",
                    "people",
                    "members",
                    "contributors",
                    "transactions",
                ]
                .contains(&previous)
                    && !["me", "settings", "status", "list"].contains(p))
            {
                ":id"
            } else {
                p
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    u.set_path(&path);
    crate::evidence::redact_url_with_secrets(&u, secrets)
}
/// Only browser-observed URLs that remain identical after the browser's
/// evidence redactor may be copied into a durable anonymous HTTP queue.
/// Queries, credential-bearing URL authorities, dynamic identifiers and
/// potentially mutating navigation are deliberately excluded.
pub fn safe_anonymous_get_handoff_url(raw: &str) -> Option<String> {
    let mut url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty() || url.password().is_some()
        || url.query().is_some()
    {
        return None;
    }
    url.set_fragment(None);
    if potentially_mutating_navigation(&url)
        || location(url.as_str(), &[]) != url.to_string()
    {
        return None;
    }
    Some(url.to_string())
}

pub fn potentially_mutating_navigation(url: &url::Url) -> bool {
    let mut path = url.path().to_string();
    for _ in 0..2 {
        let bytes = path.as_bytes();
        let mut decoded = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(a), Some(b)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    let value = (a * 16 + b) as u8;
                    decoded.push(value);
                    i += 3;
                    continue;
                }
            }
            decoded.push(bytes[i]);
            i += 1;
        }
        path = String::from_utf8_lossy(&decoded).into_owned();
    }
    let dangerous = |s: &str| {
        s.to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|p| {
                [
                    "delete",
                    "remove",
                    "purchase",
                    "pay",
                    "refund",
                    "cashback",
                    "reward",
                    "logout",
                    "unsubscribe",
                    "transfer",
                    "settle",
                    "approve",
                    "send",
                    "cancel",
                    "create",
                    "update",
                ]
                .contains(&p)
            })
    };
    dangerous(&path)
        || url
            .query_pairs()
            .any(|(k, v)| dangerous(&k) || dangerous(&v))
}

pub fn explore(
    config: &BrowserConfig,
    runtime: &BrowserRuntime,
    auth: AuthContext,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    on_event: &mut impl FnMut(&BrowserEvent) -> Result<(), String>,
) -> Result<BrowserReport, String> {
    let mut scope = config.scope.clone();
    scope.timeout_ms = scope.timeout_ms.min(5000);
    scope.response_limit_bytes = scope.response_limit_bytes.min(2_097_152);
    scope.retry_limit = 0;
    let policy = ScopePolicy::new(scope).map_err(|e| e.to_string())?;
    // Page/state/duration ceilings are deliberately high, not tight: an authorized
    // crawl must be able to visit *every* reachable page (it stops naturally when
    // the link queue drains), so these only guard against a pathological
    // infinite-URL target, never cap a real full scan. Authorization and scope
    // remain hard, non-negotiable gates above.
    if !config.scope.authorization_confirmed
        || config.max_pages == 0
        || config.max_pages > 100_000
        || config.max_states == 0
        || config.max_states > 100_000
        || !(1000..=86_400_000).contains(&config.duration_ms)
        || config.identity_id.len() > 128
        || !session_id.starts_with("p22-")
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid or unauthorized browser configuration".into());
    }
    let loopback = policy
        .target()
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if runtime.unsandboxed_loopback_lab && !loopback {
        return Err("unsandboxed browser is limited to the explicit loopback lab".into());
    }
    let budget = RequestBudget::new(policy.config().max_requests.min(500));
    let secrets = auth.redaction_values();
    let redaction_identity = auth.clone();
    let proxy = DenyProxy::start()?;
    let profile = Profile(std::env::temp_dir().join(format!(
        "codetwin-browser-{}-{session_id}",
        std::process::id()
    )));
    std::fs::create_dir(&profile.0).map_err(|_| "isolated browser profile unavailable")?;
    let requester = ScopedRequester::new(policy.clone(), auth, budget.clone(), cancelled.clone());
    let mut command = Command::new(&runtime.node);
    command
        .arg("--max-old-space-size=256")
        .arg(&runtime.engine)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .env_remove("CODETWIN_BROWSER_LAB_UNSANDBOXED")
        .env_remove("CODETWIN_CHROMIUM_EXECUTABLE");
    if let Some(path) = &runtime.chromium {
        command.env("CODETWIN_CHROMIUM_EXECUTABLE", path);
    }
    if runtime.unsandboxed_loopback_lab {
        command.env("CODETWIN_BROWSER_LAB_UNSANDBOXED", "1");
    }
    command
        .env("TMPDIR", &profile.0)
        .env("TMP", &profile.0)
        .env("TEMP", &profile.0);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // Suppress the console window the Node sidecar would otherwise flash when
    // spawned from the windowless desktop GUI on Windows.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = Process(
        command
            .spawn()
            .map_err(|_| "bundled browser runtime unavailable".to_string())?,
    );
    let stdout = child.stdout.take().ok_or("browser stdout unavailable")?;
    let mut stdin = child.stdin.take().ok_or("browser stdin unavailable")?;
    let (sender, receiver) = mpsc::sync_channel(64);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            match reader.by_ref().take(524_289).read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) if line.len() <= 524_288 => {
                    if sender
                        .send(
                            serde_json::from_slice::<Value>(&line)
                                .map_err(|_| "invalid browser protocol".to_string()),
                        )
                        .is_err()
                    {
                        break;
                    }
                }
                _ => {
                    let _ = sender.send(Err("browser protocol limit exceeded".into()));
                    break;
                }
            }
        }
    });
    let start = json!({"type":"start","version":1,"session_id":session_id,"target_url":policy.target().as_str(),"identity_id":config.identity_id,"max_pages":config.max_pages,"max_states":config.max_states,"max_requests":policy.config().max_requests.min(500),"headless":config.headless,"proxy_server":proxy.address});
    let mut report=BrowserReport {status:"interrupted".into(), requests_completed:0,pages_visited:0,observations:Vec::new(),states:Vec::new(),seeds:Vec::new(),uncertainty:vec!["Observed workflows are hypotheses until owner-approved invariants and synthetic state verification confirm them".into(),"Forms, mutating HTTP, downloads, WebSockets, external origins and potentially destructive navigation are blocked during exploration".into()],cleaned_up:false,hypotheses:Vec::new(),contexts:Vec::new(),status_reason:None};
    let mut exploration: Option<Value> = None;
    let run = (|| -> Result<(), String> {
        writeln!(stdin, "{start}").map_err(|_| "browser start failed")?;
        let started = Instant::now();
        let mut events = 0usize;
        loop {
            if cancelled.load(Ordering::SeqCst)
                || started.elapsed() > Duration::from_millis(config.duration_ms)
            {
                report.status = if cancelled.load(Ordering::SeqCst) {
                    "cancelled"
                } else {
                    report.status_reason = Some(format!(
                        "time budget of {} ms exhausted before the browser finished",
                        config.duration_ms
                    ));
                    "partial"
                }
                .into();
                let _ = writeln!(stdin, "{}", json!({"type":"cancel"}));
                break;
            }
            let value = match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(v) => v?,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => break,
            };
            events += 1;
            if events > 5000 {
                return Err("browser event budget exhausted".into());
            }
            if value["version"] != 1 {
                return Err("unsupported browser protocol".into());
            }
            let kind = value["type"].as_str().ok_or("missing browser event type")?;
            if kind == "request" {
                let method = value["method"].as_str().unwrap_or_default();
                let target = value["url"].as_str().unwrap_or_default();
                if ["POST", "PUT", "PATCH", "DELETE"].contains(&method) {
                    if let Ok(url) = policy.normalize_and_assert(target) {
                        if url.origin() == policy.target().origin() && report.seeds.len() < 500 {
                            report.seeds.push(SourceEndpointSeed {
                                method: method.into(),
                                url: url.to_string(),
                                discovery_url: None,
                                parameter_names: Vec::new(),
                                parameter_locations: Default::default(),
                                content_type: None,
                                source_label: "browser_observed".into(),
                            });
                        }
                    }
                }
                let permitted = policy.normalize_and_assert(target).ok().filter(|u| {
                    u.origin() == policy.target().origin() && !potentially_mutating_navigation(u)
                });
                let mut reply = json!({"type":"response","id":value["id"],"allowed":false,"reason":"scope, unsafe navigation or non-read-only operation blocked"});
                if let Some(url) =
                    permitted.filter(|_| ["GET", "HEAD", "OPTIONS"].contains(&method))
                {
                    if let Ok(response) = requester.send(
                        Method::from_bytes(method.as_bytes()).map_err(|_| "invalid method")?,
                        &url,
                        None,
                        &[],
                    ) {
                        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                            // Chromium may follow a fulfilled redirect outside its interception
                            // callback. Record the destination and abort before handing it over.
                            let destination = response
                                .location
                                .as_deref()
                                .and_then(|target| url.join(target).ok());
                            let mut data = json!({
                                "url": destination.as_ref().map(|target| location(target.as_str(), &secrets)),
                                "redirected_from": location(url.as_str(), &secrets),
                                "reason": "browser redirect blocked by scoped transport"
                            });
                            sanitize_evidence(&mut data, std::slice::from_ref(&redaction_identity));
                            on_event(&BrowserEvent {
                                timestamp_ms: now(),
                                kind: "blocked".into(),
                                data,
                            })?;
                            reply["reason"] = json!("browser redirect blocked by scoped transport");
                        } else if !response.truncated {
                            let headers: BTreeMap<_, _> = response
                                .headers
                                .iter()
                                .filter(|(k, _)| {
                                    ![
                                        "content-length",
                                        "content-encoding",
                                        "transfer-encoding",
                                        "connection",
                                        "set-cookie",
                                    ]
                                    .contains(&k.as_str())
                                })
                                .cloned()
                                .collect();
                            reply = json!({"type":"response","id":value["id"],"allowed":true,"status":response.status,"headers":headers,"content_type":response.content_type,"response_sha256":hash(&response.body),"body_base64":base64(&response.body)});
                            // Exact URLs remain ephemeral by default. Only a
                            // redaction-stable, query-free anonymous GET subset
                            // can cross an explicit owner-opted durable handoff.
                            if report.seeds.len() < 500 {
                                report.seeds.push(SourceEndpointSeed {
                                    method: method.into(),
                                    url: url.to_string(),
                                    discovery_url: None,
                                    parameter_names: Vec::new(),
                                    parameter_locations: Default::default(),
                                    content_type: response.content_type.clone(),
                                    source_label: "browser_observed".into(),
                                });
                            }
                        } else {
                            reply["reason"] = json!("response exceeded browser evidence budget");
                        }
                    } else {
                        reply["reason"] =
                            json!("scoped transport unavailable or request budget exhausted");
                    }
                }
                on_event(&BrowserEvent {
                    timestamp_ms: now(),
                    kind: "request_completed".into(),
                    data: json!({"method":method,"url":location(target,&secrets),"requests_completed":budget.used(),"remaining_budget":policy.config().max_requests.min(500).saturating_sub(budget.used()),"allowed":reply["allowed"]}),
                })?;
                writeln!(stdin, "{reply}").map_err(|_| "browser response pipe closed")?;
                continue;
            }
            let mut data = value.clone();
            data.as_object_mut()
                .ok_or("invalid event object")?
                .remove("version");
            data.as_object_mut().unwrap().remove("type");
            for key in ["url", "page_context", "redirected_from"] {
                if let Some(u) = data[key].as_str() {
                    data[key] = json!(location(u, &secrets));
                }
            }
            sanitize_evidence(&mut data, std::slice::from_ref(&redaction_identity));
            // DOM labels and text are never emitted by the child; retain only fixed categories.
            if ["observation", "blocked"].contains(&kind) && report.observations.len() < 500 {
                report.observations.push(data.clone());
            }
            if kind == "state" && report.states.len() < 150 {
                report.states.push(data.clone());
            }
            if kind == "navigation" {
                report.pages_visited = data["pages_visited"].as_u64().unwrap_or(0) as usize;
            }
            if kind == "exploration_complete" {
                exploration = Some(data.clone());
            }
            on_event(&BrowserEvent {
                timestamp_ms: now(),
                kind: kind.into(),
                data: data.clone(),
            })?;
            if kind == "health" {
                match data["status"].as_str() {
                    Some("completed") => {
                        report.status = "completed".into();
                        report.cleaned_up = data["cleaned_up"] == true;
                        break;
                    }
                    Some("cancelled") => {
                        report.status = "cancelled".into();
                        report.cleaned_up = data["cleaned_up"] == true;
                        break;
                    }
                    Some("failed") => {
                        report.status = "failed".into();
                        report.cleaned_up = data["cleaned_up"] == true;
                        break;
                    }
                    Some("partial") => {
                        report.status = "partial".into();
                        report.cleaned_up = data["cleaned_up"] == true;
                        report.status_reason = Some(bounded_reason(exploration.as_ref()));
                        break;
                    }
                    Some(s @ ("crashed" | "interrupted")) => {
                        report.cleaned_up = data["cleaned_up"] == true;
                        report.status_reason = Some(format!("browser reported {s}"));
                        break;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    })();
    let _ = writeln!(stdin, "{}", json!({"type":"cancel"}));
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(8);
    while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
        while let Ok(Ok(v)) = receiver.try_recv() {
            if v["type"] == "health" && v["cleaned_up"] == true {
                report.cleaned_up = true;
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    drop(child);
    // The reader can receive the final acknowledgement after the child exits.
    let drain_deadline = Instant::now() + Duration::from_secs(1);
    while let Some(remaining) = drain_deadline.checked_duration_since(Instant::now()) {
        match receiver.recv_timeout(remaining) {
            Ok(Ok(value)) if value["type"] == "health" && value["cleaned_up"] == true => {
                report.cleaned_up = true;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    if std::fs::remove_dir_all(&profile.0).is_err() {
        report.cleaned_up = false;
    }
    for (marker, rule, expectation) in [
        (
            "cashback",
            "payment_before_cashback",
            "Cashback requires settled payment",
        ),
        (
            "reward",
            "reward_once",
            "An eligible transaction receives rewards once",
        ),
        (
            "refund",
            "refund_eligibility",
            "Refund requires an eligible settled transaction",
        ),
        (
            "admin",
            "admin_required",
            "Administrative operations require the owner-approved admin role",
        ),
    ] {
        let relevant = report
            .states
            .iter()
            .any(|state| state.to_string().to_ascii_lowercase().contains(marker))
            || report.observations.iter().any(|o| {
                o["url"]
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains(marker)
            });
        if relevant {
            report.hypotheses.push(json!({"rule":rule,"candidate_invariant":expectation,"owner_confirmed":false,"verified":false,"required_confirmation":"Owner contract, synthetic identity and state-oracle predicates"}));
        }
    }
    if report.status == "completed"
        && !report.observations.iter().any(|o| {
            o["initiator"] == "document"
                && o["status"]
                    .as_u64()
                    .is_some_and(|s| (200..300).contains(&s))
        })
    {
        report.status = if report.observations.iter().any(|o| o["status"].is_u64()) {
            "partial"
        } else {
            "failed"
        }
        .into();
        report.uncertainty.push("No accessible approved document was rendered; blocked or inaccessible targets are not successful security assessments".into());
        report.status_reason = Some("no approved document returned a 2xx response".into());
    }
    if report.status == "interrupted" && report.status_reason.is_none() {
        report.status_reason = Some("browser process ended without a terminal status".into());
    }
    if let Some(reason) = &report.status_reason {
        report
            .uncertainty
            .push(format!("Status {}: {reason}", report.status));
    }
    report.requests_completed = budget.used();
    if cancelled.load(Ordering::SeqCst) {
        report.status = "cancelled".into();
    }
    on_event(&BrowserEvent {
        timestamp_ms: now(),
        kind: "terminal".into(),
        data: json!({"status":report.status,"requests_completed":report.requests_completed,"cleaned_up":report.cleaned_up}),
    })?;
    run?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn successful_identity_cannot_hide_an_incomplete_or_cancelled_context() {
        for status in ["failed", "interrupted", "partial"] {
            assert_eq!(combined_status(status, "completed"), "partial");
            assert_eq!(combined_status("completed", status), "partial");
        }
        assert_eq!(combined_status("cancelled", "completed"), "cancelled");
        assert_eq!(combined_status("completed", "cancelled"), "cancelled");
        assert_eq!(combined_status("completed", "completed"), "completed");
    }
    #[test]
    fn durable_anonymous_handoff_only_accepts_unmodified_safe_urls() {
        assert_eq!(
            safe_anonymous_get_handoff_url("https://example.test/catalog#cards"),
            Some("https://example.test/catalog".to_string())
        );
        for url in [
            "https://example.test/catalog?q=private",
            "https://example.test/users/alice",
            "https://example.test/transactions/123456",
            "https://example.test/refund",
            "https://me:password@example.test/catalog",
            "javascript:alert(1)",
        ] {
            assert!(safe_anonymous_get_handoff_url(url).is_none(), "{url}");
        }
    }

    #[test]
    fn redaction_covers_nested_identity_secrets_queries_and_resource_identifiers() {
        let auth = AuthContext {
            bearer_token: Some("synthetic-secret".into()),
            ..Default::default()
        };
        let other = AuthContext {
            bearer_token: Some("other-role-secret".into()),
            ..Default::default()
        };
        let mut value = json!({"route":"https://example.test/users/private-person?email=person@example.test","nested":[{"message":"Bearer synthetic-secret"},{"url":"https://example.test/diagnostics/other-role-secret"}]});
        sanitize_evidence(&mut value, &[auth, other]);
        let encoded = value.to_string();
        assert!(!encoded.contains("private-person"));
        assert!(!encoded.contains("person@example.test"));
        assert!(!encoded.contains("synthetic-secret"));
        assert!(!encoded.contains("other-role-secret"));
        assert!(encoded.contains(":id"));
    }
    #[test]
    fn malformed_or_unapproved_browser_configs_fail_before_launch() {
        let a: crate::adversarial::Assessment = serde_json::from_str(include_str!(
            "../../../fixtures/p2-commerce-lab/contract.json"
        ))
        .unwrap();
        let mut config = BrowserConfig {
            scope: a.scope,
            identity_id: "anonymous".into(),
            max_pages: 10,
            max_states: 20,
            duration_ms: 10000,
            headless: true,
        };
        let runtime = BrowserRuntime {
            node: "nonexistent-node".into(),
            engine: "missing-engine".into(),
            chromium: None,
            unsandboxed_loopback_lab: false,
        };
        config.scope.authorization_confirmed = false;
        assert!(explore(
            &config,
            &runtime,
            AuthContext::default(),
            "p22-unauthorized",
            Arc::new(AtomicBool::new(false)),
            &mut |_| panic!("must not emit before authorization")
        )
        .is_err());
        config.scope.authorization_confirmed = true;
        config.max_states = 100_001;
        assert!(explore(
            &config,
            &runtime,
            AuthContext::default(),
            "p22-budget",
            Arc::new(AtomicBool::new(false)),
            &mut |_| Ok(())
        )
        .is_err());
    }
    #[test]
    fn unsafe_navigation_is_not_a_read_only_discovery_probe() {
        assert!(potentially_mutating_navigation(
            &url::Url::parse("https://example.test/orders/delete").unwrap()
        ));
        assert!(potentially_mutating_navigation(
            &url::Url::parse("https://example.test/orders/%2564elete").unwrap()
        ));
        assert!(potentially_mutating_navigation(
            &url::Url::parse("https://example.test/orders?action=refund").unwrap()
        ));
        assert!(!potentially_mutating_navigation(
            &url::Url::parse("https://example.test/api/v2/catalog").unwrap()
        ));
        assert_eq!(base64(b"hello"), "aGVsbG8=");
    }
}
