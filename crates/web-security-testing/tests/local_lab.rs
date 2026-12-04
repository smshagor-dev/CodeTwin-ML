use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use codetwin_core::{
    AuthorizedWebSecurityStore, Database, GuidedPlanItemInput, GuidedRetestInput,
    GuidedSecurityStore, GuidedSessionCreate, PreparationCompletion, ProjectIndexService,
    RepairApplicationService, VerifiedRepairService, WebEndpointInput, WebEvidenceInput,
    WebFindingInput, WebScanCreate,
};
use tempfile::tempdir;
use url::Url;
use web_security_testing::{
    apply_approved_execution_policy, prepare_guided_security, run_authorized_scan,
    run_targeted_retest, ApprovedExecutionPolicy, AuthContext, CheckConfig, OperationRisk,
    ScanConfig, ScanError, ScopeConfig, SecurityEnvironment, TargetedRetestRequest,
};

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    cookie: Option<String>,
}

struct LocalLab {
    base_url: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl LocalLab {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind lab");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("address");
        let base_url = format!("http://127.0.0.1:{}", address.port());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let thread_stop = Arc::clone(&stop);
        let thread_requests = Arc::clone(&requests);
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // Windows sockets inherit the listener's nonblocking mode.
                        let _ = stream.set_nonblocking(false);
                        handle(stream, &thread_requests)
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url,
            stop,
            requests,
            thread: Some(thread),
        }
    }

    fn config(&self, max_requests: usize) -> ScanConfig {
        let host = Url::parse(&self.base_url)
            .expect("lab url")
            .host_str()
            .expect("lab host")
            .to_string();
        ScanConfig {
            scope: ScopeConfig {
                target_url: format!("{}/", self.base_url),
                allowed_hostnames: vec![host],
                allowed_subdomains: vec![],
                allowed_paths: vec!["/".to_string()],
                excluded_paths: vec!["/excluded".to_string()],
                max_crawl_depth: 3,
                max_requests,
                concurrency: 2,
                timeout_ms: 2_000,
                response_limit_bytes: 128_000,
                redirect_limit: 3,
                retry_limit: 0,
                active_testing: true,
                allow_non_idempotent_methods: false,
                allow_private_networks: true,
                enable_timing_probes: false,
                authorization_confirmed: true,
            },
            checks: CheckConfig::default(),
        }
    }
}

impl Drop for LocalLab {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(
            Url::parse(&self.base_url)
                .ok()
                .and_then(|url| url.socket_addrs(|| None).ok())
                .and_then(|mut values| values.pop())
                .unwrap_or_else(|| "127.0.0.1:9".parse().expect("fallback")),
        );
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn handle(mut stream: TcpStream, requests: &Arc<Mutex<Vec<RecordedRequest>>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buffer = [0u8; 16_384];
    let Ok(read) = stream.read(&mut buffer) else {
        return;
    };
    let request = String::from_utf8_lossy(&buffer[..read]);
    let request_line = request.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let authorization = request_header(&request, "authorization");
    let cookie = request_header(&request, "cookie");
    if let Ok(mut history) = requests.lock() {
        history.push(RecordedRequest {
            method: method.to_string(),
            target: target.to_string(),
            authorization: authorization.clone(),
            cookie,
        });
    }

    let url = Url::parse(&format!("http://localhost{target}"))
        .unwrap_or_else(|_| Url::parse("http://localhost/").expect("fallback URL"));
    let path = url.path();
    let query: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();

    if path.starts_with("/m8-cors/") {
        let origin = request_header(&request, "origin").unwrap_or_default();
        let mode = path.trim_start_matches("/m8-cors/");
        let allowed = if mode == "wildcard" {
            "*"
        } else if mode == "fixed" {
            "https://example.invalid"
        } else {
            origin.as_str()
        };
        let credentials = if mode == "uppercase" { "TRUE" } else { "true" };
        if method == "OPTIONS" || mode != "preflight-only" {
            respond(
                &mut stream,
                "200 OK",
                &[
                    ("Content-Type", "application/json"),
                    ("Access-Control-Allow-Origin", allowed),
                    ("Access-Control-Allow-Credentials", credentials),
                ],
                "{\"private\":\"local-cors-test-record\"}",
            );
        } else {
            respond(
                &mut stream,
                "200 OK",
                &[("Content-Type", "application/json")],
                "{\"private\":\"local-cors-test-record\"}",
            );
        }
        return;
    }
    if method == "OPTIONS" {
        respond(
            &mut stream,
            "204 No Content",
            &[
                ("Access-Control-Allow-Origin", "https://example.invalid"),
                ("Access-Control-Allow-Credentials", "true"),
                ("Allow", "GET, OPTIONS, TRACE"),
            ],
            "",
        );
        return;
    }

    match path {
        path if path.starts_with("/m8-api/") => {
            let value = query.get("id").map(String::as_str).unwrap_or("");
            let mode = path.trim_start_matches("/m8-api/");
            let count = requests.lock().expect("requests").iter().filter(|r| r.target == target).count();
            let invalid = value.starts_with("CODETWIN_INVALID");
            let status = if (invalid && mode == "positive") || (mode == "outage" && (invalid || count > 1)) || (mode == "transient" && invalid && !value.contains("second")) {"500 Internal Server Error"}
                else if invalid && mode == "safe" {"400 Bad Request"} else {"200 OK"};
            respond(&mut stream, status, &[("Content-Type", "application/json")], "{\"result\":\"bounded-validation-control\"}");
        }
        path if path.starts_with("/m8-redirect/") => {
            let next = query.get("next").map(String::as_str).unwrap_or("/");
            let mode = path.trim_start_matches("/m8-redirect/");
            let destination = if mode == "safe" || (mode == "fixed" && next.ends_with("-repeat")) {"/"} else {next};
            respond(&mut stream, if mode == "invalid-status" {"304 Not Modified"} else {"302 Found"}, &[("Location", destination)], "");
        }
        "/m8-csrf" => respond(&mut stream, "200 OK", &[("Content-Type", "text/html")], "<form action='/m8-write' method='POST'><input name='value'></form><form action='/m8-token' method='POST'><input type='hidden' name='csrf_token' value='csrf-secret'><input name='value'></form>"),

        path if path.starts_with("/policy/") => {
            let is_primary = authorization.as_deref() == Some("Bearer primary-policy-secret");
            let is_secondary = authorization.as_deref() == Some("Bearer secondary-policy-secret");
            if path.ends_with("identity") {
                let count = requests.lock().expect("requests").iter().filter(|r| r.target == target && r.authorization == authorization).count();
                if (!is_primary && !is_secondary) || (path.contains("stale") && count > 1) {
                    respond(&mut stream, "401 Unauthorized", &[("Content-Type", "application/json")], "{}");
                } else {
                    let id = if is_primary || path.contains("same") {"owner"} else {"other"};
                    respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], &serde_json::json!({"principal":id}).to_string());
                }
            } else if (!is_primary && !is_secondary) && !path.contains("public") {
                respond(&mut stream, "401 Unauthorized", &[("Content-Type", "application/json")], "{}");
            } else if is_secondary && (path.contains("denied") || path.contains("expired")) {
                respond(&mut stream, if path.contains("expired") {"401 Unauthorized"} else {"403 Forbidden"}, &[("Content-Type", "application/json")], "{}");
            } else {
                let id = if is_secondary && path.contains("wrong") {99} else {42};
                let body = if path.contains("generic") { serde_json::json!({"error":"login required"}).to_string() }
                    else { serde_json::json!({"record":{"id":id,"content":"known protected object content"},"private":"primary-policy-secret secondary-policy-secret","padding":if path.contains("truncated") {"x".repeat(20_000)} else {String::new()}}).to_string() };
                respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], &body);
            }
        }

        path if path.starts_with("/xss-lab/") => {
            let name = path.trim_start_matches("/xss-lab/");
            let q = query.get("q").map(String::as_str).unwrap_or("");
            if name == "truncated" || name == "blocked" {
                let body = format!("<div>{q}</div>{}", "x".repeat(20_000));
                respond(&mut stream, if name == "blocked" { "403 Forbidden" } else { "200 OK" }, &[("Content-Type", "text/html")], &body);
                return;
            }
            let fixtures: serde_json::Value = serde_json::from_str(include_str!("fixtures/xss-contexts.json")).expect("fixtures");
            if let Some(case) = fixtures.as_array().expect("array").iter().find(|case| case["name"] == name) {
                let body = case["body"].as_str().expect("body").replace("<codetwin-xss-lab>", q).replace("&lt;codetwin-xss-lab&gt;", &q.replace('<', "&lt;").replace('>', "&gt;"));
                respond(&mut stream, "200 OK", &[("Content-Type", "text/html")], &body);
            } else {
                respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], &serde_json::json!({"value":q}).to_string());
            }
        }

        path if path.starts_with("/sql-lab/") => {
            let q = query.get("q").map(String::as_str).unwrap_or("");
            if path.ends_with("waf") && q.contains("AND") {
                respond(&mut stream, "403 Forbidden", &[("Content-Type", "text/plain")], "blocked predicate");
                return;
            }
            if path.ends_with("fixed") {
                let body = if q.contains("' AND '1'='2'") { "[]" } else { "[\"known-record\"]" };
                respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], body);
                return;
            }
            let db = rusqlite::Connection::open_in_memory().expect("SQL lab");
            db.execute_batch("CREATE TABLE records(name TEXT); INSERT INTO records VALUES('known');").expect("seed");
            let result = if path.ends_with("safe") {
                db.prepare("SELECT name FROM records WHERE name = ?1").expect("prepare").query_map([q], |row| row.get::<_, String>(0)).and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
            } else {
                db.prepare(&format!("SELECT name FROM records WHERE name = '{q}'")).and_then(|mut statement| statement.query_map([], |row| row.get::<_, String>(0)).and_then(|rows| rows.collect::<Result<Vec<_>, _>>()))
            };
            match result {
                Ok(rows) => {
                    let baseline_count = requests.lock().expect("requests").iter().filter(|r| r.target == target).count();
                    let body = if path.ends_with("unstable") && q == "known" && baseline_count > 1 { "[\"changed-record\"]".to_string() } else { serde_json::to_string(&rows).expect("JSON") };
                    respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], &body);
                }
                Err(_) => respond(&mut stream, "500 Internal Server Error", &[("Content-Type", "application/json")], "{\"error\":\"syntax error at or near SQL input\"}"),
            }
        }

        path if path.starts_with("/identity/") => {
            let secondary = authorization.as_deref() == Some("Bearer secondary-session-secret");
            let primary_count = requests.lock().expect("requests").iter().filter(|r| r.target == target && r.authorization.as_deref() == Some("Bearer primary-session-secret")).count();
            if (path.contains("expired") && secondary) || (path.contains("stale") && primary_count > 1) {
                respond(&mut stream, "401 Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"expired authentication session\"}");
            } else if path.contains("denied") && secondary {
                respond(&mut stream, "403 Forbidden", &[("Content-Type", "application/json")], "{\"error\":\"role lacks object access permission\"}");
            } else if path.contains("login") {
                respond(&mut stream, "200 OK", &[("Content-Type", "text/html")], "<html><form><input type='password' name='password'></form></html>");
            } else if path.contains("truncated") {
                respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], &"x".repeat(20_000));
            } else {
                respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], "{\"id\":42,\"name\":\"private-object primary-session-secret secondary-session-secret\"}");
            }
        }

        "/redirect-owner/a/index" => respond(&mut stream, "200 OK", &[("Content-Type", "text/html")], "<script src='/redirect-asset'></script><a href='/redirect-hop'>b</a>"),
        "/redirect-hop" => respond(&mut stream, "200 OK", &[("Content-Type", "text/html")], "<a href='/redirect-owner/b/index'>b</a>"),
        "/redirect-owner/b/index" => respond(&mut stream, "200 OK", &[("Content-Type", "text/html")], "<script src='/redirect-asset'></script>"),
        "/redirect-asset" => respond(&mut stream, "302 Found", &[("Location", "/assets/redirected.js")], ""),
        "/assets/redirected.js" => respond(&mut stream, "200 OK", &[("Content-Type", "text/javascript")], "window.fetch('./read'); fetch('./write?key=1', {method:'POST'}); axios.delete('./delete');"),
        "/redirect-owner/a/read" | "/redirect-owner/b/read" => respond(&mut stream, "200 OK", &[("Content-Type", "application/json")], "{}"),
        "/pages/one/index" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/html")],
            r#"
            <script src='/assets/shared.js'></script>
            <a href='/pages/two/index'>next</a>
            <script>fetch('./inline?q=yes');</script>
            <script type='application/json'>fetch('/api/data-decoy');</script>
            <!-- <script>fetch('/api/comment-decoy');</script> -->
        "#,
        ),
        "/pages/two/index" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/html")],
            "<script src='/assets/shared.js'></script>",
        ),
        "/assets/shared.js" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/javascript")],
            "fetch('./relative'); fetch('/excluded/relative');",
        ),
        "/base-page" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/html")],
            "<base href='/pages/base/'><script>fetch('relative');</script>",
        ),
        "/pages/one/inline"
        | "/pages/one/relative"
        | "/pages/two/relative"
        | "/pages/base/relative" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            "{\"ok\":true}",
        ),
        "/js-lab" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/html")],
            "<script src='/assets/app.js'></script>",
        ),
        "/assets/app.js" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/javascript")],
            r#"
            fetch('/api/js-live?q=1'); axios.get('/api/js-second');
            fetch('/excluded/private'); fetch('http://example.invalid/escape');
            fetch('/api/write', {method:'POST'}); axios.post('/api/write');
            // fetch('/api/comment')
            const decoy = "fetch('/api/string')";
            fetch('/api/dynamic' + id);
        "#,
        ),
        "/api/js-live" | "/api/js-second" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            "{\"ok\":true}",
        ),
        "/" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/html; charset=utf-8")],
            r#"<html><body>
<a href="/search?q=hello&next=/home">search</a>
<a href="/safe?q=hello">safe</a>
<a href="/escape">escape</a>
<a href="/object?id=1">object</a>
<a href="/role-object?id=1">role object</a>
<a href="/openapi.json">api</a>
<a href="/static-sql?q=hello">static sql-looking text</a>
<a href="/escaped?q=hello">escaped reflection</a>
<a href="/redirect-safe?next=/home">safe redirect</a>
<a href="/generic500?q=hello">generic error</a>
<a href="/slow?q=hello">slow but normal</a>
<a href="/missing?q=hello">ordinary 404</a>
<form action="/update" method="post"><input name="display_name"></form>
</body></html>"#,
        ),
        "/search" => {
            let q = query.get("q").map(String::as_str).unwrap_or("");
            let next = query.get("next").map(String::as_str).unwrap_or("");
            if next.starts_with("https://example.invalid/codetwin-") {
                respond(&mut stream, "302 Found", &[("Location", next)], "");
            } else if q == "'" || q.contains("UNION SELECT") {
                respond(
                    &mut stream,
                    "500 Internal Server Error",
                    &[("Content-Type", "text/plain")],
                    "SQLSTATE[42000] syntax error near input",
                );
            } else if q.contains("' AND '1'='2'") || q.contains("' AND '2'='3'") {
                respond(
                    &mut stream,
                    "403 Forbidden",
                    &[("Content-Type", "text/html")],
                    "<html><body>no result</body></html>",
                );
            } else if q.contains("' OR '1'='1'") || q.contains("' OR '2'='2'") {
                respond(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "text/html")],
                    "<html><body>normal-search-result</body></html>",
                );
            } else if q.contains("<codetwin-xss-") {
                respond(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "text/html")],
                    &format!("<html><body><div>{q}</div></body></html>"),
                );
            } else if q.contains("{{7*7}}") {
                respond(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "text/html")],
                    &format!("<html><body>{}</body></html>", q.replace("{{7*7}}", "49")),
                );
            } else {
                respond(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "text/html")],
                    "<html><body>normal-search-result</body></html>",
                );
            }
        }
        "/safe" => {
            let q = query.get("q").map(String::as_str).unwrap_or("");
            let escaped = q
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            respond(
                &mut stream,
                "200 OK",
                &[
                    ("Content-Type", "text/html"),
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "camera=()"),
                ],
                &format!("<html><body>{escaped}</body></html>"),
            );
        }
        "/static-sql" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/html")],
            "<html><body>Example documentation: SQLSTATE[42000] syntax error text</body></html>",
        ),
        "/escaped" => {
            let q = query.get("q").map(String::as_str).unwrap_or("");
            let escaped = q
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#39;");
            respond(
                &mut stream,
                "200 OK",
                &[("Content-Type", "text/html")],
                &format!("<html><body><pre>{escaped}</pre></body></html>"),
            );
        }
        "/redirect-safe" => {
            let next = query.get("next").map(String::as_str).unwrap_or("/");
            let location = if next.starts_with('/') && !next.starts_with("//") {
                next
            } else {
                "/"
            };
            respond(&mut stream, "302 Found", &[("Location", location)], "");
        }
        "/generic500" => respond(
            &mut stream,
            "500 Internal Server Error",
            &[("Content-Type", "text/plain")],
            "Something went wrong. Reference ID 500.",
        ),
        "/slow" => {
            thread::sleep(Duration::from_millis(120));
            respond(
                &mut stream,
                "200 OK",
                &[("Content-Type", "text/html")],
                "<html><body>normal delayed response</body></html>",
            );
        }
        "/missing" => {
            let q = query.get("q").map(String::as_str).unwrap_or("unknown");
            respond(
                &mut stream,
                "404 Not Found",
                &[("Content-Type", "text/plain")],
                &format!("not found: {q}"),
            );
        }
        "/escape" => respond(
            &mut stream,
            "302 Found",
            &[("Location", "http://example.com/out-of-scope")],
            "",
        ),
        "/object" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            r#"{"id":1,"name":"shared-test-object"}"#,
        ),
        "/role-object" => {
            let body = match authorization.as_deref() {
                Some("Bearer secondary-secret-token") => {
                    r#"{"id":1,"role":"secondary","visible":"limited"}"#
                }
                Some("Bearer primary-secret-token") => {
                    r#"{"id":1,"role":"primary","visible":"owner"}"#
                }
                _ => r#"{"id":1,"role":"anonymous","visible":"public"}"#,
            };
            respond(
                &mut stream,
                "200 OK",
                &[("Content-Type", "application/json")],
                body,
            );
        }
        "/openapi.json" => respond(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            r#"{"openapi":"3.0.0","paths":{"/api/items":{"get":{"parameters":[{"name":"id","in":"query"}]}}}}"#,
        ),
        "/api/items" => {
            let id = query.get("id").map(String::as_str).unwrap_or("");
            if id.starts_with("CODETWIN_INVALID_") {
                respond(
                    &mut stream,
                    "500 Internal Server Error",
                    &[("Content-Type", "application/json")],
                    r#"{"error":"validation path crashed"}"#,
                );
            } else {
                respond(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "application/json")],
                    r#"{"items":[]}"#,
                );
            }
        }
        "/update" => {
            if authorization.as_deref() == Some("Bearer expired-test-token") {
                respond(
                    &mut stream,
                    "401 Unauthorized",
                    &[("Content-Type", "text/plain")],
                    "expired test authorization",
                );
            } else {
                respond(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "text/plain")],
                    "not executed by default",
                );
            }
        }
        _ => respond(
            &mut stream,
            "404 Not Found",
            &[("Content-Type", "text/plain")],
            "not found",
        ),
    }
}

fn request_header(request: &str, name: &str) -> Option<String> {
    request.lines().skip(1).find_map(|line| {
        let (header_name, value) = line.split_once(':')?;
        header_name
            .trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

fn respond(stream: &mut TcpStream, status: &str, headers: &[(&str, &str)], body: &str) {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(body);
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[test]
fn exhausted_budget_is_partial_and_accounts_for_unvisited_links() {
    let lab = LocalLab::start();
    let mut config = lab.config(1);
    config.scope.active_testing = false;
    let result = run_authorized_scan(
        &config,
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("real scoped HTTP crawl");
    assert_eq!(result.requests_performed, 1);
    assert!(result.coverage.request_budget_exhausted);
    assert!(!result.coverage.coverage_complete);
    assert_eq!(result.coverage.visited_urls, 1);
    assert!(result.coverage.pending_urls > 0);
    assert_eq!(result.coverage.failed_urls, 0);
    assert!(result.coverage.discovered_urls > result.coverage.visited_urls);
    assert!(result
        .coverage
        .limitation_reason
        .as_deref()
        .unwrap()
        .contains("budget"));
}

#[test]
fn authorized_local_lab_detects_representative_findings_without_scope_escape() {
    let lab = LocalLab::start();
    let cancelled = Arc::new(AtomicBool::new(false));
    let primary = AuthContext {
        cookie_header: Some("session=primary-cookie-secret".to_string()),
        bearer_token: Some("primary-secret-token".to_string()),
        ..AuthContext::default()
    };
    let secondary = AuthContext {
        cookie_header: Some("session=secondary-cookie-secret".to_string()),
        bearer_token: Some("secondary-secret-token".to_string()),
        ..AuthContext::default()
    };
    let outcome = run_authorized_scan(
        &lab.config(240),
        &primary,
        Some(&secondary),
        cancelled,
        |_| {},
    )
    .expect("authorized local scan");

    let categories: std::collections::HashSet<_> = outcome
        .findings
        .iter()
        .map(|finding| finding.category.as_str())
        .collect();
    assert!(categories.contains("sql_injection"));
    assert!(categories.contains("xss"));
    assert!(categories.contains("open_redirect"));
    assert!(categories.contains("csrf"));
    assert!(categories.contains("cors"));
    assert!(categories.contains("access_control"));
    assert!(categories.contains("api_input_validation"));
    assert!(!outcome.findings.iter().any(|finding| {
        finding.category == "access_control" && finding.endpoint.contains("/role-object")
    }));
    assert!(outcome
        .endpoints
        .iter()
        .any(|endpoint| endpoint.url.contains("/api/items")));
    assert!(outcome
        .endpoints
        .iter()
        .all(|endpoint| !endpoint.url.contains("example.com")));
    assert!(outcome.requests_performed <= 240);

    let safe_sql = outcome.findings.iter().filter(|finding| {
        finding.category == "sql_injection" && finding.endpoint.contains("/safe")
    });
    assert_eq!(safe_sql.count(), 0);

    let serialized = serde_json::to_string(&outcome.findings).expect("findings JSON");
    assert!(!serialized.contains("primary-secret-token"));
    assert!(!serialized.contains("secondary-secret-token"));
    assert!(!serialized.contains("primary-cookie-secret"));
    assert!(!serialized.contains("secondary-cookie-secret"));

    let history = lab.requests.lock().expect("requests");
    let role_requests: Vec<_> = history
        .iter()
        .filter(|request| request.target.starts_with("/role-object"))
        .collect();
    assert!(role_requests.iter().any(|request| {
        request.authorization.as_deref() == Some("Bearer primary-secret-token")
            && request.cookie.as_deref() == Some("session=primary-cookie-secret")
    }));
    assert!(role_requests.iter().any(|request| {
        request.authorization.as_deref() == Some("Bearer secondary-secret-token")
            && request.cookie.as_deref() == Some("session=secondary-cookie-secret")
    }));
    assert!(!role_requests.iter().any(|request| {
        request.authorization.as_deref() == Some("Bearer primary-secret-token")
            && request.cookie.as_deref() == Some("session=secondary-cookie-secret")
    }));
    assert!(!role_requests.iter().any(|request| {
        request.authorization.as_deref() == Some("Bearer secondary-secret-token")
            && request.cookie.as_deref() == Some("session=primary-cookie-secret")
    }));
    assert!(history.iter().all(|request| {
        request.authorization.as_deref().is_none_or(|value| {
            value == "Bearer primary-secret-token" || value == "Bearer secondary-secret-token"
        })
    }));
    assert!(history.iter().all(|request| {
        request.cookie.as_deref().is_none_or(|value| {
            value == "session=primary-cookie-secret" || value == "session=secondary-cookie-secret"
        })
    }));
}

#[test]
fn guided_operator_maps_and_plans_before_active_execution() {
    let lab = LocalLab::start();
    let prepared = prepare_guided_security(
        &lab.config(120),
        &AuthContext::default(),
        None,
        SecurityEnvironment::Local,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("guided preparation");

    assert!(prepared.application_map.endpoint_count >= 8);
    assert!(prepared.application_map.form_count >= 1);
    assert!(prepared.plan.selected_count > 0);
    assert!(prepared.plan.skipped_count > 0);
    assert!(prepared
        .plan
        .operations
        .iter()
        .any(|item| item.category == "sql_injection" && item.endpoint_url.contains("/search")));
    assert!(prepared
        .plan
        .operations
        .iter()
        .any(|item| item.category == "csrf" && item.endpoint_url.contains("/update")));
    assert!(prepared
        .plan
        .operations
        .iter()
        .filter(|item| item.method == "POST")
        .all(|item| !item.selected || item.category == "csrf"));
    assert!(prepared.mapping_requests <= 120);
}

#[test]
fn suspicious_but_safe_negative_fixtures_are_not_confirmed() {
    let lab = LocalLab::start();
    let outcome = run_authorized_scan(
        &lab.config(180),
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("negative fixture scan");

    let confirmed_on_safe_fixture: Vec<_> = outcome
        .findings
        .iter()
        .filter(|finding| {
            finding.confidence == "Confirmed"
                && (finding.endpoint.contains("/static-sql")
                    || finding.endpoint.contains("/escaped")
                    || finding.endpoint.contains("/redirect-safe")
                    || finding.endpoint.contains("/generic500")
                    || finding.endpoint.contains("/slow")
                    || finding.endpoint.contains("/missing")
                    || finding.endpoint.contains("/role-object")
                    || finding.endpoint.contains("/safe"))
        })
        .collect();
    assert!(
        confirmed_on_safe_fixture.is_empty(),
        "safe-looking fixtures must not become confirmed vulnerabilities: {confirmed_on_safe_fixture:?}"
    );

    assert!(!outcome
        .findings
        .iter()
        .any(|finding| { finding.category == "xss" && finding.endpoint.contains("/escaped") }));
    assert!(!outcome.findings.iter().any(|finding| {
        finding.category == "open_redirect" && finding.endpoint.contains("/redirect-safe")
    }));
    assert!(!outcome.findings.iter().any(|finding| {
        finding.category == "sql_injection" && finding.endpoint.contains("/static-sql")
    }));
    assert!(!outcome.findings.iter().any(|finding| {
        finding.category == "api_input_validation" && finding.endpoint.contains("/generic500")
    }));
    assert!(!outcome.findings.iter().any(|finding| {
        finding.category == "access_control" && finding.endpoint.contains("/role-object")
    }));
    assert!(!outcome.findings.iter().any(|finding| {
        finding.confidence == "Confirmed" && finding.endpoint.contains("/missing")
    }));
}

#[test]
fn ordinary_slow_endpoint_does_not_become_timing_confirmation() {
    let lab = LocalLab::start();
    let mut config = lab.config(220);
    config.scope.enable_timing_probes = true;
    let outcome = run_authorized_scan(
        &config,
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("timing scan");
    assert!(!outcome.findings.iter().any(|finding| {
        finding.endpoint.contains("/slow")
            && finding.category == "sql_injection"
            && finding.title.to_ascii_lowercase().contains("timing")
    }));
}

#[test]
fn targeted_post_retest_rejects_unusable_auth_baseline() {
    let lab = LocalLab::start();
    let mut config = lab.config(20);
    config.scope.allow_non_idempotent_methods = true;

    let auth = AuthContext {
        cookie_header: None,
        bearer_token: Some("expired-test-token".into()),
        custom_headers: Vec::new(),
    };
    let outcome = run_targeted_retest(
        &config,
        &auth,
        None,
        &TargetedRetestRequest {
            endpoint_url: format!("{}/update", lab.base_url),
            route_template: None,
            method: "POST".into(),
            parameter_names: vec!["display_name".into()],
            parameter_locations: std::collections::BTreeMap::from([(
                "display_name".into(),
                vec!["form".into()],
            )]),
            parameter_name: Some("display_name".into()),
            parameter_location: Some("form".into()),
            category: "xss".into(),
        },
        Arc::new(AtomicBool::new(false)),
    )
    .expect("targeted POST retest");

    assert_eq!(outcome.baseline_status, Some(401));
    assert_eq!(outcome.requests_performed, 1);
    assert_eq!(outcome.responses_observed, 1);
    assert!(!outcome.verification_completed);
    assert!(outcome
        .failure_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("authentication/authorization")));
    assert!(outcome.findings.is_empty());

    let history = lab.requests.lock().expect("requests");
    let update_requests: Vec<_> = history
        .iter()
        .filter(|request| request.target.starts_with("/update"))
        .collect();
    assert_eq!(
        update_requests.len(),
        1,
        "active probes must not run after a rejected baseline"
    );
    assert_eq!(update_requests[0].method, "POST");
}

#[test]
fn cancellation_prevents_requests() {
    let lab = LocalLab::start();
    let cancelled = Arc::new(AtomicBool::new(true));
    let result = run_authorized_scan(
        &lab.config(10),
        &AuthContext::default(),
        None,
        cancelled,
        |_| {},
    );
    assert!(matches!(result, Err(ScanError::Cancelled)));
    assert!(lab.requests.lock().expect("requests").is_empty());
}

#[test]
fn guided_developer_workflow_runs_end_to_end_on_local_fixtures() {
    let lab = LocalLab::start();
    let project = tempdir().expect("project tempdir");
    let source_dir = project.path().join("src");
    fs::create_dir_all(&source_dir).expect("source dir");
    let source_path = source_dir.join("search_controller.rs");
    let original_source = r#"pub fn search_controller(q: &str) -> String {
    format!("SELECT * FROM items WHERE name = '{q}'")
}
"#;
    fs::write(&source_path, original_source).expect("write source");

    let database = Database::open_in_memory().expect("database");
    let index = ProjectIndexService::new(&database)
        .index_project(project.path())
        .expect("index local project");

    let primary = AuthContext {
        cookie_header: Some("session=primary-cookie-secret".into()),
        bearer_token: Some("primary-secret-token".into()),
        custom_headers: Vec::new(),
    };
    let secondary = AuthContext {
        cookie_header: Some("session=secondary-cookie-secret".into()),
        bearer_token: Some("secondary-secret-token".into()),
        custom_headers: Vec::new(),
    };
    let config = lab.config(260);
    let config_json = serde_json::to_string(&config).expect("config json");

    let preparation = prepare_guided_security(
        &config,
        &primary,
        Some(&secondary),
        SecurityEnvironment::Local,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("guided preparation");
    assert!(preparation.application_map.endpoint_count >= 10);
    assert!(preparation.plan.selected_count > 0);

    let plan_items: Vec<GuidedPlanItemInput> = preparation
        .plan
        .operations
        .iter()
        .map(|item| GuidedPlanItemInput {
            operation_key: item.operation_key.clone(),
            endpoint_url: item.endpoint_url.clone(),
            method: item.method.clone(),
            parameter_name: item.parameter_name.clone(),
            category: item.category.clone(),
            risk: match item.risk {
                OperationRisk::SAFE => "SAFE",
                OperationRisk::CAUTION => "CAUTION",
                OperationRisk::RESTRICTED => "RESTRICTED",
            }
            .to_string(),
            selected: item.selected,
            reason: item.reason.clone(),
            skip_reason: item.skip_reason.clone(),
        })
        .collect();

    let guided = GuidedSecurityStore::new(&database);
    let session = guided
        .create_session(&GuidedSessionCreate {
            website_id: None,
            project_id: Some(index.project_id.clone()),
            target_url: config.scope.target_url.clone(),
            environment: "local".into(),
            testing_depth: "deep".into(),
            auth_mode: "test_accounts_a_b".into(),
            authorization_confirmed: true,
            config_json: config_json.clone(),
        })
        .expect("guided session");
    let prepared = guided
        .complete_preparation(PreparationCompletion {
            session_id: &session.id,
            preflight_json: &serde_json::to_string(&preparation.preflight).expect("preflight"),
            application_map_json: &serde_json::to_string(&preparation.application_map)
                .expect("map"),
            plan_json: &serde_json::to_string(&preparation.plan).expect("plan"),
            mapping_requests: preparation.mapping_requests,
            plan_items: &plan_items,
        })
        .expect("persist preparation");
    assert_eq!(prepared.status, "awaiting_approval");

    let approved = guided.approve_session(&session.id).expect("approve plan");
    assert_eq!(approved.status, "approved");
    guided
        .assert_execution_allowed(&session.id, &config.scope.target_url, &config_json)
        .expect("approved config");

    let selected_categories = guided
        .selected_plan_categories(&session.id)
        .expect("selected categories");
    let execution_config = apply_approved_execution_policy(
        &config,
        &ApprovedExecutionPolicy {
            selected_categories,
            state_changing_selected: guided
                .has_selected_state_changing(&session.id)
                .expect("state-changing policy"),
        },
    );

    let web = AuthorizedWebSecurityStore::new(&database);
    let scan = web
        .create_scan(&WebScanCreate {
            website_id: None,
            project_id: Some(index.project_id.clone()),
            target_url: config.scope.target_url.clone(),
            authorization_confirmed: true,
            scope_json: serde_json::to_string(&config.scope).expect("scope json"),
            config_json: config_json.clone(),
            auth_metadata_json: serde_json::json!({
                "primary": primary.metadata(),
                "secondary": secondary.metadata(),
            })
            .to_string(),
        })
        .expect("scan record");
    guided.link_scan(&session.id, &scan.id).expect("link scan");

    let outcome = run_authorized_scan(
        &execution_config,
        &primary,
        Some(&secondary),
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("guided execution");

    for endpoint in &outcome.endpoints {
        web.record_endpoint(
            &scan.id,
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
        .expect("persist endpoint");
    }

    let mut persisted = Vec::new();
    for finding in outcome.findings {
        let source = web
            .correlate_source(
                Some(&index.project_id),
                &finding.endpoint,
                finding.parameter.as_deref(),
            )
            .expect("source correlation");
        let record = web
            .record_finding(
                &scan.id,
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
            .expect("persist finding");
        guided
            .set_finding_lifecycle(&record.id, Some(&session.id), "open")
            .expect("open lifecycle");
        guided
            .correlate_source_candidates(&record.id, 5)
            .expect("guided source candidates");
        for evidence in finding.evidence {
            web.record_evidence(
                &record.id,
                &WebEvidenceInput {
                    summary: evidence.summary,
                    request_metadata_json: evidence.request_metadata.to_string(),
                    response_metadata_json: evidence.response_metadata.to_string(),
                },
            )
            .expect("persist evidence");
        }
        persisted.push(record);
    }

    web.update_progress(
        &scan.id,
        "completed",
        "completed",
        outcome.endpoints.len(),
        outcome.requests_performed,
        persisted.len(),
    )
    .expect("complete scan");
    guided
        .update_from_scan(&session.id, "completed", "completed", None)
        .expect("complete guided session");

    let categories: std::collections::HashSet<_> = persisted
        .iter()
        .map(|finding| finding.category.as_str())
        .collect();
    for expected in [
        "sql_injection",
        "xss",
        "csrf",
        "open_redirect",
        "access_control",
        "api_input_validation",
        "security_headers",
    ] {
        assert!(categories.contains(expected), "missing category {expected}");
    }

    let sql = persisted
        .iter()
        .find(|finding| {
            finding.category == "sql_injection" && finding.endpoint_url.contains("/search")
        })
        .expect("SQL finding");
    let candidates = guided
        .list_source_candidates(&sql.id, 5)
        .expect("source candidates");
    assert!(!candidates.is_empty());
    assert!(candidates[0].relative_path.contains("search_controller"));

    let source_before_fix = fs::read_to_string(&source_path).expect("source before fix");
    let prepared_fix = guided.prepare_fix(&sql.id).expect("prepare fix");
    assert_eq!(prepared_fix.repair.status, "draft");
    assert_eq!(
        fs::read_to_string(&source_path).expect("source after prepare"),
        source_before_fix,
        "Prepare Fix must not modify source",
    );

    let candidate_file_id = prepared_fix
        .source_candidates
        .first()
        .expect("fix source candidate")
        .file_id
        .clone();
    let proposed = source_before_fix.replace(
        "format!(\"SELECT * FROM items WHERE name = '{q}'\")",
        "\"SELECT * FROM items WHERE name = ?\".to_string()",
    );
    assert_ne!(proposed, source_before_fix);

    let repair = VerifiedRepairService::new(&database);
    repair
        .add_file_replacement(&prepared_fix.repair.id, &candidate_file_id, &proposed)
        .expect("add reviewed replacement");
    repair
        .approve_plan(&prepared_fix.repair.id)
        .expect("explicit repair approval");

    let backups = tempdir().expect("backup tempdir");
    let application = RepairApplicationService::new(&database)
        .apply_plan(&prepared_fix.repair.id, backups.path())
        .expect("apply local repair");
    assert_eq!(application.status, "applied");
    guided
        .sync_repair_application_state(&prepared_fix.repair.id)
        .expect("sync applied repair");
    assert_eq!(
        guided
            .retest_candidate_finding_ids(&session.id, 20)
            .expect("retest candidates"),
        vec![sql.id.clone()],
    );

    let retest = run_targeted_retest(
        &config,
        &primary,
        Some(&secondary),
        &TargetedRetestRequest {
            endpoint_url: sql.endpoint_url.clone(),
            route_template: None,
            method: sql.method.clone(),
            parameter_names: sql.parameter_name.clone().into_iter().collect(),
            parameter_locations: sql
                .parameter_name
                .clone()
                .map(|name| (name, vec!["query".to_string()]))
                .into_iter()
                .collect(),
            parameter_name: sql.parameter_name.clone(),
            parameter_location: Some("query".into()),
            category: sql.category.clone(),
        },
        Arc::new(AtomicBool::new(false)),
    )
    .expect("targeted retest");
    assert!(retest.requests_performed <= 12);
    let still_vulnerable = retest
        .findings
        .iter()
        .any(|finding| finding.category == "sql_injection");
    assert!(still_vulnerable);

    guided
        .record_retest(GuidedRetestInput {
            finding_id: &sql.id,
            session_id: Some(&session.id),
            status: "still_vulnerable",
            original_confidence: &sql.confidence,
            observed_confidence: retest
                .findings
                .iter()
                .find(|finding| finding.category == "sql_injection")
                .map(|finding| finding.confidence.as_str()),
            requests_performed: retest.requests_performed,
            detail_json: r#"{"fixture":"local-guided-e2e"}"#,
        })
        .expect("record retest");

    let lifecycle: String = database
        .connection()
        .query_row(
            "SELECT state FROM guided_security_finding_lifecycle WHERE finding_id=?1",
            [&sql.id],
            |row| row.get(0),
        )
        .expect("final lifecycle");
    assert_eq!(lifecycle, "still_vulnerable");

    let original_history = web
        .finding_evidence(&sql.id, 50)
        .expect("original evidence");
    assert!(!original_history.is_empty());
    assert_eq!(
        web.get_scan(&scan.id)
            .expect("scan")
            .expect("scan exists")
            .status,
        "completed",
    );
}

#[test]
fn request_limit_is_hard_bounded() {
    let lab = LocalLab::start();
    let outcome = run_authorized_scan(
        &lab.config(3),
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("bounded scan");
    assert!(outcome.requests_performed <= 3);
    let history = lab.requests.lock().expect("requests");
    assert!(history.len() <= 3);
    assert!(history.iter().all(|request| !request.method.is_empty()));
}

#[test]
fn javascript_calls_use_real_scoped_http_and_the_shared_budget() {
    for budget in [2, 10] {
        let lab = LocalLab::start();
        let mut config = lab.config(budget);
        config.scope.target_url = format!("{}/js-lab", lab.base_url);
        config.scope.active_testing = false;
        let outcome = run_authorized_scan(
            &config,
            &AuthContext::default(),
            None,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .expect("scan");
        let requests = lab.requests.lock().expect("requests");
        assert!(requests.len() <= budget);
        assert!(requests.iter().all(|r| r.method == "GET"));
        assert!(!requests.iter().any(|r| [
            "excluded", "write", "comment", "string", "dynamic", "escape"
        ]
        .iter()
        .any(|word| r.target.contains(word))));
        let live = outcome
            .endpoints
            .iter()
            .find(|e| e.url.contains("/api/js-live"));
        if budget == 2 {
            assert!(live.is_none());
        } else {
            let live = live.expect("discovered GET executed");
            assert_eq!(live.status_code, Some(200));
            assert_eq!(live.source, "javascript_call");
            assert!(live.parameter_names.contains(&"q".to_string()));
            assert!(requests.iter().any(|r| r.target == "/api/js-second"));
        }
    }
}

#[test]
fn inline_and_shared_scripts_resolve_against_each_owning_document() {
    let lab = LocalLab::start();
    let mut config = lab.config(20);
    config.scope.target_url = format!("{}/pages/one/index", lab.base_url);
    config.scope.max_crawl_depth = 4;
    config.scope.active_testing = false;
    let outcome = run_authorized_scan(
        &config,
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("scan");
    let requests = lab.requests.lock().expect("requests");
    for path in [
        "/pages/one/inline?q=yes",
        "/pages/one/relative",
        "/pages/two/relative",
    ] {
        assert!(requests.iter().any(|r| r.target == path), "missing {path}");
        assert!(outcome
            .endpoints
            .iter()
            .any(|e| e.url.ends_with(path) && e.status_code == Some(200)));
    }
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/assets/shared.js")
            .count(),
        1
    );
    assert!(!outcome.endpoints.iter().any(|e| e.url.contains("decoy")));
    assert!(!requests.iter().any(|r| r.target.contains("decoy")
        || r.target.contains("excluded")
        || r.target == "/assets/relative"));
}

#[test]
fn inline_script_respects_document_base_href() {
    let lab = LocalLab::start();
    let mut config = lab.config(5);
    config.scope.target_url = format!("{}/base-page", lab.base_url);
    config.scope.active_testing = false;
    let outcome = run_authorized_scan(
        &config,
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("scan");
    assert!(outcome
        .endpoints
        .iter()
        .any(|e| e.url.ends_with("/pages/base/relative") && e.status_code == Some(200)));
}

#[test]
fn redirected_shared_script_replays_cached_calls_for_late_document_owners() {
    let lab = LocalLab::start();
    let mut config = lab.config(20);
    config.scope.target_url = format!("{}/redirect-owner/a/index", lab.base_url);
    config.scope.max_crawl_depth = 4;
    config.scope.active_testing = false;
    let outcome = run_authorized_scan(
        &config,
        &AuthContext::default(),
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("scan");
    let requests = lab.requests.lock().expect("requests");
    for owner in ["a", "b"] {
        assert!(requests
            .iter()
            .any(|r| r.target == format!("/redirect-owner/{owner}/read")));
        let write = outcome
            .endpoints
            .iter()
            .find(|e| {
                e.url
                    .ends_with(&format!("/redirect-owner/{owner}/write?key=1"))
                    && e.method == "POST"
            })
            .expect("POST inventory");
        assert_eq!(write.status_code, None);
        assert!(write.parameter_names.contains(&"key".to_string()));
        assert!(outcome.endpoints.iter().any(|e| e
            .url
            .ends_with(&format!("/redirect-owner/{owner}/delete"))
            && e.method == "DELETE"
            && e.status_code.is_none()));
    }
    assert!(requests
        .iter()
        .all(|r| r.method == "GET" && !r.target.contains("write") && !r.target.contains("delete")));
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/assets/redirected.js")
            .count(),
        1
    );
}

#[test]
fn identity_comparison_requires_distinct_complete_repeatable_sessions() {
    let primary = AuthContext {
        bearer_token: Some("primary-session-secret".into()),
        ..AuthContext::default()
    };
    let anonymous = AuthContext::default();
    for case in [
        "valid",
        "expired",
        "denied",
        "login",
        "truncated",
        "stale",
        "same",
        "budget",
        "anonymous",
    ] {
        let lab = LocalLab::start();
        let mut config = lab.config(10);
        config.scope.target_url = format!("{}/identity/{case}/42", lab.base_url);
        config.scope.max_crawl_depth = 0;
        if case == "budget" {
            config.scope.max_requests = 2;
        }
        config.scope.response_limit_bytes = 16_384;
        config.checks = CheckConfig {
            sql_injection: false,
            xss: false,
            csrf: false,
            open_redirect: false,
            path_traversal: false,
            ssrf_indicators: false,
            template_command_indicators: false,
            method_misconfiguration: false,
            cors: false,
            session: false,
            access_control: true,
            api_validation: false,
        };
        let secondary = AuthContext {
            bearer_token: Some(
                if case == "same" {
                    " primary-session-secret "
                } else {
                    "secondary-session-secret"
                }
                .into(),
            ),
            ..AuthContext::default()
        };
        let outcome = run_authorized_scan(
            &config,
            if case == "anonymous" {
                &anonymous
            } else {
                &primary
            },
            Some(&secondary),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .expect("scan");
        let findings: Vec<_> = outcome
            .findings
            .iter()
            .filter(|f| f.category == "access_control")
            .collect();
        if case == "valid" {
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].confidence, "Potential");
            assert_eq!(findings[0].evidence.len(), 4);
        } else {
            assert!(findings.is_empty(), "false finding for {case}");
        }
        let serialized = serde_json::to_string(&outcome.findings).expect("serialize");
        assert!(
            !serialized.contains("primary-session-secret")
                && !serialized.contains("secondary-session-secret")
        );
        let requests = lab.requests.lock().expect("requests");
        assert!(requests.len() <= 10);
        assert!(requests.iter().all(|r| r.method == "GET"));
        if case == "same" {
            assert_eq!(requests.len(), 1);
        }
        if case == "valid" {
            assert_eq!(requests.len(), 4);
        }
    }
}

#[test]
fn sql_confirmation_requires_real_predicates_and_stable_successful_controls() {
    for case in ["positive", "safe", "waf", "fixed", "unstable"] {
        let lab = LocalLab::start();
        let mut config = lab.config(20);
        config.scope.target_url = format!("{}/sql-lab/{case}?q=known", lab.base_url);
        config.scope.max_crawl_depth = 0;
        config.checks = CheckConfig {
            sql_injection: true,
            xss: false,
            csrf: false,
            open_redirect: false,
            path_traversal: false,
            ssrf_indicators: false,
            template_command_indicators: false,
            method_misconfiguration: false,
            cors: false,
            session: false,
            access_control: false,
            api_validation: false,
        };
        let outcome = run_authorized_scan(
            &config,
            &AuthContext::default(),
            None,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .expect("SQL scan");
        let confirmed: Vec<_> = outcome
            .findings
            .iter()
            .filter(|f| f.category == "sql_injection" && f.confidence == "Confirmed")
            .collect();
        if case == "positive" {
            assert_eq!(confirmed.len(), 1);
            assert_eq!(confirmed[0].evidence.len(), 6);
        } else {
            assert!(confirmed.is_empty(), "false confirmation: {case}");
        }
        if case == "safe" {
            assert!(!outcome
                .findings
                .iter()
                .any(|f| f.category == "sql_injection"));
        }
        assert!(lab.requests.lock().expect("requests").len() <= 20);
    }
}

#[test]
fn xss_context_lab_excludes_inert_and_non_html_reflections() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/xss-contexts.json")).expect("fixtures");
    let mut cases: Vec<_> = fixtures
        .as_array()
        .expect("array")
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_string(),
                c["context"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    cases.push(("json".into(), "inert".into()));
    cases.push(("truncated".into(), "inert".into()));
    cases.push(("blocked".into(), "inert".into()));
    for (name, context) in cases {
        let lab = LocalLab::start();
        let mut config = lab.config(5);
        config.scope.target_url = format!("{}/xss-lab/{name}?q=baseline", lab.base_url);
        config.scope.response_limit_bytes = 16_384;
        config.scope.max_crawl_depth = 0;
        config.checks = CheckConfig {
            sql_injection: false,
            xss: true,
            csrf: false,
            open_redirect: false,
            path_traversal: false,
            ssrf_indicators: false,
            template_command_indicators: false,
            method_misconfiguration: false,
            cors: false,
            session: false,
            access_control: false,
            api_validation: false,
        };
        let outcome = run_authorized_scan(
            &config,
            &AuthContext::default(),
            None,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .expect("XSS scan");
        let findings: Vec<_> = outcome
            .findings
            .iter()
            .filter(|f| f.category == "xss")
            .collect();
        if context == "inert" {
            assert!(findings.is_empty(), "false positive: {name}");
        } else {
            assert_eq!(findings.len(), 1, "missing {name}");
            assert_eq!(
                findings[0].confidence,
                if context == "markup" {
                    "Likely"
                } else {
                    "Potential"
                }
            );
        }
    }
}

#[test]
fn explicit_object_policy_proves_principals_and_protected_object_access() {
    use web_security_testing::{run_object_access_policy, AccessPolicyStatus, ObjectAccessPolicy};
    let primary = AuthContext {
        bearer_token: Some("primary-policy-secret".into()),
        ..AuthContext::default()
    };
    let secondary = AuthContext {
        bearer_token: Some("secondary-policy-secret".into()),
        ..AuthContext::default()
    };
    for (case, status) in [
        ("vulnerable", AccessPolicyStatus::ViolationConfirmed),
        ("denied", AccessPolicyStatus::AccessDenied),
        ("shared", AccessPolicyStatus::SharedAccessObserved),
        ("public", AccessPolicyStatus::UnableToVerify),
        ("expired", AccessPolicyStatus::UnableToVerify),
        ("wrong", AccessPolicyStatus::UnableToVerify),
        ("generic", AccessPolicyStatus::UnableToVerify),
        ("truncated", AccessPolicyStatus::UnableToVerify),
        ("stale", AccessPolicyStatus::UnableToVerify),
        ("same", AccessPolicyStatus::UnableToVerify),
        ("budget", AccessPolicyStatus::UnableToVerify),
    ] {
        let lab = LocalLab::start();
        let mut config = lab.config(if case == "budget" { 5 } else { 12 });
        config.scope.response_limit_bytes = 16_384;
        let expected = ObjectAccessPolicy {
            identity_url: format!(
                "{}/policy/{}identity",
                lab.base_url,
                if case == "stale" {
                    "stale-"
                } else if case == "same" {
                    "same-"
                } else {
                    ""
                }
            ),
            identity_json_pointer: "/principal".into(),
            primary_identity: serde_json::json!("owner"),
            secondary_identity: serde_json::json!("other"),
            object_url: format!("{}/policy/{case}/42", lab.base_url),
            object_json_pointer: "/record".into(),
            expected_object: serde_json::json!({"id":42,"content":"known protected object content"}),
            secondary_access_allowed: case == "shared",
        };
        let outcome = run_object_access_policy(
            &config,
            &primary,
            &secondary,
            &expected,
            Arc::new(AtomicBool::new(false)),
        )
        .expect("policy check");
        assert_eq!(outcome.status, status, "{case}: {}", outcome.reason);
        assert!(outcome.requests_performed <= config.scope.max_requests);
        if case == "vulnerable" {
            let finding = outcome.finding.expect("confirmed policy violation");
            assert_eq!(finding.confidence, "Confirmed");
            assert_eq!(finding.evidence.len(), 9);
            let json = serde_json::to_string(&finding).expect("evidence");
            assert!(
                !json.contains("primary-policy-secret")
                    && !json.contains("secondary-policy-secret")
            );
        } else {
            assert!(outcome.finding.is_none());
        }
        assert!(lab
            .requests
            .lock()
            .expect("requests")
            .iter()
            .all(|r| r.method == "GET"
                && (r.target.starts_with("/policy/")
                    && (r.target.ends_with("identity") || r.target.ends_with("/42")))));
    }
}

#[test]
fn object_policy_obeys_scope_activation_and_cancellation_before_requests() {
    use web_security_testing::{run_object_access_policy, AccessPolicyStatus, ObjectAccessPolicy};
    let lab = LocalLab::start();
    let primary = AuthContext {
        bearer_token: Some("primary-policy-secret".into()),
        ..AuthContext::default()
    };
    let secondary = AuthContext {
        bearer_token: Some("secondary-policy-secret".into()),
        ..AuthContext::default()
    };
    let policy = ObjectAccessPolicy {
        identity_url: format!("{}/policy/identity", lab.base_url),
        identity_json_pointer: "/principal".into(),
        primary_identity: serde_json::json!("owner"),
        secondary_identity: serde_json::json!("other"),
        object_url: format!("{}/policy/vulnerable/42", lab.base_url),
        object_json_pointer: "/record".into(),
        expected_object: serde_json::json!({"id":42,"content":"known protected object content"}),
        secondary_access_allowed: false,
    };
    let mut config = lab.config(12);
    config.scope.active_testing = false;
    let disabled = run_object_access_policy(
        &config,
        &primary,
        &secondary,
        &policy,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("disabled");
    assert_eq!(disabled.status, AccessPolicyStatus::UnableToVerify);
    assert_eq!(disabled.requests_performed, 0);
    config.scope.active_testing = true;
    let same = run_object_access_policy(
        &config,
        &primary,
        &primary,
        &policy,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("same context");
    assert_eq!(same.requests_performed, 0);
    let mut excluded = policy.clone();
    excluded.object_url = format!("{}/excluded/42", lab.base_url);
    assert!(matches!(
        run_object_access_policy(
            &config,
            &primary,
            &secondary,
            &excluded,
            Arc::new(AtomicBool::new(false))
        ),
        Err(ScanError::Scope(_))
    ));
    assert!(matches!(
        run_object_access_policy(
            &config,
            &primary,
            &secondary,
            &policy,
            Arc::new(AtomicBool::new(true))
        ),
        Err(ScanError::Cancelled)
    ));
    assert!(lab.requests.lock().expect("requests").is_empty());
}

#[test]
fn m8_cors_validation_redirect_and_passive_csrf_controls() {
    for group in ["cors", "api", "redirect", "csrf"] {
        let modes: &[&str] = match group {
            "cors" => &[
                "reflect",
                "wildcard",
                "uppercase",
                "fixed",
                "preflight-only",
            ],
            "api" => &["positive", "safe", "outage", "transient"],
            "redirect" => &["positive", "safe", "fixed", "invalid-status"],
            _ => &[""],
        };
        for mode in modes {
            let lab = LocalLab::start();
            let mut config = lab.config(16);
            let path = if group == "csrf" {
                "/m8-csrf".to_string()
            } else {
                format!(
                    "/m8-{group}/{mode}{}",
                    if group == "api" {
                        "?id=1"
                    } else if group == "redirect" {
                        "?next=%2F"
                    } else {
                        ""
                    }
                )
            };
            config.scope.target_url = format!("{}{path}", lab.base_url);
            config.scope.max_crawl_depth = if group == "csrf" { 1 } else { 0 };
            config.checks = CheckConfig {
                sql_injection: false,
                xss: false,
                csrf: group == "csrf",
                open_redirect: group == "redirect",
                path_traversal: false,
                ssrf_indicators: false,
                template_command_indicators: false,
                method_misconfiguration: false,
                cors: group == "cors",
                session: false,
                access_control: false,
                api_validation: group == "api",
            };
            let auth = AuthContext {
                cookie_header: Some("session=cors-secret".into()),
                bearer_token: Some("cors-bearer-secret".into()),
                ..AuthContext::default()
            };
            let outcome = run_authorized_scan(
                &config,
                &auth,
                None,
                Arc::new(AtomicBool::new(false)),
                |_| {},
            )
            .expect("M8 scan");
            if group == "cors" {
                assert_eq!(
                    outcome
                        .findings
                        .iter()
                        .any(|f| f.category == "cors" && f.confidence == "Likely"),
                    *mode == "reflect",
                    "{mode}"
                );
                assert!(lab
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.method == "OPTIONS")
                    .all(|r| r.cookie.is_none() && r.authorization.is_none()));
            } else if group == "api" {
                assert_eq!(
                    outcome
                        .findings
                        .iter()
                        .any(|f| f.category == "api_input_validation"),
                    *mode == "positive",
                    "{mode}"
                );
            } else if group == "redirect" {
                assert_eq!(
                    outcome
                        .findings
                        .iter()
                        .any(|f| f.category == "open_redirect" && f.confidence == "Confirmed"),
                    *mode == "positive",
                    "{mode}"
                );
            } else {
                let csrf: Vec<_> = outcome
                    .findings
                    .iter()
                    .filter(|f| f.category == "csrf")
                    .collect();
                assert_eq!(csrf.len(), 1);
                assert_eq!(csrf[0].confidence, "Potential");
                assert_eq!(csrf[0].evidence.len(), 1);
                assert!(!serde_json::to_string(&csrf)
                    .unwrap()
                    .contains("csrf-secret"));
            }
            assert!(lab
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.method == "GET" || r.method == "OPTIONS"));
            assert!(outcome.requests_performed <= 16);
        }
    }
}

#[path = "../../../apps/desktop/src-tauri/src/web_policy_commands.rs"]
mod desktop_policy_worker;

#[test]
fn desktop_policy_worker_persists_secret_free_outcomes_and_reports() {
    use web_security_testing::ObjectAccessPolicy;
    for (case, status) in [
        ("vulnerable", "ViolationConfirmed"),
        ("denied", "AccessDenied"),
        ("shared", "SharedAccessObserved"),
        ("expired", "UnableToVerify"),
    ] {
        let lab = LocalLab::start();
        let config = lab.config(12);
        let db = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&db);
        let primary = AuthContext {
            bearer_token: Some("primary-policy-secret".into()),
            ..AuthContext::default()
        };
        let secondary = AuthContext {
            bearer_token: Some("secondary-policy-secret".into()),
            ..AuthContext::default()
        };
        let policy = ObjectAccessPolicy {
            identity_url: format!("{}/policy/identity", lab.base_url),
            identity_json_pointer: "/principal".into(),
            primary_identity: serde_json::json!("owner"),
            secondary_identity: serde_json::json!("other"),
            object_url: format!("{}/policy/{case}/42", lab.base_url),
            object_json_pointer: "/record".into(),
            expected_object: serde_json::json!({"id":42,"content":"known protected object content"}),
            secondary_access_allowed: case == "shared",
        };
        let scan = store
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: config.scope.target_url.clone(),
                authorization_confirmed: true,
                scope_json: serde_json::to_string(&config.scope).unwrap(),
                config_json: serde_json::to_string(&config).unwrap(),
                auth_metadata_json: "{}".into(),
            })
            .expect("scan");
        let outcome = desktop_policy_worker::run_policy_scan(
            &db,
            &scan.id,
            &config,
            &primary,
            &secondary,
            &policy,
            Arc::new(AtomicBool::new(false)),
        )
        .expect("production worker");
        let saved = store.get_scan(&scan.id).unwrap().unwrap();
        let metadata: serde_json::Value = serde_json::from_str(&saved.config_json).unwrap();
        assert_eq!(metadata["object_policy_result"]["status"], status);
        assert!(!saved.config_json.contains("known protected object content"));
        assert_eq!(outcome.findings.len(), usize::from(case == "vulnerable"));
        if let Some(finding) = outcome.findings.first() {
            assert_eq!(finding.evidence.len(), 9);
            let evidence = serde_json::to_string(&finding.evidence).unwrap();
            assert!(!evidence.contains("primary-policy-secret"));
            assert!(!evidence.contains("secondary-policy-secret"));
        }
        for finding in &outcome.findings {
            let record = store
                .record_finding(
                    &scan.id,
                    &WebFindingInput {
                        fingerprint: finding.stable_fingerprint(),
                        category: finding.category.clone(),
                        severity: finding.severity.clone(),
                        confidence: finding.confidence.clone(),
                        target: finding.target.clone(),
                        endpoint_url: finding.endpoint.clone(),
                        method: finding.method.clone(),
                        parameter_name: finding.parameter.clone(),
                        title: finding.title.clone(),
                        description: finding.description.clone(),
                        reproduction_summary: finding.reproduction_summary.clone(),
                        impact: finding.impact.clone(),
                        remediation: finding.remediation.clone(),
                        references: finding.references.clone(),
                        source: None,
                    },
                )
                .unwrap();
            for evidence in &finding.evidence {
                store
                    .record_evidence(
                        &record.id,
                        &WebEvidenceInput {
                            summary: evidence.summary.clone(),
                            request_metadata_json: evidence.request_metadata.to_string(),
                            response_metadata_json: evidence.response_metadata.to_string(),
                        },
                    )
                    .unwrap();
            }
            assert_eq!(store.finding_evidence(&record.id, 20).unwrap().len(), 9);
        }
        let mut invalid = metadata["object_policy_result"].clone();
        invalid["credentials"] = serde_json::json!("forbidden");
        assert!(store
            .record_object_policy_result(&scan.id, &invalid)
            .is_err());
        store
            .update_progress(
                &scan.id,
                "completed",
                "completed",
                outcome.endpoints.len(),
                outcome.requests_performed,
                outcome.findings.len(),
            )
            .unwrap();
        assert!(store
            .record_object_policy_result(&scan.id, &metadata["object_policy_result"])
            .is_err());
        for format in ["json", "markdown"] {
            let report = store.generate_report(&scan.id, format).unwrap();
            assert!(report.contains(status), "missing {status} in {format}");
            assert!(!report.contains("primary-policy-secret"));
            assert!(!report.contains("secondary-policy-secret"));
        }
        assert!(lab
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method == "GET" && r.target.starts_with("/policy/")));
    }
}

/// Measured loopback regression controls; latency includes the production limiter.
#[test]
#[ignore = "opt-in benchmark with machine-readable evidence"]
fn security_readiness_benchmark() {
    use std::time::Instant;
    use web_security_testing::{run_object_access_policy, AccessPolicyStatus, ObjectAccessPolicy};
    let repetitions: usize = std::env::var("CODETWIN_BENCH_REPETITIONS")
        .unwrap_or_else(|_| "3".into())
        .parse()
        .expect("numeric repetitions");
    assert!((1..=10).contains(&repetitions));
    let primary = AuthContext {
        bearer_token: Some("primary-policy-secret".into()),
        ..AuthContext::default()
    };
    let secondary = AuthContext {
        bearer_token: Some("secondary-policy-secret".into()),
        ..AuthContext::default()
    };
    let cases = [
        ("vulnerable", AccessPolicyStatus::ViolationConfirmed),
        ("denied", AccessPolicyStatus::AccessDenied),
        ("shared", AccessPolicyStatus::SharedAccessObserved),
        ("expired", AccessPolicyStatus::UnableToVerify),
        ("wrong", AccessPolicyStatus::UnableToVerify),
        ("public", AccessPolicyStatus::UnableToVerify),
        ("budget", AccessPolicyStatus::UnableToVerify),
    ];
    let case_count = cases.len();
    let mut samples = Vec::new();
    let mut positive = 0;
    let mut negative = 0;
    let mut inconclusive = 0;
    for (case, expected) in cases {
        for repetition in 0..repetitions {
            let lab = LocalLab::start();
            let config = lab.config(if case == "budget" { 5 } else { 12 });
            let object_case = if case == "budget" { "vulnerable" } else { case };
            let policy = ObjectAccessPolicy {
                identity_url: format!("{}/policy/identity", lab.base_url),
                identity_json_pointer: "/principal".into(),
                primary_identity: serde_json::json!("owner"),
                secondary_identity: serde_json::json!("other"),
                object_url: format!("{}/policy/{object_case}/42", lab.base_url),
                object_json_pointer: "/record".into(),
                expected_object: serde_json::json!({"id":42,"content":"known protected object content"}),
                secondary_access_allowed: case == "shared",
            };
            let start = Instant::now();
            let outcome = run_object_access_policy(
                &config,
                &primary,
                &secondary,
                &policy,
                Arc::new(AtomicBool::new(false)),
            )
            .expect("bounded benchmark scan");
            let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
            let requests = lab.requests.lock().unwrap();
            assert_eq!(outcome.status, expected, "{case} repetition {repetition}");
            assert_eq!(
                outcome.requests_performed,
                requests.len(),
                "wire accounting"
            );
            assert!(requests.len() <= config.scope.max_requests);
            let object_path = Url::parse(&policy.object_url).unwrap().path().to_string();
            assert!(requests.iter().all(|r| r.method == "GET"
                && (r.target == "/policy/identity" || r.target == object_path)));
            assert_eq!(outcome.finding.is_some(), case == "vulnerable");
            if let Some(finding) = &outcome.finding {
                assert_eq!(finding.evidence.len(), 9);
                let evidence = serde_json::to_string(&finding.evidence).unwrap();
                assert!(!evidence.contains("primary-policy-secret"));
                assert!(!evidence.contains("secondary-policy-secret"));
                positive += 1;
            } else if expected == AccessPolicyStatus::UnableToVerify {
                inconclusive += 1;
            } else {
                negative += 1;
            }
            samples.push(serde_json::json!({"case":case,"repetition":repetition,"expected_status":expected,"observed_status":outcome.status,"elapsed_ms":elapsed_ms,"requests":requests.len(),"request_budget":config.scope.max_requests}));
        }
    }
    let mut times: Vec<f64> = samples
        .iter()
        .map(|s| s["elapsed_ms"].as_f64().unwrap())
        .collect();
    times.sort_by(f64::total_cmp);
    let percentile = |p: usize| times[(times.len() * p).div_ceil(100) - 1];
    let report = serde_json::json!({
        "schema_version":1,"suite":"explicit-object-policy-loopback",
        "package_version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,
        "architecture":std::env::consts::ARCH,"repetitions":repetitions,"cases":case_count,
        "samples":samples,"classification":{"positive_controls":positive,"negative_controls":negative,"inconclusive_controls":inconclusive,"mismatches":0},
        "latency_ms":{"min":times[0],"p50":percentile(50),"p95":percentile(95),"max":times[times.len()-1]},
        "limitations":["Synthetic loopback fixtures only; not a population accuracy estimate.","Inconclusive controls are not verified-safe objects.","Latency includes the four-request-per-second limiter and is hardware dependent.","Does not validate native desktop signing, packaging or Windows execution."]
    });
    let json = serde_json::to_string_pretty(&report).unwrap();
    if let Ok(path) = std::env::var("CODETWIN_BENCH_REPORT") {
        fs::write(path, &json).expect("write benchmark evidence");
    }
    println!("{json}");
}
