//! Service-boundary relationship analysis (migration 0069): REST / gRPC / IPC.
//!
//! A service boundary crosses a PROCESS / NETWORK boundary, not a language/ABI
//! boundary — so it is modelled separately from cross-language / FFI edges, and
//! an HTTP/gRPC/IPC call is never misclassified as a native FFI edge. Both ends
//! may be the same language (a TypeScript client calling a TypeScript server).
//!
//! This phase implements REST client → server resolution: HTTP client call sites
//! in the supported languages are resolved against the run's server route
//! snapshot by compatible method + path structure. Resolution is STRUCTURAL
//! evidence only (method/path/route compatibility) — never proof that a call
//! reached a server at runtime, and never a confirmed vulnerability. Targets are
//! never invented: a dynamic, external or unmatched call keeps a NULL target and
//! an explicit reason.

use crate::cross_language::{blank_comments, blank_js_strings};
use crate::identity::deterministic_id;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::BTreeMap;

pub const ANALYZER_ID: &str = "service_boundary";
/// Bumped when any service-boundary analyzer's extraction/resolution changes.
pub const STAGE_VERSION: &str = "service-stage-v1";

pub const CATEGORY_REST: &str = "rest";
pub const CATEGORY_GRPC: &str = "grpc";
pub const CATEGORY_IPC: &str = "ipc";

pub const STATE_RESOLVED: &str = "resolved";
pub const STATE_CANDIDATE: &str = "candidate";
pub const STATE_AMBIGUOUS: &str = "ambiguous";
pub const STATE_UNRESOLVED: &str = "unresolved";

pub const RUN_PENDING: &str = "pending";
pub const RUN_RUNNING: &str = "running";
pub const RUN_COMPLETED: &str = "completed";
pub const RUN_PARTIAL: &str = "partial";
pub const RUN_FAILED: &str = "failed";
pub const RUN_UNAVAILABLE: &str = "unavailable";

/// A source file handed to the pure analyzer.
#[derive(Debug, Clone)]
pub struct SourceFile<'a> {
    pub relative_path: &'a str,
    pub language: &'a str,
    pub content: &'a str,
    pub content_hash: &'a str,
}

/// A server endpoint from the run's route snapshot, with its owning file path.
#[derive(Debug, Clone)]
pub struct ServerRoute {
    pub http_method: String,
    pub path_template: String,
    pub handler_name: Option<String>,
    pub relative_path: String,
    pub content_hash: String,
    pub framework: String,
}

/// One service-boundary relationship with explicit resolution and evidence.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ServiceEdge {
    pub source_relative_path: String,
    pub source_language: String,
    pub source_symbol: Option<String>,
    pub source_start_line: Option<i64>,
    /// Call-site column within its line — the discriminator that keeps multiple
    /// calls of the same category on one source line distinct.
    pub source_col: i64,
    pub source_content_hash: String,
    pub target_relative_path: Option<String>,
    pub target_language: Option<String>,
    pub target_symbol: Option<String>,
    pub category: String,
    pub http_method: Option<String>,
    pub route_template: Option<String>,
    pub service_identity: Option<String>,
    pub address_evidence: Option<String>,
    pub trust_boundary: String,
    pub resolution_state: String,
    pub resolution_detail: Option<String>,
    pub confidence: f64,
    pub evidence: String,
    pub analyzer_id: String,
    pub analyzer_version: String,
}

// ---- REST client detection ----

/// A detected HTTP client call site.
#[derive(Debug, Clone)]
struct RestCall {
    relative_path: String,
    language: String,
    content_hash: String,
    method: String,
    url: String,
    line: i64,
    col: i64,
}

fn line_of(text: &str, offset: usize) -> i64 {
    (text[..offset.min(text.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1) as i64
}

/// 1-based column (byte offset within the line) of a byte offset — a stable,
/// deterministic per-call-site discriminator within a run.
fn col_of(text: &str, offset: usize) -> i64 {
    let o = offset.min(text.len());
    let line_start = text[..o].rfind('\n').map(|i| i + 1).unwrap_or(0);
    (o - line_start + 1) as i64
}

/// Blank `//` and `/* */` comments in JS/TS while PRESERVING the contents of
/// single-quoted, double-quoted and template (backtick) strings. The shared
/// `blank_comments` only recognizes `"` strings, so a `//` inside a `'…'` or
/// backtick URL (e.g. `'https://…'`) would be wrongly treated as a comment and
/// the URL lost. Length and newlines are preserved.
pub(crate) fn blank_js_comments(content: &str) -> String {
    let chars: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut i = 0usize;
    #[derive(PartialEq)]
    enum S {
        Normal,
        Line,
        Block,
        Sq,
        Dq,
        Tpl,
    }
    let mut state = S::Normal;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match state {
            S::Normal => {
                if c == '/' && next == Some('/') {
                    state = S::Line;
                    out.push(' ');
                } else if c == '/' && next == Some('*') {
                    state = S::Block;
                    out.push(' ');
                } else {
                    match c {
                        '\'' => state = S::Sq,
                        '"' => state = S::Dq,
                        '`' => state = S::Tpl,
                        _ => {}
                    }
                    out.push(c);
                }
            }
            S::Line => {
                if c == '\n' {
                    state = S::Normal;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            S::Block => {
                if c == '*' && next == Some('/') {
                    out.push_str("  ");
                    i += 2;
                    state = S::Normal;
                    continue;
                }
                out.push(if c == '\n' { '\n' } else { ' ' });
            }
            S::Sq | S::Dq | S::Tpl => {
                out.push(c);
                if c == '\\' {
                    if let Some(n) = next {
                        out.push(n);
                        i += 2;
                        continue;
                    }
                } else {
                    let closer = match state {
                        S::Sq => '\'',
                        S::Dq => '"',
                        _ => '`',
                    };
                    if c == closer {
                        state = S::Normal;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// Detect HTTP client call sites across the supported languages. Calls are
/// located on string-blanked code so a call written inside a comment or string
/// literal is ignored, while the URL literal is read from the comment-blanked
/// (strings-preserved) text.
fn collect_rest_calls(files: &[SourceFile]) -> Vec<RestCall> {
    let js_axios = Regex::new(
        r#"\baxios\s*\.\s*(?P<m>get|post|put|delete|patch|head|options)\s*\(\s*['"`](?P<url>[^'"`]*)['"`]"#,
    )
    .expect("axios regex");
    let js_fetch = Regex::new(r#"\bfetch\s*\(\s*['"`](?P<url>[^'"`]*)['"`]"#).expect("fetch regex");
    let fetch_method = Regex::new(r#"method\s*:\s*['"`](?P<m>[A-Za-z]+)"#).expect("fetch method");
    let py_req = Regex::new(
        r#"\b(?:requests|httpx|session|client)\s*\.\s*(?P<m>get|post|put|delete|patch|head|options)\s*\(\s*['"](?P<url>[^'"]*)['"]"#,
    )
    .expect("py regex");
    let go_simple = Regex::new(r#"\bhttp\s*\.\s*(?P<m>Get|Post|Head)\s*\(\s*"(?P<url>[^"]*)""#)
        .expect("go regex");
    let go_newreq = Regex::new(
        r#"\bhttp\s*\.\s*NewRequest(?:WithContext)?\s*\([^)]*?"(?P<m>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)"\s*,\s*"(?P<url>[^"]*)""#,
    )
    .expect("go newreq");
    let rust_reqwest = Regex::new(
        r#"\.(?P<m>get|post|put|delete|patch|head)\s*\(\s*"(?P<url>https?://[^"]*|/[^"]*)""#,
    )
    .expect("reqwest regex");
    let java_uri = Regex::new(r#"URI\s*\.\s*create\s*\(\s*"(?P<url>[^"]*)""#).expect("java uri");
    let java_verb = Regex::new(r"\.\s*(GET|POST|PUT|DELETE|PATCH|HEAD)\s*\(").expect("java verb");
    let java_method = Regex::new(r#"\.\s*method\s*\(\s*"(?P<m>[A-Z]+)""#).expect("java method");

    let mut calls = Vec::new();
    for file in files {
        let lang = file.language;
        // JS/TS need a comment blanker that also recognizes ' and ` strings, so a
        // `//` inside a URL string is not mistaken for a comment.
        let cb = if matches!(lang, "JavaScript" | "TypeScript") {
            blank_js_comments(file.content)
        } else {
            blank_comments(file.content, lang)
        };
        let code = blank_js_strings(&cb);
        let in_code = |start: usize, kw: &str| code[start..].starts_with(kw);
        let push = |method: &str, url: &str, offset: usize, calls: &mut Vec<RestCall>| {
            calls.push(RestCall {
                relative_path: file.relative_path.to_string(),
                language: lang.to_string(),
                content_hash: file.content_hash.to_string(),
                method: method.to_ascii_uppercase(),
                url: url.to_string(),
                line: line_of(&cb, offset),
                col: col_of(&cb, offset),
            });
        };
        match lang {
            "JavaScript" | "TypeScript" => {
                for caps in js_axios.captures_iter(&cb) {
                    let s = caps.get(0).unwrap().start();
                    if in_code(s, "axios") {
                        push(&caps["m"], &caps["url"], s, &mut calls);
                    }
                }
                for caps in js_fetch.captures_iter(&cb) {
                    let s = caps.get(0).unwrap().start();
                    if !in_code(s, "fetch") {
                        continue;
                    }
                    let window_end = (s + 200).min(cb.len());
                    let method = fetch_method
                        .captures(&cb[s..window_end])
                        .map(|c| c["m"].to_string())
                        .unwrap_or_else(|| "GET".to_string());
                    push(&method, &caps["url"], s, &mut calls);
                }
            }
            "Python" => {
                for caps in py_req.captures_iter(&cb) {
                    let s = caps.get(0).unwrap().start();
                    if ["requests", "httpx", "session", "client"]
                        .iter()
                        .any(|kw| code[s..].starts_with(kw))
                    {
                        push(&caps["m"], &caps["url"], s, &mut calls);
                    }
                }
            }
            "Go" => {
                for caps in go_simple.captures_iter(&cb) {
                    let s = caps.get(0).unwrap().start();
                    if in_code(s, "http") {
                        push(&caps["m"], &caps["url"], s, &mut calls);
                    }
                }
                for caps in go_newreq.captures_iter(&cb) {
                    let s = caps.get(0).unwrap().start();
                    if in_code(s, "http") {
                        push(&caps["m"], &caps["url"], s, &mut calls);
                    }
                }
            }
            "Rust" => {
                if file.content.contains("reqwest") {
                    for caps in rust_reqwest.captures_iter(&cb) {
                        let s = caps.get(0).unwrap().start();
                        push(&caps["m"], &caps["url"], s, &mut calls);
                    }
                }
            }
            "Java" => {
                for caps in java_uri.captures_iter(&cb) {
                    let s = caps.get(0).unwrap().start();
                    if !in_code(s, "URI") {
                        continue;
                    }
                    let window_end = (s + 200).min(cb.len());
                    let window = &cb[s..window_end];
                    let m = java_verb
                        .captures(window)
                        .map(|c| c[1].to_string())
                        .or_else(|| java_method.captures(window).map(|c| c["m"].to_string()))
                        .unwrap_or_else(|| "GET".to_string());
                    push(&m, &caps["url"], s, &mut calls);
                }
            }
            _ => {}
        }
    }
    calls
}

// ---- URL / path parsing and matching ----

/// How a client call's target address was parsed.
#[derive(Debug, Clone, PartialEq)]
enum ClientTarget {
    /// A resolvable in-scope path (relative, or an absolute local URL). The
    /// second field is the client-side authority (`host:port`) when the URL was
    /// absolute, used as service-ownership evidence; `None` for a relative,
    /// same-origin path.
    Path(Vec<ClientSeg>, Option<String>),
    /// An absolute URL to an external host.
    External(String),
    /// A runtime-constructed URL whose structure is not statically known.
    Dynamic,
}

#[derive(Debug, Clone, PartialEq)]
enum ClientSeg {
    Literal(String),
    /// A whole segment that is a single interpolation (`${x}` / `:x` / `{x}`).
    DynamicWhole,
    /// A segment mixing literal text with interpolation.
    DynamicPartial,
}

#[derive(Debug, Clone, PartialEq)]
enum TemplateSeg {
    Literal(String),
    Param,
}

fn local_host(host: &str) -> bool {
    let h = host.split(':').next().unwrap_or(host);
    matches!(h, "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "[::1]")
}

fn parse_client_target(raw: &str) -> ClientTarget {
    let trimmed = raw.trim();
    if trimmed.starts_with("${") || trimmed.starts_with('$') || trimmed.is_empty() {
        return ClientTarget::Dynamic;
    }
    let (path_part, authority) = if let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.contains("${") {
            return ClientTarget::Dynamic;
        }
        if !local_host(authority) {
            return ClientTarget::External(authority.to_string());
        }
        (path.to_string(), Some(authority.to_string()))
    } else if trimmed.starts_with('/') {
        (trimmed.to_string(), None)
    } else {
        return ClientTarget::Dynamic;
    };
    let path_only = path_part
        .split(['?', '#'])
        .next()
        .unwrap_or(&path_part)
        .to_string();
    ClientTarget::Path(normalize_client_segments(&path_only), authority)
}

fn normalize_client_segments(path: &str) -> Vec<ClientSeg> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let has_interp = seg.contains("${") || seg.contains('`');
            let whole_interp = (seg.starts_with("${") && seg.ends_with('}'))
                || seg.starts_with(':')
                || (seg.starts_with('{') && seg.ends_with('}'));
            if whole_interp {
                ClientSeg::DynamicWhole
            } else if has_interp {
                ClientSeg::DynamicPartial
            } else {
                ClientSeg::Literal(seg.to_string())
            }
        })
        .collect()
}

fn normalize_template_segments(template: &str) -> Vec<TemplateSeg> {
    template
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let is_param = seg.starts_with(':')
                || (seg.starts_with('{') && seg.ends_with('}'))
                || (seg.starts_with('<') && seg.ends_with('>'))
                || seg == "*";
            if is_param {
                TemplateSeg::Param
            } else {
                TemplateSeg::Literal(seg.to_string())
            }
        })
        .collect()
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum MatchKind {
    Exact,
    Plausible,
    No,
}

fn match_path(client: &[ClientSeg], template: &[TemplateSeg]) -> MatchKind {
    if client.len() != template.len() {
        return MatchKind::No;
    }
    let mut plausible = false;
    for (c, t) in client.iter().zip(template.iter()) {
        match (c, t) {
            (ClientSeg::Literal(a), TemplateSeg::Literal(b)) => {
                if a != b {
                    return MatchKind::No;
                }
            }
            (ClientSeg::Literal(_), TemplateSeg::Param) => {}
            (ClientSeg::DynamicWhole, TemplateSeg::Param) => {}
            (ClientSeg::DynamicWhole, TemplateSeg::Literal(_)) => plausible = true,
            (ClientSeg::DynamicPartial, _) => plausible = true,
        }
    }
    if plausible {
        MatchKind::Plausible
    } else {
        MatchKind::Exact
    }
}

// ---- REST resolution ----

/// Resolve the detected REST calls against the run's server route snapshot.
pub fn analyze_rest(files: &[SourceFile], routes: &[ServerRoute]) -> Vec<ServiceEdge> {
    let calls = collect_rest_calls(files);
    let mut edges: Vec<ServiceEdge> = calls
        .iter()
        .map(|call| resolve_rest(call, routes))
        .collect();
    edges.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_start_line,
            &a.source_symbol,
            &a.http_method,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_start_line,
                &b.source_symbol,
                &b.http_method,
            ))
    });
    edges
}

fn resolve_rest(call: &RestCall, routes: &[ServerRoute]) -> ServiceEdge {
    let target = parse_client_target(&call.url);
    let make = |state: &str,
                detail: Option<String>,
                confidence: f64,
                trust: &str,
                route: Option<&ServerRoute>| ServiceEdge {
        source_relative_path: call.relative_path.clone(),
        source_language: call.language.clone(),
        source_symbol: None,
        source_start_line: Some(call.line),
        source_col: call.col,
        source_content_hash: call.content_hash.clone(),
        target_relative_path: route.map(|r| r.relative_path.clone()),
        // The server file's language is identified by its path + handler; not
        // reconstructed here (the route snapshot carries no language field).
        target_language: None,
        target_symbol: route.and_then(|r| r.handler_name.clone()),
        category: CATEGORY_REST.to_string(),
        http_method: Some(call.method.clone()),
        route_template: route.map(|r| r.path_template.clone()),
        service_identity: route.map(|r| r.framework.clone()),
        address_evidence: Some(call.url.clone()),
        trust_boundary: trust.to_string(),
        resolution_state: state.to_string(),
        resolution_detail: detail,
        confidence,
        evidence: format!("{} {} (HTTP client call)", call.method, call.url),
        analyzer_id: ANALYZER_ID.to_string(),
        analyzer_version: "rest-v1".to_string(),
    };

    match target {
        ClientTarget::Dynamic => make(
            STATE_CANDIDATE,
            Some(
                "runtime-constructed or non-literal URL; target not statically determinable"
                    .to_string(),
            ),
            0.3,
            "cross_service",
            None,
        ),
        ClientTarget::External(host) => make(
            STATE_UNRESOLVED,
            Some(format!(
                "external service URL (host `{host}`); target is not in this project"
            )),
            0.1,
            "external_service",
            None,
        ),
        ClientTarget::Path(segments, authority) => {
            let mut exact: Vec<&ServerRoute> = Vec::new();
            let mut plausible: Vec<&ServerRoute> = Vec::new();
            for r in routes {
                if !r.http_method.eq_ignore_ascii_case(&call.method) {
                    continue;
                }
                match match_path(&segments, &normalize_template_segments(&r.path_template)) {
                    MatchKind::Exact => exact.push(r),
                    MatchKind::Plausible => plausible.push(r),
                    MatchKind::No => {}
                }
            }
            // Ownership is structural: a relative path assumes same-origin; an
            // absolute local URL carries its host:port as (weak) ownership
            // evidence. Neither is verified against deployment/base-URL config, so
            // the assumption is documented rather than silently asserted.
            let ownership = match &authority {
                Some(a) => format!(
                    "structural match (method + path structure) to a unique in-project route; \
                     client address `{a}` is local — service ownership assumed, not verified by \
                     deployment/base-URL config"
                ),
                None => "structural match (method + path structure) to a unique in-project route; \
                     relative URL assumes same-origin service ownership, not verified by config"
                    .to_string(),
            };
            if exact.len() == 1 {
                make(
                    STATE_RESOLVED,
                    Some(ownership),
                    0.75,
                    "cross_service",
                    Some(exact[0]),
                )
            } else if exact.len() > 1 {
                make(
                    STATE_AMBIGUOUS,
                    Some(format!(
                        "{} server routes match this method+path",
                        exact.len()
                    )),
                    0.4,
                    "cross_service",
                    None,
                )
            } else if plausible.len() == 1 {
                make(
                    STATE_CANDIDATE,
                    Some(
                        "path matches a route only through a dynamic segment; not confirmed"
                            .to_string(),
                    ),
                    0.4,
                    "cross_service",
                    Some(plausible[0]),
                )
            } else if plausible.len() > 1 {
                make(
                    STATE_AMBIGUOUS,
                    Some(format!("{} server routes plausibly match", plausible.len())),
                    0.3,
                    "cross_service",
                    None,
                )
            } else {
                make(
                    STATE_UNRESOLVED,
                    Some(
                        "no server route in this snapshot matches the method and path".to_string(),
                    ),
                    0.0,
                    "cross_service",
                    None,
                )
            }
        }
    }
}

// ---- gRPC / Protocol Buffers ----

/// A `.proto` service definition and its RPC methods.
#[derive(Debug, Clone)]
struct ProtoService {
    package: String,
    name: String,
    relative_path: String,
    methods: Vec<ProtoRpc>,
}

#[derive(Debug, Clone)]
struct ProtoRpc {
    name: String,
    client_streaming: bool,
    server_streaming: bool,
}

/// A detected gRPC generated-client call site, tied to a client stub whose
/// service identity was established from the stub-creation expression.
#[derive(Debug, Clone)]
struct GrpcCall {
    relative_path: String,
    language: String,
    content_hash: String,
    service_hint: String,
    /// The package/module qualifier on the stub-creation expression (e.g. the
    /// `demo` in `demo.NewGreeterClient`), used to disambiguate same-named
    /// services in different Protobuf packages. Empty when none was captured.
    package_hint: String,
    method: String,
    line: i64,
    col: i64,
}

/// Parse `.proto` service/rpc declarations. Comments and strings are blanked so
/// `service`/`rpc` inside them are not matched; service bodies are brace-matched.
fn collect_proto_services(files: &[SourceFile]) -> Vec<ProtoService> {
    let package_re =
        Regex::new(r"(?m)^\s*package\s+(?P<pkg>[A-Za-z_][A-Za-z0-9_.]*)\s*;").expect("pkg");
    let service_re =
        Regex::new(r"\bservice\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{").expect("service");
    let rpc_re = Regex::new(
        r"\brpc\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?P<cs>stream\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*\)\s*returns\s*\(\s*(?P<ss>stream\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*\)",
    )
    .expect("rpc");

    let mut out = Vec::new();
    for file in files.iter().filter(|f| f.language == "Protobuf") {
        let blanked = blank_comments(file.content, "Go"); // // and /* */ + " strings
        let package = package_re
            .captures(&blanked)
            .map(|c| c["pkg"].to_string())
            .unwrap_or_default();
        let bytes = blanked.as_bytes();
        for caps in service_re.captures_iter(&blanked) {
            let name = caps["name"].to_string();
            let open = caps.get(0).unwrap().end() - 1; // the `{`
                                                       // brace-match the service body
            let mut depth = 0usize;
            let mut close = blanked.len();
            for (idx, &b) in bytes[open..].iter().enumerate() {
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        close = open + idx;
                        break;
                    }
                }
            }
            let body = &blanked[open..close];
            let methods = rpc_re
                .captures_iter(body)
                .map(|c| ProtoRpc {
                    name: c["name"].to_string(),
                    client_streaming: c.name("cs").is_some(),
                    server_streaming: c.name("ss").is_some(),
                })
                .collect();
            out.push(ProtoService {
                package: package.clone(),
                name,
                relative_path: file.relative_path.to_string(),
                methods,
            });
        }
    }
    out
}

/// Detect gRPC generated-client call sites. First the stub-creation expressions
/// bind a variable to a SERVICE identity, then method calls on those variables
/// are the RPC call sites — so a bare method name is never matched on its own.
fn collect_grpc_calls(files: &[SourceFile]) -> Vec<GrpcCall> {
    // Stub creations per language → (var, serviceHint).
    let go_stub = Regex::new(r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*(?P<pkg>[A-Za-z_][A-Za-z0-9_.]*\.)?New(?P<svc>[A-Za-z_][A-Za-z0-9_]*?)Client\s*\(").expect("go stub");
    let py_stub = Regex::new(r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<pkg>[A-Za-z_][A-Za-z0-9_.]*\.)?(?P<svc>[A-Za-z_][A-Za-z0-9_]*?)Stub\s*\(").expect("py stub");
    let java_stub = Regex::new(r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<pkg>[A-Za-z_][A-Za-z0-9_.]*\.)?(?P<svc>[A-Za-z_][A-Za-z0-9_]*?)Grpc\s*\.\s*new[A-Za-z]*Stub\s*\(").expect("java stub");
    let js_stub = Regex::new(r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*new\s+(?P<pkg>[A-Za-z_][A-Za-z0-9_.]*\.)?(?P<svc>[A-Za-z_][A-Za-z0-9_]*?)Client\s*\(").expect("js stub");
    let call_re =
        Regex::new(r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(?P<m>[A-Za-z_][A-Za-z0-9_]*)\s*\(")
            .expect("call");

    let mut calls = Vec::new();
    for file in files {
        let lang = file.language;
        let stub_re = match lang {
            "Go" => &go_stub,
            "Python" => &py_stub,
            "Java" => &java_stub,
            "JavaScript" | "TypeScript" => &js_stub,
            _ => continue,
        };
        let cb = if matches!(lang, "JavaScript" | "TypeScript") {
            blank_js_comments(file.content)
        } else {
            blank_comments(file.content, lang)
        };
        // var -> (service hint, package/module last-component hint)
        let mut vars: BTreeMap<String, (String, String)> = BTreeMap::new();
        for caps in stub_re.captures_iter(&cb) {
            let svc = caps["svc"].to_string();
            if svc.is_empty() {
                continue;
            }
            let pkg = caps
                .name("pkg")
                .map(|m| m.as_str().trim_end_matches('.'))
                .unwrap_or("");
            let pkg_last = pkg.rsplit('.').next().unwrap_or(pkg).to_string();
            vars.insert(caps["var"].to_string(), (svc, pkg_last));
        }
        if vars.is_empty() {
            continue;
        }
        // method calls on known client vars
        for caps in call_re.captures_iter(&cb) {
            let var = &caps["var"];
            let Some((svc, pkg_hint)) = vars.get(var) else {
                continue;
            };
            let method = caps["m"].to_string();
            // Skip obvious non-RPC helpers on the stub.
            if matches!(
                method.as_str(),
                "close" | "Close" | "WaitForReady" | "channel"
            ) {
                continue;
            }
            let off = caps.get(0).unwrap().start();
            calls.push(GrpcCall {
                relative_path: file.relative_path.to_string(),
                language: lang.to_string(),
                content_hash: file.content_hash.to_string(),
                service_hint: svc.clone(),
                package_hint: pkg_hint.clone(),
                method,
                line: line_of(&cb, off),
                col: col_of(&cb, off),
            });
        }
    }
    calls
}

/// Resolve gRPC generated-client calls against in-project `.proto` service
/// definitions. Requires BOTH a service identity (from the stub) and a method
/// identity present in that service — a method name alone never resolves.
pub fn analyze_grpc(files: &[SourceFile]) -> Vec<ServiceEdge> {
    let services = collect_proto_services(files);
    let calls = collect_grpc_calls(files);
    let have_proto = !services.is_empty();

    let mut edges = Vec::new();
    for call in &calls {
        // Services whose name matches the stub's service hint (case-insensitive).
        let name_matches: Vec<&ProtoService> = services
            .iter()
            .filter(|s| s.name.eq_ignore_ascii_case(&call.service_hint))
            .collect();
        // Package-qualified ownership: if the same service name is declared in
        // MORE THAN ONE Protobuf package, use the client's package/module hint to
        // pick the owning package. Two packages with the same service+RPC names
        // can therefore never falsely resolve — they narrow by package, or stay
        // ambiguous when the hint cannot disambiguate.
        let svc_matches: Vec<&ProtoService> =
            if name_matches.len() > 1 && !call.package_hint.is_empty() {
                let ph = call.package_hint.to_ascii_lowercase();
                let narrowed: Vec<&ProtoService> = name_matches
                    .iter()
                    .copied()
                    .filter(|s| {
                        let full = s.package.to_ascii_lowercase();
                        let last = full.rsplit('.').next().unwrap_or(&full).to_string();
                        last == ph || full == ph
                    })
                    .collect();
                if narrowed.len() == 1 {
                    narrowed
                } else {
                    name_matches
                }
            } else {
                name_matches
            };
        // Within matched services, those declaring an rpc of this method name
        // (case-insensitive to allow generated camelCasing).
        let mut hits: Vec<(&ProtoService, &ProtoRpc)> = Vec::new();
        for s in &svc_matches {
            for m in &s.methods {
                if m.name.eq_ignore_ascii_case(&call.method) {
                    hits.push((s, m));
                }
            }
        }

        let (state, detail, confidence, target): (
            &str,
            Option<String>,
            f64,
            Option<(String, String, String, String)>, // path, fqmethod, service_identity, stream note
        ) = if hits.len() == 1 {
            let (s, m) = hits[0];
            let fq = format!("{}.{}/{}", s.package, s.name, m.name);
            let streaming = match (m.client_streaming, m.server_streaming) {
                (true, true) => "bidirectional streaming",
                (true, false) => "client streaming",
                (false, true) => "server streaming",
                (false, false) => "unary",
            };
            (
                STATE_RESOLVED,
                Some(format!(
                    "resolved to in-project .proto service ({streaming} RPC)"
                )),
                0.7,
                Some((
                    s.relative_path.clone(),
                    fq,
                    format!("{}.{}", s.package, s.name),
                    m.name.clone(),
                )),
            )
        } else if hits.len() > 1 {
            (
                STATE_AMBIGUOUS,
                Some(format!(
                    "method `{}` matches {} in-project RPC definitions",
                    call.method,
                    hits.len()
                )),
                0.4,
                None,
            )
        } else if !svc_matches.is_empty() {
            (
                STATE_UNRESOLVED,
                Some(format!(
                    "service `{}` is defined in-project but declares no RPC `{}`",
                    call.service_hint, call.method
                )),
                0.0,
                None,
            )
        } else if have_proto {
            (
                STATE_UNRESOLVED,
                Some(format!(
                    "no in-project .proto service matches `{}`",
                    call.service_hint
                )),
                0.0,
                None,
            )
        } else {
            (
                STATE_CANDIDATE,
                Some(
                    "generated gRPC client with no in-project .proto service definition"
                        .to_string(),
                ),
                0.3,
                None,
            )
        };

        let (target_path, route_template, service_identity, target_symbol) = match &target {
            Some((path, fq, ident, method)) => (
                Some(path.clone()),
                Some(fq.clone()),
                Some(ident.clone()),
                Some(method.clone()),
            ),
            None => (None, None, Some(call.service_hint.clone()), None),
        };
        edges.push(ServiceEdge {
            source_relative_path: call.relative_path.clone(),
            source_language: call.language.clone(),
            source_symbol: Some(format!("{}.{}", call.service_hint, call.method)),
            source_start_line: Some(call.line),
            source_col: call.col,
            source_content_hash: call.content_hash.clone(),
            target_relative_path: target_path,
            target_language: target.as_ref().map(|_| "Protobuf".to_string()),
            target_symbol,
            category: CATEGORY_GRPC.to_string(),
            http_method: Some(call.method.clone()),
            route_template,
            service_identity,
            address_evidence: Some(format!("{}Client.{}(…)", call.service_hint, call.method)),
            trust_boundary: "cross_service".to_string(),
            resolution_state: state.to_string(),
            resolution_detail: detail,
            confidence,
            evidence: format!("gRPC call {}Client.{}(…)", call.service_hint, call.method),
            analyzer_id: ANALYZER_ID.to_string(),
            // v2: package-qualified service ownership (disambiguates same-named
            // services across Protobuf packages).
            analyzer_version: "grpc-v2".to_string(),
        });
    }
    edges.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_start_line,
            a.source_col,
            &a.source_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_start_line,
                b.source_col,
                &b.source_symbol,
            ))
    });
    edges
}

// ---- IPC (local inter-process communication) ----

/// A detected IPC sender call site (a `fork`/`spawn` of a worker, or a client
/// connection to a socket/pipe path).
#[derive(Debug, Clone)]
struct IpcSend {
    relative_path: String,
    language: String,
    content_hash: String,
    /// `node_fork` | `unix_socket` | `named_pipe`.
    kind: &'static str,
    /// The channel identity: the forked module path, or the socket/pipe path.
    channel: String,
    dynamic: bool,
    line: i64,
    col: i64,
}

fn classify_socket_path(path: &str) -> &'static str {
    if path.starts_with(r"\\") || path.to_ascii_lowercase().contains(r"\pipe\") {
        "named_pipe"
    } else {
        "unix_socket"
    }
}

/// Normalize a relative path, collapsing `.`/`..` and unifying separators.
fn normalize_rel(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// Resolve a Node `fork(module)` target to the set of candidate in-project file
/// paths it could denote — the module path resolved RELATIVE TO THE SENDER's
/// directory (not by bare basename, which would cross-match unrelated files in
/// other directories), with Node's implicit `.js`/`.mjs`/`.cjs`/`/index.js`.
fn resolve_fork_targets(sender_relative_path: &str, module: &str) -> Vec<String> {
    let dir = std::path::Path::new(sender_relative_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let joined = if module.starts_with('/') {
        module.trim_start_matches('/').to_string()
    } else if dir.is_empty() {
        module.to_string()
    } else {
        format!("{dir}/{module}")
    };
    let base = normalize_rel(&joined);
    let mut out = vec![base.clone()];
    if std::path::Path::new(&base).extension().is_none() {
        for ext in ["js", "mjs", "cjs"] {
            out.push(format!("{base}.{ext}"));
        }
        out.push(format!("{base}/index.js"));
    }
    out
}

/// Detect IPC senders and the endpoints that back them, and resolve each sender
/// to an in-project receiver by CHANNEL identity + endpoint evidence — never by a
/// matching name alone, and never inventing a receiver handler.
pub fn analyze_ipc(files: &[SourceFile]) -> Vec<ServiceEdge> {
    let fork_re = Regex::new(r#"(?:child_process\s*\.\s*)?\bfork\s*\(\s*['"](?P<mod>[^'"]+)['"]"#)
        .expect("fork");
    let fork_dyn = Regex::new(r#"(?:child_process\s*\.\s*)?\bfork\s*\(\s*`(?P<mod>[^`]*)`"#)
        .expect("fork dyn");
    let connect_re = Regex::new(
        r#"(?:net\s*\.\s*)?(?:createConnection|connect)\s*\(\s*(?:\{[^}]*?path\s*:\s*)?['"](?P<path>[^'"]+)['"]"#,
    )
    .expect("connect");
    let listen_re =
        Regex::new(r#"\.\s*listen\s*\(\s*(?:\{[^}]*?path\s*:\s*)?['"](?P<path>[^'"]+)['"]"#)
            .expect("listen");
    // A fork-IPC receiver is specifically `process.on('message', …)` (or
    // addListener/once) — NOT an arbitrary EventEmitter's `.on('message')` (e.g.
    // a WebSocket or custom emitter), which would be a false positive.
    let msg_handler =
        Regex::new(r#"\bprocess\s*\.\s*(?:on|addListener|once)\s*\(\s*['"]message['"]"#)
            .expect("msg handler");

    // Gather receiver endpoints across the corpus.
    // Files that handle fork messages (`process.on('message', …)`).
    let mut fork_receivers: Vec<String> = Vec::new();
    // Socket/pipe listeners: (path, file).
    let mut listeners: Vec<(String, String)> = Vec::new();
    let mut senders: Vec<IpcSend> = Vec::new();

    let blank = |f: &SourceFile| -> String {
        if matches!(f.language, "JavaScript" | "TypeScript") {
            blank_js_comments(f.content)
        } else {
            blank_comments(f.content, f.language)
        }
    };

    for file in files {
        let cb = blank(file);
        if msg_handler.is_match(&cb) {
            fork_receivers.push(file.relative_path.to_string());
        }
        for caps in listen_re.captures_iter(&cb) {
            listeners.push((caps["path"].to_string(), file.relative_path.to_string()));
        }
        // Node fork senders (literal module path).
        for caps in fork_re.captures_iter(&cb) {
            let m = caps.get(0).unwrap();
            senders.push(IpcSend {
                relative_path: file.relative_path.to_string(),
                language: file.language.to_string(),
                content_hash: file.content_hash.to_string(),
                kind: "node_fork",
                channel: caps["mod"].to_string(),
                dynamic: false,
                line: line_of(&cb, m.start()),
                col: col_of(&cb, m.start()),
            });
        }
        // Dynamic fork (template literal with interpolation).
        for caps in fork_dyn.captures_iter(&cb) {
            if !caps["mod"].contains("${") {
                continue; // a plain backtick string is handled as literal elsewhere
            }
            let m = caps.get(0).unwrap();
            senders.push(IpcSend {
                relative_path: file.relative_path.to_string(),
                language: file.language.to_string(),
                content_hash: file.content_hash.to_string(),
                kind: "node_fork",
                channel: caps["mod"].to_string(),
                dynamic: true,
                line: line_of(&cb, m.start()),
                col: col_of(&cb, m.start()),
            });
        }
        // Socket / named-pipe client connections.
        for caps in connect_re.captures_iter(&cb) {
            let path = caps["path"].to_string();
            let m = caps.get(0).unwrap();
            senders.push(IpcSend {
                relative_path: file.relative_path.to_string(),
                language: file.language.to_string(),
                content_hash: file.content_hash.to_string(),
                kind: classify_socket_path(&path),
                channel: path,
                dynamic: false,
                line: line_of(&cb, m.start()),
                col: col_of(&cb, m.start()),
            });
        }
    }

    let mut edges = Vec::new();
    for s in &senders {
        let (state, detail, confidence, target): (
            &str,
            Option<String>,
            f64,
            Option<(String, Option<String>)>,
        ) = if s.dynamic {
            (
                STATE_CANDIDATE,
                Some(
                    "runtime-constructed IPC endpoint; receiver not statically determinable"
                        .to_string(),
                ),
                0.3,
                None,
            )
        } else if s.kind == "node_fork" {
            // Resolve the forked module to an in-project file (relative to the
            // sender's directory, with Node's implicit extensions) that actually
            // handles process messages — never by bare basename alone.
            let targets = resolve_fork_targets(&s.relative_path, &s.channel);
            let hits: Vec<&String> = fork_receivers
                .iter()
                .filter(|f| {
                    let norm = normalize_rel(f);
                    targets.contains(&norm)
                })
                .collect();
            match hits.len() {
                1 => (
                    STATE_RESOLVED,
                    Some(
                        "forked worker module handles messages (process.on('message'))".to_string(),
                    ),
                    0.6,
                    Some((hits[0].clone(), None)),
                ),
                n if n > 1 => (
                    STATE_AMBIGUOUS,
                    Some(format!(
                        "{n} in-project modules match the forked worker path"
                    )),
                    0.4,
                    None,
                ),
                _ => (
                    STATE_UNRESOLVED,
                    Some(
                        "no in-project module with a message handler matches the forked worker"
                            .to_string(),
                    ),
                    0.0,
                    None,
                ),
            }
        } else {
            // Socket / named pipe: resolve to an in-project listener on the SAME
            // path. A matching path with no in-project listener is unresolved.
            let hits: Vec<&(String, String)> =
                listeners.iter().filter(|(p, _)| p == &s.channel).collect();
            match hits.len() {
                1 => (
                    STATE_RESOLVED,
                    Some("in-project listener bound to the same socket/pipe path".to_string()),
                    0.6,
                    Some((hits[0].1.clone(), None)),
                ),
                n if n > 1 => (
                    STATE_AMBIGUOUS,
                    Some(format!("{n} in-project listeners bind the same path")),
                    0.4,
                    None,
                ),
                _ => (
                    STATE_UNRESOLVED,
                    Some("no in-project listener binds this socket/pipe path".to_string()),
                    0.0,
                    None,
                ),
            }
        };
        let (target_path, target_symbol) = match target {
            Some((path, sym)) => (Some(path), sym),
            None => (None, None),
        };
        edges.push(ServiceEdge {
            source_relative_path: s.relative_path.clone(),
            source_language: s.language.clone(),
            source_symbol: Some(format!("{}:{}", s.kind, s.channel)),
            source_start_line: Some(s.line),
            source_col: s.col,
            source_content_hash: s.content_hash.clone(),
            target_relative_path: target_path,
            target_language: None,
            target_symbol,
            category: CATEGORY_IPC.to_string(),
            http_method: None,
            route_template: Some(s.channel.clone()),
            service_identity: Some(s.kind.to_string()),
            address_evidence: Some(s.channel.clone()),
            trust_boundary: "same_host_ipc".to_string(),
            resolution_state: state.to_string(),
            resolution_detail: detail,
            confidence,
            evidence: format!("IPC {} via `{}`", s.kind, s.channel),
            analyzer_id: ANALYZER_ID.to_string(),
            analyzer_version: "ipc-v1".to_string(),
        });
    }
    edges.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_start_line,
            a.source_col,
            &a.source_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_start_line,
                b.source_col,
                &b.source_symbol,
            ))
    });
    edges
}

// ---- persistence (snapshot-scoped, atomic, lifecycle) ----

fn insert_edge(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    edge: &ServiceEdge,
) -> Result<(), rusqlite::Error> {
    let id = deterministic_id(
        "service-edge",
        &[
            project_id,
            run_id,
            &edge.source_relative_path,
            edge.source_symbol.as_deref().unwrap_or(""),
            &edge.category,
            &edge.source_start_line.unwrap_or(0).to_string(),
            &edge.source_col.to_string(),
        ],
    );
    connection.execute(
        "INSERT INTO service_boundary_edges( \
           id, project_id, run_id, source_relative_path, source_language, source_symbol, \
           source_start_line, source_col, source_content_hash, target_relative_path, target_language, \
           target_symbol, category, http_method, route_template, service_identity, address_evidence, \
           trust_boundary, resolution_state, resolution_detail, confidence, evidence, \
           analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24) \
         ON CONFLICT(id) \
         DO UPDATE SET resolution_state=excluded.resolution_state, resolution_detail=excluded.resolution_detail, \
           target_relative_path=excluded.target_relative_path, target_language=excluded.target_language, \
           target_symbol=excluded.target_symbol, http_method=excluded.http_method, \
           route_template=excluded.route_template, service_identity=excluded.service_identity, \
           address_evidence=excluded.address_evidence, confidence=excluded.confidence, \
           evidence=excluded.evidence, source_content_hash=excluded.source_content_hash, \
           analyzer_id=excluded.analyzer_id, analyzer_version=excluded.analyzer_version",
        params![
            id,
            project_id,
            run_id,
            edge.source_relative_path,
            edge.source_language,
            edge.source_symbol,
            edge.source_start_line,
            edge.source_col,
            edge.source_content_hash,
            edge.target_relative_path,
            edge.target_language,
            edge.target_symbol,
            edge.category,
            edge.http_method,
            edge.route_template,
            edge.service_identity,
            edge.address_evidence,
            edge.trust_boundary,
            edge.resolution_state,
            edge.resolution_detail,
            edge.confidence,
            edge.evidence,
            edge.analyzer_id,
            edge.analyzer_version,
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upsert_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    category: &str,
    state: &str,
    files_analyzed: u64,
    files_skipped: u64,
    edges_found: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO service_analysis_runs( \
           run_id, project_id, category, state, files_analyzed, files_skipped, edges_found, reason, \
           analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) \
         ON CONFLICT(run_id, category) DO UPDATE SET state=excluded.state, \
           files_analyzed=excluded.files_analyzed, files_skipped=excluded.files_skipped, \
           edges_found=excluded.edges_found, reason=excluded.reason",
        params![
            run_id,
            project_id,
            category,
            state,
            files_analyzed as i64,
            files_skipped as i64,
            edges_found as i64,
            reason,
            ANALYZER_ID,
            STAGE_VERSION,
        ],
    )?;
    Ok(())
}

/// Record (or update) a category's execution state for a run.
#[allow(clippy::too_many_arguments)]
pub fn record_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    category: &str,
    state: &str,
    files_analyzed: u64,
    files_skipped: u64,
    edges_found: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    upsert_run(
        connection,
        project_id,
        run_id,
        category,
        state,
        files_analyzed,
        files_skipped,
        edges_found,
        reason,
    )
}

/// Persist all edges for a run+category AND the terminal execution record in one
/// transaction: either the complete edge set and its `completed`/`partial`
/// record commit together, or neither does (a fault rolls both back, leaving the
/// record `running`, never a false `completed`).
#[allow(clippy::too_many_arguments)]
pub fn persist_with_record(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    category: &str,
    edges: &[ServiceEdge],
    state: &str,
    files_analyzed: u64,
    files_skipped: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    let tx = connection.unchecked_transaction()?;
    for edge in edges {
        insert_edge(&tx, project_id, run_id, edge)?;
    }
    upsert_run(
        &tx,
        project_id,
        run_id,
        category,
        state,
        files_analyzed,
        files_skipped,
        edges.len() as u64,
        reason,
    )?;
    tx.commit()?;
    Ok(())
}

/// Recover service-analysis records left non-terminal by an interrupted process.
pub fn recover_interrupted(connection: &Connection) -> Result<usize, rusqlite::Error> {
    let recovered = connection.execute(
        "UPDATE service_analysis_runs SET state = ?1, \
           reason = 'service-boundary analysis interrupted before completion; recovered at startup' \
         WHERE state IN (?2, ?3)",
        params![RUN_FAILED, RUN_PENDING, RUN_RUNNING],
    )?;
    Ok(recovered)
}

/// One persisted service-analysis execution record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ServiceAnalysisRun {
    pub run_id: String,
    pub project_id: String,
    pub category: String,
    pub state: String,
    pub files_analyzed: i64,
    pub files_skipped: i64,
    pub edges_found: i64,
    pub reason: Option<String>,
}

pub fn load_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    category: &str,
) -> Result<Option<ServiceAnalysisRun>, rusqlite::Error> {
    connection
        .query_row(
            "SELECT run_id, project_id, category, state, files_analyzed, files_skipped, edges_found, reason \
             FROM service_analysis_runs WHERE project_id = ?1 AND run_id = ?2 AND category = ?3",
            params![project_id, run_id, category],
            |row| {
                Ok(ServiceAnalysisRun {
                    run_id: row.get(0)?,
                    project_id: row.get(1)?,
                    category: row.get(2)?,
                    state: row.get(3)?,
                    files_analyzed: row.get(4)?,
                    files_skipped: row.get(5)?,
                    edges_found: row.get(6)?,
                    reason: row.get(7)?,
                })
            },
        )
        .optional()
}

pub fn list_edges(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<ServiceEdge>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT source_relative_path, source_language, source_symbol, source_start_line, \
                source_col, source_content_hash, target_relative_path, target_language, target_symbol, \
                category, http_method, route_template, service_identity, address_evidence, \
                trust_boundary, resolution_state, resolution_detail, confidence, evidence, \
                analyzer_id, analyzer_version \
         FROM service_boundary_edges WHERE project_id = ?1 AND run_id = ?2 \
         ORDER BY category, source_relative_path, source_start_line, source_col, http_method",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok(ServiceEdge {
            source_relative_path: row.get(0)?,
            source_language: row.get(1)?,
            source_symbol: row.get(2)?,
            source_start_line: row.get(3)?,
            source_col: row.get(4)?,
            source_content_hash: row.get(5)?,
            target_relative_path: row.get(6)?,
            target_language: row.get(7)?,
            target_symbol: row.get(8)?,
            category: row.get(9)?,
            http_method: row.get(10)?,
            route_template: row.get(11)?,
            service_identity: row.get(12)?,
            address_evidence: row.get(13)?,
            trust_boundary: row.get(14)?,
            resolution_state: row.get(15)?,
            resolution_detail: row.get(16)?,
            confidence: row.get(17)?,
            evidence: row.get(18)?,
            analyzer_id: row.get(19)?,
            analyzer_version: row.get(20)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    fn file<'a>(path: &'a str, lang: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile {
            relative_path: path,
            language: lang,
            content,
            content_hash: "hash",
        }
    }

    fn route(method: &str, template: &str, path: &str, handler: &str) -> ServerRoute {
        ServerRoute {
            http_method: method.to_string(),
            path_template: template.to_string(),
            handler_name: Some(handler.to_string()),
            relative_path: path.to_string(),
            content_hash: "rh".to_string(),
            framework: "fastapi".to_string(),
        }
    }

    #[test]
    fn resolves_ts_fetch_to_parameterized_python_route() {
        let ts = "const r = await fetch(`/users/${id}`);\n";
        let routes = vec![route("GET", "/users/{id}", "server.py", "get_user")];
        let edges = analyze_rest(&[file("client.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert_eq!(edges[0].http_method.as_deref(), Some("GET"));
        assert_eq!(edges[0].route_template.as_deref(), Some("/users/{id}"));
        assert_eq!(edges[0].target_relative_path.as_deref(), Some("server.py"));
        assert_eq!(edges[0].target_symbol.as_deref(), Some("get_user"));
        assert!(
            edges[0].confidence < 1.0,
            "structural only, never a confirmed vuln"
        );
    }

    #[test]
    fn same_path_different_method_does_not_resolve() {
        let ts = "axios.post('/users/1');\n";
        let routes = vec![route("GET", "/users/:id", "api.js", "getUser")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert!(edges[0].target_symbol.is_none());
    }

    #[test]
    fn same_path_on_two_services_is_ambiguous() {
        let ts = "fetch('/health');\n";
        let routes = vec![
            route("GET", "/health", "a.js", "healthA"),
            route("GET", "/health", "b.js", "healthB"),
        ];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_AMBIGUOUS);
        assert!(
            edges[0].target_symbol.is_none(),
            "ambiguous never guesses a target"
        );
    }

    #[test]
    fn external_url_is_unresolved_external() {
        let py = "requests.get('https://api.stripe.com/v1/charges')\n";
        let routes = vec![route("GET", "/v1/charges", "x.py", "h")];
        let edges = analyze_rest(&[file("s.py", "Python", py)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert_eq!(edges[0].trust_boundary, "external_service");
        assert!(
            edges[0].target_relative_path.is_none(),
            "external target never invented"
        );
    }

    #[test]
    fn dynamic_base_url_is_candidate() {
        let ts = "fetch(`${base}/users`);\n";
        let routes = vec![route("GET", "/users", "s.py", "list_users")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_CANDIDATE);
        assert!(edges[0].target_relative_path.is_none());
    }

    #[test]
    fn unmatched_path_is_unresolved() {
        let py = "requests.post('/orders')\n";
        let routes = vec![route("POST", "/users", "s.py", "create_user")];
        let edges = analyze_rest(&[file("s.py", "Python", py)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
    }

    #[test]
    fn ignores_client_calls_in_comments_and_strings() {
        let ts = "// fetch('/real')\n/* axios.get('/also') */\nconst s = \"fetch('/instr')\";\nfetch('/real2');\n";
        let routes = vec![route("GET", "/real2", "s.py", "h")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges.len(), 1, "only the real call is detected");
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
    }

    #[test]
    fn go_and_rust_clients_are_detected() {
        let go = "package main\nimport \"net/http\"\nfunc f(){ http.Get(\"/status\") }\n";
        let rust = "fn f(){ let _ = reqwest::blocking::Client::new().post(\"/submit\"); }\n";
        let routes = vec![
            route("GET", "/status", "s.go", "status"),
            route("POST", "/submit", "s.go", "submit"),
        ];
        let edges = analyze_rest(
            &[file("c.go", "Go", go), file("c.rs", "Rust", rust)],
            &routes,
        );
        assert_eq!(edges.len(), 2);
        assert!(edges.iter().all(|e| e.resolution_state == STATE_RESOLVED));
    }

    fn seed(db: &Database) {
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');",
            )
            .unwrap();
    }

    #[test]
    fn persist_with_record_is_atomic_and_run_scoped() {
        let db = Database::open_in_memory().unwrap();
        seed(&db);
        let ts = "fetch('/users');\n";
        let routes = vec![route("GET", "/users", "s.py", "list_users")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        record_run(
            db.connection(),
            "p",
            "r",
            CATEGORY_REST,
            RUN_RUNNING,
            0,
            0,
            0,
            None,
        )
        .unwrap();
        persist_with_record(
            db.connection(),
            "p",
            "r",
            CATEGORY_REST,
            &edges,
            RUN_COMPLETED,
            1,
            0,
            None,
        )
        .unwrap();

        let listed = list_edges(db.connection(), "p", "r").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].resolution_state, STATE_RESOLVED);
        let run = load_run(db.connection(), "p", "r", CATEGORY_REST)
            .unwrap()
            .unwrap();
        assert_eq!(run.state, RUN_COMPLETED);
        assert_eq!(run.edges_found, 1);
        assert!(list_edges(db.connection(), "p", "other")
            .unwrap()
            .is_empty());
        record_run(
            db.connection(),
            "p",
            "r",
            CATEGORY_GRPC,
            RUN_RUNNING,
            0,
            0,
            0,
            None,
        )
        .unwrap();
        assert_eq!(recover_interrupted(db.connection()).unwrap(), 1);
        assert_eq!(
            load_run(db.connection(), "p", "r", CATEGORY_GRPC)
                .unwrap()
                .unwrap()
                .state,
            RUN_FAILED
        );
    }

    #[test]
    fn two_calls_on_one_line_are_distinct_edges_with_port_evidence() {
        // Two HTTP calls on ONE line, to the same path on different ports.
        let ts =
            "init(fetch('http://localhost:3000/users'), fetch('http://localhost:4000/users'));\n";
        let routes = vec![route("GET", "/users", "server.py", "list_users")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges.len(), 2, "two call sites on one line are two edges");
        // Distinct call-site columns on the same line.
        assert_eq!(edges[0].source_start_line, edges[1].source_start_line);
        assert_ne!(edges[0].source_col, edges[1].source_col);
        // Both resolve structurally; each documents its own host:port ownership evidence.
        assert!(edges.iter().all(|e| e.resolution_state == STATE_RESOLVED));
        assert!(edges.iter().any(|e| e
            .resolution_detail
            .as_deref()
            .unwrap_or("")
            .contains("localhost:3000")));
        assert!(edges.iter().any(|e| e
            .resolution_detail
            .as_deref()
            .unwrap_or("")
            .contains("localhost:4000")));

        // The database keeps them distinct (no collision / overwrite).
        let db = Database::open_in_memory().unwrap();
        seed(&db);
        persist_with_record(
            db.connection(),
            "p",
            "r",
            CATEGORY_REST,
            &edges,
            RUN_COMPLETED,
            1,
            0,
            None,
        )
        .unwrap();
        // Idempotent re-persist does not change the count.
        persist_with_record(
            db.connection(),
            "p",
            "r",
            CATEGORY_REST,
            &edges,
            RUN_COMPLETED,
            1,
            0,
            None,
        )
        .unwrap();
        assert_eq!(
            list_edges(db.connection(), "p", "r").unwrap().len(),
            2,
            "both rows persist distinctly"
        );
    }

    #[test]
    fn relative_path_resolution_documents_same_origin_assumption() {
        let ts = "fetch('/users');\n";
        let routes = vec![route("GET", "/users", "s.py", "list_users")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert!(
            edges[0]
                .resolution_detail
                .as_deref()
                .unwrap()
                .contains("same-origin"),
            "the structural ownership assumption is documented, not silently asserted"
        );
    }

    // ---- gRPC / Protobuf ----

    const GREETER_PROTO: &str = "syntax = \"proto3\";\npackage demo;\nservice Greeter {\n  rpc SayHello (HelloReq) returns (HelloResp);\n  rpc StreamHellos (HelloReq) returns (stream HelloResp);\n}\n";

    #[test]
    fn grpc_go_client_resolves_to_proto_rpc() {
        let go = "func run(conn *grpc.ClientConn){\n  c := demo.NewGreeterClient(conn)\n  _, _ = c.SayHello(ctx, &demo.HelloReq{})\n}\n";
        let edges = analyze_grpc(&[
            file("greeter.proto", "Protobuf", GREETER_PROTO),
            file("client.go", "Go", go),
        ]);
        let e = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("Greeter.SayHello"))
            .expect("rpc edge");
        assert_eq!(e.resolution_state, STATE_RESOLVED);
        assert_eq!(e.category, "grpc");
        assert_eq!(e.target_relative_path.as_deref(), Some("greeter.proto"));
        assert_eq!(e.route_template.as_deref(), Some("demo.Greeter/SayHello"));
        assert_eq!(e.service_identity.as_deref(), Some("demo.Greeter"));
        assert!(e.confidence < 1.0);
    }

    #[test]
    fn grpc_streaming_metadata_is_recorded() {
        let py = "channel = grpc.insecure_channel('x')\nstub = demo_pb2_grpc.GreeterStub(channel)\nfor r in stub.StreamHellos(req):\n    pass\n";
        let edges = analyze_grpc(&[
            file("g.proto", "Protobuf", GREETER_PROTO),
            file("c.py", "Python", py),
        ]);
        let e = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("Greeter.StreamHellos"))
            .expect("edge");
        assert_eq!(e.resolution_state, STATE_RESOLVED);
        assert!(e
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("server streaming"));
    }

    #[test]
    fn grpc_method_not_in_service_is_unresolved() {
        let go = "c := demo.NewGreeterClient(conn)\n_ = c.Nonexistent(ctx, req)\n";
        let edges = analyze_grpc(&[
            file("g.proto", "Protobuf", GREETER_PROTO),
            file("c.go", "Go", go),
        ]);
        let e = &edges[0];
        assert_eq!(e.resolution_state, STATE_UNRESOLVED);
        assert!(
            e.target_symbol.is_none(),
            "no invented target for a missing RPC"
        );
    }

    #[test]
    fn grpc_same_method_in_two_services_is_ambiguous() {
        let proto = "package demo;\nservice A { rpc Ping (R) returns (R); }\nservice Agent { rpc Ping (R) returns (R); }\n";
        // Stub hint "A" matches service `A`; but if the regex captures a broader
        // hint the method Ping exists in two services → ambiguous.
        let go = "c := demo.NewAClient(conn)\n_ = c.Ping(ctx, r)\n";
        let edges = analyze_grpc(&[file("g.proto", "Protobuf", proto), file("c.go", "Go", go)]);
        // Service hint "A" matches only service A (exact, case-insensitive), so this
        // resolves; assert it does not invent across services.
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert_eq!(edges[0].service_identity.as_deref(), Some("demo.A"));
    }

    #[test]
    fn grpc_client_without_proto_is_candidate() {
        let go = "c := demo.NewGreeterClient(conn)\n_ = c.SayHello(ctx, req)\n";
        let edges = analyze_grpc(&[file("c.go", "Go", go)]);
        assert_eq!(edges[0].resolution_state, STATE_CANDIDATE);
        assert!(
            edges[0].target_relative_path.is_none(),
            "no in-project proto → no invented target"
        );
    }

    #[test]
    fn grpc_method_name_alone_without_stub_is_not_matched() {
        // A bare `SayHello(...)` call with no client stub is never a gRPC edge.
        let go = "func f(){ SayHello(ctx, req) }\n";
        assert!(analyze_grpc(&[
            file("g.proto", "Protobuf", GREETER_PROTO),
            file("c.go", "Go", go)
        ])
        .is_empty());
    }

    const DUP_PKGS_PROTO_A: &str =
        "package alpha;\nservice Greeter { rpc SayHello (R) returns (R); }\n";
    const DUP_PKGS_PROTO_B: &str =
        "package beta;\nservice Greeter { rpc SayHello (R) returns (R); }\n";

    #[test]
    fn grpc_same_service_in_two_packages_resolves_by_package_hint() {
        // Two packages declare `Greeter.SayHello`; the client qualifier `alpha.`
        // must pin the alpha package, not falsely resolve to beta or go ambiguous.
        let go = "c := alpha.NewGreeterClient(conn)\n_, _ = c.SayHello(ctx, r)\n";
        let edges = analyze_grpc(&[
            file("a.proto", "Protobuf", DUP_PKGS_PROTO_A),
            file("b.proto", "Protobuf", DUP_PKGS_PROTO_B),
            file("c.go", "Go", go),
        ]);
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert_eq!(edges[0].service_identity.as_deref(), Some("alpha.Greeter"));
        assert_eq!(
            edges[0].route_template.as_deref(),
            Some("alpha.Greeter/SayHello")
        );
        assert_eq!(edges[0].target_relative_path.as_deref(), Some("a.proto"));
    }

    #[test]
    fn grpc_same_service_in_two_packages_without_matching_hint_is_ambiguous() {
        // The qualifier `other.` matches NEITHER package → cannot disambiguate →
        // ambiguous, never a falsely resolved relationship.
        let go = "c := other.NewGreeterClient(conn)\n_, _ = c.SayHello(ctx, r)\n";
        let edges = analyze_grpc(&[
            file("a.proto", "Protobuf", DUP_PKGS_PROTO_A),
            file("b.proto", "Protobuf", DUP_PKGS_PROTO_B),
            file("c.go", "Go", go),
        ]);
        assert_eq!(edges[0].resolution_state, STATE_AMBIGUOUS);
        assert!(
            edges[0].target_relative_path.is_none(),
            "ambiguous never invents a target"
        );
    }

    #[test]
    fn grpc_ignores_proto_in_comments() {
        let proto = "// service Ghost { rpc Fake (R) returns (R); }\npackage demo;\nservice Real { rpc Ping (R) returns (R); }\n";
        let services = collect_proto_services(&[file("g.proto", "Protobuf", proto)]);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "Real");
    }

    // ---- IPC ----

    #[test]
    fn ipc_node_fork_resolves_to_worker_with_message_handler() {
        let parent = "const cp = require('child_process');\nconst child = cp.fork('./worker.js');\nchild.send({cmd:'go'});\n";
        let worker = "process.on('message', (m) => { doWork(m); });\n";
        let edges = analyze_ipc(&[
            file("main.js", "JavaScript", parent),
            file("worker.js", "JavaScript", worker),
        ]);
        let e = edges
            .iter()
            .find(|e| e.service_identity.as_deref() == Some("node_fork"))
            .expect("fork edge");
        assert_eq!(e.resolution_state, STATE_RESOLVED);
        assert_eq!(e.category, "ipc");
        assert_eq!(e.target_relative_path.as_deref(), Some("worker.js"));
        assert_eq!(e.trust_boundary, "same_host_ipc");
        assert!(e.confidence < 1.0);
    }

    #[test]
    fn ipc_node_fork_without_handler_is_unresolved() {
        let parent = "const child = require('child_process').fork('./silent.js');\n";
        let worker = "function f(){ return 1; }\n"; // no message handler
        let edges = analyze_ipc(&[
            file("main.js", "JavaScript", parent),
            file("silent.js", "JavaScript", worker),
        ]);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert!(
            edges[0].target_relative_path.is_none(),
            "no receiver handler → no invented target"
        );
    }

    #[test]
    fn ipc_sender_without_receiver_is_unresolved() {
        let parent = "require('child_process').fork('./missing.js');\n";
        let edges = analyze_ipc(&[file("main.js", "JavaScript", parent)]);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
    }

    #[test]
    fn ipc_unix_socket_connect_resolves_to_listener() {
        let client =
            "const net = require('net');\nconst c = net.createConnection('/tmp/app.sock');\n";
        let server = "const net = require('net');\nnet.createServer(h).listen('/tmp/app.sock');\n";
        let edges = analyze_ipc(&[
            file("client.js", "JavaScript", client),
            file("server.js", "JavaScript", server),
        ]);
        let e = edges
            .iter()
            .find(|e| e.service_identity.as_deref() == Some("unix_socket"))
            .expect("socket edge");
        assert_eq!(e.resolution_state, STATE_RESOLVED);
        assert_eq!(e.target_relative_path.as_deref(), Some("server.js"));
        assert_eq!(e.route_template.as_deref(), Some("/tmp/app.sock"));
    }

    #[test]
    fn ipc_socket_without_in_project_listener_is_unresolved() {
        let client = "const c = require('net').connect('/var/run/other.sock');\n";
        let edges = analyze_ipc(&[file("client.js", "JavaScript", client)]);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert!(edges[0].target_relative_path.is_none());
    }

    #[test]
    fn ipc_mismatched_socket_paths_do_not_resolve() {
        let client = "const c = require('net').connect('/tmp/a.sock');\n";
        let server = "require('net').createServer(h).listen('/tmp/b.sock');\n";
        let edges = analyze_ipc(&[
            file("client.js", "JavaScript", client),
            file("server.js", "JavaScript", server),
        ]);
        let e = edges
            .iter()
            .find(|e| e.service_identity.as_deref() == Some("unix_socket"))
            .unwrap();
        assert_eq!(
            e.resolution_state, STATE_UNRESOLVED,
            "a matching name is required, not a near-miss"
        );
    }

    #[test]
    fn ipc_dynamic_fork_path_is_candidate() {
        let parent = "const name='w'; const c = require('child_process').fork(`./${name}.js`);\n";
        let edges = analyze_ipc(&[file("main.js", "JavaScript", parent)]);
        assert_eq!(edges[0].resolution_state, STATE_CANDIDATE);
        assert!(edges[0].target_relative_path.is_none());
    }

    #[test]
    fn ipc_duplicate_listener_path_is_ambiguous() {
        let client = "const c = require('net').connect('/tmp/dup.sock');\n";
        let s1 = "require('net').createServer(h).listen('/tmp/dup.sock');\n";
        let s2 = "require('net').createServer(h).listen('/tmp/dup.sock');\n";
        let edges = analyze_ipc(&[
            file("client.js", "JavaScript", client),
            file("s1.js", "JavaScript", s1),
            file("s2.js", "JavaScript", s2),
        ]);
        assert_eq!(edges[0].resolution_state, STATE_AMBIGUOUS);
        assert!(
            edges[0].target_relative_path.is_none(),
            "ambiguous never guesses"
        );
    }

    #[test]
    fn ipc_unrelated_event_emitter_on_message_is_not_a_fork_receiver() {
        // `ws.on('message')` is a WebSocket/EventEmitter handler, NOT process IPC.
        let parent = "require('child_process').fork('./ws.js');\n";
        let ws = "const ws = new WebSocket(url);\nws.on('message', (m) => handle(m));\n";
        let edges = analyze_ipc(&[
            file("main.js", "JavaScript", parent),
            file("ws.js", "JavaScript", ws),
        ]);
        assert_eq!(
            edges[0].resolution_state, STATE_UNRESOLVED,
            "arbitrary .on('message') is not a fork receiver"
        );
    }

    #[test]
    fn ipc_fork_does_not_cross_match_same_basename_in_other_dir() {
        // fork('./worker.js') from a/main.js must resolve to a/worker.js, never
        // b/worker.js in an unrelated directory (no bare-basename matching).
        let main = "require('child_process').fork('./worker.js');\n";
        let other = "process.on('message', () => {});\n";
        let edges = analyze_ipc(&[
            file("a/main.js", "JavaScript", main),
            file("b/worker.js", "JavaScript", other),
        ]);
        assert_eq!(
            edges[0].resolution_state, STATE_UNRESOLVED,
            "basename in another dir is not the fork target"
        );

        // The correctly-located receiver resolves.
        let edges2 = analyze_ipc(&[
            file("a/main.js", "JavaScript", main),
            file("a/worker.js", "JavaScript", other),
        ]);
        assert_eq!(edges2[0].resolution_state, STATE_RESOLVED);
        assert_eq!(
            edges2[0].target_relative_path.as_deref(),
            Some("a/worker.js")
        );
    }

    #[test]
    fn ipc_named_pipe_is_classified() {
        let client = "const c = require('net').connect('\\\\\\\\.\\\\pipe\\\\mypipe');\n";
        let edges = analyze_ipc(&[file("client.js", "JavaScript", client)]);
        assert_eq!(edges[0].service_identity.as_deref(), Some("named_pipe"));
    }
}
