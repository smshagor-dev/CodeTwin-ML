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
    (text[..offset.min(text.len())].bytes().filter(|&b| b == b'\n').count() + 1) as i64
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
fn blank_js_comments(content: &str) -> String {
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
    let go_simple =
        Regex::new(r#"\bhttp\s*\.\s*(?P<m>Get|Post|Head)\s*\(\s*"(?P<url>[^"]*)""#).expect("go regex");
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
    let mut edges: Vec<ServiceEdge> = calls.iter().map(|call| resolve_rest(call, routes)).collect();
    edges.sort_by(|a, b| {
        (&a.source_relative_path, a.source_start_line, &a.source_symbol, &a.http_method).cmp(&(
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
            Some("runtime-constructed or non-literal URL; target not statically determinable".to_string()),
            0.3,
            "cross_service",
            None,
        ),
        ClientTarget::External(host) => make(
            STATE_UNRESOLVED,
            Some(format!("external service URL (host `{host}`); target is not in this project")),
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
                make(STATE_RESOLVED, Some(ownership), 0.75, "cross_service", Some(exact[0]))
            } else if exact.len() > 1 {
                make(
                    STATE_AMBIGUOUS,
                    Some(format!("{} server routes match this method+path", exact.len())),
                    0.4,
                    "cross_service",
                    None,
                )
            } else if plausible.len() == 1 {
                make(
                    STATE_CANDIDATE,
                    Some("path matches a route only through a dynamic segment; not confirmed".to_string()),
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
                    Some("no server route in this snapshot matches the method and path".to_string()),
                    0.0,
                    "cross_service",
                    None,
                )
            }
        }
    }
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
        connection, project_id, run_id, category, state, files_analyzed, files_skipped,
        edges_found, reason,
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
        &tx, project_id, run_id, category, state, files_analyzed, files_skipped,
        edges.len() as u64, reason,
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
        SourceFile { relative_path: path, language: lang, content, content_hash: "hash" }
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
        assert!(edges[0].confidence < 1.0, "structural only, never a confirmed vuln");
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
        assert!(edges[0].target_symbol.is_none(), "ambiguous never guesses a target");
    }

    #[test]
    fn external_url_is_unresolved_external() {
        let py = "requests.get('https://api.stripe.com/v1/charges')\n";
        let routes = vec![route("GET", "/v1/charges", "x.py", "h")];
        let edges = analyze_rest(&[file("s.py", "Python", py)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert_eq!(edges[0].trust_boundary, "external_service");
        assert!(edges[0].target_relative_path.is_none(), "external target never invented");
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
        record_run(db.connection(), "p", "r", CATEGORY_REST, RUN_RUNNING, 0, 0, 0, None).unwrap();
        persist_with_record(db.connection(), "p", "r", CATEGORY_REST, &edges, RUN_COMPLETED, 1, 0, None).unwrap();

        let listed = list_edges(db.connection(), "p", "r").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].resolution_state, STATE_RESOLVED);
        let run = load_run(db.connection(), "p", "r", CATEGORY_REST).unwrap().unwrap();
        assert_eq!(run.state, RUN_COMPLETED);
        assert_eq!(run.edges_found, 1);
        assert!(list_edges(db.connection(), "p", "other").unwrap().is_empty());
        record_run(db.connection(), "p", "r", CATEGORY_GRPC, RUN_RUNNING, 0, 0, 0, None).unwrap();
        assert_eq!(recover_interrupted(db.connection()).unwrap(), 1);
        assert_eq!(load_run(db.connection(), "p", "r", CATEGORY_GRPC).unwrap().unwrap().state, RUN_FAILED);
    }

    #[test]
    fn two_calls_on_one_line_are_distinct_edges_with_port_evidence() {
        // Two HTTP calls on ONE line, to the same path on different ports.
        let ts = "init(fetch('http://localhost:3000/users'), fetch('http://localhost:4000/users'));\n";
        let routes = vec![route("GET", "/users", "server.py", "list_users")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges.len(), 2, "two call sites on one line are two edges");
        // Distinct call-site columns on the same line.
        assert_eq!(edges[0].source_start_line, edges[1].source_start_line);
        assert_ne!(edges[0].source_col, edges[1].source_col);
        // Both resolve structurally; each documents its own host:port ownership evidence.
        assert!(edges.iter().all(|e| e.resolution_state == STATE_RESOLVED));
        assert!(edges
            .iter()
            .any(|e| e.resolution_detail.as_deref().unwrap_or("").contains("localhost:3000")));
        assert!(edges
            .iter()
            .any(|e| e.resolution_detail.as_deref().unwrap_or("").contains("localhost:4000")));

        // The database keeps them distinct (no collision / overwrite).
        let db = Database::open_in_memory().unwrap();
        seed(&db);
        persist_with_record(db.connection(), "p", "r", CATEGORY_REST, &edges, RUN_COMPLETED, 1, 0, None).unwrap();
        // Idempotent re-persist does not change the count.
        persist_with_record(db.connection(), "p", "r", CATEGORY_REST, &edges, RUN_COMPLETED, 1, 0, None).unwrap();
        assert_eq!(list_edges(db.connection(), "p", "r").unwrap().len(), 2, "both rows persist distinctly");
    }

    #[test]
    fn relative_path_resolution_documents_same_origin_assumption() {
        let ts = "fetch('/users');\n";
        let routes = vec![route("GET", "/users", "s.py", "list_users")];
        let edges = analyze_rest(&[file("c.ts", "TypeScript", ts)], &routes);
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert!(
            edges[0].resolution_detail.as_deref().unwrap().contains("same-origin"),
            "the structural ownership assumption is documented, not silently asserted"
        );
    }
}
