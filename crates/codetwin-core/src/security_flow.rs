//! Security source→sink flow analysis (migration 0071).
//!
//! This is the first production slice of evidence-backed taint tracking: an
//! intra-procedural analyzer for Python that follows an untrusted HTTP request
//! value (`request.args`/`form`/`json`/…) through assignments, string building
//! and `.format()` to a security-sensitive sink (`os.system`, `subprocess.*`,
//! `os.popen`). It tracks the value across REAL assignment steps within a
//! function — it does not merely observe that a source and a sink co-exist.
//!
//! Every result carries an explicit EVIDENCE RUNG (1 structural … 5 independently
//! confirmed). This analyzer emits rung 4 (verified data-flow: the value was
//! tracked to the sink) and NEVER rung 5 — static analysis alone cannot
//! independently confirm a vulnerability. A flow whose value passes through an
//! applicable sanitizer (`shlex.quote`, `pipes.quote`, `int(...)`) is recorded
//! with `sanitized = true` and its sanitizer evidence, and is NOT treated as a
//! confirmed vulnerability (it is a mitigated / secure control).

use crate::identity::deterministic_id;
use crate::service_boundary::blank_js_comments;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const ANALYZER_ID: &str = "security_flow";
// v2: strict function-scope isolation, per-variable sanitizer applicability,
// shell-vs-argument-vector distinction (no false CWE-78).
// v3: SQL (CWE-89), dynamic-code (CWE-94), deserialization (CWE-502) and
// path-traversal (CWE-22) sinks with sink-specific sanitizers; string-literal
// false-reference guard.
// v4: sink-specific sanitizer applicability (a command escaper no longer
// mitigates SQL/path/deser flows) + SQL mitigation requires actual bind-parameter
// evidence (placeholder query + separate params), else rung-4/rung-3 honest.
// v5: taint clears on reassignment to a clean value; RHS references read from a
// string-interior-blanked expression (a var name inside a string is not a ref).
// v6: multi-language — JS/TS taint (`analyze_js`) added alongside Python, sharing
// the evidence/persistence model (hence the `py-` prefix is dropped).
// v7: Go + Java taint via a shared brace-language engine (`analyze_brace_language`
// + `BraceLangSpec`); JS/Go/Java now share one engine.
// v8: interprocedural stitching (`interprocedural_flows`) — a real source that
// flows through a uniquely-resolved call chain into an unsanitized sink is a
// rung-4 cross-call data flow; per-function summaries (`summarize_*`) back it.
// v9: cross-boundary propagation (`cross_boundary_flows`, Stage 5.4 item 5) — an
// untrusted value that reaches a RESOLVED FFI / REST / gRPC / IPC boundary call
// site is recorded as a rung-3 potential flow (the value demonstrably crosses a
// trust boundary; the far-side sink and argument→parameter identity are NOT
// statically verifiable across these boundaries, so taint is never propagated
// past the crossing and rung-4 is never emitted for a boundary-crossing value).
pub const ANALYZER_VERSION: &str = "taint-v9";

pub const RUN_PENDING: &str = "pending";
pub const RUN_RUNNING: &str = "running";
pub const RUN_COMPLETED: &str = "completed";
pub const RUN_PARTIAL: &str = "partial";
pub const RUN_FAILED: &str = "failed";
pub const RUN_UNAVAILABLE: &str = "unavailable";

/// Evidence rungs — structural guesses are never confused with demonstrated flow.
pub const RUNG_STRUCTURAL: i64 = 1;
pub const RUNG_RESOLVED: i64 = 2;
pub const RUNG_POTENTIAL: i64 = 3;
pub const RUNG_VERIFIED_DATAFLOW: i64 = 4;
pub const RUNG_CONFIRMED: i64 = 5;

/// A source file handed to the pure analyzer.
#[derive(Debug, Clone)]
pub struct SourceFile<'a> {
    pub relative_path: &'a str,
    pub language: &'a str,
    pub content: &'a str,
    pub content_hash: &'a str,
}

/// One tracked source→sink security flow with explicit evidence.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecurityFlow {
    pub source_relative_path: String,
    pub source_line: Option<i64>,
    pub source_kind: String,
    pub source_symbol: Option<String>,
    pub sink_relative_path: String,
    pub sink_line: Option<i64>,
    pub sink_kind: String,
    pub sink_symbol: Option<String>,
    pub tainted_symbol: Option<String>,
    pub language: String,
    pub source_content_hash: String,
    pub confidence_rung: i64,
    pub sanitized: bool,
    pub sanitizer_evidence: Option<String>,
    pub cwe: Option<String>,
    pub path_json: Option<String>,
    pub evidence: String,
    pub resolution_detail: Option<String>,
}

#[derive(Debug, Clone)]
struct Taint {
    source_kind: String,
    source_symbol: String,
    source_line: i64,
    sanitized: bool,
    sanitizer: Option<String>,
    /// The value was built into a STRING via concatenation / f-string / %/.format
    /// (as opposed to a bare value passed as a bound parameter). SQL injection
    /// needs the value interpolated into the query string; a value bound as a
    /// parameter is not an injection, so this distinguishes the two.
    string_built: bool,
    /// When this taint originates from a function PARAMETER (not a real untrusted
    /// source), the parameter's positional index. `None` for a real source
    /// (`request.*`) or a value derived only from real sources. This is what lets
    /// the interprocedural layer (Stage 5.4) attribute a reached sink / return to
    /// the specific parameter that carried the value.
    param_index: Option<usize>,
}

/// Replace Python `#` comment content with spaces (newlines kept). Strings are
/// preserved — sink arguments and f-strings need them.
fn blank_py_comments(content: &str) -> String {
    let chars: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut i = 0usize;
    #[derive(PartialEq)]
    enum S {
        Normal,
        Str(char),
        Comment,
    }
    let mut state = S::Normal;
    while i < chars.len() {
        let c = chars[i];
        match state {
            S::Normal => {
                if c == '#' {
                    state = S::Comment;
                    out.push(' ');
                } else if c == '\'' || c == '"' {
                    state = S::Str(c);
                    out.push(c);
                } else {
                    out.push(c);
                }
            }
            S::Str(q) => {
                out.push(c);
                if c == '\\' {
                    if let Some(n) = chars.get(i + 1) {
                        out.push(*n);
                        i += 2;
                        continue;
                    }
                } else if c == q {
                    state = S::Normal;
                }
            }
            S::Comment => {
                if c == '\n' {
                    state = S::Normal;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
        }
        i += 1;
    }
    out
}

fn indent_width(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

/// Blank the INTERIOR of string literals (keeping the quotes), so a tainted
/// variable name appearing inside a string literal in a sink argument is not
/// mistaken for a real reference. Operates on a single (comment-free) line.
fn blank_str_interiors(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                }
                out.push(c);
            }
            Some(q) => {
                if c == '\\' {
                    out.push(' ');
                    if i + 1 < chars.len() {
                        out.push(' ');
                        i += 2;
                        continue;
                    }
                } else if c == q {
                    quote = None;
                    out.push(c);
                } else {
                    out.push(' ');
                }
            }
        }
        i += 1;
    }
    out
}

/// Which sanitizer, if any, wraps THIS specific variable in an expression
/// (e.g. `shlex.quote(name)` sanitizes `name`, but not a different variable).
fn sanitizer_wraps(expr: &str, var: &str) -> Option<String> {
    for s in ["shlex.quote", "pipes.quote", "shlex.split"] {
        if expr.contains(&format!("{s}({var}")) {
            return Some(s.to_string());
        }
    }
    None
}

/// Whether a sink argument interpolates a value into a string (concatenation,
/// f-string, %-format operator or `.format()`) — the shape that makes SQL / OS
/// injection possible, versus a value passed as a bound parameter.
fn arg_interpolates(arg: &str) -> bool {
    arg.contains(".format")
        || arg.contains("f\"")
        || arg.contains("f'")
        || arg.contains("\" +")
        || arg.contains("' +")
        || arg.contains("+ ")
        || arg.contains("\" %")
        || arg.contains("' %")
}

/// Whether a carried sanitizer is APPLICABLE to a given sink kind. A command
/// escaper (`shlex.quote`) neutralizes shell metacharacters but does nothing for
/// SQL, a filesystem path or deserialization — so it must not mark those flows
/// as mitigated. `int(...)` yields a number and is safe for command/SQL/path.
fn sanitizer_applies(sanitizer: &str, sink_kind: &str) -> bool {
    match sanitizer {
        "shlex.quote" | "pipes.quote" | "shlex.split" => sink_kind == "os_command",
        "int" => matches!(sink_kind, "os_command" | "sql_query" | "filesystem"),
        _ => false,
    }
}

/// Split an expression at its first TOP-LEVEL comma (outside strings, parens,
/// brackets and braces) — used to separate an `execute(query, params)` call's
/// query from its bound parameters.
fn split_top_level_comma(s: &str) -> Option<(String, String)> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) => {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => {
                    let before: String = chars[..i].iter().collect();
                    let after: String = chars[i + 1..].iter().collect();
                    return Some((before, after));
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// SQL-specific mitigation: a flow is mitigated ONLY with actual bind-parameter
/// evidence — the call passes parameters (a top-level comma), the query (before
/// the comma) contains a placeholder (`%s`/`?`/`:name`), and the tainted value is
/// NOT interpolated into that query string. Returns (sanitized, evidence, rung).
/// Without such evidence: a value interpolated into the query is rung-4
/// unsanitized; a value merely reaching `execute` with no proof is rung-3
/// potential (never silently "mitigated").
fn sql_sanitization(raw_arg: &str, var: &str, t: &Taint) -> (bool, Option<String>, i64) {
    let (query, params) = match split_top_level_comma(raw_arg) {
        Some((q, p)) => (q, Some(p)),
        None => (raw_arg.to_string(), None),
    };
    let query_code = blank_str_interiors(&query);
    let var_in_query = query_code
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == var);
    let has_placeholder = query.contains("%s")
        || query.contains("%d")
        || query.contains('?')
        || Regex::new(r":[A-Za-z_]\w*").unwrap().is_match(&query);
    let interpolated = t.string_built || arg_interpolates(raw_arg);

    if params.is_some() && has_placeholder && !var_in_query && !interpolated {
        (
            true,
            Some("bound parameter (placeholder query + separate params)".to_string()),
            RUNG_VERIFIED_DATAFLOW,
        )
    } else if interpolated || var_in_query {
        (false, None, RUNG_VERIFIED_DATAFLOW)
    } else {
        // Reaches execute but neither proven parameterized nor proven injected.
        (false, None, RUNG_POTENTIAL)
    }
}

/// Sink-specific sanitizer / safe-form check for the non-command sinks.
/// Returns (sanitized, evidence, rung).
fn non_command_sanitized(
    kind: &str,
    t: &Taint,
    raw_arg: &str,
    var: &str,
    line: &str,
) -> (bool, Option<String>, i64) {
    // A carried sanitizer only mitigates this sink if it is APPLICABLE to it.
    if t.sanitized {
        if let Some(s) = &t.sanitizer {
            if sanitizer_applies(s, kind) {
                return (true, t.sanitizer.clone(), RUNG_VERIFIED_DATAFLOW);
            }
        }
    }
    match kind {
        "sql_query" => sql_sanitization(raw_arg, var, t),
        // Path traversal: safe when the value is reduced to a basename / filtered.
        "filesystem" => {
            if ["secure_filename", "os.path.basename", "basename"]
                .iter()
                .any(|s| raw_arg.contains(&format!("{s}({var}")))
            {
                (
                    true,
                    Some("path reduced via basename/secure_filename".to_string()),
                    RUNG_VERIFIED_DATAFLOW,
                )
            } else {
                (false, None, RUNG_VERIFIED_DATAFLOW)
            }
        }
        // Unsafe deserialization: a safe loader mitigates yaml.
        "deserialization" => {
            if line.contains("SafeLoader") || line.contains("safe_load") {
                (
                    true,
                    Some("safe loader".to_string()),
                    RUNG_VERIFIED_DATAFLOW,
                )
            } else {
                (false, None, RUNG_VERIFIED_DATAFLOW)
            }
        }
        // Dynamic code execution has no in-place sanitizer.
        _ => (false, None, RUNG_VERIFIED_DATAFLOW),
    }
}

/// Build a rung-4 (verified data-flow) security flow for a tracked taint→sink.
#[allow(clippy::too_many_arguments)]
fn make_flow(
    file: &SourceFile,
    lang: &str,
    t: &Taint,
    var: &str,
    sink_kind: &str,
    sink_symbol: &str,
    cwe: &str,
    sink_line: i64,
    sanitized: bool,
    sanitizer_evidence: Option<String>,
    rung: i64,
) -> SecurityFlow {
    SecurityFlow {
        source_relative_path: file.relative_path.to_string(),
        source_line: Some(t.source_line),
        source_kind: t.source_kind.clone(),
        source_symbol: Some(t.source_symbol.clone()),
        sink_relative_path: file.relative_path.to_string(),
        sink_line: Some(sink_line),
        sink_kind: sink_kind.to_string(),
        sink_symbol: Some(sink_symbol.to_string()),
        tainted_symbol: Some(var.to_string()),
        language: lang.to_string(),
        source_content_hash: file.content_hash.to_string(),
        confidence_rung: rung,
        sanitized,
        sanitizer_evidence,
        cwe: Some(cwe.to_string()),
        path_json: Some(format!(
            "[{{\"source\":\"{}\",\"line\":{}}},{{\"sink\":\"{sink_symbol}\",\"line\":{sink_line}}}]",
            t.source_symbol, t.source_line
        )),
        evidence: format!(
            "{} value `{var}` reaches {sink_symbol}() — tracked data flow",
            t.source_symbol
        ),
        resolution_detail: Some(if sanitized {
            "tainted value is sanitized / bound before the sink (mitigated)".to_string()
        } else {
            format!("unsanitized tainted value reaches a {sink_kind} sink")
        }),
    }
}

// ---- Python taint engine (shared by the intra-procedural analyzer and the
//      Stage 5.4 interprocedural summary pass) ----

/// Python source / sanitizer / assignment / return / identifier regexes.
struct PyRegexes {
    source: Regex,
    /// Unanchored source read (e.g. inside a `return` expression).
    source_expr: Regex,
    sanitize: Regex,
    assign: Regex,
    ret: Regex,
    word: Regex,
}

fn py_regexes() -> PyRegexes {
    PyRegexes {
        source: Regex::new(
            r"^\s*(?P<var>[A-Za-z_]\w*)\s*=\s*request\s*\.\s*(?P<field>args|form|values|json|data|cookies|headers|files)\b",
        )
        .expect("source"),
        source_expr: Regex::new(
            r"request\s*\.\s*(?P<field>args|form|values|json|data|cookies|headers|files)\b",
        )
        .expect("source_expr"),
        sanitize: Regex::new(
            r"^\s*(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<san>shlex\.quote|pipes\.quote|int|shlex\.split)\s*\(\s*(?P<arg>[A-Za-z_]\w*)",
        )
        .expect("sanitize"),
        assign: Regex::new(r"^\s*(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<rhs>.+)$").expect("assign"),
        ret: Regex::new(r"^\s*return\b(?P<expr>.*)$").expect("return"),
        word: Regex::new(r"[A-Za-z_]\w*").expect("word"),
    }
}

/// Python sink matchers as `(regex, sink_kind, cwe)`, os_command first. A single
/// shared definition so the analyzer and the summary pass can never drift apart.
/// Each regex captures the rest of the line after the sink's `(` into `arg` (a
/// `[^)]*` class would truncate at the first `)`, dropping a tainted var after a
/// nested call such as `shlex.quote(y) + x`).
fn python_sink_specs() -> Vec<(Regex, &'static str, &'static str)> {
    vec![
        (
            Regex::new(r"(?P<sink>os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|check_call))\s*\(\s*(?P<arg>.*)$").expect("sink"),
            "os_command",
            "CWE-78",
        ),
        (
            Regex::new(r"(?P<sink>\.execute|\.executemany|\.executescript|\.raw)\s*\(\s*(?P<arg>.*)$").expect("sql"),
            "sql_query",
            "CWE-89",
        ),
        (
            Regex::new(r"(?P<sink>\beval|\bexec)\s*\(\s*(?P<arg>.*)$").expect("dyn"),
            "dynamic_code",
            "CWE-94",
        ),
        (
            Regex::new(r"(?P<sink>pickle\.loads?|cPickle\.loads?|yaml\.load|marshal\.loads)\s*\(\s*(?P<arg>.*)$").expect("deser"),
            "deserialization",
            "CWE-502",
        ),
        (
            Regex::new(r"(?P<sink>\bopen|os\.remove|os\.unlink|os\.rmdir|shutil\.rmtree|shutil\.copy|shutil\.move)\s*\(\s*(?P<arg>.*)$").expect("path"),
            "filesystem",
            "CWE-22",
        ),
    ]
}

/// Whether a matched os_command sink should be treated as a shell sink (true) or
/// skipped as a safe argument vector (false). `os.system`/`os.popen` always
/// invoke a shell; `subprocess.*` invokes a shell only with `shell=True`; a
/// `subprocess` LIST argument without `shell=True` is an argument vector (no
/// shell-metacharacter interpretation), so a tainted element there is not CWE-78.
fn python_command_is_shell(line: &str, arg_blanked: &str, sink: &str) -> bool {
    let is_os_shell = sink.starts_with("os.");
    let has_shell_true = line.replace(' ', "").contains("shell=True");
    let arg_is_vector = arg_blanked.trim_start().starts_with('[');
    (is_os_shell || has_shell_true) || !arg_is_vector
}

/// Classify a tainted value reaching a sink: (sanitized, evidence, rung).
fn classify_python_sink(
    kind: &str,
    taint: &Taint,
    raw_arg: &str,
    arg_blanked: &str,
    var: &str,
    line: &str,
) -> (bool, Option<String>, i64) {
    if kind == "os_command" {
        // The sanitizer must wrap THIS tracked value to count, and a carried
        // sanitizer only counts if it is applicable to a command sink.
        let inline = sanitizer_wraps(arg_blanked, var);
        let carried = taint.sanitized
            && taint
                .sanitizer
                .as_deref()
                .map(|s| sanitizer_applies(s, "os_command"))
                .unwrap_or(false);
        let sanitized = carried || inline.is_some();
        (
            sanitized,
            inline.or_else(|| taint.sanitizer.clone()),
            RUNG_VERIFIED_DATAFLOW,
        )
    } else {
        non_command_sanitized(kind, taint, raw_arg, var, line)
    }
}

/// A tracked tainted value flowing into an argument of a call made inside a
/// function body (Stage 5.4 interprocedural stitching). `arg_index` is the
/// top-level positional index of the argument; `taint` carries the value's
/// origin (a parameter of the enclosing function, or a real untrusted source).
#[derive(Clone)]
struct ArgTaint {
    arg_index: usize,
    taint: Taint,
}

/// A call site at which at least one tracked tainted value is passed.
#[derive(Clone)]
struct CallEvent {
    callee: String,
    line: i64,
    args: Vec<ArgTaint>,
}

/// Find top-level call expressions `name(args)` on a (comment+string-blanked)
/// line, returning `(callee, arg_list)` for each. The callee may be dotted
/// (`obj.method`); interior (nested) calls are skipped so only the outermost
/// positional argument list of each statement-level call is returned.
fn find_top_level_calls(code: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '(' {
            let mut j = i;
            while j > 0 {
                let c = chars[j - 1];
                if c.is_alphanumeric() || c == '_' || c == '.' || c == '$' {
                    j -= 1;
                } else {
                    break;
                }
            }
            let mut depth = 0i32;
            let mut k = i;
            let mut end = chars.len();
            while k < chars.len() {
                match chars[k] {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = k;
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            let callee: String = chars[j..i]
                .iter()
                .collect::<String>()
                .trim_matches('.')
                .to_string();
            let args: String = chars[i + 1..end].iter().collect();
            if !callee.is_empty() {
                out.push((callee, args));
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// If a (string-blanked) right-hand side calls a function that is known to return
/// an untrusted value, return that returned source taint. Used for `y = helper()`
/// interprocedural return propagation. `source_returning` maps a callee's name
/// (last dotted component) to the source it returns.
fn returned_source(rhs_code: &str, source_returning: &BTreeMap<String, Taint>) -> Option<Taint> {
    if source_returning.is_empty() {
        return None;
    }
    find_top_level_calls(rhs_code)
        .iter()
        .find_map(|(callee, _)| source_returning.get(callee_last(callee)).cloned())
}

/// Keywords that take a parenthesized clause but are not callable targets.
fn is_control_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for" | "while" | "switch" | "catch" | "return" | "with" | "elif" | "except"
    )
}

/// Collect the call events on a line: for each top-level call carrying at least
/// one tracked tainted value, which positional arguments carry which taints.
fn calls_on_line(
    code_line: &str,
    lineno: i64,
    tainted: &BTreeMap<String, Taint>,
    word: &Regex,
) -> Vec<CallEvent> {
    let mut events = Vec::new();
    for (callee, args) in find_top_level_calls(code_line) {
        if is_control_keyword(&callee) {
            continue;
        }
        let mut arg_taints = Vec::new();
        for (ai, seg) in split_top_level_commas(&args).into_iter().enumerate() {
            for m in word.find_iter(&seg) {
                if let Some(t) = tainted.get(m.as_str()) {
                    arg_taints.push(ArgTaint {
                        arg_index: ai,
                        taint: t.clone(),
                    });
                    break;
                }
            }
        }
        if !arg_taints.is_empty() {
            events.push(CallEvent {
                callee,
                line: lineno,
                args: arg_taints,
            });
        }
    }
    events
}

/// A sink reached by a tracked tainted value during the engine pass.
struct SinkEvent {
    var: String,
    taint: Taint,
    kind: &'static str,
    cwe: &'static str,
    symbol: String,
    line: i64,
    sanitized: bool,
    sanitizer_evidence: Option<String>,
    rung: i64,
}

/// The shared intra-procedural Python taint pass over a set of line indices,
/// starting from `seed` taints (empty for the direct analyzer; the parameters
/// for a function summary) and also honoring in-body `request.*` sources.
/// Returns the sinks reached by tracked values and the taints that reached a
/// `return`. Each scope is isolated: callers pass one scope's indices and a
/// fresh seed.
fn run_python_taint(
    lines: &[&str],
    indices: &[usize],
    seed: BTreeMap<String, Taint>,
    sinks: &[(Regex, &'static str, &'static str)],
    rx: &PyRegexes,
    source_returning: &BTreeMap<String, Taint>,
) -> (Vec<SinkEvent>, Vec<Taint>, Vec<CallEvent>) {
    let mut tainted = seed;
    let mut events = Vec::new();
    let mut returns = Vec::new();
    let mut calls = Vec::new();
    for &idx in indices {
        let line = lines[idx];
        let lineno = (idx + 1) as i64;

        if let Some(caps) = rx.source.captures(line) {
            tainted.insert(
                caps["var"].to_string(),
                Taint {
                    source_kind: format!("http_request_{}", &caps["field"]),
                    source_symbol: format!("request.{}", &caps["field"]),
                    source_line: lineno,
                    sanitized: false,
                    sanitizer: None,
                    string_built: false,
                    param_index: None,
                },
            );
            continue;
        }
        if let Some(caps) = rx.sanitize.captures(line) {
            if let Some(src) = tainted.get(&caps["arg"]).cloned() {
                tainted.insert(
                    caps["var"].to_string(),
                    Taint {
                        sanitized: true,
                        sanitizer: Some(caps["san"].to_string()),
                        ..src
                    },
                );
                continue;
            }
        }

        // Sinks are checked before plain assignment so `x = os.system(t)` works.
        for (re, kind, cwe) in sinks {
            if let Some(caps) = re.captures(line) {
                let raw_arg = caps["arg"].to_string();
                let arg = blank_str_interiors(&raw_arg);
                let sink_symbol = caps["sink"].trim_start_matches('.').to_string();
                if *kind == "os_command" && !python_command_is_shell(line, &arg, &caps["sink"]) {
                    continue;
                }
                for m in rx.word.find_iter(&arg) {
                    if let Some(t) = tainted.get(m.as_str()).cloned() {
                        let (sanitized, sanitizer_evidence, rung) =
                            classify_python_sink(kind, &t, &raw_arg, &arg, m.as_str(), line);
                        events.push(SinkEvent {
                            var: m.as_str().to_string(),
                            taint: t,
                            kind,
                            cwe,
                            symbol: sink_symbol.clone(),
                            line: lineno,
                            sanitized,
                            sanitizer_evidence,
                            rung,
                        });
                        break;
                    }
                }
            }
        }

        // Calls at which a tracked value is passed as an argument (for the
        // interprocedural stitcher). The line is string-blanked so a call token
        // inside a string literal is not detected.
        calls.extend(calls_on_line(
            &blank_str_interiors(line),
            lineno,
            &tainted,
            &rx.word,
        ));

        // A `return <expr>` referencing a tracked value records that value as
        // flowing to the function's return (used by the summary pass).
        if let Some(caps) = rx.ret.captures(line) {
            let expr = blank_str_interiors(&caps["expr"]);
            for m in rx.word.find_iter(&expr) {
                if let Some(t) = tainted.get(m.as_str()) {
                    returns.push(t.clone());
                }
            }
            // A `return request.args...` reads the source inline (not via a local).
            if let Some(sc) = rx.source_expr.captures(&expr) {
                returns.push(Taint {
                    source_kind: format!("http_request_{}", &sc["field"]),
                    source_symbol: format!("request.{}", &sc["field"]),
                    source_line: lineno,
                    sanitized: false,
                    sanitizer: None,
                    string_built: false,
                    param_index: None,
                });
            }
        }

        // Plain propagation. The LHS is tainted when the RHS references a tainted
        // variable; it is UNTAINTED (reassigned to a clean value) when the RHS
        // references none. References are read from a string-interior-blanked RHS
        // so a tainted var NAME inside a string literal is not a false reference.
        if let Some(caps) = rx.assign.captures(line) {
            let rhs = &caps["rhs"];
            let rhs_code = blank_str_interiors(rhs);
            let var = caps["var"].to_string();
            // Interprocedural return: `y = helper(...)` where `helper` is a
            // uniquely-resolved function that returns an untrusted value taints
            // `y` with that returned source (Stage 5.4 return propagation).
            if let Some(returned) = returned_source(&rhs_code, source_returning) {
                tainted.insert(
                    var,
                    Taint {
                        source_line: lineno,
                        ..returned
                    },
                );
                continue;
            }
            let refs: Vec<Taint> = rx
                .word
                .find_iter(&rhs_code)
                .filter_map(|m| tainted.get(m.as_str()).cloned())
                .collect();
            if let Some(first) = refs.first().cloned() {
                let all_sanitized = refs.iter().all(|t| t.sanitized);
                let san = refs.iter().find_map(|t| t.sanitizer.clone());
                let built = first.string_built
                    || rhs.contains('+')
                    || rhs.contains('%')
                    || rhs.contains(".format")
                    || rhs.contains("f\"")
                    || rhs.contains("f'");
                tainted.insert(
                    var,
                    Taint {
                        sanitized: all_sanitized,
                        sanitizer: san,
                        string_built: built,
                        ..first
                    },
                );
            } else {
                tainted.remove(&var);
            }
        }
    }
    (events, returns, calls)
}

/// Analyze Python files for request→sink data flows (intra-procedural).
pub fn analyze_python(files: &[SourceFile]) -> Vec<SecurityFlow> {
    let rx = py_regexes();
    let sinks = python_sink_specs();

    let mut flows = Vec::new();
    for file in files.iter().filter(|f| f.language == "Python") {
        let blanked = blank_py_comments(file.content);
        let lines: Vec<&str> = blanked.lines().collect();

        // Each function body is an ISOLATED taint scope; module-level code
        // (outside every function) is its own scope. A def's body never shares
        // taint with a sibling function — taint cannot leak between unrelated
        // functions.
        let func_ranges: Vec<(usize, usize)> = extract_python_functions(&lines)
            .iter()
            .map(|d| (d.body_start_idx, d.body_end_idx))
            .collect();
        // Module scope = the lines no function body covers (no overlapping scope
        // that would re-process — and cross-contaminate — function bodies).
        let mut covered = vec![false; lines.len()];
        for (s, e) in &func_ranges {
            for c in covered.iter_mut().take(*e).skip(*s) {
                *c = true;
            }
        }
        let mut scopes: Vec<Vec<usize>> = func_ranges
            .iter()
            .map(|(s, e)| (*s..*e).collect())
            .collect();
        scopes.push((0..lines.len()).filter(|idx| !covered[*idx]).collect());

        for scope in scopes {
            let (events, _returns, _calls) = run_python_taint(
                &lines,
                &scope,
                BTreeMap::new(),
                &sinks,
                &rx,
                &BTreeMap::new(),
            );
            for e in events {
                flows.push(make_flow(
                    file,
                    "Python",
                    &e.taint,
                    &e.var,
                    e.kind,
                    &e.symbol,
                    e.cwe,
                    e.line,
                    e.sanitized,
                    e.sanitizer_evidence,
                    e.rung,
                ));
            }
        }
    }

    flows.sort_by(|a, b| {
        (&a.sink_relative_path, a.sink_line, &a.tainted_symbol).cmp(&(
            &b.sink_relative_path,
            b.sink_line,
            &b.tainted_symbol,
        ))
    });
    flows.dedup();
    flows
}

// ---- Stage 5.4: per-function taint summaries ----
//
// A summary records, for ONE function, how each positional parameter propagates:
//   - `param_sinks`:   parameter index → a sink the value reaches (with the
//                       sink kind / symbol / CWE / line and whether an applicable
//                       sanitizer mitigated it on the way).
//   - `param_returns`: parameter indices whose value flows into the function's
//                       return expression.
// These are the building blocks the interprocedural layer stitches via resolved
// call edges: when a tainted argument is passed at a call site to a function
// whose summary has `param_sinks` for that index, the source→call→sink path is a
// real tracked flow; when the summary has `param_returns` for that index, the
// call result carries the taint back to the caller.

/// A function extracted from a source file, with its ordered parameter names and
/// the 0-based body line range `[body_start_idx, body_end_idx)`. Internal to the
/// summary machinery (the public output is [`FunctionSummary`]).
struct FunctionDef {
    name: String,
    params: Vec<String>,
    decl_line: i64,
    body_start_idx: usize,
    body_end_idx: usize,
}

/// A sink that a specific parameter's value reaches inside a function.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ParamSink {
    pub param_index: usize,
    pub param_name: String,
    pub sink_kind: String,
    pub sink_symbol: String,
    pub cwe: String,
    pub sink_line: i64,
    /// Whether an applicable sanitizer mitigated the value before this sink.
    pub sanitized: bool,
    pub sanitizer_evidence: Option<String>,
}

/// A per-function taint summary (Stage 5.4). Pure analysis output — not persisted
/// on its own; consumed by the interprocedural stitcher.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FunctionSummary {
    pub relative_path: String,
    pub language: String,
    pub function_name: String,
    pub params: Vec<String>,
    pub decl_line: i64,
    pub param_sinks: Vec<ParamSink>,
    pub param_returns: Vec<usize>,
}

/// Split a parameter / argument list at its TOP-LEVEL commas (outside strings,
/// parens, brackets and braces), so a default value such as `f(a, b=g(1, 2))`
/// yields two parameters, not three.
fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    cur.push(c);
                }
                '(' | '[' | '{' | '<' => {
                    // `<` tracks a generic type's angle brackets (TS/Java) so a
                    // comma inside `Map<String, Integer>` does not split a param.
                    depth += 1;
                    cur.push(c);
                }
                ')' | ']' | '}' | '>' => {
                    // A stray `>` (e.g. the `>` of a `=>` arrow) must not push
                    // depth negative, so only decrement when inside a group.
                    if depth > 0 {
                        depth -= 1;
                    }
                    cur.push(c);
                }
                ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            },
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// Extract the ordered parameter NAMES from a Python parameter list, stripping
/// `*`/`**` markers, type annotations and defaults. A `/` or `*` positional
/// marker yields no name (skipped). `*args`/`**kwargs` keep their identifier.
fn parse_python_params(list: &str) -> Vec<String> {
    split_top_level_commas(list)
        .into_iter()
        .filter_map(|seg| {
            let seg = seg.trim().trim_start_matches('*').trim();
            if seg.is_empty() || seg == "/" {
                return None;
            }
            let name: String = seg
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        })
        .collect()
}

/// Parse a Python `def` signature starting at `def_idx`, following the parameter
/// list across continuation lines until its matching close paren. Returns the
/// parameter names and the 0-based index of the line holding the closing `)`.
fn parse_python_signature(lines: &[&str], def_idx: usize) -> (Vec<String>, usize) {
    let mut params_text = String::new();
    let mut depth = 0i32;
    let mut started = false;
    for (idx, line) in lines.iter().enumerate().skip(def_idx) {
        for ch in line.chars() {
            match ch {
                '(' => {
                    depth += 1;
                    started = true;
                    if depth == 1 {
                        continue;
                    }
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return (parse_python_params(&params_text), idx);
                    }
                }
                _ => {}
            }
            if started {
                params_text.push(ch);
            }
        }
        // A newline inside the signature separates tokens.
        params_text.push(' ');
    }
    (
        parse_python_params(&params_text),
        lines.len().saturating_sub(1),
    )
}

/// Extract top-level and first-level Python functions (name, params, body range).
/// A nested function is processed as part of its enclosing body (its range is not
/// emitted separately) — the same scoping the intra-procedural analyzer uses.
fn extract_python_functions(lines: &[&str]) -> Vec<FunctionDef> {
    let def_re = Regex::new(r"^(?P<indent>\s*)def\s+(?P<name>[A-Za-z_]\w*)\s*\(").expect("def");
    let mut defs = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some(caps) = def_re.captures(lines[i]) {
            let def_indent = caps["indent"].len();
            let name = caps["name"].to_string();
            let (params, sig_end_idx) = parse_python_signature(lines, i);
            let start = sig_end_idx + 1;
            let mut end = lines.len();
            for (j, l) in lines.iter().enumerate().skip(start) {
                if !l.trim().is_empty() && indent_width(l) <= def_indent {
                    end = j;
                    break;
                }
            }
            defs.push(FunctionDef {
                name,
                params,
                decl_line: (i + 1) as i64,
                body_start_idx: start,
                body_end_idx: end,
            });
            i = end;
        } else {
            i += 1;
        }
    }
    defs
}

/// Build a function summary from the sink/return events of a parameter-seeded
/// taint pass. Shared by every language's summary entry point.
fn summary_from_events(
    relative_path: &str,
    language: &str,
    name: &str,
    params: &[String],
    decl_line: i64,
    events: Vec<SinkEvent>,
    returns: Vec<Taint>,
) -> FunctionSummary {
    let mut param_sinks: Vec<ParamSink> = events
        .into_iter()
        .filter_map(|e| {
            e.taint.param_index.map(|pi| ParamSink {
                param_index: pi,
                param_name: params.get(pi).cloned().unwrap_or_default(),
                sink_kind: e.kind.to_string(),
                sink_symbol: e.symbol,
                cwe: e.cwe.to_string(),
                sink_line: e.line,
                sanitized: e.sanitized,
                sanitizer_evidence: e.sanitizer_evidence,
            })
        })
        .collect();
    param_sinks.sort_by(|a, b| {
        (a.param_index, &a.sink_kind, a.sink_line, &a.sink_symbol).cmp(&(
            b.param_index,
            &b.sink_kind,
            b.sink_line,
            &b.sink_symbol,
        ))
    });
    param_sinks.dedup();
    let mut param_returns: Vec<usize> = returns.iter().filter_map(|t| t.param_index).collect();
    param_returns.sort_unstable();
    param_returns.dedup();
    FunctionSummary {
        relative_path: relative_path.to_string(),
        language: language.to_string(),
        function_name: name.to_string(),
        params: params.to_vec(),
        decl_line,
        param_sinks,
        param_returns,
    }
}

/// Seed each parameter of a function as a distinct symbolic taint.
fn seed_params(params: &[String], decl_line: i64) -> BTreeMap<String, Taint> {
    let mut seed = BTreeMap::new();
    for (i, p) in params.iter().enumerate() {
        seed.insert(
            p.clone(),
            Taint {
                source_kind: "param".to_string(),
                source_symbol: p.clone(),
                source_line: decl_line,
                sanitized: false,
                sanitizer: None,
                string_built: false,
                param_index: Some(i),
            },
        );
    }
    seed
}

/// Per-function taint summaries for Python (Stage 5.4).
pub fn summarize_python(files: &[SourceFile]) -> Vec<FunctionSummary> {
    let rx = py_regexes();
    let sinks = python_sink_specs();
    let mut summaries = Vec::new();
    for file in files.iter().filter(|f| f.language == "Python") {
        let blanked = blank_py_comments(file.content);
        let lines: Vec<&str> = blanked.lines().collect();
        for def in extract_python_functions(&lines) {
            let indices: Vec<usize> = (def.body_start_idx..def.body_end_idx).collect();
            let seed = seed_params(&def.params, def.decl_line);
            let (events, returns, _calls) =
                run_python_taint(&lines, &indices, seed, &sinks, &rx, &BTreeMap::new());
            summaries.push(summary_from_events(
                file.relative_path,
                "Python",
                &def.name,
                &def.params,
                def.decl_line,
                events,
                returns,
            ));
        }
    }
    summaries
}

/// Byte ranges of JS/TS function bodies (named functions and arrow functions),
/// brace-matched on comment+string-blanked code, so each function is an isolated
/// taint scope. Class-method shorthand is not isolated (processed in the
/// enclosing scope) — a known limitation.
fn brace_scopes(struct_code: &str, header: &Regex) -> Vec<(usize, usize)> {
    header
        .find_iter(struct_code)
        .map(|m| brace_body_range(struct_code, m.end() - 1))
        .collect()
}

/// Given the byte offset of a `{`, return the body interior byte range
/// `(open+1, close)` by brace-matching to the balancing `}` (end of string if
/// unbalanced).
fn brace_body_range(struct_code: &str, open: usize) -> (usize, usize) {
    let bytes = struct_code.as_bytes();
    let mut depth = 0usize;
    let mut close = struct_code.len();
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
    (open + 1, close)
}

/// A brace-scoped language's taint specification (JS/TS, Go, Java). The shared
/// engine [`analyze_brace_language`] runs per-function source→sink tracking from
/// this spec; only the regexes/markers differ per language, so behavior stays
/// equivalent across them.
struct BraceLangSpec {
    languages: Vec<&'static str>,
    /// Function-body header (for scope isolation).
    header: Regex,
    /// Source assignment — must capture `var` (LHS) and `src` (the source expr).
    source_re: Regex,
    /// Unanchored source read capturing `src` (e.g. inside a `return`).
    source_expr: Regex,
    /// Assignment — must capture `var` and `rhs`.
    assign_re: Regex,
    /// Identifier token.
    word: Regex,
    /// (regex capturing `sink` + `arg`, sink_kind, cwe).
    sinks: Vec<(Regex, &'static str, &'static str)>,
    /// RHS substrings that indicate the value was built into a string.
    built_markers: Vec<&'static str>,
    /// `return <expr>` matcher capturing `expr` (Stage 5.4 summaries).
    return_re: Regex,
    /// Named-function signature matchers, each capturing `name` + `params` and
    /// ending at the body `{` (Stage 5.4 summaries). Several forms per language
    /// (e.g. JS `function f(){}`, `const f = () => {}`).
    sig_specs: Vec<Regex>,
    /// Whether a parameter's NAME is its last identifier token (Java: `String x`)
    /// rather than its first (Python/JS/Go: `x`, `x int`, `x: T`).
    param_name_is_last: bool,
}

/// Shared source→sink taint engine for brace-scoped languages. Per-function
/// scope isolation (brace-matched bodies → line ownership), reassignment
/// clearing, and string-literal-safe reference scanning — identical to the
/// Python analyzer's semantics, differing only by the language spec.
fn analyze_brace_language(files: &[SourceFile], spec: &BraceLangSpec) -> Vec<SecurityFlow> {
    let mut flows = Vec::new();
    for file in files
        .iter()
        .filter(|f| spec.languages.contains(&f.language))
    {
        let normalized = file.content.replace("\r\n", "\n").replace('\r', "\n");
        let cb = blank_js_comments(&normalized);
        let struct_code = blank_str_interiors(&cb);
        let lines: Vec<&str> = cb
            .lines()
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect();
        let line_start = line_start_offsets(&lines);
        let ranges = brace_scopes(&struct_code, &spec.header);
        let scope_of = |li: usize| -> Option<usize> {
            let start = line_start[li];
            ranges
                .iter()
                .enumerate()
                .filter(|(_, (a, b))| start >= *a && start < *b)
                .min_by_key(|(_, (a, b))| b - a)
                .map(|(idx, _)| idx)
        };
        let mut scope_lines: BTreeMap<Option<usize>, Vec<usize>> = BTreeMap::new();
        for li in 0..lines.len() {
            scope_lines.entry(scope_of(li)).or_default().push(li);
        }

        for (_scope, line_idxs) in scope_lines {
            let (events, _returns, _calls) =
                run_brace_taint(&lines, &line_idxs, BTreeMap::new(), spec, &BTreeMap::new());
            for e in events {
                flows.push(make_flow(
                    file,
                    file.language,
                    &e.taint,
                    &e.var,
                    e.kind,
                    &e.symbol,
                    e.cwe,
                    e.line,
                    e.sanitized,
                    e.sanitizer_evidence,
                    e.rung,
                ));
            }
        }
    }

    flows.sort_by(|a, b| {
        (&a.sink_relative_path, a.sink_line, &a.tainted_symbol).cmp(&(
            &b.sink_relative_path,
            b.sink_line,
            &b.tainted_symbol,
        ))
    });
    flows.dedup();
    flows
}

/// Byte offset at which each line begins (newline-delimited, matching
/// `str::lines`), so a line index can be mapped into a brace-matched byte range.
fn line_start_offsets(lines: &[&str]) -> Vec<usize> {
    let mut starts = Vec::with_capacity(lines.len());
    let mut off = 0usize;
    for l in lines {
        starts.push(off);
        off += l.len() + 1;
    }
    starts
}

/// The shared intra-procedural taint pass for brace-scoped languages, starting
/// from `seed` taints (empty for the direct analyzer; the parameters for a
/// function summary). Returns the sinks reached by tracked values and the taints
/// that reached a `return`. Mirrors [`run_python_taint`] for the brace dialects
/// (no separate sanitizer-assignment step — those languages' sanitizers are
/// recognized at the sink via [`non_command_sanitized`]).
fn run_brace_taint(
    lines: &[&str],
    indices: &[usize],
    seed: BTreeMap<String, Taint>,
    spec: &BraceLangSpec,
    source_returning: &BTreeMap<String, Taint>,
) -> (Vec<SinkEvent>, Vec<Taint>, Vec<CallEvent>) {
    let mut tainted = seed;
    let mut events = Vec::new();
    let mut returns = Vec::new();
    let mut calls = Vec::new();
    for &li in indices {
        let line = lines[li];
        let lineno = (li + 1) as i64;

        if let Some(caps) = spec.source_re.captures(line) {
            tainted.insert(
                caps["var"].to_string(),
                Taint {
                    source_kind: "http_request_input".to_string(),
                    source_symbol: caps["src"].to_string(),
                    source_line: lineno,
                    sanitized: false,
                    sanitizer: None,
                    string_built: false,
                    param_index: None,
                },
            );
            continue;
        }

        for (re, kind, cwe) in &spec.sinks {
            if let Some(caps) = re.captures(line) {
                let raw_arg = caps["arg"].to_string();
                let arg = blank_str_interiors(&raw_arg);
                let sink_symbol = caps["sink"].trim_start_matches('.').to_string();
                for m in spec.word.find_iter(&arg) {
                    if let Some(t) = tainted.get(m.as_str()).cloned() {
                        let (sanitized, sanitizer_evidence, rung) =
                            non_command_sanitized(kind, &t, &raw_arg, m.as_str(), line);
                        events.push(SinkEvent {
                            var: m.as_str().to_string(),
                            taint: t,
                            kind,
                            cwe,
                            symbol: sink_symbol.clone(),
                            line: lineno,
                            sanitized,
                            sanitizer_evidence,
                            rung,
                        });
                        break;
                    }
                }
            }
        }

        calls.extend(calls_on_line(
            &blank_str_interiors(line),
            lineno,
            &tainted,
            &spec.word,
        ));

        if let Some(caps) = spec.return_re.captures(line) {
            let expr = blank_str_interiors(&caps["expr"]);
            for m in spec.word.find_iter(&expr) {
                if let Some(t) = tainted.get(m.as_str()) {
                    returns.push(t.clone());
                }
            }
            if let Some(sc) = spec.source_expr.captures(&expr) {
                returns.push(Taint {
                    source_kind: "http_request_input".to_string(),
                    source_symbol: sc["src"].to_string(),
                    source_line: lineno,
                    sanitized: false,
                    sanitizer: None,
                    string_built: false,
                    param_index: None,
                });
            }
        }

        if let Some(caps) = spec.assign_re.captures(line) {
            let rhs = &caps["rhs"];
            // `==` comparison (the matched `=` was the first of `==`): the RHS
            // then starts with `=` — not an assignment.
            if rhs.trim_start().starts_with('=') {
                continue;
            }
            let rhs_code = blank_str_interiors(rhs);
            let var = caps["var"].to_string();
            if let Some(returned) = returned_source(&rhs_code, source_returning) {
                tainted.insert(
                    var,
                    Taint {
                        source_line: lineno,
                        ..returned
                    },
                );
                continue;
            }
            let refs: Vec<Taint> = spec
                .word
                .find_iter(&rhs_code)
                .filter_map(|m| tainted.get(m.as_str()).cloned())
                .collect();
            if let Some(first) = refs.first().cloned() {
                let built =
                    first.string_built || spec.built_markers.iter().any(|mk| rhs.contains(mk));
                tainted.insert(
                    var,
                    Taint {
                        sanitized: refs.iter().all(|t| t.sanitized),
                        sanitizer: refs.iter().find_map(|t| t.sanitizer.clone()),
                        string_built: built,
                        ..first
                    },
                );
            } else {
                tainted.remove(&var);
            }
        }
    }
    (events, returns, calls)
}

/// Extract the ordered parameter NAMES from a brace-language parameter list.
/// `last` selects the last identifier token (Java `final String name`) versus
/// the first (Go `name int`, TS `name: T`, JS `name`). Default values and
/// `{…}`/`[…]` destructuring targets are skipped.
fn parse_brace_params(list: &str, last: bool) -> Vec<String> {
    split_top_level_commas(list)
        .into_iter()
        .filter_map(|seg| {
            let seg = seg.trim();
            if seg.is_empty() {
                return None;
            }
            // Drop a default value (`= …`) but keep a `>=`/`<=`-free name part.
            let seg = seg.split('=').next().unwrap_or(seg).trim();
            if seg.starts_with('{') || seg.starts_with('[') {
                return None; // destructuring target — no single positional name
            }
            let seg = seg.trim_start_matches("...").trim_start_matches('*').trim();
            let idents: Vec<&str> = seg
                .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                .filter(|s| !s.is_empty())
                .collect();
            let chosen = if last { idents.last() } else { idents.first() };
            chosen.map(|s| (*s).to_string())
        })
        .collect()
}

/// A named function extracted from brace-language source for summarization.
struct BraceFunc {
    name: String,
    params: Vec<String>,
    decl_line: i64,
    body_open: usize,
    body_close: usize,
}

/// Extract named functions (by each signature form in `spec.sig_specs`) with
/// their parameter names and brace-matched body byte range.
fn extract_brace_functions(
    struct_code: &str,
    line_start: &[usize],
    spec: &BraceLangSpec,
) -> Vec<BraceFunc> {
    let mut funcs: Vec<BraceFunc> = Vec::new();
    for sig in &spec.sig_specs {
        for caps in sig.captures_iter(struct_code) {
            let whole = caps.get(0).expect("match 0");
            let open = whole.end() - 1; // the `{`
            let (body_open, body_close) = brace_body_range(struct_code, open);
            let decl_line = line_start.partition_point(|&s| s <= whole.start()) as i64;
            funcs.push(BraceFunc {
                name: caps["name"].to_string(),
                params: parse_brace_params(&caps["params"], spec.param_name_is_last),
                decl_line: decl_line.max(1),
                body_open,
                body_close,
            });
        }
    }
    // Distinct forms can occasionally double-match the same body; keep one.
    funcs.sort_by_key(|f| f.body_open);
    funcs.dedup_by_key(|f| f.body_open);
    funcs
}

/// Per-function taint summaries for a brace-scoped language (Stage 5.4).
fn summarize_brace_language(files: &[SourceFile], spec: &BraceLangSpec) -> Vec<FunctionSummary> {
    let mut summaries = Vec::new();
    for file in files
        .iter()
        .filter(|f| spec.languages.contains(&f.language))
    {
        let normalized = file.content.replace("\r\n", "\n").replace('\r', "\n");
        let cb = blank_js_comments(&normalized);
        let struct_code = blank_str_interiors(&cb);
        let lines: Vec<&str> = cb
            .lines()
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect();
        let line_start = line_start_offsets(&lines);
        for func in extract_brace_functions(&struct_code, &line_start, spec) {
            let indices: Vec<usize> = (0..lines.len())
                .filter(|&li| line_start[li] >= func.body_open && line_start[li] < func.body_close)
                .collect();
            let seed = seed_params(&func.params, func.decl_line);
            let (events, returns, _calls) =
                run_brace_taint(&lines, &indices, seed, spec, &BTreeMap::new());
            summaries.push(summary_from_events(
                file.relative_path,
                file.language,
                &func.name,
                &func.params,
                func.decl_line,
                events,
                returns,
            ));
        }
    }
    summaries
}

/// Shared `return <expr>` matcher for the brace dialects (Stage 5.4 summaries).
fn brace_return_re() -> Regex {
    Regex::new(r"^\s*return\b(?P<expr>.*)$").expect("brace return")
}

/// JS/TS taint spec: `req`/`request`.{query,body,params,…} → exec/eval/fs/.query.
fn js_spec() -> BraceLangSpec {
    BraceLangSpec {
        languages: vec!["JavaScript", "TypeScript"],
        header: Regex::new(r"\bfunction\b[^{};]*?\)\s*\{|=>\s*\{").expect("js header"),
        source_re: Regex::new(
            r"(?:const|let|var)\s+(?P<var>[A-Za-z_$][\w$]*)\s*=\s*(?P<src>(?:req|request)\.(?:query|body|params|cookies|headers))\b",
        )
        .expect("js source"),
        source_expr: Regex::new(
            r"(?P<src>(?:req|request)\.(?:query|body|params|cookies|headers))\b",
        )
        .expect("js source_expr"),
        assign_re: Regex::new(
            r"^\s*(?:(?:const|let|var)\s+)?(?P<var>[A-Za-z_$][\w$]*)\s*=\s*(?P<rhs>.+)$",
        )
        .expect("js assign"),
        word: Regex::new(r"[A-Za-z_$][\w$]*").expect("js word"),
        sinks: vec![
            (Regex::new(r"(?P<sink>child_process\.exec|cp\.exec|child_process\.execSync|execSync|\.exec)\s*\(\s*(?P<arg>.*)$").expect("js cmd"), "os_command", "CWE-78"),
            (Regex::new(r"(?P<sink>\beval)\s*\(\s*(?P<arg>.*)$").expect("js eval"), "dynamic_code", "CWE-94"),
            (Regex::new(r"(?P<sink>fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream|createWriteStream))\s*\(\s*(?P<arg>.*)$").expect("js fs"), "filesystem", "CWE-22"),
            (Regex::new(r"(?P<sink>\.query)\s*\(\s*(?P<arg>.*)$").expect("js sql"), "sql_query", "CWE-89"),
        ],
        built_markers: vec!["+", "${", ".concat"],
        return_re: brace_return_re(),
        sig_specs: vec![
            Regex::new(r"\bfunction\s*\*?\s*(?P<name>[A-Za-z_$][\w$]*)\s*\((?P<params>[^()]*)\)\s*\{").expect("js sig fn"),
            Regex::new(r"(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\((?P<params>[^()]*)\)\s*(?::\s*[\w$<>\[\].| ]+\s*)?=>\s*\{").expect("js sig arrow"),
            Regex::new(r"(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\*?\s*\((?P<params>[^()]*)\)\s*\{").expect("js sig fnexpr"),
        ],
        param_name_is_last: false,
    }
}

/// JS/TS taint: `req`/`request`.{query,body,params,…} → exec/eval/fs/.query.
pub fn analyze_js(files: &[SourceFile]) -> Vec<SecurityFlow> {
    analyze_brace_language(files, &js_spec())
}

/// Per-function taint summaries for JS/TS (Stage 5.4).
pub fn summarize_js(files: &[SourceFile]) -> Vec<FunctionSummary> {
    summarize_brace_language(files, &js_spec())
}

/// Go taint spec: `r.FormValue`/`r.URL.Query().Get`/… → exec.Command / SQL / fs.
fn go_spec() -> BraceLangSpec {
    BraceLangSpec {
        languages: vec!["Go"],
        header: Regex::new(r"\bfunc\b[^{}]*?\)\s*\{").expect("go header"),
        source_re: Regex::new(
            r"(?P<var>[A-Za-z_]\w*)\s*:?=\s*(?P<src>(?:r|req|request)\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get|Header\.Get))\s*\(",
        )
        .expect("go source"),
        source_expr: Regex::new(
            r"(?P<src>(?:r|req|request)\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get|Header\.Get))\s*\(",
        )
        .expect("go source_expr"),
        assign_re: Regex::new(r"^\s*(?P<var>[A-Za-z_]\w*)\s*(?::=|=)\s*(?P<rhs>.+)$")
            .expect("go assign"),
        word: Regex::new(r"[A-Za-z_]\w*").expect("go word"),
        sinks: vec![
            (Regex::new(r"(?P<sink>exec\.Command|exec\.CommandContext)\s*\(\s*(?P<arg>.*)$").expect("go cmd"), "os_command", "CWE-78"),
            (Regex::new(r"(?P<sink>\.Query|\.QueryRow|\.QueryContext|\.Exec|\.ExecContext)\s*\(\s*(?P<arg>.*)$").expect("go sql"), "sql_query", "CWE-89"),
            (Regex::new(r"(?P<sink>os\.Open|os\.ReadFile|ioutil\.ReadFile|os\.Create|os\.Remove|os\.OpenFile)\s*\(\s*(?P<arg>.*)$").expect("go fs"), "filesystem", "CWE-22"),
        ],
        built_markers: vec!["+", "fmt.Sprintf"],
        return_re: brace_return_re(),
        sig_specs: vec![
            // Method with a receiver, then a plain function. Lazy `[^{}]*?` skips
            // any named return tuple up to the body `{`.
            Regex::new(r"\bfunc\s*\([^()]*\)\s*(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^()]*)\)[^{}]*?\{").expect("go sig method"),
            Regex::new(r"\bfunc\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^()]*)\)[^{}]*?\{").expect("go sig fn"),
        ],
        param_name_is_last: false,
    }
}

/// Go taint: `r.FormValue`/`r.URL.Query().Get`/… → exec.Command / SQL / fs.
pub fn analyze_go(files: &[SourceFile]) -> Vec<SecurityFlow> {
    analyze_brace_language(files, &go_spec())
}

/// Per-function taint summaries for Go (Stage 5.4).
pub fn summarize_go(files: &[SourceFile]) -> Vec<FunctionSummary> {
    summarize_brace_language(files, &go_spec())
}

/// Java taint spec: `request.getParameter`/… → Runtime.exec / ProcessBuilder / JDBC / File.
fn java_spec() -> BraceLangSpec {
    BraceLangSpec {
        languages: vec!["Java"],
        // A method with an access modifier: `public void handle(...) [throws …] {`.
        // (Package-private methods without a modifier are not scope-isolated — a
        // known limitation.)
        header: Regex::new(
            r"\b(?:public|private|protected)\b[^={};]*?\([^{};]*\)\s*(?:throws[^{};]*)?\{",
        )
        .expect("java header"),
        source_re: Regex::new(
            r"(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<src>request\.(?:getParameter|getParameterValues|getHeader|getQueryString))\s*\(",
        )
        .expect("java source"),
        source_expr: Regex::new(
            r"(?P<src>request\.(?:getParameter|getParameterValues|getHeader|getQueryString))\s*\(",
        )
        .expect("java source_expr"),
        assign_re: Regex::new(
            r"^\s*(?:[\w$<>\[\].]+\s+)?(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<rhs>.+)$",
        )
        .expect("java assign"),
        word: Regex::new(r"[A-Za-z_]\w*").expect("java word"),
        sinks: vec![
            (Regex::new(r"(?P<sink>Runtime\.getRuntime\(\)\.exec|\.exec|new ProcessBuilder)\s*\(\s*(?P<arg>.*)$").expect("java cmd"), "os_command", "CWE-78"),
            (Regex::new(r"(?P<sink>\.executeQuery|\.executeUpdate|\.execute|\.createQuery)\s*\(\s*(?P<arg>.*)$").expect("java sql"), "sql_query", "CWE-89"),
            (Regex::new(r"(?P<sink>new File|new FileInputStream|new FileReader|new FileOutputStream)\s*\(\s*(?P<arg>.*)$").expect("java fs"), "filesystem", "CWE-22"),
        ],
        built_markers: vec!["+", "String.format", ".append"],
        return_re: brace_return_re(),
        // Access-modified method: modifiers/return-type lazily consumed up to the
        // method name immediately before the parameter list.
        sig_specs: vec![Regex::new(
            r"(?:public|private|protected)[^={};()]*?\b(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^()]*)\)\s*(?:throws[^{};]*)?\{",
        )
        .expect("java sig")],
        param_name_is_last: true,
    }
}

/// Java taint: `request.getParameter`/… → Runtime.exec / ProcessBuilder / JDBC / File.
pub fn analyze_java(files: &[SourceFile]) -> Vec<SecurityFlow> {
    analyze_brace_language(files, &java_spec())
}

/// Per-function taint summaries for Java (Stage 5.4).
pub fn summarize_java(files: &[SourceFile]) -> Vec<FunctionSummary> {
    summarize_brace_language(files, &java_spec())
}

// ---- Stage 5.4: interprocedural stitching ----
//
// With per-function summaries (which parameters reach which sinks) and the call
// sites at which a tracked value is passed as an argument, a real untrusted
// value that flows INTO a function call that ultimately reaches an unsanitized
// sink — possibly several calls deep, across files — is a tracked data flow.
//
// Resolution is conservative: a callee resolves only when exactly ONE in-snapshot
// function of the SAME language family bears that name. An ambiguous (duplicate
// name) or unresolved (missing) callee is never followed to a rung-4 flow — the
// analyzer never fabricates a resolution. Recursion is bounded by a visited set
// and the chain length by `MAX_CALL_DEPTH`.
//
// This slice emits rung-4 (verified cross-call data flow) only. Ambiguous /
// unresolved / depth-exceeded / sanitized chains yield no flow here; the
// semantic_resolution-backed resolution and rung-1..3 partial evidence are added
// when this is wired to the real symbol graph.

/// Maximum call-chain length followed from a source to a sink.
const MAX_CALL_DEPTH: usize = 3;

/// A function model: its summary plus the call sites at which a tracked value is
/// passed, used to stitch interprocedural flows.
struct FuncModel {
    relative_path: String,
    content_hash: String,
    language: String,
    name: String,
    param_sinks: Vec<ParamSink>,
    calls: Vec<CallEvent>,
}

/// The raw result of running the taint engine over one function body: sinks
/// reached, taints returned, and call sites — before projection into a summary or
/// model. Produced by [`run_all_functions`] so both the model builder and the
/// return-propagation pass share one per-function iteration.
struct FuncPass {
    relative_path: String,
    content_hash: String,
    language: String,
    name: String,
    decl_line: i64,
    params: Vec<String>,
    events: Vec<SinkEvent>,
    returns: Vec<Taint>,
    calls: Vec<CallEvent>,
}

/// The language family a function belongs to, so interprocedural resolution never
/// crosses runtimes (a JS call never resolves to a same-named Python function).
fn lang_family(language: &str) -> &'static str {
    match language {
        "Python" => "python",
        "JavaScript" | "TypeScript" => "js",
        "Go" => "go",
        "Java" => "java",
        _ => "other",
    }
}

/// The callable name of a (possibly dotted) callee — its last component.
fn callee_last(callee: &str) -> &str {
    callee.rsplit('.').next().unwrap_or(callee)
}

/// Run the taint engine over every function of every supported language,
/// optionally seeding `y = helper()` with the source a `helper` returns
/// (`source_returning`, keyed by `(family, callee_name)`). Produces one
/// [`FuncPass`] per function.
fn run_all_functions(
    files: &[SourceFile],
    source_returning: &BTreeMap<(String, String), Taint>,
) -> Vec<FuncPass> {
    let subset = |family: &str| -> BTreeMap<String, Taint> {
        source_returning
            .iter()
            .filter(|((f, _), _)| f == family)
            .map(|((_, n), t)| (n.clone(), t.clone()))
            .collect()
    };
    let mut passes = Vec::new();

    // Python.
    let rx = py_regexes();
    let py_sinks = python_sink_specs();
    let py_map = subset("python");
    for file in files.iter().filter(|f| f.language == "Python") {
        let blanked = blank_py_comments(file.content);
        let lines: Vec<&str> = blanked.lines().collect();
        for def in extract_python_functions(&lines) {
            let indices: Vec<usize> = (def.body_start_idx..def.body_end_idx).collect();
            let seed = seed_params(&def.params, def.decl_line);
            let (events, returns, calls) =
                run_python_taint(&lines, &indices, seed, &py_sinks, &rx, &py_map);
            passes.push(FuncPass {
                relative_path: file.relative_path.to_string(),
                content_hash: file.content_hash.to_string(),
                language: "Python".to_string(),
                name: def.name,
                decl_line: def.decl_line,
                params: def.params,
                events,
                returns,
                calls,
            });
        }
    }

    // Brace languages (JS/TS, Go, Java).
    for (spec, family) in [(js_spec(), "js"), (go_spec(), "go"), (java_spec(), "java")] {
        let brace_map = subset(family);
        for file in files
            .iter()
            .filter(|f| spec.languages.contains(&f.language))
        {
            let normalized = file.content.replace("\r\n", "\n").replace('\r', "\n");
            let cb = blank_js_comments(&normalized);
            let struct_code = blank_str_interiors(&cb);
            let lines: Vec<&str> = cb
                .lines()
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                .collect();
            let line_start = line_start_offsets(&lines);
            for func in extract_brace_functions(&struct_code, &line_start, &spec) {
                let indices: Vec<usize> = (0..lines.len())
                    .filter(|&li| {
                        line_start[li] >= func.body_open && line_start[li] < func.body_close
                    })
                    .collect();
                let seed = seed_params(&func.params, func.decl_line);
                let (events, returns, calls) =
                    run_brace_taint(&lines, &indices, seed, &spec, &brace_map);
                passes.push(FuncPass {
                    relative_path: file.relative_path.to_string(),
                    content_hash: file.content_hash.to_string(),
                    language: file.language.to_string(),
                    name: func.name,
                    decl_line: func.decl_line,
                    params: func.params,
                    events,
                    returns,
                    calls,
                });
            }
        }
    }
    passes
}

/// Project a [`FuncPass`] into a [`FuncModel`] (summary + call sites).
fn model_from_pass(pass: FuncPass) -> FuncModel {
    let calls = pass.calls;
    let content_hash = pass.content_hash;
    let summary = summary_from_events(
        &pass.relative_path,
        &pass.language,
        &pass.name,
        &pass.params,
        pass.decl_line,
        pass.events,
        pass.returns,
    );
    FuncModel {
        relative_path: summary.relative_path,
        content_hash,
        language: summary.language,
        name: summary.function_name,
        param_sinks: summary.param_sinks,
        calls,
    }
}

/// Build per-function models for every supported language in the snapshot.
fn build_function_models(files: &[SourceFile]) -> Vec<FuncModel> {
    run_all_functions(files, &BTreeMap::new())
        .into_iter()
        .map(model_from_pass)
        .collect()
}

/// Resolve a callee name within a language family to a single model index, or
/// `None` when it is ambiguous (duplicate) or unresolved (missing).
fn resolve_unique(
    index: &BTreeMap<(String, String), Vec<usize>>,
    family: &str,
    callee: &str,
) -> Option<usize> {
    match index.get(&(family.to_string(), callee_last(callee).to_string())) {
        Some(ids) if ids.len() == 1 => Some(ids[0]),
        _ => None,
    }
}

/// Follow a function parameter to the first UNSANITIZED sink it reaches, directly
/// or through further uniquely-resolved calls, bounded by `MAX_CALL_DEPTH` and a
/// visited `(model, param)` set (recursion guard). Returns the terminal sink, the
/// file it is in, and the chain of intermediate call nodes.
fn trace_param_to_sink(
    models: &[FuncModel],
    index: &BTreeMap<(String, String), Vec<usize>>,
    model_idx: usize,
    param_index: usize,
    depth: usize,
    visited: &mut BTreeSet<(usize, usize)>,
) -> Option<(Vec<serde_json::Value>, ParamSink, String)> {
    let m = &models[model_idx];
    if let Some(ps) = m
        .param_sinks
        .iter()
        .find(|p| p.param_index == param_index && !p.sanitized)
    {
        return Some((Vec::new(), ps.clone(), m.relative_path.clone()));
    }
    if depth >= MAX_CALL_DEPTH || !visited.insert((model_idx, param_index)) {
        return None;
    }
    let family = lang_family(&m.language);
    for call in &m.calls {
        for arg in &call.args {
            if arg.taint.param_index != Some(param_index) {
                continue;
            }
            if let Some(h) = resolve_unique(index, family, &call.callee) {
                if let Some((mut path, sink, sink_file)) =
                    trace_param_to_sink(models, index, h, arg.arg_index, depth + 1, visited)
                {
                    path.insert(
                        0,
                        serde_json::json!({
                            "call": call.callee,
                            "file": m.relative_path,
                            "line": call.line,
                        }),
                    );
                    return Some((path, sink, sink_file));
                }
            }
        }
    }
    None
}

/// Whether a taint is a real untrusted source (not a parameter placeholder).
fn is_real_source(taint: &Taint) -> bool {
    taint.param_index.is_none() && taint.source_kind.starts_with("http_request")
}

/// Stitch interprocedural source→call→sink data flows across the snapshot
/// (Stage 5.4). Emits rung-4 flows for real untrusted values that flow through a
/// uniquely-resolved call chain into an unsanitized sink.
pub fn interprocedural_flows(files: &[SourceFile]) -> Vec<SecurityFlow> {
    let models = build_function_models(files);
    let mut index: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, m) in models.iter().enumerate() {
        index
            .entry((lang_family(&m.language).to_string(), m.name.clone()))
            .or_default()
            .push(i);
    }

    let mut flows = Vec::new();
    for f in &models {
        let family = lang_family(&f.language);
        for call in &f.calls {
            let Some(h) = resolve_unique(&index, family, &call.callee) else {
                continue; // ambiguous / unresolved callee is never followed
            };
            for arg in &call.args {
                if !is_real_source(&arg.taint) {
                    continue; // only a real untrusted value starts a reported flow
                }
                let mut visited = BTreeSet::new();
                let Some((inner_path, sink, sink_file)) =
                    trace_param_to_sink(&models, &index, h, arg.arg_index, 1, &mut visited)
                else {
                    continue;
                };
                let mut nodes = vec![
                    serde_json::json!({
                        "source": arg.taint.source_symbol,
                        "file": f.relative_path,
                        "line": arg.taint.source_line,
                    }),
                    serde_json::json!({
                        "call": call.callee,
                        "file": f.relative_path,
                        "line": call.line,
                    }),
                ];
                nodes.extend(inner_path);
                nodes.push(serde_json::json!({
                    "sink": sink.sink_symbol,
                    "file": sink_file,
                    "line": sink.sink_line,
                    "cwe": sink.cwe,
                }));
                let hops = nodes.len().saturating_sub(2); // calls between source and sink
                flows.push(SecurityFlow {
                    source_relative_path: f.relative_path.clone(),
                    source_line: Some(arg.taint.source_line),
                    source_kind: arg.taint.source_kind.clone(),
                    source_symbol: Some(arg.taint.source_symbol.clone()),
                    sink_relative_path: sink_file,
                    sink_line: Some(sink.sink_line),
                    sink_kind: sink.sink_kind.clone(),
                    sink_symbol: Some(sink.sink_symbol.clone()),
                    tainted_symbol: Some(sink.param_name.clone()),
                    language: f.language.clone(),
                    source_content_hash: f.content_hash.clone(),
                    confidence_rung: RUNG_VERIFIED_DATAFLOW,
                    sanitized: false,
                    sanitizer_evidence: None,
                    cwe: Some(sink.cwe.clone()),
                    path_json: serde_json::to_string(&nodes).ok(),
                    evidence: format!(
                        "{} flows through {} resolved call(s) into {}() — interprocedural data flow",
                        arg.taint.source_symbol, hops, sink.sink_symbol
                    ),
                    resolution_detail: Some(
                        "callee resolved by unique in-snapshot name; value tracked across the call chain"
                            .to_string(),
                    ),
                });
            }
        }
    }

    flows.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_line,
            &a.sink_relative_path,
            a.sink_line,
            &a.tainted_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_line,
                &b.sink_relative_path,
                b.sink_line,
                &b.tainted_symbol,
            ))
    });
    flows.dedup();
    flows
}

/// Interprocedural RETURN propagation (Stage 5.4): a helper that reads an
/// untrusted value and returns it makes its callers' assigned results untrusted.
/// A caller `v = helper(); sink(v)` is a tracked flow whose source is read in the
/// helper. The helper must resolve uniquely within its language family (a
/// duplicate-named helper is ambiguous and never seeded). Emits the flow when the
/// returned value reaches an unsanitized sink in the caller's own body.
///
/// Bound: one level of return expansion (a returned value passed on into a
/// further function is not re-followed here); `return helper()` tail-returns are
/// not chained. These are additive to [`interprocedural_flows`].
pub fn return_propagated_flows(files: &[SourceFile]) -> Vec<SecurityFlow> {
    // Phase 1: learn which functions return an untrusted value, keeping only
    // those whose name is UNIQUE within their family (else a call is ambiguous).
    let base = run_all_functions(files, &BTreeMap::new());
    // Count ALL definitions per (family, name): a helper is seedable only when its
    // name resolves to exactly one function (a call to a duplicate name is
    // ambiguous, regardless of whether both definitions return a source).
    let mut name_count: BTreeMap<(String, String), usize> = BTreeMap::new();
    for p in &base {
        *name_count
            .entry((lang_family(&p.language).to_string(), p.name.clone()))
            .or_default() += 1;
    }
    let mut source_returning: BTreeMap<(String, String), Taint> = BTreeMap::new();
    for p in &base {
        let key = (lang_family(&p.language).to_string(), p.name.clone());
        if name_count.get(&key) != Some(&1) {
            continue; // ambiguous callee name
        }
        if let Some(src) = p.returns.iter().find(|t| is_real_source(t)) {
            source_returning.insert(
                key,
                Taint {
                    source_kind: "http_request_returned".to_string(),
                    source_symbol: format!("{} (returned by {}())", src.source_symbol, p.name),
                    ..src.clone()
                },
            );
        }
    }
    if source_returning.is_empty() {
        return Vec::new();
    }

    // Phase 2: re-run with return-source seeding and emit sinks reached by a
    // returned untrusted value (kind `http_request_returned`).
    let mut flows = Vec::new();
    for p in &run_all_functions(files, &source_returning) {
        for e in &p.events {
            if e.taint.source_kind != "http_request_returned" || e.sanitized {
                continue;
            }
            let nodes = vec![
                serde_json::json!({
                    "source": e.taint.source_symbol,
                    "file": p.relative_path,
                    "line": e.taint.source_line,
                }),
                serde_json::json!({
                    "sink": e.symbol,
                    "file": p.relative_path,
                    "line": e.line,
                    "cwe": e.cwe,
                }),
            ];
            flows.push(SecurityFlow {
                source_relative_path: p.relative_path.clone(),
                source_line: Some(e.taint.source_line),
                source_kind: e.taint.source_kind.clone(),
                source_symbol: Some(e.taint.source_symbol.clone()),
                sink_relative_path: p.relative_path.clone(),
                sink_line: Some(e.line),
                sink_kind: e.kind.to_string(),
                sink_symbol: Some(e.symbol.clone()),
                tainted_symbol: Some(e.var.clone()),
                language: p.language.clone(),
                source_content_hash: p.content_hash.clone(),
                confidence_rung: e.rung,
                sanitized: false,
                sanitizer_evidence: None,
                cwe: Some(e.cwe.to_string()),
                path_json: serde_json::to_string(&nodes).ok(),
                evidence: format!(
                    "an untrusted value returned by a helper reaches {}() — interprocedural return flow",
                    e.symbol
                ),
                resolution_detail: Some(
                    "value returned by a uniquely-resolved helper that reads an untrusted source"
                        .to_string(),
                ),
            });
        }
    }
    flows.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_line,
            &a.sink_relative_path,
            a.sink_line,
            &a.tainted_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_line,
                &b.sink_relative_path,
                b.sink_line,
                &b.tainted_symbol,
            ))
    });
    flows.dedup();
    flows
}

/// A RESOLVED cross-process / cross-language boundary that a tracked value can
/// cross, abstracted from both `cross_language_edges` (FFI) and
/// `service_boundary_edges` (REST / gRPC / IPC) so [`cross_boundary_flows`] is a
/// single pure, DB-free function. Only resolved edges are ever turned into a
/// `ResolvedBoundary`; a candidate / ambiguous / unresolved edge is dropped by
/// the DB layer and never reaches the propagator.
#[derive(Debug, Clone)]
pub struct ResolvedBoundary {
    /// `"ffi" | "rest" | "grpc" | "ipc"` — the boundary family, for evidence.
    pub category: String,
    /// The file that holds the client / caller side of the boundary.
    pub source_relative_path: String,
    /// The client / import call-site line (service-boundary edges carry the exact
    /// call site). `None` for FFI edges, whose recorded line is the `extern`
    /// declaration, not the invocation — FFI is matched by `call_symbol` instead.
    pub source_line: Option<i64>,
    /// The symbol invoked at the boundary (the native function for an FFI edge),
    /// matched against a caller's call expression. `None` when unknown.
    pub call_symbol: Option<String>,
    /// The resolved far side, for evidence / the sink location. `None` keeps the
    /// crossing anchored at the caller.
    pub target_relative_path: Option<String>,
    /// A human-readable identity of the far side (target symbol, route template or
    /// service identity) — never invented; always drawn from the resolved edge.
    pub target_identity: String,
    /// The trust boundary the resolved edge crosses (e.g. `managed_to_native`,
    /// `client_to_server`, `same_host_ipc`).
    pub trust_boundary: String,
}

/// Cross-boundary taint propagation (Stage 5.4 item 5).
///
/// For every RESOLVED FFI / REST / gRPC / IPC boundary, this reports when an
/// untrusted value is demonstrably tracked (intra-procedurally) into the boundary
/// call site on the caller side. Such a value crosses a trust boundary, which is
/// a real attack surface (request forgery, injection into a downstream service,
/// untrusted data handed to native code).
///
/// Evidence rung: **rung-3 (potential flow)**. The value is tracked *up to* the
/// crossing with intra-procedural proof, but NOT past it: the argument→parameter
/// identity is not statically verifiable across these boundaries (HTTP and IPC
/// map by field / message name at run time, not by a resolved positional
/// parameter; an FFI target is native code this engine does not taint-analyze).
/// Per the evidence ladder we therefore never propagate the taint past the
/// boundary and never emit rung-4 for a boundary-crossing value — only when a
/// future adapter supplies a *verified* argument→parameter mapping could a
/// far-side sink be demonstrated. A sanitized value is not reported.
///
/// `boundaries` must already be filtered to `resolution_state = 'resolved'`
/// (requirement: resolved edges only). The function performs no recursion; it is
/// a single pass over caller call sites, so a cyclic boundary set terminates.
pub fn cross_boundary_flows(
    files: &[SourceFile],
    boundaries: &[ResolvedBoundary],
) -> Vec<SecurityFlow> {
    if boundaries.is_empty() {
        return Vec::new();
    }
    // Index resolved boundaries for O(1) matching against caller call sites:
    // service boundaries by (file, call line), FFI boundaries by (file, symbol).
    let mut by_line: BTreeMap<(String, i64), Vec<usize>> = BTreeMap::new();
    let mut by_symbol: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (bi, b) in boundaries.iter().enumerate() {
        if let Some(line) = b.source_line {
            by_line
                .entry((b.source_relative_path.clone(), line))
                .or_default()
                .push(bi);
        }
        if let Some(sym) = &b.call_symbol {
            by_symbol
                .entry((b.source_relative_path.clone(), sym.clone()))
                .or_default()
                .push(bi);
        }
    }

    let mut flows = Vec::new();
    let mut seen: BTreeSet<(String, i64, usize)> = BTreeSet::new();
    for pass in run_all_functions(files, &BTreeMap::new()) {
        for call in &pass.calls {
            // A boundary matches this call either by exact call-site line (service
            // boundaries record the precise client line) or by the invoked symbol
            // (FFI, whose edge line is the declaration, not the call).
            let mut matched: Vec<usize> = Vec::new();
            if let Some(ids) = by_line.get(&(pass.relative_path.clone(), call.line)) {
                matched.extend(ids.iter().copied());
            }
            if let Some(ids) = by_symbol.get(&(
                pass.relative_path.clone(),
                callee_last(&call.callee).to_string(),
            )) {
                matched.extend(ids.iter().copied());
            }
            if matched.is_empty() {
                continue;
            }
            matched.sort_unstable();
            matched.dedup();
            for arg in &call.args {
                // Only a REAL untrusted value starts a reported crossing, and a
                // sanitized value is not a vulnerability.
                if !is_real_source(&arg.taint) || arg.taint.sanitized {
                    continue;
                }
                for &bi in &matched {
                    let b = &boundaries[bi];
                    // One crossing per (file, line, boundary) regardless of how
                    // many tracked identifiers alias the same source.
                    if !seen.insert((pass.relative_path.clone(), call.line, bi)) {
                        continue;
                    }
                    let sink_path = b
                        .target_relative_path
                        .clone()
                        .unwrap_or_else(|| pass.relative_path.clone());
                    let nodes = vec![
                        serde_json::json!({
                            "source": arg.taint.source_symbol,
                            "file": pass.relative_path,
                            "line": arg.taint.source_line,
                        }),
                        serde_json::json!({
                            "boundary": b.category,
                            "call": call.callee,
                            "file": pass.relative_path,
                            "line": call.line,
                            "resolution": "resolved",
                            "trust_boundary": b.trust_boundary,
                            "target": b.target_identity,
                            "target_file": b.target_relative_path,
                        }),
                    ];
                    flows.push(SecurityFlow {
                        source_relative_path: pass.relative_path.clone(),
                        source_line: Some(arg.taint.source_line),
                        source_kind: arg.taint.source_kind.clone(),
                        source_symbol: Some(arg.taint.source_symbol.clone()),
                        sink_relative_path: sink_path,
                        sink_line: Some(call.line),
                        sink_kind: format!("{}_boundary_egress", b.category),
                        sink_symbol: Some(b.target_identity.clone()),
                        tainted_symbol: Some(arg.taint.source_symbol.clone()),
                        language: pass.language.clone(),
                        source_content_hash: pass.content_hash.clone(),
                        confidence_rung: RUNG_POTENTIAL,
                        sanitized: false,
                        sanitizer_evidence: None,
                        cwe: None,
                        path_json: serde_json::to_string(&nodes).ok(),
                        evidence: format!(
                            "untrusted value {} crosses a resolved {} boundary ({}) into {} — \
                             crosses a trust boundary (rung-3 potential: the far-side sink is not \
                             proven by this analyzer)",
                            arg.taint.source_symbol, b.category, b.trust_boundary, b.target_identity
                        ),
                        resolution_detail: Some(
                            "boundary edge resolved; argument→far-side-parameter identity is not \
                             statically verifiable across this boundary, so taint is not propagated \
                             past the crossing (no rung-4)"
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }

    flows.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_line,
            &a.sink_relative_path,
            a.sink_line,
            &a.sink_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_line,
                &b.sink_relative_path,
                b.sink_line,
                &b.sink_symbol,
            ))
    });
    flows.dedup();
    flows
}

// ---- persistence ----

fn insert_flow(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    flow: &SecurityFlow,
) -> Result<(), rusqlite::Error> {
    let id = deterministic_id(
        "security-flow",
        &[
            project_id,
            run_id,
            &flow.source_relative_path,
            &flow.source_line.unwrap_or(0).to_string(),
            &flow.sink_relative_path,
            &flow.sink_line.unwrap_or(0).to_string(),
            flow.tainted_symbol.as_deref().unwrap_or(""),
            &flow.sink_kind,
        ],
    );
    connection.execute(
        "INSERT INTO security_flows( \
           id, project_id, run_id, source_relative_path, source_line, source_kind, source_symbol, \
           sink_relative_path, sink_line, sink_kind, sink_symbol, tainted_symbol, language, \
           source_content_hash, confidence_rung, sanitized, sanitizer_evidence, cwe, path_json, \
           evidence, resolution_detail, analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23) \
         ON CONFLICT(id) DO UPDATE SET confidence_rung=excluded.confidence_rung, \
           sanitized=excluded.sanitized, sanitizer_evidence=excluded.sanitizer_evidence, \
           cwe=excluded.cwe, path_json=excluded.path_json, evidence=excluded.evidence, \
           resolution_detail=excluded.resolution_detail, source_content_hash=excluded.source_content_hash, \
           analyzer_version=excluded.analyzer_version",
        params![
            id,
            project_id,
            run_id,
            flow.source_relative_path,
            flow.source_line,
            flow.source_kind,
            flow.source_symbol,
            flow.sink_relative_path,
            flow.sink_line,
            flow.sink_kind,
            flow.sink_symbol,
            flow.tainted_symbol,
            flow.language,
            flow.source_content_hash,
            flow.confidence_rung,
            flow.sanitized as i64,
            flow.sanitizer_evidence,
            flow.cwe,
            flow.path_json,
            flow.evidence,
            flow.resolution_detail,
            ANALYZER_ID,
            ANALYZER_VERSION,
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn record_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    state: &str,
    files_analyzed: u64,
    files_skipped: u64,
    flows_found: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO security_flow_runs( \
           run_id, project_id, state, files_analyzed, files_skipped, flows_found, reason, \
           analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
         ON CONFLICT(run_id) DO UPDATE SET state=excluded.state, files_analyzed=excluded.files_analyzed, \
           files_skipped=excluded.files_skipped, flows_found=excluded.flows_found, reason=excluded.reason",
        params![
            run_id,
            project_id,
            state,
            files_analyzed as i64,
            files_skipped as i64,
            flows_found as i64,
            reason,
            ANALYZER_ID,
            ANALYZER_VERSION,
        ],
    )?;
    Ok(())
}

/// Persist all flows for a run AND the terminal record atomically.
#[allow(clippy::too_many_arguments)]
pub fn persist_with_record(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    flows: &[SecurityFlow],
    state: &str,
    files_analyzed: u64,
    files_skipped: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    let tx = connection.unchecked_transaction()?;
    for flow in flows {
        insert_flow(&tx, project_id, run_id, flow)?;
    }
    record_run(
        &tx,
        project_id,
        run_id,
        state,
        files_analyzed,
        files_skipped,
        flows.len() as u64,
        reason,
    )?;
    tx.commit()?;
    Ok(())
}

pub fn recover_interrupted(connection: &Connection) -> Result<usize, rusqlite::Error> {
    let recovered = connection.execute(
        "UPDATE security_flow_runs SET state = ?1, \
           reason = 'security-flow analysis interrupted before completion; recovered at startup' \
         WHERE state IN (?2, ?3)",
        params![RUN_FAILED, RUN_PENDING, RUN_RUNNING],
    )?;
    Ok(recovered)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecurityFlowRun {
    pub run_id: String,
    pub project_id: String,
    pub state: String,
    pub files_analyzed: i64,
    pub files_skipped: i64,
    pub flows_found: i64,
    pub reason: Option<String>,
}

pub fn load_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Option<SecurityFlowRun>, rusqlite::Error> {
    connection
        .query_row(
            "SELECT run_id, project_id, state, files_analyzed, files_skipped, flows_found, reason \
             FROM security_flow_runs WHERE project_id = ?1 AND run_id = ?2",
            params![project_id, run_id],
            |row| {
                Ok(SecurityFlowRun {
                    run_id: row.get(0)?,
                    project_id: row.get(1)?,
                    state: row.get(2)?,
                    files_analyzed: row.get(3)?,
                    files_skipped: row.get(4)?,
                    flows_found: row.get(5)?,
                    reason: row.get(6)?,
                })
            },
        )
        .optional()
}

pub fn list_flows(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<SecurityFlow>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT source_relative_path, source_line, source_kind, source_symbol, sink_relative_path, \
                sink_line, sink_kind, sink_symbol, tainted_symbol, language, source_content_hash, \
                confidence_rung, sanitized, sanitizer_evidence, cwe, path_json, evidence, resolution_detail \
         FROM security_flows WHERE project_id = ?1 AND run_id = ?2 \
         ORDER BY sink_relative_path, sink_line, tainted_symbol",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok(SecurityFlow {
            source_relative_path: row.get(0)?,
            source_line: row.get(1)?,
            source_kind: row.get(2)?,
            source_symbol: row.get(3)?,
            sink_relative_path: row.get(4)?,
            sink_line: row.get(5)?,
            sink_kind: row.get(6)?,
            sink_symbol: row.get(7)?,
            tainted_symbol: row.get(8)?,
            language: row.get(9)?,
            source_content_hash: row.get(10)?,
            confidence_rung: row.get(11)?,
            sanitized: row.get::<_, i64>(12)? != 0,
            sanitizer_evidence: row.get(13)?,
            cwe: row.get(14)?,
            path_json: row.get(15)?,
            evidence: row.get(16)?,
            resolution_detail: row.get(17)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    fn file<'a>(path: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile {
            relative_path: path,
            language: "Python",
            content,
            content_hash: "h",
        }
    }

    #[test]
    fn tracks_request_arg_to_os_system_as_unsanitized_dataflow() {
        let py = "import os\ndef handler():\n    name = request.args.get('name')\n    cmd = 'echo ' + name\n    os.system(cmd)\n";
        let flows = analyze_python(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.confidence_rung, RUNG_VERIFIED_DATAFLOW);
        assert!(!f.sanitized, "unsanitized → a real command-injection flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert_eq!(f.source_symbol.as_deref(), Some("request.args"));
        assert_eq!(f.sink_symbol.as_deref(), Some("os.system"));
        assert!(
            f.confidence_rung < RUNG_CONFIRMED,
            "static analysis never reaches rung 5"
        );
    }

    #[test]
    fn sanitized_value_is_recorded_as_mitigated_not_vulnerable() {
        let py = "import os, shlex\ndef handler():\n    name = request.args.get('name')\n    safe = shlex.quote(name)\n    cmd = 'echo ' + safe\n    os.system(cmd)\n";
        let flows = analyze_python(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        assert!(
            flows[0].sanitized,
            "shlex.quote sanitizes the tracked value"
        );
        assert_eq!(flows[0].sanitizer_evidence.as_deref(), Some("shlex.quote"));
    }

    #[test]
    fn inline_sanitizer_in_sink_arg_is_detected() {
        let py = "import os, shlex\ndef h():\n    x = request.args.get('x')\n    os.system(shlex.quote(x))\n";
        let flows = analyze_python(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        assert!(flows[0].sanitized);
    }

    #[test]
    fn untainted_sink_produces_no_flow() {
        let py = "import os\ndef h():\n    os.system('ls -la')\n";
        assert!(
            analyze_python(&[file("app.py", py)]).is_empty(),
            "a constant command is not a flow"
        );
    }

    #[test]
    fn source_and_sink_without_connection_produce_no_tracked_flow() {
        let py = "import os\ndef h():\n    name = request.args.get('name')\n    other = 'ls'\n    os.system(other)\n";
        assert!(
            analyze_python(&[file("app.py", py)]).is_empty(),
            "no tracked taint → no rung-4 flow"
        );
    }

    #[test]
    fn taint_does_not_leak_between_unrelated_functions() {
        // `x` is tainted in `a` but undefined in `b`; the sink in `b` must not see it.
        let py = "import os\ndef a():\n    x = request.args.get('x')\n    return x\ndef b():\n    os.system(x)\n";
        assert!(
            analyze_python(&[file("app.py", py)]).is_empty(),
            "function scopes are isolated"
        );
    }

    #[test]
    fn subprocess_list_without_shell_is_safe_argument_vector() {
        let py = "import subprocess\ndef h():\n    x = request.args.get('x')\n    subprocess.run(['ls', x])\n";
        assert!(
            analyze_python(&[file("app.py", py)]).is_empty(),
            "an argument vector (no shell=True) is not command injection"
        );
    }

    #[test]
    fn subprocess_with_shell_true_is_a_flow() {
        let py = "import subprocess\ndef h():\n    x = request.args.get('x')\n    subprocess.call('ls ' + x, shell=True)\n";
        let flows = analyze_python(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        assert!(!flows[0].sanitized);
        assert_eq!(flows[0].cwe.as_deref(), Some("CWE-78"));
    }

    #[test]
    fn sanitizer_on_a_different_variable_does_not_sanitize_the_tainted_one() {
        // shlex.quote wraps `y`, but the TAINTED value `x` reaches the sink raw.
        let py = "import os, shlex\ndef h():\n    x = request.args.get('x')\n    y = 'safe'\n    os.system(shlex.quote(y) + x)\n";
        let flows = analyze_python(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        assert!(
            !flows[0].sanitized,
            "the sanitizer applies to y, not the tainted x"
        );
        assert_eq!(flows[0].tainted_symbol.as_deref(), Some("x"));
    }

    // ---- Stage 5.2: additional sinks ----

    #[test]
    fn sql_string_concatenation_is_cwe_89() {
        let py = "def h():\n    uid = request.args.get('id')\n    q = 'SELECT * FROM users WHERE id = ' + uid\n    cursor.execute(q)\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("sql flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert!(!f.sanitized, "concatenated query is injectable");
    }

    #[test]
    fn sql_parameterized_query_is_safe() {
        let py = "def h():\n    uid = request.args.get('id')\n    cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("sql flow");
        assert!(
            f.sanitized,
            "a bound/parameterized value is not SQL injection"
        );
    }

    #[test]
    fn dynamic_eval_of_request_is_cwe_94() {
        let py = "def h():\n    expr = request.args.get('expr')\n    eval(expr)\n";
        let flows = analyze_python(&[file("d.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "dynamic_code")
            .expect("eval flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-94"));
        assert!(!f.sanitized);
    }

    #[test]
    fn pickle_loads_of_request_is_cwe_502() {
        let py = "def h():\n    blob = request.data\n    pickle.loads(blob)\n";
        let flows = analyze_python(&[file("d.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "deserialization")
            .expect("deser flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-502"));
        assert!(!f.sanitized);
    }

    #[test]
    fn open_of_request_path_is_cwe_22_unless_basename() {
        let vuln = "def h():\n    fn = request.args.get('f')\n    open(fn)\n";
        let f = analyze_python(&[file("p.py", vuln)]);
        let fv = f
            .iter()
            .find(|f| f.sink_kind == "filesystem")
            .expect("fs flow");
        assert_eq!(fv.cwe.as_deref(), Some("CWE-22"));
        assert!(!fv.sanitized);

        let safe = "def h():\n    fn = request.args.get('f')\n    open(secure_filename(fn))\n";
        let fs = analyze_python(&[file("p.py", safe)]);
        assert!(
            fs.iter()
                .find(|f| f.sink_kind == "filesystem")
                .unwrap()
                .sanitized,
            "secure_filename mitigates"
        );
    }

    #[test]
    fn tainted_name_inside_a_string_literal_is_not_a_false_flow() {
        // The tainted var is `cmd`; the sink's string literal also contains the
        // word "cmd" but that is not a reference.
        let py = "def h():\n    cmd = request.args.get('x')\n    os.system('run cmd please')\n";
        assert!(
            analyze_python(&[file("a.py", py)]).is_empty(),
            "string-literal word is not a taint reference"
        );
    }

    // ---- Stage 5.3 correctness: sink-specific sanitizers + SQL bind evidence ----

    #[test]
    fn command_sanitizer_does_not_sanitize_a_sql_flow() {
        // shlex.quote neutralizes SHELL metacharacters; it does nothing for SQL.
        let py = "def h():\n    uid = request.args.get('id')\n    safe = shlex.quote(uid)\n    q = 'SELECT * FROM t WHERE id = ' + safe\n    cursor.execute(q)\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("sql flow");
        assert!(
            !f.sanitized,
            "a command escaper must not mitigate SQL injection"
        );
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
    }

    #[test]
    fn command_sanitizer_does_not_sanitize_a_filesystem_flow() {
        let py =
            "def h():\n    p = request.args.get('p')\n    safe = shlex.quote(p)\n    open(safe)\n";
        let flows = analyze_python(&[file("f.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "filesystem")
            .expect("fs flow");
        assert!(!f.sanitized, "shlex.quote does not mitigate path traversal");
    }

    #[test]
    fn bare_user_controlled_query_is_unsanitized() {
        // The whole query string is user-controlled → injection, not parameterized.
        let py = "def h():\n    q = request.args.get('q')\n    cursor.execute(q)\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("sql flow");
        assert!(
            !f.sanitized,
            "a user-controlled query is not 'parameterized'"
        );
    }

    #[test]
    fn parameterized_without_placeholder_is_not_falsely_mitigated() {
        // Params present but NO placeholder in the query and the tainted value is
        // concatenated → must not be treated as bound/mitigated.
        let py = "def h():\n    uid = request.args.get('id')\n    cursor.execute('SELECT ' + uid, (1,))\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("sql flow");
        assert!(
            !f.sanitized,
            "a concatenated value is injected even if other params exist"
        );
    }

    #[test]
    fn taint_clears_when_reassigned_to_a_clean_value() {
        // `x` is reassigned to a constant before the sink → no longer tainted.
        let py = "def h():\n    x = request.args.get('x')\n    x = 'constant'\n    os.system(x)\n";
        assert!(
            analyze_python(&[file("a.py", py)]).is_empty(),
            "reassignment to a clean value clears taint"
        );
    }

    #[test]
    fn tainted_name_inside_an_rhs_string_is_not_propagated() {
        // `name` is tainted; `y`'s RHS merely mentions "name" inside a string.
        let py = "def h():\n    name = request.args.get('x')\n    y = 'name is nice'\n    os.system(y)\n";
        assert!(
            analyze_python(&[file("a.py", py)]).is_empty(),
            "a var name inside a string literal is not a taint reference"
        );
    }

    // ---- Stage 5.3: JS/TS taint ----

    fn jsfile<'a>(path: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile {
            relative_path: path,
            language: "JavaScript",
            content,
            content_hash: "h",
        }
    }

    #[test]
    fn js_req_query_to_exec_is_cwe_78() {
        let js = "const cp = require('child_process');\nfunction handler(req, res) {\n  const name = req.query.name;\n  const cmd = 'ping ' + name;\n  cp.exec(cmd);\n}\n";
        let flows = analyze_js(&[jsfile("app.js", js)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "os_command")
            .expect("cmd flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert_eq!(f.source_symbol.as_deref(), Some("req.query"));
        assert_eq!(f.language, "JavaScript");
    }

    #[test]
    fn js_eval_of_req_body_is_cwe_94() {
        let js = "function h(req, res) {\n  const code = req.body.code;\n  eval(code);\n}\n";
        let flows = analyze_js(&[jsfile("e.js", js)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "dynamic_code")
            .expect("eval flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-94"));
    }

    #[test]
    fn js_function_scopes_are_isolated() {
        let js =
            "function a(req) {\n  const x = req.query.x;\n}\nfunction b() {\n  cp.exec(x);\n}\n";
        assert!(
            analyze_js(&[jsfile("s.js", js)]).is_empty(),
            "taint does not leak across JS functions"
        );
    }

    #[test]
    fn js_taint_clears_on_reassignment() {
        let js = "function h(req) {\n  let x = req.query.x;\n  x = 'safe';\n  cp.exec(x);\n}\n";
        assert!(analyze_js(&[jsfile("r.js", js)]).is_empty());
    }

    #[test]
    fn js_fs_path_is_cwe_22_unless_basename() {
        let vuln = "function h(req) {\n  const p = req.query.p;\n  fs.readFile(p);\n}\n";
        let fv = analyze_js(&[jsfile("p.js", vuln)]);
        let f = fv
            .iter()
            .find(|f| f.sink_kind == "filesystem")
            .expect("fs flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-22"));
        assert!(!f.sanitized);

        let safe =
            "function h(req) {\n  const p = req.query.p;\n  fs.readFile(path.basename(p));\n}\n";
        let fs2 = analyze_js(&[jsfile("p.js", safe)]);
        assert!(
            fs2.iter()
                .find(|f| f.sink_kind == "filesystem")
                .unwrap()
                .sanitized,
            "basename mitigates"
        );
    }

    #[test]
    fn js_constant_command_is_not_a_flow() {
        let js = "function h() {\n  cp.exec('ls -la');\n}\n";
        assert!(analyze_js(&[jsfile("c.js", js)]).is_empty());
    }

    // ---- Stage 5.3: Go + Java taint ----

    fn gofile<'a>(path: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile {
            relative_path: path,
            language: "Go",
            content,
            content_hash: "h",
        }
    }
    fn javafile<'a>(path: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile {
            relative_path: path,
            language: "Java",
            content,
            content_hash: "h",
        }
    }

    #[test]
    fn go_formvalue_to_exec_command_is_cwe_78() {
        let go = "func handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue(\"name\")\n\texec.Command(\"sh\", \"-c\", name)\n}\n";
        let flows = analyze_go(&[gofile("h.go", go)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "os_command")
            .expect("go cmd flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert_eq!(f.source_symbol.as_deref(), Some("r.FormValue"));
        assert_eq!(f.language, "Go");
    }

    #[test]
    fn go_query_get_to_sql_concat_is_cwe_89() {
        let go = "func h(r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\tdb.Query(\"SELECT * FROM t WHERE id = \" + id)\n}\n";
        let flows = analyze_go(&[gofile("q.go", go)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("go sql flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert!(!f.sanitized);
    }

    #[test]
    fn go_function_scopes_are_isolated() {
        let go = "func a(r *http.Request) {\n\tx := r.FormValue(\"x\")\n}\nfunc b() {\n\texec.Command(x)\n}\n";
        assert!(
            analyze_go(&[gofile("s.go", go)]).is_empty(),
            "taint does not leak across Go functions"
        );
    }

    #[test]
    fn java_get_parameter_to_runtime_exec_is_cwe_78() {
        let java = "public class H {\n  public void handle(HttpServletRequest request) {\n    String cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(cmd);\n  }\n}\n";
        let flows = analyze_java(&[javafile("H.java", java)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "os_command")
            .expect("java cmd flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert_eq!(f.source_symbol.as_deref(), Some("request.getParameter"));
        assert_eq!(f.language, "Java");
    }

    #[test]
    fn java_statement_execute_concat_is_cwe_89() {
        let java = "public class H {\n  public void q(HttpServletRequest request, Statement st) throws Exception {\n    String id = request.getParameter(\"id\");\n    st.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n  }\n}\n";
        let flows = analyze_java(&[javafile("H.java", java)]);
        let f = flows
            .iter()
            .find(|f| f.sink_kind == "sql_query")
            .expect("java sql flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert!(!f.sanitized);
    }

    #[test]
    fn java_method_scopes_are_isolated() {
        let java = "public class H {\n  public void a(HttpServletRequest request) {\n    String x = request.getParameter(\"x\");\n  }\n  public void b() {\n    Runtime.getRuntime().exec(x);\n  }\n}\n";
        assert!(
            analyze_java(&[javafile("H.java", java)]).is_empty(),
            "taint does not leak across Java methods"
        );
    }

    #[test]
    fn request_in_comment_or_string_is_not_a_source() {
        let py = "import os\ndef h():\n    # name = request.args.get('x')\n    cmd = 'request.args'\n    os.system(cmd)\n";
        assert!(analyze_python(&[file("app.py", py)]).is_empty());
    }

    /// Measured precision/recall on a small LABELED fixture set (3 vulnerable,
    /// 3 secure). Reports actual counts — not fabricated metrics.
    #[test]
    fn precision_recall_on_labeled_fixtures() {
        let vuln: Vec<&str> = vec![
            "def a():\n x = request.args.get('x')\n os.system('ping ' + x)\n",
            "def b():\n q = request.form['q']\n cmd = 'grep ' + q\n subprocess.call(cmd)\n",
            "def c():\n v = request.values.get('v')\n os.popen('cat ' + v)\n",
        ];
        let secure: Vec<&str> = vec![
            "def d():\n x = request.args.get('x')\n os.system(shlex.quote(x))\n",
            "def e():\n os.system('uptime')\n",
            "def f():\n x = request.args.get('x')\n os.system('whoami')\n",
        ];
        let is_detected = |src: &str| {
            analyze_python(&[file("f.py", src)])
                .iter()
                .any(|f| f.confidence_rung == RUNG_VERIFIED_DATAFLOW && !f.sanitized)
        };
        let tp = vuln.iter().filter(|s| is_detected(s)).count();
        let fn_ = vuln.len() - tp;
        let fp = secure.iter().filter(|s| is_detected(s)).count();
        let tn = secure.len() - fp;
        assert_eq!(
            (tp, fp, fn_, tn),
            (3, 0, 0, 3),
            "measured confusion matrix on the fixture set"
        );
        let precision = tp as f64 / (tp + fp) as f64;
        let recall = tp as f64 / (tp + fn_) as f64;
        assert!((precision - 1.0).abs() < 1e-9 && (recall - 1.0).abs() < 1e-9);
    }

    // ---- Stage 5.4: per-function taint summaries ----

    #[test]
    fn summary_records_parameter_reaching_a_command_sink() {
        let py = "def run(cmd):\n    os.system(cmd)\n";
        let summaries = summarize_python(&[file("a.py", py)]);
        let s = summaries
            .iter()
            .find(|s| s.function_name == "run")
            .expect("run");
        assert_eq!(s.params, vec!["cmd".to_string()]);
        assert_eq!(s.param_sinks.len(), 1);
        let ps = &s.param_sinks[0];
        assert_eq!(ps.param_index, 0);
        assert_eq!(ps.param_name, "cmd");
        assert_eq!(ps.sink_kind, "os_command");
        assert_eq!(ps.cwe, "CWE-78");
        assert!(!ps.sanitized);
    }

    #[test]
    fn summary_attributes_the_correct_positional_parameter() {
        // Only the SECOND parameter reaches the sink.
        let py = "def run(safe, danger):\n    os.system(danger)\n";
        let summaries = summarize_python(&[file("a.py", py)]);
        let s = &summaries[0];
        assert_eq!(s.param_sinks.len(), 1);
        assert_eq!(s.param_sinks[0].param_index, 1);
        assert_eq!(s.param_sinks[0].param_name, "danger");
    }

    #[test]
    fn summary_records_parameter_flowing_to_return() {
        let py = "def tag(x):\n    y = 'v' + x\n    return y\n";
        let summaries = summarize_python(&[file("a.py", py)]);
        let s = &summaries[0];
        assert_eq!(s.param_returns, vec![0]);
        assert!(s.param_sinks.is_empty(), "no sink in this function");
    }

    #[test]
    fn summary_marks_sanitized_parameter_as_mitigated() {
        let py = "def run(cmd):\n    os.system(shlex.quote(cmd))\n";
        let summaries = summarize_python(&[file("a.py", py)]);
        let ps = &summaries[0].param_sinks[0];
        assert!(
            ps.sanitized,
            "an applicable inline sanitizer mitigates the param flow"
        );
        assert_eq!(ps.sanitizer_evidence.as_deref(), Some("shlex.quote"));
    }

    #[test]
    fn summary_has_no_param_flow_when_parameter_is_unused_or_cleared() {
        let unused = "def run(cmd):\n    os.system('ls')\n";
        assert!(summarize_python(&[file("a.py", unused)])[0]
            .param_sinks
            .is_empty());
        // Reassigned to a constant before the sink → taint cleared, no param flow.
        let cleared = "def run(cmd):\n    cmd = 'ls'\n    os.system(cmd)\n";
        let s = &summarize_python(&[file("a.py", cleared)])[0];
        assert!(
            s.param_sinks.is_empty(),
            "reassignment to a clean value clears the param taint"
        );
    }

    #[test]
    fn summary_parameter_scopes_do_not_leak_between_functions() {
        let py = "def a(cmd):\n    pass\ndef b():\n    os.system(cmd)\n";
        let summaries = summarize_python(&[file("a.py", py)]);
        let a = summaries
            .iter()
            .find(|s| s.function_name == "a")
            .expect("a");
        let b = summaries
            .iter()
            .find(|s| s.function_name == "b")
            .expect("b");
        assert!(a.param_sinks.is_empty(), "a's param `cmd` is never used");
        assert!(
            b.param_sinks.is_empty(),
            "b has no params and cannot see a's `cmd`"
        );
    }

    #[test]
    fn summary_parses_multiline_signature_parameters() {
        let py = "def run(\n    first,\n    second,\n):\n    os.system(second)\n";
        let summaries = summarize_python(&[file("a.py", py)]);
        let s = &summaries[0];
        assert_eq!(s.params, vec!["first".to_string(), "second".to_string()]);
        assert_eq!(s.param_sinks.len(), 1);
        assert_eq!(
            s.param_sinks[0].param_index, 1,
            "the second param reaches the sink"
        );
    }

    #[test]
    fn summary_handles_annotations_defaults_and_varargs_in_params() {
        let py = "def run(a: int, b = 5, *args, **kwargs):\n    pass\n";
        let s = &summarize_python(&[file("a.py", py)])[0];
        assert_eq!(
            s.params,
            vec![
                "a".to_string(),
                "b".to_string(),
                "args".to_string(),
                "kwargs".to_string()
            ]
        );
    }

    #[test]
    fn js_summary_records_function_and_arrow_param_sinks() {
        let decl = "function run(cmd) {\n  cp.exec(cmd);\n}\n";
        let s = &summarize_js(&[jsfile("a.js", decl)])[0];
        assert_eq!(s.params, vec!["cmd".to_string()]);
        assert_eq!(s.param_sinks.len(), 1);
        assert_eq!(s.param_sinks[0].param_index, 0);
        assert_eq!(s.param_sinks[0].sink_kind, "os_command");

        let arrow = "const run = (safe, cmd) => {\n  cp.exec(cmd);\n};\n";
        let a = &summarize_js(&[jsfile("b.js", arrow)])[0];
        assert_eq!(a.function_name, "run");
        assert_eq!(a.params, vec!["safe".to_string(), "cmd".to_string()]);
        assert_eq!(
            a.param_sinks[0].param_index, 1,
            "only the 2nd arrow param reaches the sink"
        );
    }

    #[test]
    fn js_summary_records_param_return() {
        let js = "function tag(x) {\n  const y = x + '!';\n  return y;\n}\n";
        let s = &summarize_js(&[jsfile("a.js", js)])[0];
        assert_eq!(s.param_returns, vec![0]);
    }

    #[test]
    fn go_summary_attributes_param_by_first_identifier() {
        let go = "func run(w http.ResponseWriter, name string) {\n\texec.Command(name)\n}\n";
        let s = &summarize_go(&[gofile("h.go", go)])[0];
        assert_eq!(s.params, vec!["w".to_string(), "name".to_string()]);
        assert_eq!(s.param_sinks.len(), 1);
        assert_eq!(s.param_sinks[0].param_index, 1);
        assert_eq!(s.param_sinks[0].sink_kind, "os_command");
    }

    #[test]
    fn java_summary_attributes_param_by_last_identifier_and_handles_generics() {
        let java = "public class H {\n  public void run(Map<String, Integer> m, String cmd) {\n    Runtime.getRuntime().exec(cmd);\n  }\n}\n";
        let s = &summarize_java(&[javafile("H.java", java)])[0];
        assert_eq!(s.function_name, "run");
        assert_eq!(
            s.params,
            vec!["m".to_string(), "cmd".to_string()],
            "generic comma must not split a param"
        );
        assert_eq!(s.param_sinks.len(), 1);
        assert_eq!(s.param_sinks[0].param_index, 1);
        assert_eq!(s.param_sinks[0].param_name, "cmd");
    }

    // ---- Stage 5.4: interprocedural stitching ----

    #[test]
    fn interprocedural_source_through_call_to_sink_is_rung4() {
        let py = "def handler():\n    name = request.args.get('n')\n    run_cmd(name)\ndef run_cmd(cmd):\n    os.system(cmd)\n";
        let flows = interprocedural_flows(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.confidence_rung, RUNG_VERIFIED_DATAFLOW);
        assert_eq!(f.source_symbol.as_deref(), Some("request.args"));
        assert_eq!(f.sink_symbol.as_deref(), Some("os.system"));
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert!(f.path_json.as_deref().unwrap().contains("run_cmd"));
    }

    #[test]
    fn interprocedural_flow_crosses_files() {
        let a = SourceFile {
            relative_path: "a.py",
            language: "Python",
            content: "def handler():\n    name = request.args.get('n')\n    sink_it(name)\n",
            content_hash: "ha",
        };
        let b = SourceFile {
            relative_path: "b.py",
            language: "Python",
            content: "def sink_it(cmd):\n    os.system(cmd)\n",
            content_hash: "hb",
        };
        let flows = interprocedural_flows(&[a, b]);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].source_relative_path, "a.py");
        assert_eq!(flows[0].sink_relative_path, "b.py");
    }

    #[test]
    fn interprocedural_follows_a_two_level_call_chain() {
        let py = "def handler():\n    x = request.args.get('x')\n    a(x)\ndef a(p):\n    b(p)\ndef b(q):\n    os.system(q)\n";
        let flows = interprocedural_flows(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].sink_symbol.as_deref(), Some("os.system"));
        let path = flows[0].path_json.as_deref().unwrap();
        assert!(path.contains("\"call\":\"a\""), "path records the a() hop");
        assert!(path.contains("\"call\":\"b\""), "path records the b() hop");
    }

    #[test]
    fn interprocedural_respects_the_call_depth_bound() {
        // handler → a → b → c → d(sink): the sink sits one level beyond the bound.
        let py = "def handler():\n    x = request.args.get('x')\n    a(x)\ndef a(p):\n    b(p)\ndef b(q):\n    c(q)\ndef c(r):\n    d(r)\ndef d(s):\n    os.system(s)\n";
        assert!(
            interprocedural_flows(&[file("app.py", py)]).is_empty(),
            "a chain deeper than MAX_CALL_DEPTH is not followed to a rung-4 flow"
        );
    }

    #[test]
    fn interprocedural_ambiguous_callee_is_never_resolved() {
        // Two functions named run_cmd → the call is ambiguous → no false flow.
        let a = SourceFile { relative_path: "a.py", language: "Python", content: "def handler():\n    name = request.args.get('n')\n    run_cmd(name)\ndef run_cmd(cmd):\n    os.system(cmd)\n", content_hash: "ha" };
        let b = SourceFile {
            relative_path: "b.py",
            language: "Python",
            content: "def run_cmd(other):\n    print(other)\n",
            content_hash: "hb",
        };
        assert!(
            interprocedural_flows(&[a, b]).is_empty(),
            "a duplicate-name callee is ambiguous and must not resolve to a rung-4 flow"
        );
    }

    #[test]
    fn interprocedural_unresolved_callee_produces_no_flow() {
        let py = "def handler():\n    name = request.args.get('n')\n    external_lib(name)\n";
        assert!(interprocedural_flows(&[file("app.py", py)]).is_empty());
    }

    #[test]
    fn interprocedural_sanitized_callee_sink_is_not_a_flow() {
        let py = "def handler():\n    x = request.args.get('x')\n    run(x)\ndef run(c):\n    os.system(shlex.quote(c))\n";
        assert!(
            interprocedural_flows(&[file("app.py", py)]).is_empty(),
            "a sink the callee sanitizes is mitigated, not a reported flow"
        );
    }

    #[test]
    fn interprocedural_recursion_terminates_without_false_flow() {
        let py = "def handler():\n    x = request.args.get('x')\n    loop(x)\ndef loop(p):\n    loop(p)\n";
        assert!(interprocedural_flows(&[file("app.py", py)]).is_empty());
    }

    #[test]
    fn interprocedural_resolution_does_not_cross_languages() {
        // A JS function named `run` must not make the Python `run` ambiguous.
        let py = SourceFile { relative_path: "a.py", language: "Python", content: "def handler():\n    x = request.args.get('x')\n    run(x)\ndef run(c):\n    os.system(c)\n", content_hash: "ha" };
        let js = SourceFile {
            relative_path: "b.js",
            language: "JavaScript",
            content: "function run(c) {\n  cp.exec(c);\n}\n",
            content_hash: "hb",
        };
        let flows = interprocedural_flows(&[py, js]);
        assert_eq!(
            flows.len(),
            1,
            "the Python call resolves within its own language family"
        );
        assert_eq!(flows[0].language, "Python");
    }

    #[test]
    fn return_propagation_helper_reads_and_returns_untrusted_value() {
        // get_input() reads the source and returns it; handler sinks the result.
        let py = "def get_input():\n    return request.args.get('x')\ndef handler():\n    v = get_input()\n    os.system(v)\n";
        let flows = return_propagated_flows(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.sink_symbol.as_deref(), Some("os.system"));
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert!(f.source_symbol.as_deref().unwrap().contains("get_input"));
    }

    #[test]
    fn return_propagation_requires_a_sink_on_the_returned_value() {
        // The returned value is never sunk → no flow.
        let py = "def get_input():\n    return request.args.get('x')\ndef handler():\n    v = get_input()\n    log(v)\n";
        assert!(return_propagated_flows(&[file("app.py", py)]).is_empty());
    }

    #[test]
    fn return_propagation_ambiguous_helper_is_not_seeded() {
        // Two get_input definitions → ambiguous → the caller's result is not tainted.
        let a = SourceFile { relative_path: "a.py", language: "Python", content: "def get_input():\n    return request.args.get('x')\ndef handler():\n    v = get_input()\n    os.system(v)\n", content_hash: "ha" };
        let b = SourceFile {
            relative_path: "b.py",
            language: "Python",
            content: "def get_input():\n    return 'safe'\n",
            content_hash: "hb",
        };
        assert!(
            return_propagated_flows(&[a, b]).is_empty(),
            "an ambiguous source-returning helper must not seed a flow"
        );
    }

    #[test]
    fn return_propagation_crosses_files() {
        let a = SourceFile {
            relative_path: "h.py",
            language: "Python",
            content:
                "import helpers\ndef handler():\n    v = helpers.read_input()\n    os.system(v)\n",
            content_hash: "ha",
        };
        let b = SourceFile {
            relative_path: "helpers.py",
            language: "Python",
            content: "def read_input():\n    return request.args.get('x')\n",
            content_hash: "hb",
        };
        let flows = return_propagated_flows(&[a, b]);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].sink_relative_path, "h.py");
        assert!(flows[0]
            .source_symbol
            .as_deref()
            .unwrap()
            .contains("read_input"));
    }

    #[test]
    fn interprocedural_js_cross_function_flow() {
        let js = "function handler(req, res) {\n  const name = req.query.name;\n  runIt(name);\n}\nfunction runIt(cmd) {\n  cp.exec(cmd);\n}\n";
        let flows = interprocedural_flows(&[jsfile("app.js", js)]);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].sink_symbol.as_deref(), Some("cp.exec"));
        assert_eq!(flows[0].cwe.as_deref(), Some("CWE-78"));
    }

    // ---- cross-boundary (Stage 5.4 item 5) ----

    fn rest_boundary(src_path: &str, line: i64, target: &str) -> ResolvedBoundary {
        ResolvedBoundary {
            category: "rest".to_string(),
            source_relative_path: src_path.to_string(),
            source_line: Some(line),
            call_symbol: None,
            target_relative_path: Some("server.py".to_string()),
            target_identity: target.to_string(),
            trust_boundary: "client_to_server".to_string(),
        }
    }

    #[test]
    fn untrusted_value_into_a_resolved_rest_boundary_is_a_rung3_crossing() {
        let js =
            "function handler(req, res) {\n  const target = req.query.url;\n  fetch(target);\n}\n";
        let b = vec![rest_boundary("app.js", 3, "/proxy")];
        let flows = cross_boundary_flows(&[jsfile("app.js", js)], &b);
        assert_eq!(flows.len(), 1, "one resolved crossing");
        let f = &flows[0];
        assert_eq!(
            f.confidence_rung, RUNG_POTENTIAL,
            "boundary crossing is rung-3, never rung-4"
        );
        assert_eq!(f.sink_kind, "rest_boundary_egress");
        assert_eq!(f.sink_symbol.as_deref(), Some("/proxy"));
        assert_eq!(f.sink_relative_path, "server.py");
        assert_eq!(f.source_symbol.as_deref(), Some("req.query"));
        assert!(!f.sanitized);
        assert_eq!(
            f.cwe, None,
            "a boundary egress is not claimed as a specific CWE"
        );
        assert!(f
            .path_json
            .as_deref()
            .unwrap()
            .contains("\"resolution\":\"resolved\""));
    }

    #[test]
    fn no_resolved_boundary_means_no_crossing_is_reported() {
        // The DB layer passes ONLY resolved edges; an ambiguous / unresolved /
        // candidate edge is filtered out and never reaches the propagator.
        let js =
            "function handler(req, res) {\n  const target = req.query.url;\n  fetch(target);\n}\n";
        let flows = cross_boundary_flows(&[jsfile("app.js", js)], &[]);
        assert!(
            flows.is_empty(),
            "no resolved boundary ⇒ no crossing, even with a live untrusted value"
        );
    }

    #[test]
    fn a_resolved_boundary_with_no_untrusted_value_is_not_a_crossing() {
        let js = "function handler(req, res) {\n  fetch('https://example.com/health');\n}\n";
        let b = vec![rest_boundary("app.js", 2, "/health")];
        let flows = cross_boundary_flows(&[jsfile("app.js", js)], &b);
        assert!(
            flows.is_empty(),
            "a constant argument carries no taint across the boundary"
        );
    }

    #[test]
    fn a_sanitized_value_crossing_a_boundary_is_not_reported() {
        // `int(...)` sanitizes the value before it reaches the boundary call.
        let py = "def h():\n raw = request.args.get('id')\n x = int(raw)\n call_service(x)\n";
        let b = vec![ResolvedBoundary {
            category: "rest".to_string(),
            source_relative_path: "client.py".to_string(),
            source_line: Some(4),
            call_symbol: None,
            target_relative_path: Some("server.py".to_string()),
            target_identity: "/svc".to_string(),
            trust_boundary: "client_to_server".to_string(),
        }];
        let flows = cross_boundary_flows(&[file("client.py", py)], &b);
        assert!(
            flows.is_empty(),
            "a sanitized value is not an untrusted crossing"
        );
    }

    #[test]
    fn ffi_boundary_matches_by_native_target_symbol() {
        // Go cgo: the edge line is the `import "C"` / preamble, not the call, so an
        // FFI boundary is matched by the invoked native symbol instead.
        let go = "func handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue(\"n\")\n\tC.process(name)\n}\n";
        let b = vec![ResolvedBoundary {
            category: "ffi".to_string(),
            source_relative_path: "main.go".to_string(),
            source_line: None,
            call_symbol: Some("process".to_string()),
            target_relative_path: Some("native.c".to_string()),
            target_identity: "process".to_string(),
            trust_boundary: "managed_to_native".to_string(),
        }];
        let flows = cross_boundary_flows(&[gofile("main.go", go)], &b);
        assert_eq!(
            flows.len(),
            1,
            "untrusted value into a resolved native call"
        );
        assert_eq!(flows[0].confidence_rung, RUNG_POTENTIAL);
        assert_eq!(flows[0].sink_kind, "ffi_boundary_egress");
        assert_eq!(flows[0].sink_relative_path, "native.c");
    }

    #[test]
    fn cross_boundary_never_emits_rung4_or_rung5() {
        let js = "function handler(req, res) {\n  const target = req.query.url;\n  fetch(target);\n  post(target);\n}\n";
        let b = vec![
            rest_boundary("app.js", 3, "/a"),
            rest_boundary("app.js", 4, "/b"),
        ];
        let flows = cross_boundary_flows(&[jsfile("app.js", js)], &b);
        assert_eq!(flows.len(), 2);
        assert!(
            flows.iter().all(|f| f.confidence_rung == RUNG_POTENTIAL),
            "a boundary-crossing value is never promoted to verified/confirmed"
        );
    }

    #[test]
    fn cross_boundary_terminates_and_is_bounded_on_many_boundaries_one_site() {
        // Many resolved boundaries pinned to the same call site must not loop and
        // must collapse to one crossing per (site, boundary) — no runaway output.
        let js =
            "function handler(req, res) {\n  const target = req.query.url;\n  fetch(target);\n}\n";
        let mut b = Vec::new();
        for _ in 0..50 {
            b.push(rest_boundary("app.js", 3, "/proxy"));
        }
        let flows = cross_boundary_flows(&[jsfile("app.js", js)], &b);
        // 50 identical resolved edges on one site collapse to the distinct crossing.
        assert_eq!(
            flows.len(),
            1,
            "duplicate boundaries on one site do not multiply output"
        );
    }

    #[test]
    fn persist_and_list_round_trip_is_run_scoped() {
        let db = Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');",
            )
            .unwrap();
        let py = "def h():\n x = request.args.get('x')\n os.system('ping ' + x)\n";
        let flows = analyze_python(&[file("app.py", py)]);
        record_run(db.connection(), "p", "r", RUN_RUNNING, 0, 0, 0, None).unwrap();
        persist_with_record(db.connection(), "p", "r", &flows, RUN_COMPLETED, 1, 0, None).unwrap();
        persist_with_record(db.connection(), "p", "r", &flows, RUN_COMPLETED, 1, 0, None).unwrap();

        let listed = list_flows(db.connection(), "p", "r").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].confidence_rung, RUNG_VERIFIED_DATAFLOW);
        let run = load_run(db.connection(), "p", "r").unwrap().unwrap();
        assert_eq!(run.state, RUN_COMPLETED);
        assert_eq!(run.flows_found, 1);
        assert!(list_flows(db.connection(), "p", "other")
            .unwrap()
            .is_empty());

        record_run(db.connection(), "p", "r", RUN_RUNNING, 0, 0, 0, None).unwrap();
        assert_eq!(recover_interrupted(db.connection()).unwrap(), 1);
        assert_eq!(
            load_run(db.connection(), "p", "r").unwrap().unwrap().state,
            RUN_FAILED
        );
    }
}
