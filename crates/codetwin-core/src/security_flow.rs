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
use std::collections::BTreeMap;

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
pub const ANALYZER_VERSION: &str = "taint-v7";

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
                (true, Some("path reduced via basename/secure_filename".to_string()), RUNG_VERIFIED_DATAFLOW)
            } else {
                (false, None, RUNG_VERIFIED_DATAFLOW)
            }
        }
        // Unsafe deserialization: a safe loader mitigates yaml.
        "deserialization" => {
            if line.contains("SafeLoader") || line.contains("safe_load") {
                (true, Some("safe loader".to_string()), RUNG_VERIFIED_DATAFLOW)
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

/// Analyze Python files for request→command-exec data flows.
pub fn analyze_python(files: &[SourceFile]) -> Vec<SecurityFlow> {
    let source_re = Regex::new(
        r"^\s*(?P<var>[A-Za-z_]\w*)\s*=\s*request\s*\.\s*(?P<field>args|form|values|json|data|cookies|headers|files)\b",
    )
    .expect("source");
    let sanitize_re = Regex::new(
        r"^\s*(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<san>shlex\.quote|pipes\.quote|int|shlex\.split)\s*\(\s*(?P<arg>[A-Za-z_]\w*)",
    )
    .expect("sanitize");
    let assign_re = Regex::new(r"^\s*(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<rhs>.+)$").expect("assign");
    // Capture the rest of the line after the sink's `(` (a `[^)]*` class would
    // truncate at the first `)`, dropping a tainted var after a nested call such
    // as `shlex.quote(y) + x`).
    let sink_re = Regex::new(
        r"(?P<sink>os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|check_call))\s*\(\s*(?P<arg>.*)$",
    )
    .expect("sink");
    let word = Regex::new(r"[A-Za-z_]\w*").expect("word");
    let def_re = Regex::new(r"^(?P<indent>\s*)def\s+[A-Za-z_]\w*\s*\(").expect("def");
    // Additional sinks (Stage 5.2). `sink` names the matched callee.
    let sql_re = Regex::new(r"(?P<sink>\.execute|\.executemany|\.executescript|\.raw)\s*\(\s*(?P<arg>.*)$").expect("sql");
    let dyn_re = Regex::new(r"(?P<sink>\beval|\bexec)\s*\(\s*(?P<arg>.*)$").expect("dyn");
    let deser_re = Regex::new(
        r"(?P<sink>pickle\.loads?|cPickle\.loads?|yaml\.load|marshal\.loads)\s*\(\s*(?P<arg>.*)$",
    )
    .expect("deser");
    let path_re = Regex::new(
        r"(?P<sink>\bopen|os\.remove|os\.unlink|os\.rmdir|shutil\.rmtree|shutil\.copy|shutil\.move)\s*\(\s*(?P<arg>.*)$",
    )
    .expect("path");
    let extra_sinks: [(&Regex, &str, &str); 4] = [
        (&sql_re, "sql_query", "CWE-89"),
        (&dyn_re, "dynamic_code", "CWE-94"),
        (&deser_re, "deserialization", "CWE-502"),
        (&path_re, "filesystem", "CWE-22"),
    ];

    let mut flows = Vec::new();
    for file in files.iter().filter(|f| f.language == "Python") {
        let blanked = blank_py_comments(file.content);
        let lines: Vec<&str> = blanked.lines().collect();

        // Each function body is an ISOLATED taint scope; module-level code
        // (outside every function) is its own scope. A def's body never shares
        // taint with a sibling function — taint cannot leak between unrelated
        // functions.
        let mut func_ranges: Vec<(usize, usize)> = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            if let Some(caps) = def_re.captures(lines[i]) {
                let def_indent = caps["indent"].len();
                let start = i + 1;
                let mut end = lines.len();
                for (j, l) in lines.iter().enumerate().skip(start) {
                    if !l.trim().is_empty() && indent_width(l) <= def_indent {
                        end = j;
                        break;
                    }
                }
                func_ranges.push((start, end));
                i = end;
            } else {
                i += 1;
            }
        }
        // Module scope = the lines no function body covers (no overlapping scope
        // that would re-process — and cross-contaminate — function bodies).
        let mut covered = vec![false; lines.len()];
        for (s, e) in &func_ranges {
            for c in covered.iter_mut().take(*e).skip(*s) {
                *c = true;
            }
        }
        let mut scopes: Vec<Vec<usize>> =
            func_ranges.iter().map(|(s, e)| (*s..*e).collect()).collect();
        scopes.push((0..lines.len()).filter(|idx| !covered[*idx]).collect());

        for scope in scopes {
            let mut tainted: BTreeMap<String, Taint> = BTreeMap::new();
            for idx in scope {
                let line = lines[idx];
                let lineno = (idx + 1) as i64;

                if let Some(caps) = source_re.captures(line) {
                    tainted.insert(
                        caps["var"].to_string(),
                        Taint {
                            source_kind: format!("http_request_{}", &caps["field"]),
                            source_symbol: format!("request.{}", &caps["field"]),
                            source_line: lineno,
                            sanitized: false,
                            sanitizer: None,
                            string_built: false,
                        },
                    );
                    continue;
                }
                if let Some(caps) = sanitize_re.captures(line) {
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
                if let Some(caps) = sink_re.captures(line) {
                    let sink = caps["sink"].to_string();
                    let arg = blank_str_interiors(&caps["arg"]);
                    // Shell vs safe argument-vector execution: `os.system`/`os.popen`
                    // always invoke a shell; `subprocess.*` invokes a shell only
                    // with `shell=True`. A `subprocess` LIST argument without
                    // `shell=True` is an argument vector (no shell metacharacter
                    // interpretation) — a tainted element there is NOT command
                    // injection, so it is not a CWE-78 flow.
                    let is_os_shell = sink.starts_with("os.");
                    let has_shell_true =
                        line.replace(' ', "").contains("shell=True");
                    let arg_is_vector = arg.trim_start().starts_with('[');
                    let shell = is_os_shell || has_shell_true;
                    if !shell && arg_is_vector {
                        // Safe argument vector — no command-injection flow.
                    } else {
                        for m in word.find_iter(&arg) {
                            if let Some(t) = tainted.get(m.as_str()) {
                                // The sanitizer must wrap THIS tracked value to
                                // count, and a carried sanitizer only counts if it
                                // applies to a command sink (an SQL/path sanitizer
                                // would not neutralize shell injection).
                                let inline = sanitizer_wraps(&arg, m.as_str());
                                let carried = t.sanitized
                                    && t
                                        .sanitizer
                                        .as_deref()
                                        .map(|s| sanitizer_applies(s, "os_command"))
                                        .unwrap_or(false);
                                let sanitized = carried || inline.is_some();
                                let sanitizer_evidence = inline.or_else(|| t.sanitizer.clone());
                                flows.push(SecurityFlow {
                                source_relative_path: file.relative_path.to_string(),
                                source_line: Some(t.source_line),
                                source_kind: t.source_kind.clone(),
                                source_symbol: Some(t.source_symbol.clone()),
                                sink_relative_path: file.relative_path.to_string(),
                                sink_line: Some(lineno),
                                sink_kind: "os_command".to_string(),
                                sink_symbol: Some(caps["sink"].to_string()),
                                tainted_symbol: Some(m.as_str().to_string()),
                                language: "Python".to_string(),
                                source_content_hash: file.content_hash.to_string(),
                                confidence_rung: RUNG_VERIFIED_DATAFLOW,
                                sanitized,
                                sanitizer_evidence,
                                cwe: Some("CWE-78".to_string()),
                                path_json: Some(format!(
                                    "[{{\"source\":\"{}\",\"line\":{}}},{{\"sink\":\"{}\",\"line\":{}}}]",
                                    t.source_symbol, t.source_line, &caps["sink"], lineno
                                )),
                                evidence: format!(
                                    "{} value `{}` reaches {}() — tracked data flow",
                                    t.source_symbol,
                                    m.as_str(),
                                    &caps["sink"]
                                ),
                                resolution_detail: Some(if sanitized {
                                    "tainted value passes through a sanitizer before the sink (mitigated)"
                                        .to_string()
                                } else {
                                    "unsanitized tainted value reaches an OS command sink".to_string()
                                }),
                            });
                                break;
                            }
                        }
                    }
                }

                // Additional sinks: SQL (CWE-89), dynamic code (CWE-94),
                // deserialization (CWE-502), filesystem/path traversal (CWE-22).
                // A tracked tainted var reaching the sink arg is a rung-4 flow;
                // sink-specific sanitizers / parameterization mark it mitigated.
                for (re, kind, cwe) in extra_sinks {
                    if let Some(caps) = re.captures(line) {
                        let raw_arg = caps["arg"].to_string();
                        let arg = blank_str_interiors(&raw_arg);
                        let sink_symbol = caps["sink"].trim_start_matches('.').to_string();
                        for m in word.find_iter(&arg) {
                            if let Some(t) = tainted.get(m.as_str()).cloned() {
                                let (sanitized, evidence, rung) =
                                    non_command_sanitized(kind, &t, &raw_arg, m.as_str(), line);
                                flows.push(make_flow(
                                    file, "Python", &t, m.as_str(), kind, &sink_symbol, cwe, lineno,
                                    sanitized, evidence, rung,
                                ));
                                break;
                            }
                        }
                    }
                }

                // Plain propagation. The LHS is tainted when the RHS references a
                // tainted variable; it is UNTAINTED (reassigned to a clean value)
                // when the RHS references none. Variable references are read from
                // a string-interior-blanked RHS so a tainted var NAME appearing
                // inside a string literal is not a false reference.
                if let Some(caps) = assign_re.captures(line) {
                    let rhs = &caps["rhs"];
                    let rhs_code = blank_str_interiors(rhs);
                    let refs: Vec<Taint> = word
                        .find_iter(&rhs_code)
                        .filter_map(|m| tainted.get(m.as_str()).cloned())
                        .collect();
                    let var = caps["var"].to_string();
                    if let Some(first) = refs.first().cloned() {
                        let all_sanitized = refs.iter().all(|t| t.sanitized);
                        let san = refs.iter().find_map(|t| t.sanitizer.clone());
                        // The value becomes a built string if the RHS interpolates
                        // it (concatenation, f-string, %-format or .format).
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
                        // Reassigned to a value with no tainted input → taint clears.
                        tainted.remove(&var);
                    }
                }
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

/// Byte ranges of JS/TS function bodies (named functions and arrow functions),
/// brace-matched on comment+string-blanked code, so each function is an isolated
/// taint scope. Class-method shorthand is not isolated (processed in the
/// enclosing scope) — a known limitation.
fn brace_scopes(struct_code: &str, header: &Regex) -> Vec<(usize, usize)> {
    let bytes = struct_code.as_bytes();
    let mut ranges = Vec::new();
    for m in header.find_iter(struct_code) {
        let open = m.end() - 1; // the `{`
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
        ranges.push((open + 1, close));
    }
    ranges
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
    /// Assignment — must capture `var` and `rhs`.
    assign_re: Regex,
    /// Identifier token.
    word: Regex,
    /// (regex capturing `sink` + `arg`, sink_kind, cwe).
    sinks: Vec<(Regex, &'static str, &'static str)>,
    /// RHS substrings that indicate the value was built into a string.
    built_markers: Vec<&'static str>,
}

/// Shared source→sink taint engine for brace-scoped languages. Per-function
/// scope isolation (brace-matched bodies → line ownership), reassignment
/// clearing, and string-literal-safe reference scanning — identical to the
/// Python analyzer's semantics, differing only by the language spec.
fn analyze_brace_language(files: &[SourceFile], spec: &BraceLangSpec) -> Vec<SecurityFlow> {
    let mut flows = Vec::new();
    for file in files.iter().filter(|f| spec.languages.contains(&f.language)) {
        let cb = blank_js_comments(file.content);
        let struct_code = blank_str_interiors(&cb);
        let lines: Vec<&str> = cb.lines().collect();
        let mut line_start = Vec::with_capacity(lines.len());
        let mut off = 0usize;
        for l in &lines {
            line_start.push(off);
            off += l.len() + 1;
        }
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
            let mut tainted: BTreeMap<String, Taint> = BTreeMap::new();
            for li in line_idxs {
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
                                let (sanitized, evidence, rung) =
                                    non_command_sanitized(kind, &t, &raw_arg, m.as_str(), line);
                                flows.push(make_flow(
                                    file,
                                    file.language,
                                    &t,
                                    m.as_str(),
                                    kind,
                                    &sink_symbol,
                                    cwe,
                                    lineno,
                                    sanitized,
                                    evidence,
                                    rung,
                                ));
                                break;
                            }
                        }
                    }
                }

                if let Some(caps) = spec.assign_re.captures(line) {
                    let rhs = &caps["rhs"];
                    // `==` comparison (the matched `=` was the first of `==`): the
                    // RHS then starts with `=` — not an assignment.
                    if rhs.trim_start().starts_with('=') {
                        continue;
                    }
                    let rhs_code = blank_str_interiors(rhs);
                    let refs: Vec<Taint> = spec
                        .word
                        .find_iter(&rhs_code)
                        .filter_map(|m| tainted.get(m.as_str()).cloned())
                        .collect();
                    let var = caps["var"].to_string();
                    if let Some(first) = refs.first().cloned() {
                        let built = first.string_built
                            || spec.built_markers.iter().any(|mk| rhs.contains(mk));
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

/// JS/TS taint: `req`/`request`.{query,body,params,…} → exec/eval/fs/.query.
pub fn analyze_js(files: &[SourceFile]) -> Vec<SecurityFlow> {
    let spec = BraceLangSpec {
        languages: vec!["JavaScript", "TypeScript"],
        header: Regex::new(r"\bfunction\b[^{};]*?\)\s*\{|=>\s*\{").expect("js header"),
        source_re: Regex::new(
            r"(?:const|let|var)\s+(?P<var>[A-Za-z_$][\w$]*)\s*=\s*(?P<src>(?:req|request)\.(?:query|body|params|cookies|headers))\b",
        )
        .expect("js source"),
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
    };
    analyze_brace_language(files, &spec)
}

/// Go taint: `r.FormValue`/`r.URL.Query().Get`/… → exec.Command / SQL / fs.
pub fn analyze_go(files: &[SourceFile]) -> Vec<SecurityFlow> {
    let spec = BraceLangSpec {
        languages: vec!["Go"],
        header: Regex::new(r"\bfunc\b[^{}]*?\)\s*\{").expect("go header"),
        source_re: Regex::new(
            r"(?P<var>[A-Za-z_]\w*)\s*:?=\s*(?P<src>(?:r|req|request)\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get|Header\.Get))\s*\(",
        )
        .expect("go source"),
        assign_re: Regex::new(r"^\s*(?P<var>[A-Za-z_]\w*)\s*(?::=|=)\s*(?P<rhs>.+)$")
            .expect("go assign"),
        word: Regex::new(r"[A-Za-z_]\w*").expect("go word"),
        sinks: vec![
            (Regex::new(r"(?P<sink>exec\.Command|exec\.CommandContext)\s*\(\s*(?P<arg>.*)$").expect("go cmd"), "os_command", "CWE-78"),
            (Regex::new(r"(?P<sink>\.Query|\.QueryRow|\.QueryContext|\.Exec|\.ExecContext)\s*\(\s*(?P<arg>.*)$").expect("go sql"), "sql_query", "CWE-89"),
            (Regex::new(r"(?P<sink>os\.Open|os\.ReadFile|ioutil\.ReadFile|os\.Create|os\.Remove|os\.OpenFile)\s*\(\s*(?P<arg>.*)$").expect("go fs"), "filesystem", "CWE-22"),
        ],
        built_markers: vec!["+", "fmt.Sprintf"],
    };
    analyze_brace_language(files, &spec)
}

/// Java taint: `request.getParameter`/… → Runtime.exec / ProcessBuilder / JDBC / File.
pub fn analyze_java(files: &[SourceFile]) -> Vec<SecurityFlow> {
    let spec = BraceLangSpec {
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
    };
    analyze_brace_language(files, &spec)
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
        SourceFile { relative_path: path, language: "Python", content, content_hash: "h" }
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
        assert!(f.confidence_rung < RUNG_CONFIRMED, "static analysis never reaches rung 5");
    }

    #[test]
    fn sanitized_value_is_recorded_as_mitigated_not_vulnerable() {
        let py = "import os, shlex\ndef handler():\n    name = request.args.get('name')\n    safe = shlex.quote(name)\n    cmd = 'echo ' + safe\n    os.system(cmd)\n";
        let flows = analyze_python(&[file("app.py", py)]);
        assert_eq!(flows.len(), 1);
        assert!(flows[0].sanitized, "shlex.quote sanitizes the tracked value");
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
        assert!(analyze_python(&[file("app.py", py)]).is_empty(), "a constant command is not a flow");
    }

    #[test]
    fn source_and_sink_without_connection_produce_no_tracked_flow() {
        let py = "import os\ndef h():\n    name = request.args.get('name')\n    other = 'ls'\n    os.system(other)\n";
        assert!(analyze_python(&[file("app.py", py)]).is_empty(), "no tracked taint → no rung-4 flow");
    }

    #[test]
    fn taint_does_not_leak_between_unrelated_functions() {
        // `x` is tainted in `a` but undefined in `b`; the sink in `b` must not see it.
        let py = "import os\ndef a():\n    x = request.args.get('x')\n    return x\ndef b():\n    os.system(x)\n";
        assert!(analyze_python(&[file("app.py", py)]).is_empty(), "function scopes are isolated");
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
        assert!(!flows[0].sanitized, "the sanitizer applies to y, not the tainted x");
        assert_eq!(flows[0].tainted_symbol.as_deref(), Some("x"));
    }

    // ---- Stage 5.2: additional sinks ----

    #[test]
    fn sql_string_concatenation_is_cwe_89() {
        let py = "def h():\n    uid = request.args.get('id')\n    q = 'SELECT * FROM users WHERE id = ' + uid\n    cursor.execute(q)\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("sql flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert!(!f.sanitized, "concatenated query is injectable");
    }

    #[test]
    fn sql_parameterized_query_is_safe() {
        let py = "def h():\n    uid = request.args.get('id')\n    cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("sql flow");
        assert!(f.sanitized, "a bound/parameterized value is not SQL injection");
    }

    #[test]
    fn dynamic_eval_of_request_is_cwe_94() {
        let py = "def h():\n    expr = request.args.get('expr')\n    eval(expr)\n";
        let flows = analyze_python(&[file("d.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "dynamic_code").expect("eval flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-94"));
        assert!(!f.sanitized);
    }

    #[test]
    fn pickle_loads_of_request_is_cwe_502() {
        let py = "def h():\n    blob = request.data\n    pickle.loads(blob)\n";
        let flows = analyze_python(&[file("d.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "deserialization").expect("deser flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-502"));
        assert!(!f.sanitized);
    }

    #[test]
    fn open_of_request_path_is_cwe_22_unless_basename() {
        let vuln = "def h():\n    fn = request.args.get('f')\n    open(fn)\n";
        let f = analyze_python(&[file("p.py", vuln)]);
        let fv = f.iter().find(|f| f.sink_kind == "filesystem").expect("fs flow");
        assert_eq!(fv.cwe.as_deref(), Some("CWE-22"));
        assert!(!fv.sanitized);

        let safe = "def h():\n    fn = request.args.get('f')\n    open(secure_filename(fn))\n";
        let fs = analyze_python(&[file("p.py", safe)]);
        assert!(fs.iter().find(|f| f.sink_kind == "filesystem").unwrap().sanitized, "secure_filename mitigates");
    }

    #[test]
    fn tainted_name_inside_a_string_literal_is_not_a_false_flow() {
        // The tainted var is `cmd`; the sink's string literal also contains the
        // word "cmd" but that is not a reference.
        let py = "def h():\n    cmd = request.args.get('x')\n    os.system('run cmd please')\n";
        assert!(analyze_python(&[file("a.py", py)]).is_empty(), "string-literal word is not a taint reference");
    }

    // ---- Stage 5.3 correctness: sink-specific sanitizers + SQL bind evidence ----

    #[test]
    fn command_sanitizer_does_not_sanitize_a_sql_flow() {
        // shlex.quote neutralizes SHELL metacharacters; it does nothing for SQL.
        let py = "def h():\n    uid = request.args.get('id')\n    safe = shlex.quote(uid)\n    q = 'SELECT * FROM t WHERE id = ' + safe\n    cursor.execute(q)\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("sql flow");
        assert!(!f.sanitized, "a command escaper must not mitigate SQL injection");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
    }

    #[test]
    fn command_sanitizer_does_not_sanitize_a_filesystem_flow() {
        let py = "def h():\n    p = request.args.get('p')\n    safe = shlex.quote(p)\n    open(safe)\n";
        let flows = analyze_python(&[file("f.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "filesystem").expect("fs flow");
        assert!(!f.sanitized, "shlex.quote does not mitigate path traversal");
    }

    #[test]
    fn bare_user_controlled_query_is_unsanitized() {
        // The whole query string is user-controlled → injection, not parameterized.
        let py = "def h():\n    q = request.args.get('q')\n    cursor.execute(q)\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("sql flow");
        assert!(!f.sanitized, "a user-controlled query is not 'parameterized'");
    }

    #[test]
    fn parameterized_without_placeholder_is_not_falsely_mitigated() {
        // Params present but NO placeholder in the query and the tainted value is
        // concatenated → must not be treated as bound/mitigated.
        let py = "def h():\n    uid = request.args.get('id')\n    cursor.execute('SELECT ' + uid, (1,))\n";
        let flows = analyze_python(&[file("db.py", py)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("sql flow");
        assert!(!f.sanitized, "a concatenated value is injected even if other params exist");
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
        SourceFile { relative_path: path, language: "JavaScript", content, content_hash: "h" }
    }

    #[test]
    fn js_req_query_to_exec_is_cwe_78() {
        let js = "const cp = require('child_process');\nfunction handler(req, res) {\n  const name = req.query.name;\n  const cmd = 'ping ' + name;\n  cp.exec(cmd);\n}\n";
        let flows = analyze_js(&[jsfile("app.js", js)]);
        let f = flows.iter().find(|f| f.sink_kind == "os_command").expect("cmd flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert_eq!(f.source_symbol.as_deref(), Some("req.query"));
        assert_eq!(f.language, "JavaScript");
    }

    #[test]
    fn js_eval_of_req_body_is_cwe_94() {
        let js = "function h(req, res) {\n  const code = req.body.code;\n  eval(code);\n}\n";
        let flows = analyze_js(&[jsfile("e.js", js)]);
        let f = flows.iter().find(|f| f.sink_kind == "dynamic_code").expect("eval flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-94"));
    }

    #[test]
    fn js_function_scopes_are_isolated() {
        let js = "function a(req) {\n  const x = req.query.x;\n}\nfunction b() {\n  cp.exec(x);\n}\n";
        assert!(analyze_js(&[jsfile("s.js", js)]).is_empty(), "taint does not leak across JS functions");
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
        let f = fv.iter().find(|f| f.sink_kind == "filesystem").expect("fs flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-22"));
        assert!(!f.sanitized);

        let safe = "function h(req) {\n  const p = req.query.p;\n  fs.readFile(path.basename(p));\n}\n";
        let fs2 = analyze_js(&[jsfile("p.js", safe)]);
        assert!(fs2.iter().find(|f| f.sink_kind == "filesystem").unwrap().sanitized, "basename mitigates");
    }

    #[test]
    fn js_constant_command_is_not_a_flow() {
        let js = "function h() {\n  cp.exec('ls -la');\n}\n";
        assert!(analyze_js(&[jsfile("c.js", js)]).is_empty());
    }

    // ---- Stage 5.3: Go + Java taint ----

    fn gofile<'a>(path: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile { relative_path: path, language: "Go", content, content_hash: "h" }
    }
    fn javafile<'a>(path: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile { relative_path: path, language: "Java", content, content_hash: "h" }
    }

    #[test]
    fn go_formvalue_to_exec_command_is_cwe_78() {
        let go = "func handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue(\"name\")\n\texec.Command(\"sh\", \"-c\", name)\n}\n";
        let flows = analyze_go(&[gofile("h.go", go)]);
        let f = flows.iter().find(|f| f.sink_kind == "os_command").expect("go cmd flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert_eq!(f.source_symbol.as_deref(), Some("r.FormValue"));
        assert_eq!(f.language, "Go");
    }

    #[test]
    fn go_query_get_to_sql_concat_is_cwe_89() {
        let go = "func h(r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\tdb.Query(\"SELECT * FROM t WHERE id = \" + id)\n}\n";
        let flows = analyze_go(&[gofile("q.go", go)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("go sql flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert!(!f.sanitized);
    }

    #[test]
    fn go_function_scopes_are_isolated() {
        let go = "func a(r *http.Request) {\n\tx := r.FormValue(\"x\")\n}\nfunc b() {\n\texec.Command(x)\n}\n";
        assert!(analyze_go(&[gofile("s.go", go)]).is_empty(), "taint does not leak across Go functions");
    }

    #[test]
    fn java_get_parameter_to_runtime_exec_is_cwe_78() {
        let java = "public class H {\n  public void handle(HttpServletRequest request) {\n    String cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(cmd);\n  }\n}\n";
        let flows = analyze_java(&[javafile("H.java", java)]);
        let f = flows.iter().find(|f| f.sink_kind == "os_command").expect("java cmd flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert!(!f.sanitized);
        assert_eq!(f.source_symbol.as_deref(), Some("request.getParameter"));
        assert_eq!(f.language, "Java");
    }

    #[test]
    fn java_statement_execute_concat_is_cwe_89() {
        let java = "public class H {\n  public void q(HttpServletRequest request, Statement st) throws Exception {\n    String id = request.getParameter(\"id\");\n    st.executeQuery(\"SELECT * FROM t WHERE id = \" + id);\n  }\n}\n";
        let flows = analyze_java(&[javafile("H.java", java)]);
        let f = flows.iter().find(|f| f.sink_kind == "sql_query").expect("java sql flow");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert!(!f.sanitized);
    }

    #[test]
    fn java_method_scopes_are_isolated() {
        let java = "public class H {\n  public void a(HttpServletRequest request) {\n    String x = request.getParameter(\"x\");\n  }\n  public void b() {\n    Runtime.getRuntime().exec(x);\n  }\n}\n";
        assert!(analyze_java(&[javafile("H.java", java)]).is_empty(), "taint does not leak across Java methods");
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
        assert_eq!((tp, fp, fn_, tn), (3, 0, 0, 3), "measured confusion matrix on the fixture set");
        let precision = tp as f64 / (tp + fp) as f64;
        let recall = tp as f64 / (tp + fn_) as f64;
        assert!((precision - 1.0).abs() < 1e-9 && (recall - 1.0).abs() < 1e-9);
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
        assert!(list_flows(db.connection(), "p", "other").unwrap().is_empty());

        record_run(db.connection(), "p", "r", RUN_RUNNING, 0, 0, 0, None).unwrap();
        assert_eq!(recover_interrupted(db.connection()).unwrap(), 1);
        assert_eq!(load_run(db.connection(), "p", "r").unwrap().unwrap().state, RUN_FAILED);
    }
}
