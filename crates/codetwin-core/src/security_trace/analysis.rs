//! Route traces over the call graph: an execution-ordered walk from the route handler that
//! records data operations, security checks and calls in source order, then derives
//! source-only hypotheses. Hypotheses are always `potential`; only runtime evidence confirms.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use super::graph::{CallEdge, CallGraph, FnNode};
use crate::deterministic_id;
use crate::evidence_trail::{data_operations, template_matches};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TraceOptions {
    pub max_depth: usize,
    pub max_nodes: usize,
}
impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            max_depth: 10,
            max_nodes: 200,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteRef {
    pub id: String,
    pub method: String,
    pub path_template: String,
    pub framework: String,
    pub location: String,
    pub handler: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Middleware {
    pub label: String,
    /// authentication | authorization | other
    pub kind: String,
    pub location: String,
    /// route (declared on or around the route) | group | global (framework configuration)
    #[serde(default = "route_scope")]
    pub scope: String,
    /// Class an alias such as `role:admin` resolves to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
}

fn route_scope() -> String {
    "route".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TraceNode {
    pub symbol_id: String,
    pub label: String,
    /// handler | controller | service | repository | model | middleware | function
    pub layer: String,
    pub location: String,
    pub depth: usize,
    /// Product of edge confidences from the handler.
    pub path_confidence: f64,
    /// True when reached through a `candidate` edge.
    pub via_candidate: bool,
    pub call_path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DataOperation {
    pub id: String,
    pub symbol_id: String,
    pub function: String,
    /// SELECT | INSERT | UPDATE | DELETE | UNKNOWN
    pub operation: String,
    pub table: Option<String>,
    pub table_basis: String,
    pub label: String,
    pub location: String,
    pub evidence: String,
    pub provenance: String,
    pub confidence: f64,
    /// Always `candidate`: static recognition, not observed execution.
    pub status: String,
    pub mutating: bool,
    pub financial: bool,
    pub tenant_predicate: bool,
    pub owner_predicate: bool,
    pub schema_location: Option<String>,
    pub call_path: Vec<String>,
    pub seq: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecurityCheck {
    /// authorization | state_check | idempotency_check | tenant_check | ownership_check |
    /// entitlement_check | transaction | request_input | client_authorization_value |
    /// sql_string_construction
    pub kind: String,
    pub function: String,
    pub symbol_id: String,
    pub location: String,
    pub evidence: String,
    pub seq: usize,
    /// How the check governs later code: `early_exit` (its branch throws/returns),
    /// `guard_call` (fails by exiting, e.g. `Gate::authorize`), `encloses` (code inside its
    /// branch only), `predicate` (a query restriction on its own statement) or `unknown`.
    #[serde(default = "unknown_control")]
    pub control: String,
    /// Last trace sequence number inside an `encloses` branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_end_seq: Option<usize>,
    /// Conjuncts that limit when an exiting guard applies (`$format === 'pdf'`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<String>,
}

fn unknown_control() -> String {
    "unknown".into()
}

impl SecurityCheck {
    /// Whether this check plausibly governs an operation later on the traced path. A branch
    /// that neither exits nor contains the operation (e.g. one that only logs) does not.
    pub fn controls(&self, op_seq: usize, op_location: &str) -> bool {
        self.seq < op_seq
            && match self.control.as_str() {
                "encloses" => self.scope_end_seq.is_some_and(|end| op_seq <= end),
                "predicate" => self.location == op_location,
                _ => true,
            }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceHypothesis {
    pub id: String,
    pub kind: String,
    pub severity: String,
    /// Always `potential` until runtime evidence confirms the behaviour.
    pub status: String,
    pub title: String,
    pub explanation: String,
    /// Where the missing guard belongs (the business-layer function on the path).
    pub decision_point: String,
    pub decision_function: String,
    /// The operation the guard should protect.
    pub sink: Option<String>,
    pub call_path: Vec<String>,
    pub evidence: Vec<String>,
    pub missing: Vec<String>,
    pub confidence: f64,
    pub via_candidate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteTrace {
    pub route: RouteRef,
    pub middleware: Vec<Middleware>,
    pub nodes: Vec<TraceNode>,
    pub edges: Vec<CallEdge>,
    pub data_operations: Vec<DataOperation>,
    pub checks: Vec<SecurityCheck>,
    pub hypotheses: Vec<SourceHypothesis>,
    pub limitations: Vec<String>,
    pub truncated: bool,
    /// P2.6 path-sensitive verdicts for the route's sensitive operations.
    #[serde(default)]
    pub path_verdicts: Vec<super::paths::PathVerdict>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TableInfo {
    pub location: String,
    pub tenant_column: bool,
}

pub(crate) struct TraceContext<'a> {
    pub graph: &'a CallGraph,
    /// Source lines by relative path; `None` when the file is unavailable or changed.
    pub sources: &'a super::LazySources<'a>,
    pub tables: &'a BTreeMap<String, TableInfo>,
    pub options: TraceOptions,
    pub cancel: &'a AtomicBool,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//")
        || t.starts_with('#')
        || t.starts_with("/*")
        || t.starts_with('*')
        || t.starts_with("--")
}

pub(crate) fn layer(path: &str, label: &str, depth: usize) -> String {
    let p = format!(
        "{}/{}",
        path.to_ascii_lowercase(),
        label.to_ascii_lowercase()
    );
    let l = if p.contains("controller") {
        "controller"
    } else if p.contains("repositor") || p.contains("/dao") || p.contains("store/") {
        "repository"
    } else if p.contains("service") || p.contains("usecase") || p.contains("domain/") {
        "service"
    } else if p.contains("middleware") {
        "middleware"
    } else if p.contains("model") {
        "model"
    } else if depth == 0 {
        "handler"
    } else {
        "function"
    };
    l.into()
}

fn is_condition(l: &str) -> bool {
    let l = &l.replace("where(", "");
    let t = l.trim_start();
    t.starts_with("if ")
        || t.starts_with("if(")
        || t.starts_with("} else if")
        || t.starts_with("elif ")
        || t.starts_with("unless")
        || t.starts_with("assert")
        || t.starts_with("guard ")
        || l.contains("abort")
        || l.contains("raise ")
        || l.contains("throw ")
        || l.contains("require(")
        || l.contains("ensure")
        || l.contains(" if ")
}

fn has_comparison(l: &str) -> bool {
    [
        "==", "!=", " is not ", " is none", " not in ", " in (", ">=", "<=", " > ", " < ", "<>",
    ]
    .iter()
    .any(|c| l.contains(c))
}

fn any(l: &str, words: &[&str]) -> bool {
    words.iter().any(|w| l.contains(w))
}

const STATE_WORDS: &[&str] = &[
    "status",
    "phase",
    "state",
    "settled",
    "paid",
    "approved",
    "pending",
    "stage",
    "captured",
    "completed",
];

/// The predicate text of where-clauses: `where('status', ...)` arguments and SQL `WHERE ...`.
fn where_predicates(l: &str) -> String {
    let mut out = String::new();
    let mut rest = l;
    while let Some(i) = rest.find("where(") {
        let after = &rest[i + 6..];
        let end = after.find(')').unwrap_or(after.len());
        out.push_str(&after[..end]);
        out.push(' ');
        rest = &after[end..];
    }
    if let Some(i) = l.find(" where ") {
        out.push_str(&l[i + 7..]);
    }
    out
}

/// Security-relevant checks on one source line. Recognition is lexical and conservative.
pub(crate) fn checks_in(line: &str) -> Vec<&'static str> {
    if is_comment(line) {
        return Vec::new();
    }
    let l = line.to_ascii_lowercase();
    let mut out = Vec::new();
    let cond = is_condition(&l);
    let cmp = has_comparison(&l);
    if any(
        &l,
        &[
            "$this->authorize(",
            "gate::",
            "->can(",
            "->cannot(",
            "authorize(",
            "policy",
            "require_role",
            "requirerole",
            "require_admin",
            "requireadmin",
            "hasrole(",
            "has_role(",
            "haspermission",
            "has_perm(",
            "has_permission",
            "permission_required",
            "is_superuser",
            "isadmin(",
            "is_admin(",
        ],
    ) || (cond && cmp && any(&l, &["role", "is_admin", "isadmin", "permission"]))
        || ((l.contains("abort_unless") || l.contains("abort_if"))
            && any(&l, &["admin", "role", "can"]))
    {
        out.push("authorization");
    }
    let predicates = where_predicates(&l);
    if cond && cmp && any(&l, STATE_WORDS) || any(&predicates, STATE_WORDS) {
        out.push("state_check");
    }
    if (cond && (cmp || l.contains("exists")))
        && any(
            &l,
            &[
                "already",
                "exists",
                "processed",
                "claimed",
                "credited",
                "duplicate",
                "idempot",
                "rewarded",
                "credits",
                "count(",
            ],
        )
        || any(
            &l,
            &[
                "lockforupdate",
                "for update",
                "idempotency_key",
                "firstorcreate",
            ],
        )
    {
        out.push("idempotency_check");
    }
    if cond && cmp && l.contains("tenant") || predicates.contains("tenant") {
        out.push("tenant_check");
    }
    // A resource-owner field must take part: comparing tenants through `$request->user()`
    // is a tenant check, not an ownership check.
    const OWNER: &[&str] = &[
        "user_id",
        "owner_id",
        "owner",
        "userid",
        "ownerid",
        "account_id",
        "created_by",
    ];
    if cond && cmp && any(&l, OWNER) || any(&predicates, OWNER) {
        out.push("ownership_check");
    }
    if cond
        && cmp
        && any(
            &l,
            &[
                "quota",
                "limit",
                "plan",
                "entitle",
                "subscription",
                "used",
                "allowance",
            ],
        )
    {
        out.push("entitlement_check");
    }
    if any(
        &l,
        &[
            "db::transaction",
            "begintransaction",
            "->transaction(",
            ".transaction(",
            "atomic(",
            "with transaction",
        ],
    ) {
        out.push("transaction");
    }
    let input = any(
        &l,
        &[
            "$request->input(",
            "$request->get(",
            "$request->all(",
            "$request->query(",
            "request(",
            "req.body",
            "req.query",
            "req.params",
            "request.json",
            "request.form",
            "request.args",
            "ctx[\"body\"]",
            "body.get(",
        ],
    );
    if input {
        out.push("request_input");
        if any(
            &l,
            &[
                "user_id",
                "tenant",
                "role",
                "owner",
                "is_admin",
                "price",
                "amount",
                "account_id",
            ],
        ) {
            out.push("client_authorization_value");
        }
    }
    let sql = any(&l, &["select ", "update ", "insert ", "delete "]);
    if sql
        && any(
            &l,
            &[
                "\" . $", "' . $", "${", "{$", "f\"", "f'", "\" +", "' +", "+ \"", ".format(",
                "% (", "\" %",
            ],
        )
    {
        out.push("sql_string_construction");
    }
    out
}

fn snake_plural(model: &str) -> String {
    let mut s = String::new();
    for (i, c) in model.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            s.push('_');
        }
        s.push(c.to_ascii_lowercase());
    }
    if s.ends_with('y') && !s.ends_with("ey") {
        s.pop();
        s.push_str("ies");
    } else if !s.ends_with('s') {
        s.push('s');
    }
    s
}

fn quoted_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &text[text.find(marker)? + marker.len()..];
    let q = rest
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '"' | '`'))?;
    let body = &rest[1..];
    body.find(q).map(|end| &body[..end])
}

fn builder_operation(lower: &str) -> &'static str {
    let has = |m: &str| {
        lower.contains(&format!("->{m}("))
            || lower.contains(&format!(".{m}("))
            || lower.contains(&format!("::{m}("))
    };
    if [
        "increment",
        "decrement",
        "update",
        "updateorinsert",
        "upsert",
    ]
    .iter()
    .any(|m| has(m))
    {
        "UPDATE"
    } else if ["insert", "insertgetid", "insertorignore", "create"]
        .iter()
        .any(|m| has(m))
    {
        "INSERT"
    } else if ["delete", "forcedelete", "truncate"].iter().any(|m| has(m)) {
        "DELETE"
    } else if [
        "value",
        "get",
        "first",
        "count",
        "pluck",
        "exists",
        "find",
        "sum",
        "all",
        "firstorfail",
    ]
    .iter()
    .any(|m| has(m))
    {
        "SELECT"
    } else {
        "UNKNOWN"
    }
}

/// Data operations in one statement: SQL text, Laravel query builder and Eloquent models,
/// then generic ORM calls with no reliable table.
pub(crate) fn operations_in(
    statement: &str,
    models: &BTreeSet<String>,
) -> Vec<(String, Option<String>, String, f64, String)> {
    if is_comment(statement) {
        return Vec::new();
    }
    let lower = statement.to_ascii_lowercase();
    let mut out = Vec::new();
    // `DB::table('wallets')->...->increment(...)`
    if let Some(table) = quoted_after(statement, "DB::table(") {
        let op = builder_operation(&lower);
        out.push((
            op.to_string(),
            Some(table.to_string()),
            "query_builder".to_string(),
            0.8,
            format!("{op} {table}"),
        ));
        return out;
    }
    // `Order::where(...)->update(...)` on a project model.
    for m in models {
        if statement.contains(&format!("{m}::")) {
            let op = builder_operation(&lower);
            let table = snake_plural(m);
            out.push((
                op.to_string(),
                Some(table.clone()),
                format!("model_convention:{m}"),
                0.65,
                format!("{op} {table}"),
            ));
            return out;
        }
    }
    for (label, table, confidence, rule) in data_operations(statement) {
        let op = label
            .split_whitespace()
            .next()
            .unwrap_or("UNKNOWN")
            .to_ascii_uppercase();
        let op = if table.is_none() {
            let call = label.trim_start_matches("data call ").to_string();
            match call.as_str() {
                "save" | "update" | "upsert" => "UPDATE".to_string(),
                "create" | "insert" => "INSERT".to_string(),
                "delete" => "DELETE".to_string(),
                "findone" | "findmany" | "findunique" => "SELECT".to_string(),
                _ => "UNKNOWN".to_string(),
            }
        } else {
            op
        };
        out.push((op, table, rule.to_string(), confidence, label));
    }
    out
}

/// A statement starting at `i` (0-based) that continues on fluent-chain or unbalanced lines.
fn statement(lines: &[String], i: usize, end: usize) -> (String, usize) {
    let mut text = lines[i].clone();
    let mut j = i;
    let depth = |s: &str| s.matches('(').count() as i64 - s.matches(')').count() as i64;
    while j + 1 < end && j + 1 < lines.len() && j - i < 8 {
        let next = lines[j + 1].trim_start();
        if depth(&text) > 0 || next.starts_with("->") || next.starts_with('.') {
            text.push(' ');
            text.push_str(next);
            j += 1;
        } else {
            break;
        }
    }
    (text, j)
}

fn exits(body: &str) -> bool {
    let words = |w: &str| {
        body.match_indices(w).any(|(k, _)| {
            let before = body[..k].chars().next_back();
            let after = body[k + w.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    };
    [
        "throw", "return", "raise", "continue", "break", "exit", "die",
    ]
    .iter()
    .any(|w| words(w))
        || any(body, &["abort(", "abort_if(", "abort_unless(", "panic!("])
}

/// The branch of an `if` starting on line `i` (0-based): its last line and whether every
/// path through it leaves the function or loop. Braced and single-statement bodies in
/// C-like languages, indentation in Python. `None` when the shape is not recognised.
fn branch(lines: &[String], i: usize, end: usize, python: bool) -> Option<(usize, bool)> {
    if python {
        let indent = |s: &str| s.len() - s.trim_start().len();
        let base = indent(&lines[i]);
        let mut last = i;
        let mut body = String::new();
        for (k, l) in lines.iter().enumerate().take(end).skip(i + 1) {
            if l.trim().is_empty() {
                continue;
            }
            if indent(l) <= base {
                break;
            }
            last = k;
            body.push_str(l);
            body.push('\n');
        }
        // `if x: raise ...` on one line.
        if last == i {
            let inline = lines[i].split_once(':').map(|(_, b)| b.to_string())?;
            return (!inline.trim().is_empty()).then(|| (i, exits(&inline)));
        }
        return Some((last, exits(&body)));
    }
    // Skip to the condition's closing parenthesis, then read a braced or single body.
    let start = lines[i].find("if")?;
    let mut depth = 0i32;
    let mut seen_paren = false;
    let mut in_body = false;
    let mut braces = 0i32;
    let mut body = String::new();
    for (k, l) in lines.iter().enumerate().take(end.min(i + 400)).skip(i) {
        let text = if k == i { &l[start..] } else { l.as_str() };
        for c in text.chars() {
            if !in_body {
                match c {
                    '(' => {
                        depth += 1;
                        seen_paren = true;
                    }
                    ')' => depth -= 1,
                    _ if seen_paren && depth == 0 && !c.is_whitespace() => {
                        in_body = true;
                        if c == '{' {
                            braces = 1;
                            continue;
                        }
                    }
                    _ => {}
                }
                if !in_body {
                    continue;
                }
            }
            if braces == 0 {
                // Single statement: ends at the first `;`.
                body.push(c);
                if c == ';' {
                    return Some((k, exits(&body)));
                }
                continue;
            }
            match c {
                '{' => braces += 1,
                '}' => {
                    braces -= 1;
                    if braces == 0 {
                        return Some((k, exits(&body)));
                    }
                }
                _ => {}
            }
            body.push(c);
        }
        body.push('\n');
    }
    None
}

/// Literal comparisons joined by `&&` to an exiting guard narrow when it applies.
fn qualifier(condition: &str) -> Option<String> {
    let parts: Vec<&str> = condition
        .split("&&")
        .flat_map(|p| p.split(" and "))
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let limiting: Vec<String> = parts
        .iter()
        .map(|p| {
            p.trim()
                .trim_start_matches(['(', '!'])
                .trim()
                .trim_end_matches([')', '{', ':'])
                .trim()
                .to_string()
        })
        .filter(|p| {
            let l = p.to_ascii_lowercase();
            (l.contains("== '")
                || l.contains("== \"")
                || l.contains("=== '")
                || l.contains("=== \""))
                && !any(&l, STATE_WORDS)
                && !any(
                    &l,
                    &[
                        "tenant", "owner", "user_id", "role", "plan", "quota", "admin",
                    ],
                )
        })
        .collect();
    (!limiting.is_empty()).then(|| limiting.join(" && "))
}

/// How a line holding a recognised check governs later code; see `SecurityCheck::control`.
fn control_of(
    lines: &[String],
    i: usize,
    end: usize,
    python: bool,
) -> (&'static str, Option<usize>, Option<String>) {
    let l = lines[i].trim_start().to_ascii_lowercase();
    let is_if = l.starts_with("if ")
        || l.starts_with("if(")
        || l.starts_with("elif ")
        || l.starts_with("} else if")
        || l.starts_with("else if")
        || l.starts_with("} elseif")
        || l.starts_with("elseif");
    if is_if {
        return match branch(lines, i, end, python) {
            Some((_, true)) => ("early_exit", None, qualifier(&lines[i])),
            Some((last, false)) => ("encloses", Some(last), None),
            None => ("unknown", None, None),
        };
    }
    if any(
        &l,
        &[
            "abort_unless(",
            "abort_if(",
            "throw_if(",
            "throw_unless(",
            "gate::authorize(",
            "authorize(",
            "assert",
            "require(",
            "->firstorfail(",
        ],
    ) {
        return ("guard_call", None, None);
    }
    if !where_predicates(&l).is_empty() {
        return ("predicate", None, None);
    }
    ("unknown", None, None)
}

const MONEY: &[&str] = &[
    "wallet", "balance", "credit", "cashback", "reward", "refund", "payout", "ledger", "payment",
    "points", "coupon",
];
const MONEY_VERBS: &[&str] = &[
    "credit", "reward", "refund", "payout", "deposit", "withdraw", "charge", "settle", "approve",
    "redeem",
];

fn arithmetic(lower: &str) -> bool {
    lower.contains("increment(")
        || lower.contains("decrement(")
        || lower.contains("+=")
        || lower.contains("-=")
        || {
            // `credits = credits + ?`
            let set = lower.split(" set ").nth(1).unwrap_or_default();
            set.contains(" + ") || set.contains(" - ")
        }
}

struct Walk<'a, 'b> {
    ctx: &'b TraceContext<'a>,
    visited: HashSet<String>,
    nodes: Vec<TraceNode>,
    edges: Vec<CallEdge>,
    ops: Vec<DataOperation>,
    checks: Vec<SecurityCheck>,
    limitations: BTreeSet<String>,
    seq: usize,
    truncated: bool,
}

impl Walk<'_, '_> {
    fn visit(
        &mut self,
        node: &FnNode,
        depth: usize,
        confidence: f64,
        via_candidate: bool,
        path: Vec<String>,
    ) {
        if self.ctx.cancel.load(Ordering::Relaxed) {
            self.truncated = true;
            self.limitations
                .insert("Trace cancelled before completion.".into());
            return;
        }
        if !self.visited.insert(node.symbol_id.clone()) {
            return;
        }
        let mut path = path;
        path.push(node.label.clone());
        self.nodes.push(TraceNode {
            symbol_id: node.symbol_id.clone(),
            label: node.label.clone(),
            layer: layer(&node.path, &node.label, depth),
            location: format!("{}:{}-{}", node.path, node.start_line, node.end_line),
            depth,
            path_confidence: round2(confidence),
            via_candidate,
            call_path: path.clone(),
        });
        let mut out: Vec<CallEdge> = self
            .ctx
            .graph
            .edges
            .get(&node.symbol_id)
            .cloned()
            .unwrap_or_default();
        out.sort_by_key(|e| (e.line, e.column));
        self.edges.extend(out.iter().cloned());
        let Some(source) = self.ctx.sources.get(&node.path) else {
            self.limitations.insert(format!(
                "Source for {} is unavailable or changed since indexing; its body was not scanned.",
                node.path
            ));
            return;
        };
        let lines: &[String] = &source;
        let end = node.end_line.min(lines.len());
        let python = node.language == "Python";
        let mut covered = 0usize;
        // Checks whose non-exiting branch is still open: (check indices, last line).
        let mut open: Vec<(Vec<usize>, usize)> = Vec::new();
        let mut i = node.start_line.saturating_sub(1);
        while i < end {
            self.close_branches(&mut open, Some(i));
            let line = &lines[i];
            let location = format!("{}:{}", node.path, i + 1);
            let kinds = checks_in(line);
            if !kinds.is_empty() {
                let (control, last, qualifier) = control_of(lines, i, end, python);
                let mut opened = Vec::new();
                for kind in kinds {
                    self.seq += 1;
                    opened.push(self.checks.len());
                    self.checks.push(SecurityCheck {
                        kind: kind.into(),
                        function: node.label.clone(),
                        symbol_id: node.symbol_id.clone(),
                        location: location.clone(),
                        evidence: line.trim().chars().take(200).collect(),
                        seq: self.seq,
                        control: control.into(),
                        scope_end_seq: None,
                        qualifier: qualifier.clone(),
                    });
                }
                if let Some(last) = last {
                    open.push((opened, last));
                }
            }
            if i >= covered {
                let (text, last) = statement(lines, i, end);
                let lower = text.to_ascii_lowercase();
                let found = operations_in(&text, &self.ctx.graph.models);
                if !found.is_empty() {
                    covered = last + 1;
                }
                // A generic ORM-style call (`.save(`) that resolves to a project function is
                // traced into instead of being counted as a data operation itself.
                let project_call = out.iter().any(|e| e.line == i + 1 && e.callee.is_some());
                for (op, table, rule, base, label) in found {
                    if rule == "data_access_call" && project_call {
                        continue;
                    }
                    self.seq += 1;
                    let mutating = matches!(op.as_str(), "UPDATE" | "INSERT" | "DELETE");
                    let fname = node.name.to_ascii_lowercase();
                    let t = table.clone().unwrap_or_default().to_ascii_lowercase();
                    let financial = mutating
                        && (any(&t, MONEY) || any(&fname, MONEY))
                        && (arithmetic(&lower) || any(&fname, MONEY_VERBS));
                    let info = table
                        .as_ref()
                        .and_then(|t| self.ctx.tables.get(&t.to_ascii_lowercase()));
                    self.ops.push(DataOperation {
                        id: deterministic_id(
                            "p24-data-op",
                            &[&node.symbol_id, &(i + 1).to_string(), &label],
                        ),
                        symbol_id: node.symbol_id.clone(),
                        function: node.label.clone(),
                        operation: op,
                        table_basis: if table.is_some() {
                            rule.clone()
                        } else {
                            "none".into()
                        },
                        table,
                        label,
                        location: location.clone(),
                        evidence: text.trim().chars().take(240).collect(),
                        provenance: format!("static_pattern:{rule}"),
                        confidence: round2(base * confidence),
                        status: "candidate".into(),
                        mutating,
                        financial,
                        tenant_predicate: lower.contains("tenant"),
                        owner_predicate: any(&lower, &["user_id", "owner_id", "account_id"]),
                        schema_location: info.map(|x| x.location.clone()),
                        call_path: path.clone(),
                        seq: self.seq,
                    });
                }
            }
            for e in out.iter().filter(|e| e.line == i + 1) {
                let Some(callee) = e.callee.as_ref().and_then(|c| self.ctx.graph.nodes.get(c))
                else {
                    continue;
                };
                if depth + 1 > self.ctx.options.max_depth {
                    self.truncated = true;
                    self.limitations.insert(format!(
                        "Depth limit {} reached; deeper calls were not followed.",
                        self.ctx.options.max_depth
                    ));
                    continue;
                }
                if self.nodes.len() >= self.ctx.options.max_nodes {
                    self.truncated = true;
                    self.limitations.insert(format!(
                        "Node budget {} reached; the trace is partial.",
                        self.ctx.options.max_nodes
                    ));
                    continue;
                }
                self.visit(
                    callee,
                    depth + 1,
                    confidence * e.confidence,
                    via_candidate || e.status == "candidate",
                    path.clone(),
                );
            }
            i += 1;
        }
        self.close_branches(&mut open, None);
    }

    /// Ends `encloses` scopes whose branch finished before line `at` (all when `None`).
    fn close_branches(&mut self, open: &mut Vec<(Vec<usize>, usize)>, at: Option<usize>) {
        let seq = self.seq;
        open.retain(|(checks, last)| {
            let done = at.is_none_or(|i| *last < i);
            if done {
                for c in checks {
                    self.checks[*c].scope_end_seq = Some(seq);
                }
            }
            !done
        });
    }
}

pub(crate) fn middleware_kind(token: &str) -> &'static str {
    let t = token.to_ascii_lowercase();
    if any(
        &t,
        &[
            "can:",
            "role",
            "admin",
            "permission",
            "ability",
            "policy",
            "staff",
            "superuser",
            "scope",
        ],
    ) {
        "authorization"
    } else if any(
        &t,
        &[
            "auth",
            "login",
            "jwt",
            "session",
            "sanctum",
            "token",
            "authenticated",
            "bearer",
        ],
    ) {
        "authentication"
    } else {
        "other"
    }
}

fn quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\'' || c == '"' {
            if let Some(end) = s[i + 1..].find(c) {
                out.push(s[i + 1..i + 1 + end].to_string());
                while chars.peek().is_some_and(|(j, _)| *j <= i + 1 + end) {
                    chars.next();
                }
            }
        }
    }
    out
}

/// Middleware from the route declaration, enclosing Laravel groups, handler decorators and
/// FastAPI dependencies. Purely declarative evidence; not proof the check runs.
pub(crate) fn route_middleware(
    lines: &[String],
    route_start: usize,
    route_end: usize,
    path: &str,
    handler: Option<&FnNode>,
    handler_lines: Option<&Vec<String>>,
) -> Vec<Middleware> {
    let mut out = Vec::new();
    let mut push = |label: String, line: usize| {
        if !label.is_empty() && !out.iter().any(|m: &Middleware| m.label == label) {
            out.push(Middleware {
                kind: middleware_kind(&label).into(),
                label,
                location: format!("{path}:{line}"),
                scope: route_scope(),
                resolved: None,
            });
        }
    };
    let middleware_args = |text: &str| -> Vec<String> {
        let mut found = Vec::new();
        let mut rest = text;
        while let Some(i) = rest.find("middleware(") {
            let after = &rest[i + "middleware(".len()..];
            let close = after.find(')').unwrap_or(after.len());
            found.extend(quoted_strings(&after[..close]));
            rest = &after[close..];
        }
        found
    };
    // Enclosing `->group(function () {` blocks still open at the route line.
    let mut stack: Vec<(Vec<String>, usize)> = Vec::new();
    for (n, l) in lines.iter().enumerate().take(route_start.saturating_sub(1)) {
        let t = l.trim();
        if t.contains("->group(") || t.starts_with("Route::group(") {
            stack.push((middleware_args(t), n + 1));
        } else if t.starts_with("});") || t.starts_with("})") {
            stack.pop();
        }
    }
    for (tokens, line) in stack {
        for t in tokens {
            push(t, line);
        }
    }
    let route_lines = lines
        .iter()
        .enumerate()
        .take(route_end.min(lines.len()))
        .skip(route_start.saturating_sub(1));
    for (n, l) in route_lines {
        for t in middleware_args(l) {
            push(t, n + 1);
        }
        let t = l.trim();
        // Decorators other than the route decorator itself (`@login_required`).
        if let Some(d) = t.strip_prefix('@') {
            let name = d.split(['(', ' ']).next().unwrap_or_default();
            let is_route = name.ends_with(".get")
                || name.ends_with(".post")
                || name.ends_with(".put")
                || name.ends_with(".patch")
                || name.ends_with(".delete")
                || name.ends_with(".route")
                || name.ends_with(".api_route");
            if !is_route && middleware_kind(name) != "other" {
                push(name.to_string(), n + 1);
            }
        }
        // Express: `app.post(path, requireAuth, requireRole('admin'), handler)`.
        if t.contains("app.") || t.contains("router.") {
            for word in t.split([',', '(', ')', ' ']) {
                let w = word.trim();
                if !w.is_empty()
                    && w.chars().all(|c| c.is_alphanumeric() || c == '_')
                    && middleware_kind(w) != "other"
                    && w != "router"
                    && w != "app"
                {
                    push(w.to_string(), n + 1);
                }
            }
        }
    }
    if let (Some(h), Some(hl)) = (handler, handler_lines) {
        let sig_end = (h.start_line + 3).min(h.end_line).min(hl.len());
        for (n, l) in hl
            .iter()
            .enumerate()
            .take(sig_end)
            .skip(h.start_line.saturating_sub(1))
        {
            let mut rest = l.as_str();
            while let Some(i) = rest.find("Depends(") {
                let after = &rest[i + 8..];
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
                    .collect();
                if !name.is_empty() {
                    let kind = middleware_kind(&name);
                    if kind != "other" {
                        out.push(Middleware {
                            label: format!("Depends({name})"),
                            kind: kind.into(),
                            location: format!("{}:{}", h.path, n + 1),
                            scope: route_scope(),
                            resolved: None,
                        });
                    }
                }
                rest = after;
            }
        }
    }
    out
}

fn admin_like(route: &RouteRef, handler_path: Option<&str>) -> bool {
    let p = route.path_template.to_ascii_lowercase();
    p.split('/').any(|s| {
        matches!(
            s,
            "admin" | "internal" | "manage" | "staff" | "backoffice" | "ops" | "superuser"
        )
    }) || handler_path.is_some_and(|h| h.to_ascii_lowercase().contains("/admin/"))
}

fn has_path_param(template: &str) -> bool {
    template
        .split('/')
        .any(|s| s.starts_with(':') || s.starts_with('{') || s.starts_with('<'))
}

pub(crate) fn trace_route(
    ctx: &TraceContext<'_>,
    route: RouteRef,
    handler: Option<&FnNode>,
    middleware: Vec<Middleware>,
    mut limitations: Vec<String>,
) -> RouteTrace {
    let mut w = Walk {
        ctx,
        visited: HashSet::new(),
        nodes: Vec::new(),
        edges: Vec::new(),
        ops: Vec::new(),
        checks: Vec::new(),
        limitations: BTreeSet::new(),
        seq: 0,
        truncated: false,
    };
    match handler {
        Some(h) => w.visit(h, 0, 1.0, false, Vec::new()),
        None => limitations.push(
            "The route handler is not an indexed function; the trace stops at the route.".into(),
        ),
    }
    let unresolved: Vec<&CallEdge> = w
        .edges
        .iter()
        .filter(|e| e.status == "unresolved")
        .collect();
    if !unresolved.is_empty() {
        limitations.push(format!(
            "{} call(s) could not be resolved to one definition (e.g. {} at {}:{}); operations behind them are not included.",
            unresolved.len(),
            unresolved[0].callee_label,
            unresolved[0].path,
            unresolved[0].line
        ));
    }
    if w.edges.iter().any(|e| e.status == "candidate") {
        limitations.push("Some calls were followed through a single candidate implementation; results below them are leads, not resolved paths.".into());
    }
    if handler.is_some() && w.ops.is_empty() {
        limitations.push("No data operation was recognised on the traced path.".into());
    }
    limitations.extend(w.limitations.iter().cloned());
    let mut hypotheses = hypotheses(
        &route,
        handler,
        &middleware,
        &w.nodes,
        &w.edges,
        &w.ops,
        &w.checks,
        ctx.tables,
    );
    let path_verdicts = super::paths::route_verdicts(&super::paths::RouteInput {
        graph: ctx.graph,
        sources: ctx.sources,
        nodes: &w.nodes,
        edges: &w.edges,
        ops: &w.ops,
        route_label: format!("{} {}", route.method, route.path_template),
        middleware_authorizes: middleware.iter().any(|m| m.kind == "authorization"),
        object_route: has_path_param(&route.path_template),
        cancel: ctx.cancel,
    });
    hypotheses.extend(path_hypotheses(&route, &path_verdicts, &w.nodes));
    RouteTrace {
        route,
        middleware,
        nodes: w.nodes,
        edges: w.edges,
        data_operations: w.ops,
        checks: w.checks,
        hypotheses,
        limitations,
        truncated: w.truncated,
        path_verdicts,
    }
}

/// A guard that protects some paths but not an alternative one is a P2.6 hypothesis of its
/// own: the unguarded path's conditions name the request input a runtime test must set.
fn path_hypotheses(
    route: &RouteRef,
    verdicts: &[super::paths::PathVerdict],
    nodes: &[TraceNode],
) -> Vec<SourceHypothesis> {
    verdicts
        .iter()
        .filter(|v| {
            v.requirement == "authorization"
                && v.status == "potentially_unprotected"
                && v.unguarded_paths < v.paths
        })
        .map(|v| {
            let decided = v.decided_in.clone().unwrap_or_default();
            let location = nodes
                .iter()
                .find(|n| n.label == decided)
                .map(|n| n.location.clone())
                .unwrap_or_default();
            let mut evidence = vec![v.reason.clone()];
            evidence.extend(
                v.guard_sites
                    .iter()
                    .map(|g| format!("guard on other paths: {g}")),
            );
            evidence.extend(
                v.unguarded_path
                    .iter()
                    .map(|c| format!("unguarded path: {c}")),
            );
            SourceHypothesis {
                id: deterministic_id(
                    "p26-path",
                    &[&route.method, &route.path_template, &v.sink_location],
                ),
                kind: "unguarded_alternative_path".into(),
                severity: "high".into(),
                status: "potential".into(),
                title: format!(
                    "{} reaches {} on a path that skips its authorization guard",
                    decided, v.sink
                ),
                explanation: format!(
                    "{} Runtime test: send the request as a non-owner{}.",
                    v.reason,
                    if v.input_hints.is_empty() {
                        String::new()
                    } else {
                        format!(" with {} set", v.input_hints.join(", "))
                    }
                ),
                decision_point: location,
                decision_function: decided,
                sink: Some(v.sink.clone()),
                call_path: v.call_chain.clone(),
                evidence,
                missing: vec!["authorization guard on every path to the operation".into()],
                confidence: 0.7,
                via_candidate: false,
            }
        })
        .collect()
}

/// The business-layer function on `path` where a missing guard belongs: the deepest node
/// that is not a repository or model, plus the line where it calls toward the sink.
fn decision_point(
    nodes: &[TraceNode],
    op_path: &[String],
    edges_line: impl Fn(&str, &str) -> Option<String>,
) -> (String, String) {
    let on_path: Vec<&TraceNode> = op_path
        .iter()
        .filter_map(|label| nodes.iter().find(|n| &n.label == label))
        .collect();
    for (k, n) in on_path.iter().enumerate().rev() {
        if !matches!(n.layer.as_str(), "repository" | "model") {
            let location = on_path
                .get(k + 1)
                .and_then(|next| edges_line(&n.symbol_id, &next.label))
                .unwrap_or_else(|| n.location.clone());
            return (location, n.label.clone());
        }
    }
    on_path
        .first()
        .map(|n| (n.location.clone(), n.label.clone()))
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn hypotheses(
    route: &RouteRef,
    handler: Option<&FnNode>,
    middleware: &[Middleware],
    nodes: &[TraceNode],
    edges: &[CallEdge],
    ops: &[DataOperation],
    checks: &[SecurityCheck],
    tables: &BTreeMap<String, TableInfo>,
) -> Vec<SourceHypothesis> {
    let mut out = Vec::new();
    let before = |kinds: &[&str], seq: usize| -> Vec<&SecurityCheck> {
        checks
            .iter()
            .filter(|c| c.seq < seq && kinds.contains(&c.kind.as_str()))
            .collect()
    };
    // Checks of these kinds that govern `op`: earlier on the path and either exiting on
    // failure or containing the operation in their branch.
    let guarding = |kinds: &[&str], op: &DataOperation| -> Vec<&SecurityCheck> {
        checks
            .iter()
            .filter(|c| kinds.contains(&c.kind.as_str()) && c.controls(op.seq, &op.location))
            .collect()
    };
    // Earlier checks of these kinds that do not govern `op`, cited so a reviewer can see why
    // a look-alike guard was not credited.
    let bypassed = |kinds: &[&str], op: &DataOperation| -> Vec<String> {
        checks
            .iter()
            .filter(|c| {
                kinds.contains(&c.kind.as_str()) && c.seq < op.seq && !c.controls(op.seq, &op.location)
            })
            .map(|c| format!("{} ({}) does not control this operation: its branch neither exits nor contains it", c.location, c.evidence))
            .collect()
    };
    let node_of = |label: &str| nodes.iter().find(|n| n.label == label);
    // The call line in the decision function that leads toward the sink.
    let edge_line = |caller: &str, callee: &str| -> Option<String> {
        edges
            .iter()
            .find(|e| e.caller == caller && e.callee_label == callee && e.callee.is_some())
            .map(|e| format!("{}:{}", e.path, e.line))
    };
    let mut push = |kind: &str,
                    severity: &str,
                    title: String,
                    explanation: String,
                    op: Option<&DataOperation>,
                    path: Vec<String>,
                    evidence: Vec<String>,
                    missing: Vec<String>,
                    weight: f64| {
        let (decision_point, decision_function) = decision_point(nodes, &path, edge_line);
        let leaf = path.last().and_then(|l| node_of(l));
        let confidence = round2(leaf.map_or(1.0, |n| n.path_confidence) * weight);
        let via_candidate = leaf.is_some_and(|n| n.via_candidate);
        out.push(SourceHypothesis {
            id: deterministic_id(
                "p24-hypothesis",
                &[&route.id, kind, op.map_or("", |o| o.id.as_str())],
            ),
            kind: kind.into(),
            severity: severity.into(),
            status: "potential".into(),
            title,
            explanation,
            decision_point,
            decision_function,
            sink: op.map(|o| format!("{} ({})", o.location, o.label)),
            call_path: path,
            evidence,
            missing,
            confidence,
            via_candidate,
        });
    };
    for op in ops.iter().filter(|o| o.financial) {
        let state = guarding(&["state_check"], op);
        if state.is_empty() {
            let mut evidence = vec![format!("{}: {}", op.location, op.evidence)];
            evidence.extend(bypassed(&["state_check"], op));
            push(
                "financial_mutation_without_state_guard",
                "high",
                format!("{} runs without a prior business-state check", op.label),
                format!("On {} {}, the path {} reaches {} at {} with no status/phase check that controls it earlier on the traced path. A prerequisite such as a settled payment may not be enforced.", route.method, route.path_template, op.call_path.join(" → "), op.label, op.location),
                Some(op),
                op.call_path.clone(),
                evidence,
                vec!["business-state validation (e.g. settled payment) before the mutation".into()],
                0.8,
            );
        }
        let lower = op.evidence.to_ascii_lowercase();
        // A wallet credit insert is replayable just like an arithmetic balance update.
        let replayable = arithmetic(&lower) || op.operation == "INSERT";
        if replayable && guarding(&["idempotency_check", "transaction"], op).is_empty() {
            push(
                "duplicate_processing_unguarded",
                "high",
                format!("{} has no duplicate-processing guard", op.label),
                format!("{} changes a balance at {} without an earlier idempotency check, row lock or transaction on the traced path; replaying the request may apply it twice.", op.function, op.location),
                Some(op),
                op.call_path.clone(),
                vec![format!("{}: {}", op.location, op.evidence)],
                vec!["idempotency check, unique constraint or locked transaction".into()],
                0.7,
            );
        }
    }
    let authz_middleware: Vec<&Middleware> = middleware
        .iter()
        .filter(|m| m.kind == "authorization")
        .collect();
    let authz_checks: Vec<&SecurityCheck> = checks
        .iter()
        .filter(|c| c.kind == "authorization")
        .collect();
    if admin_like(route, handler.map(|h| h.path.as_str()))
        && authz_middleware.is_empty()
        && authz_checks.is_empty()
    {
        let path = handler.map(|h| vec![h.label.clone()]).unwrap_or_default();
        let effects: Vec<String> = ops
            .iter()
            .filter(|o| o.mutating)
            .map(|o| format!("{} at {}", o.label, o.location))
            .collect();
        push(
            "privileged_route_without_authorization",
            "high",
            format!("Privileged route {} {} has no role or policy check", route.method, route.path_template),
            format!("No authorization middleware ({}) and no role/permission check on the traced path. Effects: {}.", if middleware.is_empty() { "none declared".to_string() } else { middleware.iter().map(|m| m.label.as_str()).collect::<Vec<_>>().join(", ") }, if effects.is_empty() { "none recognised".to_string() } else { effects.join("; ") }),
            ops.iter().find(|o| o.mutating),
            path,
            middleware.iter().map(|m| format!("{}: middleware {}", m.location, m.label)).collect(),
            vec!["role or policy enforcement before the privileged operation".into()],
            0.8,
        );
    }
    for op in ops
        .iter()
        .filter(|o| o.mutating || has_path_param(&route.path_template))
    {
        let tenant_table = op
            .table
            .as_ref()
            .and_then(|t| tables.get(&t.to_ascii_lowercase()))
            .is_some_and(|t| t.tenant_column);
        // A read may be authorized after loading (`findOrFail()` then `Gate::authorize`):
        // nothing is returned before an exiting guard later on the path.
        let later_guard = |kinds: &[&str]| {
            !op.mutating
                && checks.iter().any(|c| {
                    c.seq > op.seq
                        && kinds.contains(&c.kind.as_str())
                        && matches!(c.control.as_str(), "early_exit" | "guard_call" | "unknown")
                })
        };
        // An exiting ownership guard pins the resource to the caller, and so to its tenant.
        let tenant_guarded = op.tenant_predicate
            || !guarding(&["tenant_check", "ownership_check", "authorization"], op).is_empty()
            || later_guard(&["tenant_check", "ownership_check", "authorization"]);
        let owner_guarded = op.owner_predicate
            || !guarding(&["ownership_check", "authorization"], op).is_empty()
            || later_guard(&["ownership_check", "authorization"]);
        if tenant_table
            && tenant_guarded
            && !owner_guarded
            && op.mutating
            && has_path_param(&route.path_template)
            && !admin_like(route, handler.map(|h| h.path.as_str()))
        {
            push(
                "ownership_check_missing",
                "high",
                format!("{} restricted to the tenant but not to the resource owner", op.label),
                format!("{} {} takes a resource id from the path and reaches {} at {} after a tenant restriction only; another identity in the same tenant can act on this resource.", route.method, route.path_template, op.label, op.location),
                Some(op),
                op.call_path.clone(),
                vec![format!("{}: {}", op.location, op.evidence)].into_iter().chain(guarding(&["tenant_check"], op).iter().map(|c| format!("tenant-only guard {}: {}", c.location, c.evidence))).collect(),
                vec!["object ownership check against the authenticated user".into()],
                0.65,
            );
        } else if tenant_table && !tenant_guarded && before(&["tenant_check"], op.seq).is_empty() {
            push(
                "tenant_predicate_missing",
                if op.mutating { "high" } else { "medium" },
                format!("{} on tenant-scoped table without a tenant restriction", op.label),
                format!("The schema gives {} a tenant column, but the {} at {} has no tenant predicate and no tenant check precedes it on the path.", op.table.clone().unwrap_or_default(), op.operation, op.location),
                Some(op),
                op.call_path.clone(),
                vec![format!("{}: {}", op.location, op.evidence)].into_iter().chain(op.schema_location.iter().map(|s| format!("schema: {s}"))).collect(),
                vec!["tenant predicate derived from the authenticated identity".into()],
                0.75,
            );
        } else if !tenant_table
            && op.mutating
            && has_path_param(&route.path_template)
            && !op.owner_predicate
            && !op.tenant_predicate
            && before(
                &["ownership_check", "tenant_check", "authorization"],
                op.seq,
            )
            .is_empty()
            && !admin_like(route, handler.map(|h| h.path.as_str()))
        {
            push(
                "ownership_check_missing",
                "medium",
                format!("{} keyed by a client-supplied id without an ownership check", op.label),
                format!("{} {} takes a resource id from the path and reaches {} at {} with no owner predicate or ownership check.", route.method, route.path_template, op.label, op.location),
                Some(op),
                op.call_path.clone(),
                vec![format!("{}: {}", op.location, op.evidence)],
                vec!["object ownership check against the authenticated user".into()],
                0.6,
            );
        }
    }
    for c in checks
        .iter()
        .filter(|c| c.kind == "sql_string_construction")
    {
        if !before(&["request_input"], c.seq).is_empty()
            || checks
                .iter()
                .any(|x| x.kind == "request_input" && x.symbol_id == c.symbol_id)
        {
            let path = nodes
                .iter()
                .find(|n| n.symbol_id == c.symbol_id)
                .map(|n| n.call_path.clone())
                .unwrap_or_default();
            push(
                "untrusted_input_in_query_construction",
                "high",
                "SQL built from request-derived values by string construction".into(),
                format!(
                    "{} constructs SQL text at {} after reading request input on the same path.",
                    c.function, c.location
                ),
                None,
                path,
                vec![format!("{}: {}", c.location, c.evidence)],
                vec!["parameter binding".into()],
                0.7,
            );
        }
    }
    for c in checks
        .iter()
        .filter(|c| c.kind == "client_authorization_value")
    {
        let path = nodes
            .iter()
            .find(|n| n.symbol_id == c.symbol_id)
            .map(|n| n.call_path.clone())
            .unwrap_or_default();
        push(
            "client_supplied_authorization_value",
            "medium",
            "Authorization-relevant value read from the request".into(),
            format!("{} reads an identity/tenant/role/amount value from client input at {}; it must not decide access.", c.function, c.location),
            None,
            path,
            vec![format!("{}: {}", c.location, c.evidence)],
            vec!["derive the value from the authenticated session".into()],
            0.5,
        );
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    out
}

// ---------------------------------------------------------------------------------------
// Authorization intelligence

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProposedRequirement {
    /// authenticated | role:admin | tenant_scope | object_ownership | write_permission | entitlement
    pub requirement: String,
    pub basis: Vec<String>,
    pub enforcement: Vec<String>,
    /// proposed requirements are suggestions until the owner encodes them in a contract.
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteRuntime {
    pub method: String,
    pub path: String,
    /// Statuses of the runtime test cases that exercised this route.
    pub results: Vec<String>,
    /// Rules of runtime findings on this route.
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthorizationRow {
    pub method: String,
    pub path: String,
    pub handler: Option<String>,
    pub requirements: Vec<ProposedRequirement>,
    pub data_effects: Vec<String>,
    pub source_gaps: Vec<String>,
    /// Confirmed | Potential | Passed | Skipped | Inconclusive | Unsupported
    pub status: String,
    pub basis: String,
}

const AUTHZ_GAPS: &[&str] = &[
    "privileged_route_without_authorization",
    "tenant_predicate_missing",
    "ownership_check_missing",
    "client_supplied_authorization_value",
];

pub fn authorization_matrix(
    traces: &[RouteTrace],
    runtime: &[RouteRuntime],
) -> Vec<AuthorizationRow> {
    traces
        .iter()
        .map(|t| {
            let r = &t.route;
            let enforce = |kinds: &[&str]| -> Vec<String> {
                t.checks.iter().filter(|c| kinds.contains(&c.kind.as_str())).map(|c| format!("{} ({})", c.location, c.kind)).collect()
            };
            let mw = |kind: &str| -> Vec<String> {
                t.middleware.iter().filter(|m| m.kind == kind).map(|m| format!("{}: {}", m.location, m.label)).collect()
            };
            let mutating: Vec<&DataOperation> = t.data_operations.iter().filter(|o| o.mutating).collect();
            let mut requirements = Vec::new();
            let mut req = |requirement: &str, basis: Vec<String>, enforcement: Vec<String>| {
                requirements.push(ProposedRequirement {
                    requirement: requirement.into(),
                    basis,
                    enforcement,
                    status: "proposed".into(),
                });
            };
            let mut authn = mw("authentication");
            authn.extend(mw("authorization"));
            req("authenticated", vec!["every route touching application data".into()], authn);
            if admin_like(r, t.nodes.first().map(|n| n.location.as_str())) {
                let mut e = mw("authorization");
                e.extend(enforce(&["authorization"]));
                req("role:admin", vec![format!("privileged path segment in {}", r.path_template)], e);
            }
            if t.data_operations.iter().any(|o| o.tenant_predicate)
                || t.checks.iter().any(|c| c.kind == "tenant_check")
                || t.hypotheses.iter().any(|h| h.kind == "tenant_predicate_missing")
            {
                let mut e = enforce(&["tenant_check"]);
                e.extend(t.data_operations.iter().filter(|o| o.tenant_predicate).map(|o| format!("{} (tenant predicate)", o.location)));
                req("tenant_scope", vec!["tenant-scoped data on the traced path".into()], e);
            }
            if has_path_param(&r.path_template) {
                let mut e = enforce(&["ownership_check"]);
                e.extend(t.data_operations.iter().filter(|o| o.owner_predicate).map(|o| format!("{} (owner predicate)", o.location)));
                req("object_ownership", vec![format!("resource id in {}", r.path_template)], e);
            }
            if !mutating.is_empty() && r.method != "GET" {
                let mut e = mw("authorization");
                e.extend(enforce(&["authorization"]));
                req("write_permission", mutating.iter().map(|o| format!("{} at {}", o.label, o.location)).collect(), e);
            }
            if t.checks.iter().any(|c| c.kind == "entitlement_check") {
                req("entitlement", vec!["entitlement or quota check on the path".into()], enforce(&["entitlement_check"]));
            }
            let source_gaps: Vec<String> = t.hypotheses.iter().filter(|h| AUTHZ_GAPS.contains(&h.kind.as_str())).map(|h| h.kind.clone()).collect();
            let rt: Vec<&RouteRuntime> = runtime
                .iter()
                .filter(|x| x.method.eq_ignore_ascii_case(&r.method) && template_matches(&r.path_template, &x.path.replace("{{case_id}}", "case")))
                .collect();
            let findings: Vec<&String> = rt.iter().flat_map(|x| &x.findings).collect();
            let results: Vec<&String> = rt.iter().flat_map(|x| &x.results).collect();
            let (status, basis) = if !findings.is_empty() {
                ("Confirmed", format!("runtime finding(s): {}", findings.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")))
            } else if !source_gaps.is_empty() {
                ("Potential", format!("source-only: {}", source_gaps.join(", ")))
            } else if !results.is_empty() && results.iter().all(|s| s.as_str() == "passed") {
                ("Passed", format!("{} runtime case(s) passed", results.len()))
            } else if results.iter().any(|s| matches!(s.as_str(), "inconclusive" | "error" | "blocked")) {
                ("Inconclusive", "at least one runtime case was inconclusive".to_string())
            } else if !results.is_empty() {
                ("Skipped", "runtime cases were skipped".to_string())
            } else {
                ("Unsupported", "no synthetic authorization contract exercises this route; requirements are source proposals only".to_string())
            };
            AuthorizationRow {
                method: r.method.clone(),
                path: r.path_template.clone(),
                handler: r.handler.clone(),
                requirements,
                data_effects: t.data_operations.iter().filter(|o| o.mutating).map(|o| format!("{} ({})", o.label, o.location)).collect(),
                source_gaps,
                status: status.into(),
                basis,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------
// Runtime finding -> source root cause

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeFinding {
    pub id: String,
    pub rule: String,
    /// The runtime test kind, e.g. authorization_matrix, skip_prerequisites, duplicate_replay.
    pub test_kind: String,
    pub method: String,
    pub path: String,
    pub impact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RootCause {
    pub finding_id: String,
    pub rule: String,
    /// The runtime behaviour is confirmed; the source location is a candidate explanation.
    pub runtime_status: String,
    /// candidate_root_cause | no_matching_source_gap | route_not_traced
    pub status: String,
    pub route: Option<String>,
    pub hypothesis: Option<SourceHypothesis>,
    pub explanation: String,
    pub recommendation: String,
    pub additional_verification: Vec<String>,
    pub unresolved_calls: Vec<String>,
}

fn preferred_kinds(f: &RuntimeFinding) -> Vec<&'static str> {
    let rule = f.rule.to_ascii_lowercase();
    if f.test_kind == "authorization_matrix"
        || rule.contains("authoriz")
        || rule.contains("tenant")
        || rule.contains("access")
    {
        vec![
            "unguarded_alternative_path",
            "privileged_route_without_authorization",
            "tenant_predicate_missing",
            "ownership_check_missing",
            "client_supplied_authorization_value",
        ]
    } else if f.test_kind == "duplicate_replay"
        || rule.contains("once")
        || rule.contains("duplicate")
        || rule.contains("replay")
    {
        vec![
            "duplicate_processing_unguarded",
            "financial_mutation_without_state_guard",
        ]
    } else {
        vec![
            "financial_mutation_without_state_guard",
            "duplicate_processing_unguarded",
        ]
    }
}

pub fn recommendation(h: &SourceHypothesis) -> String {
    let sink = h.sink.clone().unwrap_or_else(|| "the operation".into());
    match h.kind.as_str() {
        "financial_mutation_without_state_guard" => format!("In {} ({}), verify the prerequisite business state (for example a settled payment) before calling toward {sink}, and reject the request otherwise; a conditional update that includes the state predicate also closes the race.", h.decision_function, h.decision_point),
        "duplicate_processing_unguarded" => format!("Make the operation at {sink} idempotent: check for a prior credit inside a transaction with a row lock, or enforce a unique key per transaction, in {}.", h.decision_function),
        "privileged_route_without_authorization" => format!("Enforce the required role or policy in {} or in the route middleware before any privileged effect ({sink}).", h.decision_function),
        "tenant_predicate_missing" => format!("Add a tenant predicate derived from the authenticated identity to the query at {sink}."),
        "ownership_check_missing" => format!("Compare the resource owner with the authenticated user in {} before {sink}.", h.decision_function),
        "unguarded_alternative_path" => format!("Move the authorization check in {} ahead of the branch so every path to {sink} passes it.", h.decision_function),
        "untrusted_input_in_query_construction" => "Replace string-built SQL with parameter binding.".into(),
        "client_supplied_authorization_value" => "Derive identity, tenant, role and amounts from the authenticated session or server state, not the request body.".into(),
        _ => "Review the operation and add the missing guard.".into(),
    }
}

pub fn root_causes(traces: &[RouteTrace], findings: &[RuntimeFinding]) -> Vec<RootCause> {
    findings
        .iter()
        .map(|f| {
            let concrete = f.path.replace("{{case_id}}", "case");
            let concrete = concrete.split('?').next().unwrap_or_default();
            let trace = traces.iter().find(|t| t.route.method.eq_ignore_ascii_case(&f.method) && template_matches(&t.route.path_template, concrete));
            let Some(t) = trace else {
                return RootCause {
                    finding_id: f.id.clone(),
                    rule: f.rule.clone(),
                    runtime_status: "confirmed".into(),
                    status: "route_not_traced".into(),
                    route: None,
                    hypothesis: None,
                    explanation: format!("Runtime confirmed {} on {} {}, but no indexed source route matches it.", f.rule, f.method, f.path),
                    recommendation: "Link and index the source project, then trace again.".into(),
                    additional_verification: vec!["confirm the route is served by the indexed project".into()],
                    unresolved_calls: Vec::new(),
                };
            };
            let unresolved_calls: Vec<String> = t.edges.iter().filter(|e| e.status == "unresolved").map(|e| format!("{} at {}:{} ({})", e.callee_label, e.path, e.line, e.resolution)).collect();
            let route = Some(format!("{} {}", t.route.method, t.route.path_template));
            let hyp = preferred_kinds(f)
                .iter()
                .find_map(|k| t.hypotheses.iter().filter(|h| h.kind == *k).max_by(|a, b| a.confidence.total_cmp(&b.confidence)))
                .cloned();
            match hyp {
                Some(h) => {
                    let mut verify = vec![format!("re-run {} after a fix; the verdict comes only from that retest", f.rule)];
                    if h.via_candidate {
                        verify.push("the path was followed through a single candidate implementation; confirm the bound implementation at runtime".into());
                    }
                    if !unresolved_calls.is_empty() {
                        verify.push("unresolved calls on this route may hide additional effects".into());
                    }
                    RootCause {
                        finding_id: f.id.clone(),
                        rule: f.rule.clone(),
                        runtime_status: "confirmed".into(),
                        status: "candidate_root_cause".into(),
                        route,
                        explanation: format!(
                            "Runtime: {} ({}) was reproduced by a {} case against {} {}. Source: {} Call path: {}. The missing guard most likely belongs in {} at {} (source confidence {:.2}).",
                            f.impact, f.rule, f.test_kind, f.method, f.path, h.explanation, h.call_path.join(" → "), h.decision_function, h.decision_point, h.confidence
                        ),
                        recommendation: recommendation(&h),
                        hypothesis: Some(h),
                        additional_verification: verify,
                        unresolved_calls,
                    }
                }
                None => RootCause {
                    finding_id: f.id.clone(),
                    rule: f.rule.clone(),
                    runtime_status: "confirmed".into(),
                    status: "no_matching_source_gap".into(),
                    route,
                    hypothesis: None,
                    explanation: format!("Runtime confirmed {} on {} {}, but the static trace found no matching missing guard. A guard may exist but be bypassable, or the responsible code may sit behind unresolved calls.", f.rule, f.method, f.path),
                    recommendation: "Review the traced path manually; the runtime evidence remains authoritative.".into(),
                    additional_verification: vec!["inspect unresolved calls and conditional branches on this route".into()],
                    unresolved_calls,
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_distinguish_lookups_from_guards() {
        assert!(
            checks_in("        $lookup = $this->payments->getPaymentStatus($orderId);").is_empty()
        );
        assert!(checks_in(
            "        if status != \"settled\" or self.wallets.credits(case_id) > 0:"
        )
        .contains(&"state_check"));
        assert!(checks_in(
            "        if status != \"settled\" or self.wallets.credits(case_id) > 0:"
        )
        .contains(&"idempotency_check"));
        assert!(
            !checks_in("        if self.wallets.credits(case_id) > 0:").contains(&"state_check")
        );
        assert!(checks_in("        if ctx[\"role\"] != \"admin\":").contains(&"authorization"));
        assert!(
            checks_in("        $this->authorize('approve', $refund);").contains(&"authorization")
        );
        assert!(checks_in("        if ($plan !== 'pro' && $used >= 3) {")
            .contains(&"entitlement_check"));
        assert!(checks_in("  // if status == 'paid'").is_empty());
        assert!(checks_in(
            "return DB::table('payments')->where('order_id', $orderId)->value('status');"
        )
        .is_empty());
        assert!(
            checks_in("DB::table('payments')->where('status', 'settled')->update([])")
                .contains(&"state_check")
        );
        assert!(
            checks_in("\"SELECT credits FROM wallets WHERE case_id = ? AND tenant = ?\"")
                .contains(&"tenant_check")
        );
        assert!(
            checks_in("$q = \"SELECT * FROM t WHERE id = \" . $request->input('id');")
                .contains(&"sql_string_construction")
        );
        assert!(
            checks_in("$id = $request->input('user_id');").contains(&"client_authorization_value")
        );
    }

    #[test]
    fn operations_cover_builder_models_and_sql() {
        let models: BTreeSet<String> = ["Order".to_string()].into();
        let op = &operations_in(
            "DB::table('wallets') ->where('user_id', $userId) ->increment('balance', $amount);",
            &models,
        )[0];
        assert_eq!(
            (op.0.as_str(), op.1.as_deref()),
            ("UPDATE", Some("wallets"))
        );
        let op = &operations_in(
            "Order::where('id', $orderId)->update(['label' => $label]);",
            &models,
        )[0];
        assert_eq!(
            (op.0.as_str(), op.1.as_deref(), op.2.as_str()),
            ("UPDATE", Some("orders"), "model_convention:Order")
        );
        let op = &operations_in(
            "db.execute(\"UPDATE wallets SET credits = credits + ? WHERE case_id = ?\", (a, b))",
            &models,
        )[0];
        assert_eq!(
            (op.0.as_str(), op.1.as_deref()),
            ("UPDATE", Some("wallets"))
        );
        assert!(arithmetic(
            "update wallets set credits = credits + ? where case_id = ?"
        ));
        assert!(!arithmetic(
            "insert or ignore into wallets (case_id, tenant, credits) values (?, ?, 0)"
        ));
        assert_eq!(snake_plural("Category"), "categories");
    }
}
