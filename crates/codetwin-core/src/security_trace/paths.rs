//! Bounded path-sensitive guard analysis (P2.6). Each traced C-like function body (PHP,
//! TypeScript/JavaScript, Go, Java, C#) is parsed into a structured statement tree:
//! sequences, `if`/`else`, loops, `try`/`catch`/`finally` and inline closures; `switch`
//! is kept opaque. Paths through it are enumerated with their branch conditions,
//! contradictory conditions are pruned, and every statement records which guard kinds
//! dominate it on each path. A sensitive operation is statically protected only if a guard
//! of the required kind lies on every feasible path from some function on its call chain.
//!
//! This is not symbolic execution: conditions are compared as normalised text, loops run
//! zero or one time, exceptions inside `try` jump to `catch` before any guard in the `try`,
//! and state is bounded. Unparsed shapes are `unsupported` and opaque regions `ambiguous`;
//! neither ever becomes a protected or a confirmed verdict.
use super::analysis::{checks_in, DataOperation, TraceNode};
use super::graph::{CallEdge, CallGraph};
use super::LazySources;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};

/// Maximum simultaneous paths per function; beyond it the analysis is `ambiguous`.
const MAX_STATES: usize = 64;
const MAX_STMTS: usize = 4000;
const MAX_NESTING: usize = 48;

/// Guard kinds that can satisfy each requirement.
pub fn required_kinds(requirement: &str) -> &'static [&'static str] {
    match requirement {
        "business_state" => &["state_check"],
        _ => &["authorization", "ownership_check"],
    }
}
const GUARD_KINDS: [&str; 4] = [
    "authorization",
    "ownership_check",
    "tenant_check",
    "state_check",
];
const CHECK_KINDS: [&str; 6] = [
    "authorization",
    "ownership_check",
    "tenant_check",
    "state_check",
    "idempotency_check",
    "entitlement_check",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PathVerdict {
    pub route_operation: String,
    /// authorization | business_state
    pub requirement: String,
    /// statically_protected | potentially_unprotected | ambiguous | unsupported
    /// (`runtime_verified` is assigned only when a runtime finding is correlated).
    pub status: String,
    pub sink: String,
    pub sink_location: String,
    /// The function on the call chain whose guards decide the verdict.
    pub decided_in: Option<String>,
    pub call_chain: Vec<String>,
    pub paths: usize,
    pub unguarded_paths: usize,
    pub pruned_paths: usize,
    /// Guard kinds found on every path at the deciding level.
    pub dominating_guards: Vec<String>,
    pub guard_sites: Vec<String>,
    /// Branch conditions along one unguarded path (`cond = true|false`).
    pub unguarded_path: Vec<String>,
    /// Request inputs named in those conditions: runtime test hypotheses.
    pub input_hints: Vec<String>,
    /// Checks whose branch neither exits nor contains the operation (e.g. log-only).
    pub non_controlling: Vec<String>,
    pub reason: String,
}

#[derive(Debug)]
enum Stmt {
    Simple {
        start: usize,
        end: usize,
        closures: Vec<(usize, usize, Vec<Stmt>)>,
    },
    If {
        cond: (usize, usize),
        then: Vec<Stmt>,
        other: Option<Vec<Stmt>>,
    },
    Loop(Vec<Stmt>),
    Try {
        body: Vec<Stmt>,
        catches: Vec<Vec<Stmt>>,
        finally: Option<Vec<Stmt>>,
    },
    Opaque {
        start: usize,
        end: usize,
    },
}

/// Replaces comment and string contents with spaces, byte for byte, so offsets and line
/// numbers survive. `code` keeps strings (for conditions); `masked` blanks them as well.
/// `#` starts a comment only in PHP; in TypeScript/JavaScript it is a private member.
fn mask(src: &str, hash_comments: bool) -> (Vec<u8>, Vec<u8>) {
    let b = src.as_bytes();
    let mut code = b.to_vec();
    let mut masked = b.to_vec();
    let blank = |v: &mut Vec<u8>, from: usize, to: usize| {
        for x in v.iter_mut().take(to).skip(from) {
            if *x != b'\n' {
                *x = b' ';
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if (c == b'/' && next == Some(b'/')) || (hash_comments && c == b'#' && next != Some(b'[')) {
            let end = b[i..]
                .iter()
                .position(|&x| x == b'\n')
                .map_or(b.len(), |p| i + p);
            blank(&mut code, i, end);
            blank(&mut masked, i, end);
            i = end;
        } else if c == b'/' && next == Some(b'*') {
            let end = src[i + 2..].find("*/").map_or(b.len(), |p| i + 2 + p + 2);
            blank(&mut code, i, end);
            blank(&mut masked, i, end);
            i = end;
        } else if c == b'\'' || c == b'"' || c == b'`' {
            let mut j = i + 1;
            while j < b.len() && b[j] != c {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(b.len());
            blank(&mut masked, i + 1, end.saturating_sub(1));
            i = end;
        } else {
            i += 1;
        }
    }
    (code, masked)
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

struct Parser<'a> {
    m: &'a [u8],
    count: usize,
    failed: bool,
}

impl Parser<'_> {
    fn ws(&self, mut p: usize, end: usize) -> usize {
        while p < end && self.m[p].is_ascii_whitespace() {
            p += 1;
        }
        p
    }
    fn word(&self, p: usize, end: usize, w: &str) -> bool {
        let e = p + w.len();
        e <= end
            && &self.m[p..e] == w.as_bytes()
            && (p == 0 || !is_ident(self.m[p - 1]))
            && (e == end || !is_ident(self.m[e]))
    }
    /// Offset just past the bracket matching the one at `p`.
    fn matching(&self, p: usize, end: usize) -> Option<usize> {
        let (open, close) = match self.m[p] {
            b'(' => (b'(', b')'),
            b'{' => (b'{', b'}'),
            b'[' => (b'[', b']'),
            _ => return None,
        };
        let mut depth = 0i32;
        for (k, &c) in self.m.iter().enumerate().take(end).skip(p) {
            if c == open {
                depth += 1;
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    return Some(k + 1);
                }
            }
        }
        None
    }
    fn block(&mut self, mut p: usize, end: usize, nesting: usize) -> Vec<Stmt> {
        let mut out = Vec::new();
        if nesting > MAX_NESTING {
            self.failed = true;
            return out;
        }
        loop {
            p = self.ws(p, end);
            if p >= end || self.failed {
                return out;
            }
            self.count += 1;
            if self.count > MAX_STMTS {
                self.failed = true;
                return out;
            }
            p = self.stmt(p, end, nesting, &mut out);
        }
    }
    /// A `{ block }` or a single statement; returns (statements, offset after).
    fn body(&mut self, p: usize, end: usize, nesting: usize) -> (Vec<Stmt>, usize) {
        let p = self.ws(p, end);
        if p < end && self.m[p] == b'{' {
            let Some(close) = self.matching(p, end) else {
                self.failed = true;
                return (Vec::new(), end);
            };
            (self.block(p + 1, close - 1, nesting + 1), close)
        } else {
            let mut out = Vec::new();
            let next = if p < end {
                self.stmt(p, end, nesting + 1, &mut out)
            } else {
                end
            };
            (out, next)
        }
    }
    fn paren(&self, p: usize, end: usize) -> Option<(usize, usize)> {
        let p = self.ws(p, end);
        if p >= end || self.m[p] != b'(' {
            return None;
        }
        let close = self.matching(p, end)?;
        Some((p + 1, close - 1))
    }
    fn stmt(&mut self, p: usize, end: usize, nesting: usize, out: &mut Vec<Stmt>) -> usize {
        let m = self.m;
        if m[p] == b'{' {
            let Some(close) = self.matching(p, end) else {
                self.failed = true;
                return end;
            };
            out.extend(self.block(p + 1, close - 1, nesting + 1));
            return close;
        }
        if m[p] == b';' {
            return p + 1;
        }
        if self.word(p, end, "if") {
            let Some(cond) = self.paren(p + 2, end) else {
                self.failed = true;
                return end;
            };
            let after = self.ws(cond.1 + 1, end);
            if after < end && m[after] == b':' {
                // PHP alternative syntax is not modelled.
                self.failed = true;
                return end;
            }
            let (then, mut q) = self.body(cond.1 + 1, end, nesting);
            let mut other = None;
            let e = self.ws(q, end);
            if self.word(e, end, "elseif") {
                let mut nested = Vec::new();
                q = self.stmt(e + 4, end, nesting + 1, &mut nested);
                other = Some(nested);
            } else if self.word(e, end, "else") {
                let (o, q2) = self.body(e + 4, end, nesting);
                other = Some(o);
                q = q2;
            }
            out.push(Stmt::If { cond, then, other });
            return q;
        }
        for kw in ["foreach", "for", "while"] {
            if self.word(p, end, kw) {
                let Some(head) = self.paren(p + kw.len(), end) else {
                    self.failed = true;
                    return end;
                };
                let (body, q) = self.body(head.1 + 1, end, nesting);
                out.push(Stmt::Loop(body));
                return q;
            }
        }
        if self.word(p, end, "do") {
            let (body, q) = self.body(p + 2, end, nesting);
            let q = self.ws(q, end);
            let q = if self.word(q, end, "while") {
                self.paren(q + 5, end).map_or(end, |c| c.1 + 1)
            } else {
                q
            };
            out.push(Stmt::Loop(body));
            return q;
        }
        if self.word(p, end, "try") {
            let (body, mut q) = self.body(p + 3, end, nesting);
            let mut catches = Vec::new();
            let mut finally = None;
            loop {
                let e = self.ws(q, end);
                if self.word(e, end, "catch") {
                    let c = self.paren(e + 5, end).map_or(e + 5, |h| h.1 + 1);
                    let (cb, q2) = self.body(c, end, nesting);
                    catches.push(cb);
                    q = q2;
                } else if self.word(e, end, "finally") {
                    let (fb, q2) = self.body(e + 7, end, nesting);
                    finally = Some(fb);
                    q = q2;
                } else {
                    break;
                }
            }
            out.push(Stmt::Try {
                body,
                catches,
                finally,
            });
            return q;
        }
        if self.word(p, end, "switch") {
            let q = self
                .paren(p + 6, end)
                .map(|h| self.ws(h.1 + 1, end))
                .and_then(|b| (b < end && m[b] == b'{').then(|| self.matching(b, end)))
                .flatten()
                .unwrap_or(end);
            out.push(Stmt::Opaque { start: p, end: q });
            return q;
        }
        self.simple(p, end, nesting, out)
    }
    /// An expression statement: ends at `;` or, for semicolon-free code, at a newline that
    /// does not continue the expression. Brace blocks inside it are inline closures.
    fn simple(&mut self, p: usize, end: usize, nesting: usize, out: &mut Vec<Stmt>) -> usize {
        let m = self.m;
        let mut depth = 0i32;
        let mut k = p;
        let mut closures = Vec::new();
        while k < end {
            match m[k] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b'{' => {
                    let close = self.matching(k, end).unwrap_or(end);
                    let inner = self.block(k + 1, close.saturating_sub(1), nesting + 1);
                    closures.push((k, close, inner));
                    k = close;
                    if depth <= 0 {
                        // `function () { ... }` or `=> { ... }` closing the statement.
                        let n = self.ws(k, end);
                        if n >= end || !b").,;.-[".contains(&m[n]) {
                            break;
                        }
                    }
                    continue;
                }
                b';' if depth <= 0 => {
                    k += 1;
                    break;
                }
                b'\n' if depth <= 0 => {
                    let last = m[p..k]
                        .iter()
                        .rev()
                        .find(|c| !c.is_ascii_whitespace())
                        .copied();
                    let n = self.ws(k, end);
                    let continues = last.is_some_and(|l| b"([{,.=+-*/&|?:<>!".contains(&l))
                        || (n < end && b".)]?:&|+-*/>".contains(&m[n]));
                    if !continues {
                        break;
                    }
                }
                _ => {}
            }
            k += 1;
        }
        out.push(Stmt::Simple {
            start: p,
            end: k.min(end),
            closures,
        });
        k.max(p + 1)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    guards: BTreeSet<&'static str>,
    sites: Vec<String>,
    /// Guards that hold only inside an enclosing branch: (branch id, kinds, site).
    scoped: Vec<(usize, BTreeSet<&'static str>, String)>,
    conds: Vec<(String, bool)>,
}
impl State {
    fn holds(&self, kind: &str) -> bool {
        self.guards.contains(kind) || self.scoped.iter().any(|(_, k, _)| k.contains(kind))
    }
    fn all_guards(&self) -> BTreeSet<&'static str> {
        let mut g = self.guards.clone();
        for (_, k, _) in &self.scoped {
            g.extend(k.iter().copied());
        }
        g
    }
}

/// Path analysis of one function: entry states recorded for every line.
#[derive(Debug, Default)]
pub(crate) struct FunctionPaths {
    pub supported: bool,
    lines: BTreeMap<usize, Vec<State>>,
    ambiguous_lines: BTreeSet<usize>,
    pub pruned: usize,
    pub truncated: bool,
    /// Guards present on every normal (returning) exit: a call to this function is a guard.
    pub exit_guards: BTreeSet<&'static str>,
    exits_seen: bool,
    pub non_controlling: Vec<(usize, String)>,
}

pub(crate) struct LineQuery {
    pub paths: usize,
    pub unguarded: usize,
    pub ambiguous: bool,
    pub dominating: BTreeSet<&'static str>,
    pub sites: Vec<String>,
    pub unguarded_path: Vec<String>,
}

impl FunctionPaths {
    pub(crate) fn query(&self, line: usize, kinds: &[&str]) -> Option<LineQuery> {
        let states = self.lines.get(&line)?;
        let guarded = |s: &State| kinds.iter().any(|k| s.holds(k));
        let mut dominating: BTreeSet<&'static str> = GUARD_KINDS.into_iter().collect();
        for s in states {
            dominating.retain(|k| s.holds(k));
        }
        let unguarded: Vec<&State> = states.iter().filter(|s| !guarded(s)).collect();
        let mut sites: Vec<String> = states
            .iter()
            .flat_map(|s| {
                s.sites
                    .iter()
                    .cloned()
                    .chain(s.scoped.iter().map(|(_, _, site)| site.clone()))
            })
            .collect();
        sites.sort();
        sites.dedup();
        Some(LineQuery {
            paths: states.len(),
            unguarded: unguarded.len(),
            ambiguous: self.truncated || self.ambiguous_lines.contains(&line),
            dominating,
            sites,
            unguarded_path: unguarded
                .first()
                .map(|s| s.conds.iter().map(|(c, v)| format!("{c} = {v}")).collect())
                .unwrap_or_default(),
        })
    }
    fn note_exit(&mut self, s: &State) {
        if self.exits_seen {
            self.exit_guards.retain(|k| s.holds(k));
        } else {
            self.exit_guards = s.all_guards();
            self.exits_seen = true;
        }
    }
}

struct Analyzer<'a> {
    code: &'a [u8],
    first_line: usize,
    line_starts: Vec<usize>,
    /// Absolute line -> guard kinds contributed by a call to an always-guarding function.
    call_guards: &'a BTreeMap<usize, BTreeSet<&'static str>>,
    /// Absolute lines that hold a sensitive operation or a call toward one.
    sinks: &'a BTreeSet<usize>,
    location: &'a str,
    fp: FunctionPaths,
    branches: usize,
}

fn normalise(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `throw`, `abort(...)`, `return`, ... : the statement never falls through.
fn exit_word(lower: &str) -> Option<&'static str> {
    let head = lower.trim_start();
    let word = head
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or_default();
    match word {
        "throw" | "exit" | "die" | "raise" => Some("throw"),
        "return" => Some("return"),
        "break" | "continue" => Some("loop"),
        _ if head.starts_with("abort(")
            || head.starts_with("notfound(")
            || head.starts_with("redirect(") =>
        {
            Some("throw")
        }
        _ => None,
    }
}

impl Analyzer<'_> {
    fn line_of(&self, offset: usize) -> usize {
        self.first_line + self.line_starts.partition_point(|&s| s <= offset) - 1
    }
    fn text(&self, a: usize, b: usize) -> String {
        normalise(&String::from_utf8_lossy(
            &self.code[a.min(self.code.len())..b.min(self.code.len())],
        ))
    }
    fn record(&mut self, lines: impl IntoIterator<Item = usize>, states: &[State]) {
        for l in lines {
            let e = self.fp.lines.entry(l).or_default();
            for s in states {
                if !e.contains(s) && e.len() < MAX_STATES {
                    e.push(s.clone());
                }
            }
        }
    }
    fn span(&self, start: usize, end: usize) -> std::ops::RangeInclusive<usize> {
        self.line_of(start)..=self.line_of(end.saturating_sub(1).max(start))
    }
    fn contains_sink(&self, stmts: &[Stmt]) -> bool {
        stmts.iter().any(|s| match s {
            Stmt::Simple { start, end, .. } | Stmt::Opaque { start, end } => {
                self.span(*start, *end).any(|l| self.sinks.contains(&l))
            }
            Stmt::If { cond, then, other } => {
                self.span(cond.0, cond.1).any(|l| self.sinks.contains(&l))
                    || self.contains_sink(then)
                    || other.as_ref().is_some_and(|o| self.contains_sink(o))
            }
            Stmt::Loop(b) => self.contains_sink(b),
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                self.contains_sink(body)
                    || catches.iter().any(|c| self.contains_sink(c))
                    || finally.as_ref().is_some_and(|f| self.contains_sink(f))
            }
        })
    }
    /// Every path through `stmts` leaves the function (or loop).
    fn always_exits(&self, stmts: &[Stmt]) -> bool {
        stmts.iter().any(|s| match s {
            Stmt::Simple { start, end, .. } => {
                exit_word(&self.text(*start, *end).to_ascii_lowercase()).is_some()
            }
            Stmt::If {
                then,
                other: Some(o),
                ..
            } => self.always_exits(then) && self.always_exits(o),
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                finally.as_ref().is_some_and(|f| self.always_exits(f))
                    || (self.always_exits(body) && catches.iter().all(|c| self.always_exits(c)))
            }
            _ => false,
        })
    }
    fn bound(&mut self, mut states: Vec<State>) -> Vec<State> {
        states.sort();
        states.dedup();
        if states.len() > MAX_STATES {
            self.fp.truncated = true;
            states.truncate(MAX_STATES);
        }
        states
    }
    fn with_cond(&mut self, states: &[State], cond: &str, value: bool) -> Vec<State> {
        let mut out = Vec::new();
        for s in states {
            if s.conds.iter().any(|(c, v)| c == cond && *v != value) {
                self.fp.pruned += 1;
                continue;
            }
            let mut s = s.clone();
            if !s.conds.iter().any(|(c, _)| c == cond) {
                s.conds.push((cond.to_string(), value));
            }
            out.push(s);
        }
        out
    }
    fn guard(states: &mut [State], kinds: &BTreeSet<&'static str>, site: &str) {
        if kinds.is_empty() {
            return;
        }
        for s in states {
            s.guards.extend(kinds.iter().copied());
            if !s.sites.iter().any(|x| x == site) {
                s.sites.push(site.to_string());
            }
        }
    }
    fn walk(&mut self, stmts: &[Stmt], mut states: Vec<State>) -> Vec<State> {
        for st in stmts {
            if states.is_empty() {
                break;
            }
            states = match st {
                Stmt::Simple {
                    start,
                    end,
                    closures,
                } => self.simple(*start, *end, closures, states),
                Stmt::If { cond, then, other } => {
                    self.branch(*cond, then, other.as_deref(), states)
                }
                Stmt::Loop(body) => {
                    let mut after = self.walk(body, states.clone());
                    after.extend(states);
                    self.bound(after)
                }
                Stmt::Try {
                    body,
                    catches,
                    finally,
                } => {
                    let mut after = self.walk(body, states.clone());
                    for c in catches {
                        let out = self.walk(c, states.clone());
                        after.extend(out);
                    }
                    let after = self.bound(after);
                    match finally {
                        Some(f) => self.walk(f, after),
                        None => after,
                    }
                }
                Stmt::Opaque { start, end } => {
                    let span = self.span(*start, *end);
                    self.fp.ambiguous_lines.extend(span.clone());
                    self.record(span, &states);
                    states
                }
            };
        }
        states
    }
    fn simple(
        &mut self,
        start: usize,
        end: usize,
        closures: &[(usize, usize, Vec<Stmt>)],
        mut states: Vec<State>,
    ) -> Vec<State> {
        let inner: Vec<std::ops::RangeInclusive<usize>> = closures
            .iter()
            .map(|(a, b, _)| self.line_of(*a) + 1..=self.line_of(b.saturating_sub(1)).max(1) - 1)
            .collect();
        let own: Vec<usize> = self
            .span(start, end)
            .filter(|l| !inner.iter().any(|r| r.contains(l)))
            .collect();
        self.record(own.iter().copied(), &states);
        // Closure bodies may run zero or more times: their guards never leak out.
        for (_, _, body) in closures {
            let _ = self.walk(body, states.clone());
        }
        // The statement's own text: closure bodies are analysed on their own.
        let mut own_code = self.code[start..end.min(self.code.len())].to_vec();
        for (a, b, _) in closures {
            for x in own_code
                .iter_mut()
                .take(b.saturating_sub(start))
                .skip(a.saturating_sub(start))
            {
                *x = b' ';
            }
        }
        let text = normalise(&String::from_utf8_lossy(&own_code));
        let lower = text.to_ascii_lowercase();
        let guard_call = [
            "gate::authorize(",
            "authorize(",
            "abort_unless(",
            "abort_if(",
            "throw_if(",
            "throw_unless(",
            "->firstorfail(",
            "assert",
            "require(",
        ]
        .iter()
        .any(|w| lower.contains(w));
        let mut kinds: BTreeSet<&'static str> = if guard_call {
            checks_in(&text)
                .into_iter()
                .filter(|k| GUARD_KINDS.contains(k))
                .collect()
        } else {
            BTreeSet::new()
        };
        for l in &own {
            if let Some(k) = self.call_guards.get(l) {
                kinds.extend(k.iter().copied());
            }
        }
        let site = format!("{}:{}", self.location, own.first().copied().unwrap_or(0));
        Self::guard(&mut states, &kinds, &site);
        match exit_word(&lower) {
            Some("return") => {
                for s in &states {
                    self.fp.note_exit(s);
                }
                Vec::new()
            }
            Some(_) => Vec::new(),
            None => states,
        }
    }
    fn branch(
        &mut self,
        cond: (usize, usize),
        then: &[Stmt],
        other: Option<&[Stmt]>,
        states: Vec<State>,
    ) -> Vec<State> {
        let ctext = self.text(cond.0, cond.1);
        let span = self.span(cond.0, cond.1 + 1);
        self.record(span.clone(), &states);
        let all_kinds: Vec<&str> = checks_in(&format!("if ({ctext})"))
            .into_iter()
            .filter(|k| CHECK_KINDS.contains(k))
            .collect();
        let mut kinds: BTreeSet<&'static str> = checks_in(&format!("if ({ctext})"))
            .into_iter()
            .filter(|k| GUARD_KINDS.contains(k))
            .collect();
        for l in span.clone() {
            if let Some(k) = self.call_guards.get(&l) {
                kinds.extend(k.iter().copied());
            }
        }
        let first = *span.start();
        let site = format!("{}:{first}", self.location);
        let exits = self.always_exits(then);
        let negated = ctext.trim_start().starts_with('!');
        let mut then_in = self.with_cond(&states, &ctext, true);
        self.branches += 1;
        let id = self.branches;
        if !exits && !negated && !kinds.is_empty() {
            // The branch body runs only when the check holds; the guard ends with it.
            for s in &mut then_in {
                s.scoped.push((id, kinds.clone(), site.clone()));
            }
        }
        let mut then_out = self.walk(then, then_in);
        for s in &mut then_out {
            s.scoped.retain(|(b, _, _)| *b != id);
        }
        let mut else_in = self.with_cond(&states, &ctext, false);
        if exits {
            // Failing the check leaves the function: the fall-through is guarded.
            Self::guard(&mut else_in, &kinds, &site);
        }
        if !all_kinds.is_empty() && !exits && !self.contains_sink(then) {
            self.fp.non_controlling.push((
                first,
                format!(
                    "{}:{first} if ({ctext}) neither exits nor encloses the operation",
                    self.location
                ),
            ));
        }
        let else_out = match other {
            Some(o) => self.walk(o, else_in),
            None => else_in,
        };
        let mut all = then_out;
        all.extend(else_out);
        self.bound(all)
    }
}

/// Analyses a function whose body spans `lines[start_line-1 .. end_line]` (1-based).
pub(crate) fn analyze_function(
    lines: &[String],
    start_line: usize,
    end_line: usize,
    language: &str,
    location: &str,
    call_guards: &BTreeMap<usize, BTreeSet<&'static str>>,
    sinks: &BTreeSet<usize>,
) -> FunctionPaths {
    let supported = matches!(
        language,
        "PHP" | "TypeScript" | "JavaScript" | "TSX" | "JSX" | "Go" | "Java" | "C#" | "Kotlin"
    );
    let fp = FunctionPaths::default();
    if !supported || start_line == 0 || end_line > lines.len() || start_line > end_line {
        return fp;
    }
    let text = lines[start_line - 1..end_line].join("\n");
    let (code, masked) = mask(&text, language == "PHP");
    let mut parser = Parser {
        m: &masked,
        count: 0,
        failed: false,
    };
    // The body is the first brace block after the signature.
    let Some(open) = masked.iter().position(|&c| c == b'{') else {
        return fp;
    };
    let Some(close) = parser.matching(open, masked.len()) else {
        return fp;
    };
    let stmts = parser.block(open + 1, close - 1, 0);
    if parser.failed {
        return fp;
    }
    let mut line_starts = vec![0];
    line_starts.extend(
        text.bytes()
            .enumerate()
            .filter(|(_, c)| *c == b'\n')
            .map(|(i, _)| i + 1),
    );
    let mut a = Analyzer {
        code: &code,
        first_line: start_line,
        line_starts,
        call_guards,
        sinks,
        location,
        fp: FunctionPaths {
            supported: true,
            ..Default::default()
        },
        branches: 0,
    };
    let end_states = a.walk(&stmts, vec![State::default()]);
    // Falling off the end is a normal exit too.
    for s in &end_states {
        a.fp.note_exit(s);
    }
    a.fp
}

/// Per-function results keyed by a hash of the function text and its call context, so an
/// unchanged function is never re-analysed (bounded; cleared when full).
fn cache() -> &'static std::sync::Mutex<HashMap<u64, Arc<FunctionPaths>>> {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<u64, Arc<FunctionPaths>>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}
const CACHE_LIMIT: usize = 4096;

fn line_of_location(location: &str) -> Option<usize> {
    location.rsplit(':').next()?.split('-').next()?.parse().ok()
}

/// Inputs to `route_verdicts`, all taken from one finished route trace.
pub(crate) struct RouteInput<'a> {
    pub graph: &'a CallGraph,
    pub sources: &'a LazySources<'a>,
    pub nodes: &'a [TraceNode],
    pub edges: &'a [CallEdge],
    pub ops: &'a [DataOperation],
    pub route_label: String,
    /// Role or policy middleware applies to the route.
    pub middleware_authorizes: bool,
    /// The route addresses one object (a path parameter): reads need authorization too.
    pub object_route: bool,
    pub cancel: &'a AtomicBool,
}

struct Composer<'a, 'b> {
    input: &'b RouteInput<'a>,
    in_trace: BTreeSet<&'b str>,
    sinks: HashMap<String, BTreeSet<usize>>,
    reaches: HashMap<String, bool>,
    done: HashMap<String, Arc<FunctionPaths>>,
    visiting: BTreeSet<String>,
}

impl Composer<'_, '_> {
    fn outgoing(&self, symbol: &str) -> Vec<CallEdge> {
        self.input
            .edges
            .iter()
            .filter(|e| {
                e.caller == symbol
                    && e.callee
                        .as_deref()
                        .is_some_and(|c| self.in_trace.contains(c))
            })
            .cloned()
            .collect()
    }
    /// Whether a function performs, or calls toward, a sensitive operation.
    fn reaches_sink(&mut self, symbol: &str, depth: usize) -> bool {
        if let Some(r) = self.reaches.get(symbol) {
            return *r;
        }
        if depth > 32 {
            return false;
        }
        self.reaches.insert(symbol.to_string(), false);
        let direct = self.sinks.get(symbol).is_some_and(|s| !s.is_empty());
        let callees: Vec<String> = self
            .outgoing(symbol)
            .into_iter()
            .filter_map(|e| e.callee)
            .collect();
        let r = direct || callees.iter().any(|c| self.reaches_sink(c, depth + 1));
        self.reaches.insert(symbol.to_string(), r);
        r
    }
    fn analyse(&mut self, symbol: &str, depth: usize) -> Option<Arc<FunctionPaths>> {
        if let Some(fp) = self.done.get(symbol) {
            return Some(fp.clone());
        }
        if depth > 32
            || !self.visiting.insert(symbol.to_string())
            || self.input.cancel.load(Ordering::Relaxed)
        {
            return None;
        }
        let node = self.input.graph.nodes.get(symbol)?.clone();
        let mut call_guards: BTreeMap<usize, BTreeSet<&'static str>> = BTreeMap::new();
        let mut sinks = self.sinks.get(symbol).cloned().unwrap_or_default();
        for e in self.outgoing(symbol) {
            let Some(callee) = e.callee.as_deref() else {
                continue;
            };
            if let Some(fp) = self.analyse(callee, depth + 1) {
                if !fp.exit_guards.is_empty() {
                    call_guards
                        .entry(e.line)
                        .or_default()
                        .extend(fp.exit_guards.iter().copied());
                }
            }
            if self.reaches_sink(callee, 0) {
                sinks.insert(e.line);
            }
        }
        self.visiting.remove(symbol);
        let source = self.input.sources.get(&node.path)?;
        let body = source
            .get(node.start_line.saturating_sub(1)..node.end_line.min(source.len()))?
            .join("\n");
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (&body, &node.language, node.start_line, &call_guards, &sinks).hash(&mut h);
        let key = h.finish();
        let cached = cache().lock().ok().and_then(|c| c.get(&key).cloned());
        let fp = match cached {
            Some(fp) => fp,
            None => {
                let fp = Arc::new(analyze_function(
                    &source,
                    node.start_line,
                    node.end_line,
                    &node.language,
                    &node.path,
                    &call_guards,
                    &sinks,
                ));
                if let Ok(mut c) = cache().lock() {
                    if c.len() >= CACHE_LIMIT {
                        c.clear();
                    }
                    c.insert(key, fp.clone());
                }
                fp
            }
        };
        self.done.insert(symbol.to_string(), fp.clone());
        Some(fp)
    }
}

/// Route-level verdicts: for every sensitive operation and requirement, whether a guard of
/// the required kind dominates it from some function on its call chain.
pub(crate) fn route_verdicts(input: &RouteInput<'_>) -> Vec<PathVerdict> {
    let mut c = Composer {
        input,
        in_trace: input.nodes.iter().map(|n| n.symbol_id.as_str()).collect(),
        sinks: HashMap::new(),
        reaches: HashMap::new(),
        done: HashMap::new(),
        visiting: BTreeSet::new(),
    };
    let sensitive: Vec<&DataOperation> = input
        .ops
        .iter()
        .filter(|o| o.mutating || o.financial || input.object_route)
        .collect();
    for o in &sensitive {
        if let Some(l) = line_of_location(&o.location) {
            c.sinks.entry(o.symbol_id.clone()).or_default().insert(l);
        }
    }
    let mut out: Vec<PathVerdict> = Vec::new();
    for o in sensitive {
        if input.cancel.load(Ordering::Relaxed) {
            break;
        }
        // The call chain from the handler to the operation's function.
        let chain: Vec<&TraceNode> = o
            .call_path
            .iter()
            .filter_map(|label| input.nodes.iter().find(|n| &n.label == label))
            .collect();
        let Some(op_line) = line_of_location(&o.location) else {
            continue;
        };
        let mut requirements = Vec::new();
        if o.mutating || input.object_route {
            requirements.push("authorization");
        }
        if o.financial {
            requirements.push("business_state");
        }
        for requirement in requirements {
            if out
                .iter()
                .any(|v| v.requirement == requirement && v.sink_location == o.location)
            {
                continue;
            }
            out.push(verdict(&mut c, o, &chain, op_line, requirement));
        }
    }
    out
}

struct Level {
    function: String,
    paths: usize,
    unguarded: usize,
    ambiguous: bool,
    supported: bool,
    dominating: BTreeSet<&'static str>,
    sites: Vec<String>,
    unguarded_path: Vec<String>,
    pruned: usize,
}

fn verdict(
    c: &mut Composer<'_, '_>,
    o: &DataOperation,
    chain: &[&TraceNode],
    op_line: usize,
    requirement: &str,
) -> PathVerdict {
    let kinds = required_kinds(requirement);
    let mut v = PathVerdict {
        route_operation: c.input.route_label.clone(),
        requirement: requirement.into(),
        status: "unsupported".into(),
        sink: o.label.clone(),
        sink_location: o.location.clone(),
        decided_in: None,
        call_chain: chain.iter().map(|n| n.label.clone()).collect(),
        paths: 0,
        unguarded_paths: 0,
        pruned_paths: 0,
        dominating_guards: Vec::new(),
        guard_sites: Vec::new(),
        unguarded_path: Vec::new(),
        input_hints: Vec::new(),
        non_controlling: Vec::new(),
        reason: String::new(),
    };
    if requirement == "authorization" && c.input.middleware_authorizes {
        v.status = "statically_protected".into();
        v.decided_in = Some("route middleware".into());
        v.dominating_guards = vec!["authorization".into()];
        v.reason = "Role or policy middleware applies to every request on this route.".into();
        return v;
    }
    // Load-then-authorize: a read is released only by the handler's response, so it is
    // protected when every normal exit of the handler passed the guard.
    if requirement == "authorization" && !o.mutating {
        if let Some(fp) = chain
            .first()
            .and_then(|n| c.analyse(&n.symbol_id, 0))
            .filter(|f| f.supported)
        {
            if kinds.iter().any(|k| fp.exit_guards.contains(k)) {
                v.status = "statically_protected".into();
                v.decided_in = chain.first().map(|n| n.label.clone());
                v.dominating_guards = fp.exit_guards.iter().map(|k| k.to_string()).collect();
                v.reason = "The read happens before the guard, but every response leaves the handler only after it.".into();
                return v;
            }
        }
    }
    let mut levels = Vec::new();
    for (k, n) in chain.iter().enumerate() {
        let fp = c.analyse(&n.symbol_id, 0);
        let lines: Vec<usize> = match chain.get(k + 1) {
            Some(next) => c
                .input
                .edges
                .iter()
                .filter(|e| {
                    e.caller == n.symbol_id && e.callee.as_deref() == Some(next.symbol_id.as_str())
                })
                .map(|e| e.line)
                .collect(),
            None => vec![op_line],
        };
        let mut level = Level {
            function: n.label.clone(),
            paths: 0,
            unguarded: 0,
            ambiguous: false,
            supported: false,
            dominating: GUARD_KINDS.into_iter().collect(),
            sites: Vec::new(),
            unguarded_path: Vec::new(),
            pruned: fp.as_ref().map_or(0, |f| f.pruned),
        };
        if let Some(fp) = fp.as_ref().filter(|f| f.supported) {
            for (_, t) in &fp.non_controlling {
                if !v.non_controlling.contains(t) {
                    v.non_controlling.push(t.clone());
                }
            }
            for l in &lines {
                if let Some(q) = fp.query(*l, kinds) {
                    // Supported only if the parser placed the call or operation on a path.
                    level.supported = true;
                    level.paths += q.paths;
                    level.unguarded += q.unguarded;
                    level.ambiguous |= q.ambiguous;
                    level.dominating.retain(|k| q.dominating.contains(k));
                    level.sites.extend(q.sites);
                    if level.unguarded_path.is_empty() && q.unguarded > 0 {
                        level.unguarded_path = q.unguarded_path;
                    }
                }
            }
        }
        levels.push(level);
    }
    v.pruned_paths = levels.iter().map(|l| l.pruned).sum();
    let pick = |l: &Level, v: &mut PathVerdict| {
        v.decided_in = Some(l.function.clone());
        v.paths = l.paths;
        v.unguarded_paths = l.unguarded;
        v.dominating_guards = l.dominating.iter().map(|k| k.to_string()).collect();
        let mut sites = l.sites.clone();
        sites.sort();
        sites.dedup();
        v.guard_sites = sites;
        v.unguarded_path = l.unguarded_path.clone();
        v.input_hints = input_hints(&v.unguarded_path);
    };
    if let Some(l) = levels
        .iter()
        .find(|l| l.supported && !l.ambiguous && l.paths > 0 && l.unguarded == 0)
    {
        pick(l, &mut v);
        v.status = "statically_protected".into();
        v.reason = format!(
            "Every analysed path in {} passes a {} guard before the operation.",
            l.function,
            kinds.join(" or ")
        );
    } else if levels.is_empty() || levels.iter().any(|l| !l.supported) {
        v.status = "unsupported".into();
        v.reason = "At least one function on the call chain could not be parsed or placed on a path; no conclusion is drawn.".into();
    } else if let Some(l) = levels.iter().find(|l| l.ambiguous) {
        pick(l, &mut v);
        v.status = "ambiguous".into();
        v.reason =
            "An opaque construct (e.g. switch) or the path budget prevents a conclusion.".into();
    } else {
        // Prefer the level where some paths are guarded and others are not.
        let l = levels
            .iter()
            .find(|l| l.unguarded < l.paths)
            .unwrap_or(&levels[0]);
        pick(l, &mut v);
        v.status = "potentially_unprotected".into();
        v.reason = if l.unguarded < l.paths {
            format!(
                "{} of {} paths in {} reach the operation without a {} guard while other paths are guarded (alternative execution path).",
                l.unguarded, l.paths, l.function, kinds.join(" or ")
            )
        } else if requirement == "authorization" && l.dominating.contains("tenant_check") {
            format!(
                "Only a tenant check dominates the operation in {}; no owner or policy check does.",
                l.function
            )
        } else {
            format!(
                "No {} guard dominates the operation on any function of its call chain.",
                kinds.join(" or ")
            )
        };
    }
    v
}

/// Request inputs named in branch conditions (`$request->boolean('express')`,
/// `req.body.express`, `searchParams.get('x')`).
pub fn input_hints(conditions: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for c in conditions {
        let l = c.to_ascii_lowercase();
        for marker in [
            "$request->boolean(",
            "$request->input(",
            "$request->has(",
            "$request->filled(",
            "$request->get(",
            "$request->query(",
            "request(",
            "searchparams.get(",
            "body.get(",
            "formdata.get(",
        ] {
            let mut rest = l.as_str();
            while let Some(i) = rest.find(marker) {
                let after = &rest[i + marker.len()..];
                if let Some(q) = after.chars().next().filter(|c| *c == '\'' || *c == '"') {
                    if let Some(end) = after[1..].find(q) {
                        out.insert(after[1..1 + end].to_string());
                    }
                }
                rest = after;
            }
        }
        for marker in ["req.body.", "req.query.", "body.", "params."] {
            let mut rest = l.as_str();
            while let Some(i) = rest.find(marker) {
                let after = &rest[i + marker.len()..];
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    out.insert(name);
                }
                rest = after;
            }
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(src: &str, sinks: &[usize]) -> FunctionPaths {
        let lines: Vec<String> = src.lines().map(String::from).collect();
        analyze_function(
            &lines,
            1,
            lines.len(),
            "PHP",
            "f.php",
            &BTreeMap::new(),
            &sinks.iter().copied().collect(),
        )
    }
    const AUTH: &[&str] = &["authorization", "ownership_check"];

    #[test]
    fn guard_clause_dominates_the_mutation() {
        let fp = run(
            "function store($request, $order) {\n    Gate::authorize('update', $order);\n    $this->refunds->request($order);\n}",
            &[3],
        );
        let q = fp.query(3, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (1, 0));
        assert!(q.dominating.contains("authorization"));
    }

    #[test]
    fn alternative_branch_reaches_the_sink_without_the_guard() {
        let src = "function store($request, $order) {\n    if ($request->boolean('express')) {\n        $refunds->request($order);\n        return response(201);\n    }\n    Gate::authorize('update', $order);\n    $refunds->request($order);\n}";
        let fp = run(src, &[3, 7]);
        let express = fp.query(3, AUTH).unwrap();
        assert_eq!(express.unguarded, 1);
        assert_eq!(
            express.unguarded_path,
            ["$request->boolean('express') = true"]
        );
        assert_eq!(input_hints(&express.unguarded_path), ["express"]);
        let standard = fp.query(7, AUTH).unwrap();
        assert_eq!((standard.paths, standard.unguarded), (1, 0));
    }

    #[test]
    fn early_exit_ownership_check_guards_the_fall_through() {
        let src = "function claim($user, $order) {\n    if ($order->user_id !== $user->id) {\n        throw new AuthorizationException('no');\n    }\n    if ($order->status === 'paid') {\n        Log::info('paid');\n    }\n    return $this->ledger->credit($user, $order);\n}";
        let fp = run(src, &[8]);
        let q = fp.query(8, AUTH).unwrap();
        assert_eq!(q.unguarded, 0);
        assert!(q.dominating.contains("ownership_check"));
        // The log-only state check controls nothing.
        let state = fp.query(8, &["state_check"]).unwrap();
        assert_eq!(state.unguarded, state.paths);
        assert!(fp.non_controlling.iter().any(|(_, t)| t.contains("'paid'")));
    }

    #[test]
    fn tenant_check_is_not_an_ownership_guard() {
        let src = "function updateNote($request, $order) {\n    if ($order->tenant_id !== $request->user()->tenant_id) {\n        abort(403);\n    }\n    $this->orders->updateNote($order, 'x');\n}";
        let q = run(src, &[5]).query(5, AUTH).unwrap();
        assert_eq!(q.unguarded, 1);
        assert!(q.dominating.contains("tenant_check"));
    }

    #[test]
    fn guards_inside_one_branch_or_a_closure_do_not_dominate() {
        let src = "function f($order) {\n    if ($order->priority) {\n        Gate::authorize('update', $order);\n    }\n    $items->each(function ($i) { Gate::authorize('x', $i); });\n    $orders->save($order);\n}";
        let q = run(src, &[6]).query(6, AUTH).unwrap();
        // Only the priority path runs the guard; the closure's guard never counts.
        assert_eq!((q.paths, q.unguarded), (2, 1));
        assert_eq!(q.unguarded_path, ["$order->priority = false"]);
    }

    #[test]
    fn enclosing_check_protects_its_body_and_catch_paths_lose_try_guards() {
        let src = "function f($user, $order) {\n    if ($user->can('update', $order)) {\n        $orders->save($order);\n    }\n    try {\n        Gate::authorize('update', $order);\n    } catch (Exception $e) {\n        report($e);\n    }\n    $orders->delete($order);\n}";
        let fp = run(src, &[3, 10]);
        assert_eq!(fp.query(3, AUTH).unwrap().unguarded, 0);
        // A refused authorization caught by `catch` falls through to the delete.
        // Both entry paths reach the delete through the catch without a guard.
        assert_eq!(fp.query(10, AUTH).unwrap().unguarded, 2);
    }

    #[test]
    fn contradictory_paths_are_pruned_and_switch_is_ambiguous() {
        let src = "function f($order, $mode) {\n    if ($mode === 'a') {\n        Gate::authorize('x', $order);\n    }\n    if ($mode === 'a') {\n        $orders->save($order);\n    }\n    switch ($mode) {\n        case 'b': $orders->delete($order); break;\n    }\n}";
        let fp = run(src, &[6, 9]);
        let q = fp.query(6, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (1, 0));
        assert!(fp.pruned >= 1);
        assert!(fp.query(9, AUTH).unwrap().ambiguous);
    }

    #[test]
    fn typescript_without_semicolons_and_unsupported_languages() {
        let src = "export async function POST(req) {\n  const body = await req.json()\n  if (!session.user.isAdmin()) {\n    return NextResponse.json({}, { status: 403 })\n  }\n  await db.refund.update({ where: { id } })\n}";
        let lines: Vec<String> = src.lines().map(String::from).collect();
        let sinks = BTreeSet::from([6]);
        let fp = analyze_function(&lines, 1, 7, "TypeScript", "r.ts", &BTreeMap::new(), &sinks);
        let q = fp.query(6, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (1, 0));
        let py = analyze_function(&lines, 1, 7, "Python", "r.py", &BTreeMap::new(), &sinks);
        assert!(!py.supported && py.query(6, AUTH).is_none());
    }

    #[test]
    fn typescript_private_members_are_code_not_comments() {
        // Masking `#userId) { throw ... }` as a comment would break the parse and lose the
        // ownership guard that protects the save.
        let src = "async update(order) {\n  if (order.owner_id !== this.#userId) { throw new Error('forbidden') }\n  await this.#orders.save(order)\n}";
        let lines: Vec<String> = src.lines().map(String::from).collect();
        let sinks = BTreeSet::from([3]);
        let fp = analyze_function(&lines, 1, 4, "TypeScript", "o.ts", &BTreeMap::new(), &sinks);
        let q = fp.query(3, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (1, 0));
        assert!(q.dominating.contains("ownership_check"));
        let (_, masked) = mask("this.#x; # php comment", false);
        assert!(String::from_utf8(masked).unwrap().contains("this.#x"));
        let (_, php) = mask("$a; # comment", true);
        assert!(!String::from_utf8(php).unwrap().contains("comment"));
    }

    #[test]
    fn always_guarding_helpers_count_at_their_call_site() {
        let helper = run(
            "function ensureOwner($user, $order) {\n    abort_unless($order->user_id === $user->id, 403);\n}",
            &[],
        );
        assert!(helper.exit_guards.contains("ownership_check"));
        let src = "function f($user, $order) {\n    $this->ensureOwner($user, $order);\n    $orders->save($order);\n}";
        let lines: Vec<String> = src.lines().map(String::from).collect();
        let guards = BTreeMap::from([(2, helper.exit_guards.clone())]);
        let fp = analyze_function(&lines, 1, 4, "PHP", "f.php", &guards, &BTreeSet::from([3]));
        assert_eq!(fp.query(3, AUTH).unwrap().unguarded, 0);
    }
}
