//! Bounded path-sensitive guard analysis (P2.6, extended in P2.7). Each traced function
//! body is parsed into a structured statement tree: sequences, `if`/`else`/`elif`, loops,
//! `try`/`catch`/`except`/`finally`, inline closures, C-like `switch`/`case` (with
//! fall-through and `break`), PHP and Rust `match`, and Python `match`/`case`. C-like
//! languages (PHP, TypeScript/JavaScript, Java, C#, Kotlin), brace languages with
//! unparenthesised conditions (Go, Rust) and indentation-structured Python are supported.
//! Paths are enumerated with their branch conditions, contradictory conditions are pruned,
//! and every statement records which guard kinds dominate it on each path. A sensitive
//! operation is statically protected only if a guard of the required kind lies on every
//! feasible path from some function on its call chain.
//!
//! Conditions are abstracted deterministically: a condition is split into a disjunction
//! of conjunctions of atoms (`||`/`or`, `&&`/`and`). A branch entered when the condition
//! holds is guarded only by kinds every disjunct guarantees; a denial exit (`throw`,
//! `abort`, `raise`, a 401/403 return) guards the fall-through with kinds any failing
//! disjunct would have caught; an early success `return` guards nothing on its own.
//! Helpers whose every return value is a check (`return $doc->owner_id === $user->id`)
//! lend their kinds to conditions that call them.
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
    /// `switch`/`case`, `match`: arms tried in order on `subject`.
    Switch {
        subject: (usize, usize),
        arms: Vec<Arm>,
        /// C-like arms continue into the next one unless they leave it.
        fallthrough: bool,
        /// Some arm always matches (`match` must; a `default`/`_` arm does).
        exhaustive: bool,
        /// `break` leaves the switch (C-like) rather than an enclosing loop.
        breaks: bool,
    },
}

#[derive(Debug)]
struct Arm {
    /// Pattern text; `None` for `default` / `_`.
    label: Option<(usize, usize)>,
    body: Vec<Stmt>,
}

/// Lexical profile of a supported language.
#[derive(Debug, Clone, Copy, Default)]
struct Syntax {
    /// `#` starts a comment (PHP, Python).
    hash_comments: bool,
    /// Conditions need no parentheses (`if x {`): Go and Rust.
    paren_free: bool,
    /// `'` delimits only character literals; lifetimes stay code.
    rust: bool,
    /// Indentation-structured blocks and triple-quoted strings.
    python: bool,
    /// `switch` arms do not fall through.
    go: bool,
    /// `match` is an expression with `pattern => arm` arms (PHP 8, Rust).
    match_expr: bool,
}

fn syntax(language: &str) -> Option<Syntax> {
    let s = Syntax::default();
    Some(match language {
        "PHP" => Syntax {
            hash_comments: true,
            match_expr: true,
            ..s
        },
        "TypeScript" | "JavaScript" | "TSX" | "JSX" | "Java" | "C#" | "Kotlin" => s,
        "Go" => Syntax {
            paren_free: true,
            go: true,
            ..s
        },
        "Rust" => Syntax {
            paren_free: true,
            rust: true,
            match_expr: true,
            ..s
        },
        "Python" => Syntax {
            hash_comments: true,
            python: true,
            ..s
        },
        _ => return None,
    })
}

/// Replaces comment and string contents with spaces, byte for byte, so offsets and line
/// numbers survive. `code` keeps strings (for conditions); `masked` blanks them as well.
/// `#` starts a comment only in PHP and Python; in TypeScript/JavaScript it is a private
/// member and in Rust an attribute.
fn mask(src: &str, syn: Syntax) -> (Vec<u8>, Vec<u8>) {
    let hash_comments = syn.hash_comments;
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
        } else if syn.python && (src[i..].starts_with("\"\"\"") || src[i..].starts_with("'''")) {
            let quote = &src[i..i + 3];
            let end = src[i + 3..].find(quote).map_or(b.len(), |p| i + 3 + p + 3);
            blank(&mut masked, i + 3, end.saturating_sub(3));
            i = end;
        } else if syn.rust && c == b'\'' && !rust_char_literal(b, i) {
            // A lifetime (`'a`), not a character literal.
            i += 1;
        } else if c == b'\'' || c == b'"' || (c == b'`' && !syn.rust && !syn.python) {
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

/// `'x'`, `'\n'`, `'\u{1F600}'` or a multi-byte `'é'` at `i`; otherwise a lifetime.
fn rust_char_literal(b: &[u8], i: usize) -> bool {
    match b.get(i + 1) {
        Some(b'\\') => true,
        Some(&c) => {
            let width = match c {
                0x00..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                _ => 4,
            };
            b.get(i + 1 + width) == Some(&b'\'')
        }
        None => false,
    }
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

struct Parser<'a> {
    m: &'a [u8],
    count: usize,
    failed: bool,
    syn: Syntax,
}

impl Parser<'_> {
    /// First offset at depth 0 (of `()[]{}`) from `p` where `stop` holds, before `end`.
    fn top_level(&self, p: usize, end: usize, stop: impl Fn(usize) -> bool) -> Option<usize> {
        let mut depth = 0i32;
        let mut k = p;
        while k < end {
            if depth == 0 && stop(k) {
                return Some(k);
            }
            match self.m[k] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
            if depth < 0 {
                return None;
            }
            k += 1;
        }
        None
    }
    /// A condition or loop head: `( ... )`, or, for Go and Rust, everything up to the
    /// block's `{`. Returns (head, offset of the head's end).
    fn head(&self, p: usize, end: usize) -> Option<(usize, usize)> {
        if self.syn.paren_free {
            let s = self.ws(p, end);
            let b = self.top_level(s, end, |k| self.m[k] == b'{')?;
            Some((s, b))
        } else {
            self.paren(p, end)
        }
    }
    /// Offset after a head returned by `head` (a closing parenthesis is skipped).
    fn after_head(&self, h: (usize, usize)) -> usize {
        if self.syn.paren_free {
            h.1
        } else {
            h.1 + 1
        }
    }
    /// `case` / `default` arms of a C-like switch block body.
    fn case_arms(&mut self, p: usize, end: usize, nesting: usize) -> Option<Vec<Arm>> {
        let mut arms = Vec::new();
        let mut k = self.ws(p, end);
        while k < end {
            let (label, colon) = if self.word(k, end, "case") {
                let c = self.top_level(k + 4, end, |x| {
                    self.m[x] == b':' && self.m.get(x + 1) != Some(&b':') && self.m[x - 1] != b':'
                })?;
                (Some((k + 4, c)), c)
            } else if self.word(k, end, "default") {
                let c = self.ws(k + 7, end);
                (c < end && self.m[c] == b':').then_some(())?;
                (None, c)
            } else {
                return None;
            };
            let mut body = Vec::new();
            let mut q = colon + 1;
            loop {
                q = self.ws(q, end);
                if q >= end || self.word(q, end, "case") || self.word(q, end, "default") {
                    break;
                }
                self.count += 1;
                if self.count > MAX_STMTS || self.failed {
                    self.failed = true;
                    return None;
                }
                q = self.stmt(q, end, nesting + 1, &mut body);
            }
            arms.push(Arm { label, body });
            k = q;
        }
        Some(arms)
    }
    /// `pattern => arm,` arms of a PHP or Rust `match` block body.
    fn match_arms(&mut self, p: usize, end: usize, nesting: usize) -> Option<Vec<Arm>> {
        let mut arms = Vec::new();
        let mut k = self.ws(p, end);
        while k < end {
            let arrow = self.top_level(k, end, |x| {
                self.m[x] == b'=' && self.m.get(x + 1) == Some(&b'>')
            })?;
            let label_text = String::from_utf8_lossy(&self.m[k..arrow])
                .trim()
                .to_string();
            let label = (!["default", "_"].contains(&label_text.as_str())).then_some((k, arrow));
            let q = self.ws(arrow + 2, end);
            let (body, next) = if q < end && self.m[q] == b'{' {
                let close = self.matching(q, end)?;
                let body = self.block(q + 1, close - 1, nesting + 1);
                let n = self.ws(close, end);
                (
                    body,
                    if n < end && self.m[n] == b',' {
                        n + 1
                    } else {
                        close
                    },
                )
            } else {
                let e = self.top_level(q, end, |x| self.m[x] == b',').unwrap_or(end);
                (self.block(q, e, nesting + 1), (e + 1).min(end))
            };
            arms.push(Arm { label, body });
            k = self.ws(next, end);
        }
        Some(arms)
    }
    /// A statement containing a top-level `match` expression (PHP 8, Rust): returns the
    /// offset of the `match` keyword.
    fn match_keyword(&self, p: usize, end: usize) -> Option<usize> {
        if !self.syn.match_expr {
            return None;
        }
        let stop = self.top_level(p, end, |k| self.m[k] == b';' || self.m[k] == b'{')?;
        (p..stop).find(|&k| self.word(k, end, "match"))
    }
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
            let Some(cond) = self.head(p + 2, end) else {
                self.failed = true;
                return end;
            };
            let after = self.ws(self.after_head(cond), end);
            if after < end && m[after] == b':' {
                // PHP alternative syntax is not modelled.
                self.failed = true;
                return end;
            }
            let (then, mut q) = self.body(self.after_head(cond), end, nesting);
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
                let Some(head) = self.head(p + kw.len(), end) else {
                    self.failed = true;
                    return end;
                };
                let (body, q) = self.body(self.after_head(head), end, nesting);
                out.push(Stmt::Loop(body));
                return q;
            }
        }
        if self.syn.rust && self.word(p, end, "loop") {
            let (body, q) = self.body(p + 4, end, nesting);
            out.push(Stmt::Loop(body));
            return q;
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
            let head = self.head(p + 6, end);
            let brace = head.map(|h| self.ws(self.after_head(h), end));
            let close = brace
                .filter(|&b| b < end && m[b] == b'{')
                .and_then(|b| self.matching(b, end));
            let (Some(subject), Some(b), Some(close)) = (head, brace, close) else {
                out.push(Stmt::Opaque { start: p, end });
                return end;
            };
            // An unrecognised arm shape stays opaque (ambiguous), never guessed.
            let count = self.count;
            match self.case_arms(b + 1, close - 1, nesting) {
                Some(arms) if !self.failed => {
                    let exhaustive = arms.iter().any(|a| a.label.is_none());
                    out.push(Stmt::Switch {
                        subject,
                        arms,
                        fallthrough: !self.syn.go,
                        exhaustive,
                        breaks: true,
                    });
                }
                _ => {
                    self.failed = false;
                    self.count = count;
                    out.push(Stmt::Opaque {
                        start: p,
                        end: close,
                    });
                }
            }
            return close;
        }
        if let Some(k) = self.match_keyword(p, end) {
            let subject = if self.syn.rust {
                self.head(k + 5, end)
            } else {
                self.paren(k + 5, end)
            };
            let brace = subject.map(|h| self.ws(self.after_head(h), end));
            let close = brace
                .filter(|&b| b < end && m[b] == b'{')
                .and_then(|b| self.matching(b, end));
            if let (Some(subject), Some(b), Some(close)) = (subject, brace, close) {
                let count = self.count;
                if let Some(arms) = self
                    .match_arms(b + 1, close - 1, nesting)
                    .filter(|_| !self.failed)
                {
                    out.push(Stmt::Switch {
                        subject,
                        arms,
                        fallthrough: false,
                        exhaustive: true,
                        breaks: false,
                    });
                    // What precedes the expression (`return`, `$x =`) runs after it.
                    if m[p..k].iter().any(|c| !c.is_ascii_whitespace()) {
                        out.push(Stmt::Simple {
                            start: p,
                            end: k,
                            closures: Vec::new(),
                        });
                    }
                    return close;
                }
                self.failed = false;
                self.count = count;
                out.push(Stmt::Opaque {
                    start: p,
                    end: close,
                });
                return close;
            }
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

/// One logical Python line: physical lines joined while brackets are open or a line ends
/// with `\`. Offsets index the masked text; blank and comment-only lines are dropped.
#[derive(Debug, Clone, Copy)]
struct PyLine {
    indent: usize,
    start: usize,
    end: usize,
}

const PY_HEADERS: [&str; 15] = [
    "if", "elif", "else", "for", "while", "try", "except", "finally", "with", "match", "case",
    "def", "class", "async", "@",
];

impl Parser<'_> {
    fn py_lines(&self) -> Vec<PyLine> {
        let m = self.m;
        let mut out = Vec::new();
        let mut i = 0;
        while i < m.len() {
            let line_start = i;
            let mut k = i;
            while k < m.len() && (m[k] == b' ' || m[k] == b'\t') {
                k += 1;
            }
            let indent = k - line_start;
            let start = k;
            let mut depth = 0i32;
            loop {
                if k >= m.len() {
                    break;
                }
                match m[k] {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    b'\n' => {
                        let continued = depth > 0
                            || m[start..k].iter().rev().find(|c| !c.is_ascii_whitespace())
                                == Some(&b'\\');
                        if !continued {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            if m[start..k].iter().any(|c| !c.is_ascii_whitespace()) {
                out.push(PyLine {
                    indent,
                    start,
                    end: k,
                });
            }
            i = k + 1;
        }
        out
    }
    /// Header keyword of a logical line, if it opens a compound statement.
    fn py_keyword(&self, l: &PyLine) -> Option<&'static str> {
        if self.m[l.start] == b'@' {
            return Some("@");
        }
        PY_HEADERS
            .iter()
            .copied()
            .find(|kw| *kw != "@" && self.word(l.start, l.end, kw))
    }
    /// The `:` ending a compound header (not a slice, annotation, walrus or lambda).
    fn py_colon(&self, l: &PyLine) -> Option<usize> {
        let mut lambdas = 0usize;
        let mut k = l.start;
        let mut depth = 0i32;
        while k < l.end {
            match self.m[k] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b'l' if depth == 0 && self.word(k, l.end, "lambda") => lambdas += 1,
                b':' if depth == 0 && self.m.get(k + 1) != Some(&b'=') => {
                    if lambdas == 0 {
                        return Some(k);
                    }
                    lambdas -= 1;
                }
                _ => {}
            }
            k += 1;
        }
        None
    }
    /// The suite of the header at `lines[i]`: an inline statement after its colon, or the
    /// following lines indented deeper. Returns (statements, index after the suite).
    fn py_suite(
        &mut self,
        lines: &[PyLine],
        i: usize,
        colon: usize,
        nesting: usize,
    ) -> (Vec<Stmt>, usize) {
        let l = lines[i];
        if self.m[colon + 1..l.end]
            .iter()
            .any(|c| !c.is_ascii_whitespace())
        {
            let s = self.ws(colon + 1, l.end);
            return (
                vec![Stmt::Simple {
                    start: s,
                    end: l.end,
                    closures: Vec::new(),
                }],
                i + 1,
            );
        }
        match lines.get(i + 1) {
            Some(n) if n.indent > l.indent => self.py_block(lines, i + 1, n.indent, nesting + 1),
            _ => {
                self.failed = true;
                (Vec::new(), i + 1)
            }
        }
    }
    fn py_block(
        &mut self,
        lines: &[PyLine],
        mut i: usize,
        indent: usize,
        nesting: usize,
    ) -> (Vec<Stmt>, usize) {
        let mut out = Vec::new();
        if nesting > MAX_NESTING {
            self.failed = true;
            return (out, lines.len());
        }
        while i < lines.len() && !self.failed {
            let l = lines[i];
            if l.indent < indent {
                break;
            }
            if l.indent > indent {
                self.failed = true;
                break;
            }
            self.count += 1;
            if self.count > MAX_STMTS {
                self.failed = true;
                break;
            }
            let kw = self.py_keyword(&l);
            let colon = kw.filter(|k| *k != "@").and_then(|_| self.py_colon(&l));
            let simple = Stmt::Simple {
                start: l.start,
                end: l.end,
                closures: Vec::new(),
            };
            match (kw, colon) {
                (Some("if"), Some(c)) => {
                    let (stmt, next) = self.py_if(lines, i, c, l.start + 2, nesting);
                    out.push(stmt);
                    i = next;
                }
                (Some("for" | "while"), Some(c)) => {
                    let (body, mut next) = self.py_suite(lines, i, c, nesting);
                    out.push(Stmt::Loop(body));
                    // A loop's `else` runs after a loop that did not `break`.
                    if let Some(e) = lines
                        .get(next)
                        .filter(|e| e.indent == indent && self.word(e.start, e.end, "else"))
                    {
                        let c = self.py_colon(e).unwrap_or(e.end);
                        let (els, n) = self.py_suite(lines, next, c, nesting);
                        out.extend(els);
                        next = n;
                    }
                    i = next;
                }
                (Some("try"), Some(c)) => {
                    let (mut body, mut next) = self.py_suite(lines, i, c, nesting);
                    let mut catches = Vec::new();
                    let mut finally = None;
                    while let Some(h) = lines.get(next).copied().filter(|h| h.indent == indent) {
                        let Some(hc) = self.py_colon(&h) else { break };
                        if self.word(h.start, h.end, "except") {
                            let (cb, n) = self.py_suite(lines, next, hc, nesting);
                            catches.push(cb);
                            next = n;
                        } else if self.word(h.start, h.end, "else") {
                            // Runs when the body raised nothing.
                            let (eb, n) = self.py_suite(lines, next, hc, nesting);
                            body.extend(eb);
                            next = n;
                        } else if self.word(h.start, h.end, "finally") {
                            let (fb, n) = self.py_suite(lines, next, hc, nesting);
                            finally = Some(fb);
                            next = n;
                        } else {
                            break;
                        }
                    }
                    out.push(Stmt::Try {
                        body,
                        catches,
                        finally,
                    });
                    i = next;
                }
                (Some("with"), Some(c)) => {
                    out.push(Stmt::Simple {
                        start: l.start,
                        end: c,
                        closures: Vec::new(),
                    });
                    let (body, next) = self.py_suite(lines, i, c, nesting);
                    out.extend(body);
                    i = next;
                }
                (Some("async"), Some(c))
                    if self.word(self.ws(l.start + 5, l.end), l.end, "with")
                        || self.word(self.ws(l.start + 5, l.end), l.end, "for") =>
                {
                    let is_for = self.word(self.ws(l.start + 5, l.end), l.end, "for");
                    let (body, next) = self.py_suite(lines, i, c, nesting);
                    if is_for {
                        out.push(Stmt::Loop(body));
                    } else {
                        out.push(Stmt::Simple {
                            start: l.start,
                            end: c,
                            closures: Vec::new(),
                        });
                        out.extend(body);
                    }
                    i = next;
                }
                (Some("match"), Some(c)) => {
                    let subject = (self.ws(l.start + 5, c), c);
                    let mut arms = Vec::new();
                    let mut next = i + 1;
                    let arm_indent = lines.get(next).map_or(0, |n| n.indent);
                    if arm_indent <= indent {
                        self.failed = true;
                        break;
                    }
                    while let Some(h) = lines.get(next).copied().filter(|h| h.indent == arm_indent)
                    {
                        let (true, Some(hc)) =
                            (self.word(h.start, h.end, "case"), self.py_colon(&h))
                        else {
                            self.failed = true;
                            break;
                        };
                        let pattern = (self.ws(h.start + 4, hc), hc);
                        let text = String::from_utf8_lossy(&self.m[pattern.0..pattern.1])
                            .trim()
                            .to_string();
                        let (body, n) = self.py_suite(lines, next, hc, nesting + 1);
                        arms.push(Arm {
                            label: (text != "_").then_some(pattern),
                            body,
                        });
                        next = n;
                    }
                    let exhaustive = arms.iter().any(|a| a.label.is_none());
                    out.push(Stmt::Switch {
                        subject,
                        arms,
                        fallthrough: false,
                        exhaustive,
                        breaks: false,
                    });
                    i = next;
                }
                (Some("def" | "class" | "async"), Some(c)) => {
                    // A nested definition runs later, if at all: its body is not on this path.
                    out.push(Stmt::Simple {
                        start: l.start,
                        end: c,
                        closures: Vec::new(),
                    });
                    let (_, next) = self.py_suite(lines, i, c, nesting);
                    i = next;
                }
                (Some("elif" | "else" | "except" | "finally" | "case"), _) => {
                    // A continuation clause without its opening header.
                    self.failed = true;
                }
                _ => {
                    out.push(simple);
                    i += 1;
                }
            }
        }
        (out, i)
    }
    /// `if` / `elif` chain starting at `lines[i]`, with the condition starting at `from`.
    fn py_if(
        &mut self,
        lines: &[PyLine],
        i: usize,
        colon: usize,
        from: usize,
        nesting: usize,
    ) -> (Stmt, usize) {
        let l = lines[i];
        let cond = (self.ws(from, colon), colon);
        let (then, next) = self.py_suite(lines, i, colon, nesting);
        let mut other = None;
        let mut after = next;
        if let Some(e) = lines.get(next).copied().filter(|e| e.indent == l.indent) {
            if let (true, Some(c)) = (self.word(e.start, e.end, "elif"), self.py_colon(&e)) {
                let (stmt, n) = self.py_if(lines, next, c, e.start + 4, nesting + 1);
                other = Some(vec![stmt]);
                after = n;
            } else if let (true, Some(c)) = (self.word(e.start, e.end, "else"), self.py_colon(&e)) {
                let (o, n) = self.py_suite(lines, next, c, nesting);
                other = Some(o);
                after = n;
            }
        }
        (Stmt::If { cond, then, other }, after)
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
    /// Check kinds every `return <value>` computes: a call to this function used as a
    /// condition is that check (e.g. `canEdit()` returning an owner comparison).
    pub returns_checks: BTreeSet<&'static str>,
    returns_seen: bool,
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
    fn note_return_value(&mut self, kinds: BTreeSet<&'static str>) {
        if self.returns_seen {
            self.returns_checks.retain(|k| kinds.contains(k));
        } else {
            self.returns_checks = kinds;
            self.returns_seen = true;
        }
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
    /// Callee short name -> check kinds its return value computes (see `returns_checks`).
    predicates: &'a BTreeMap<String, BTreeSet<&'static str>>,
    location: &'a str,
    fp: FunctionPaths,
    branches: usize,
    /// States leaving through `break`/`continue`, per enclosing loop or C-like switch.
    breaks: Vec<Vec<State>>,
}

/// One atom of a condition and whether it states that a check failed (`!x`, `not x`,
/// `a !== b`, `cannot(...)`).
struct Atom {
    text: String,
    negative: bool,
}

/// Splits `text` at top-level occurrences of any of `ops` (outside brackets and quotes).
fn split_top(text: &str, ops: &[&str]) -> Vec<String> {
    let b = text.as_bytes();
    let mut parts = Vec::new();
    let (mut depth, mut quote, mut last, mut k) = (0i32, None::<u8>, 0, 0);
    while k < b.len() {
        let c = b[k];
        match quote {
            Some(q) => {
                if c == b'\\' {
                    k += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                b'\'' | b'"' => quote = Some(c),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ if depth == 0 => {
                    if let Some(op) = ops.iter().find(|op| text[k..].starts_with(*op)) {
                        parts.push(text[last..k].trim().to_string());
                        k += op.len();
                        last = k;
                        continue;
                    }
                }
                _ => {}
            },
        }
        k += 1;
    }
    parts.push(text[last..].trim().to_string());
    parts.retain(|p| !p.is_empty());
    parts
}

/// The condition as a disjunction of conjunctions of atoms. Outer parentheses around the
/// whole condition or an atom are removed.
fn dnf(cond: &str) -> Vec<Vec<Atom>> {
    /// Removes parentheses that enclose everything: "(a) && (b)" stays as it is.
    fn strip(s: &str) -> &str {
        let t = s.trim();
        if !t.starts_with('(') {
            return t;
        }
        let mut depth = 0;
        for (k, c) in t.bytes().enumerate() {
            match c {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return if k == t.len() - 1 { strip(&t[1..k]) } else { t };
                    }
                }
                _ => {}
            }
        }
        t
    }
    split_top(strip(cond), &["||", " or "])
        .iter()
        .map(|d| {
            split_top(strip(d), &["&&", " and "])
                .into_iter()
                .map(|a| {
                    let t = strip(&a).to_string();
                    let l = t.to_ascii_lowercase();
                    let negative = (l.starts_with('!') && !l.starts_with("!="))
                        || l.starts_with("not ")
                        || l.contains("!=")
                        || l.contains("<>")
                        || l.contains(" is not ")
                        || l.contains("cannot(")
                        || l.contains("denies(");
                    Atom { text: t, negative }
                })
                .collect()
        })
        .collect()
}

/// A statement that leaves by refusing the request (as opposed to an early success).
fn denial_text(lower: &str) -> bool {
    match exit_word(lower) {
        Some("throw") => true,
        Some("return") => [
            "403",
            "401",
            "forbidden",
            "unauthori",
            "denied",
            "deny",
            "permission",
            "not_found",
            "notfound",
            "404",
            "abort",
            "err(",
        ]
        .iter()
        .any(|w| lower.contains(w)),
        _ => false,
    }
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
            || head.starts_with("redirect(")
            || head.starts_with("panic!(")
            || head.starts_with("bail!(")
            || head.starts_with("unreachable!(") =>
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
            Stmt::Switch { subject, arms, .. } => {
                self.span(subject.0, subject.1)
                    .any(|l| self.sinks.contains(&l))
                    || arms.iter().any(|a| self.contains_sink(&a.body))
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
            // Every arm leaves (and some arm always matches); a C-like `break` only leaves
            // the switch, so those arms do not count.
            Stmt::Switch {
                arms,
                exhaustive: true,
                breaks,
                ..
            } => arms
                .iter()
                .all(|a| self.always_exits(&a.body) && !(*breaks && self.breaks_out(&a.body))),
            _ => false,
        })
    }
    /// Some statement directly in `stmts` is `break`/`continue`.
    fn breaks_out(&self, stmts: &[Stmt]) -> bool {
        stmts.iter().any(|s| match s {
            Stmt::Simple { start, end, .. } => {
                exit_word(&self.text(*start, *end).to_ascii_lowercase()) == Some("loop")
            }
            Stmt::If { then, other, .. } => {
                self.breaks_out(then) || other.as_ref().is_some_and(|o| self.breaks_out(o))
            }
            _ => false,
        })
    }
    /// Every path through `stmts` that leaves does so by refusing the request.
    fn denies(&self, stmts: &[Stmt]) -> bool {
        stmts.iter().any(|s| match s {
            Stmt::Simple { start, end, .. } => {
                denial_text(&self.text(*start, *end).to_ascii_lowercase())
            }
            Stmt::If {
                then,
                other: Some(o),
                ..
            } => self.denies(then) && self.denies(o),
            Stmt::Try { body, .. } => self.denies(body),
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
                    // Zero or one iteration; `break`/`continue` rejoin after the loop.
                    self.breaks.push(Vec::new());
                    let mut after = self.walk(body, states.clone());
                    after.extend(self.breaks.pop().unwrap_or_default());
                    after.extend(states);
                    self.bound(after)
                }
                Stmt::Switch {
                    subject,
                    arms,
                    fallthrough,
                    exhaustive,
                    breaks,
                } => self.switch(*subject, arms, *fallthrough, *exhaustive, *breaks, states),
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
        // Closure bodies may run zero or more times: their guards never leak out, and a
        // `break` inside one never reaches an enclosing loop.
        let outer = std::mem::take(&mut self.breaks);
        for (_, _, body) in closures {
            let _ = self.walk(body, states.clone());
        }
        self.breaks = outer;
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
                // `return <value>`: what the value checks, for callers using it as a condition.
                let value = text.trim_start()[6..].trim().trim_end_matches(';').trim();
                if !value.is_empty() {
                    let kinds = self.atom_kinds(value);
                    self.fp.note_return_value(kinds);
                }
                for s in &states {
                    self.fp.note_exit(s);
                }
                Vec::new()
            }
            Some("loop") => {
                if let Some(top) = self.breaks.last_mut() {
                    top.extend(states);
                }
                Vec::new()
            }
            Some(_) => Vec::new(),
            None => states,
        }
    }
    /// Guard kinds a single condition atom checks, including kinds of a called predicate.
    fn atom_kinds(&self, atom: &str) -> BTreeSet<&'static str> {
        let mut kinds: BTreeSet<&'static str> = checks_in(&format!("if ({atom})"))
            .into_iter()
            .filter(|k| GUARD_KINDS.contains(k))
            .collect();
        // A role flag tested on its own (`user.is_admin`, `not request.user.is_staff`).
        let lower = atom.to_ascii_lowercase();
        if ["is_admin", "is_staff", "is_superuser", "isadmin"]
            .iter()
            .any(|f| lower.contains(f))
        {
            kinds.insert("authorization");
        }
        for (name, k) in self.predicates {
            let at = atom.find(&format!("{name}("));
            let bounded = at.is_some_and(|i| {
                i == 0 || !is_ident(atom.as_bytes()[i - 1]) || atom.as_bytes()[i - 1] == b'$'
            });
            if bounded {
                kinds.extend(k.iter().copied());
            }
        }
        kinds
    }
    #[allow(clippy::too_many_arguments)]
    fn switch(
        &mut self,
        subject: (usize, usize),
        arms: &[Arm],
        fallthrough: bool,
        exhaustive: bool,
        breaks: bool,
        states: Vec<State>,
    ) -> Vec<State> {
        let stext = self.text(subject.0, subject.1);
        self.record(self.span(subject.0, subject.1 + 1), &states);
        let conds: Vec<Option<String>> = arms
            .iter()
            .map(|a| {
                a.label
                    .map(|(x, y)| format!("{stext} == {}", self.text(x, y)))
            })
            .collect();
        // Entering an arm: its pattern matched and every earlier pattern did not.
        let not_earlier = |me: &mut Self, mut s: Vec<State>, upto: usize| {
            for c in conds.iter().take(upto).flatten() {
                s = me.with_cond(&s, c, false);
            }
            s
        };
        if breaks {
            self.breaks.push(Vec::new());
        }
        let mut out = Vec::new();
        let mut carry: Vec<State> = Vec::new();
        for (k, arm) in arms.iter().enumerate() {
            let mut entry = match &conds[k] {
                Some(c) => {
                    let s = self.with_cond(&states, c, true);
                    not_earlier(self, s, k)
                }
                None => not_earlier(self, states.clone(), conds.len()),
            };
            self.branches += 1;
            let id = self.branches;
            if let Some(c) = &conds[k] {
                // The arm runs only when its pattern matched (e.g. `role == 'admin'`). Unlike
                // an `if` body, the match is a fact of the whole path: it persists after the
                // arm, so `match (true) { isAdmin() => .., default => throw }` guards what
                // follows.
                let kinds = self.atom_kinds(c);
                let site = format!("{}:{}", self.location, self.line_of(subject.0));
                Self::guard(&mut entry, &kinds, &site);
            }
            if fallthrough {
                entry.extend(std::mem::take(&mut carry));
            }
            let after = self.walk_scoped(&arm.body, entry, id);
            if fallthrough {
                carry = after;
            } else {
                out.extend(after);
            }
        }
        out.extend(carry);
        if !exhaustive {
            let skipped = not_earlier(self, states, conds.len());
            out.extend(skipped);
        }
        if breaks {
            // `walk_scoped` already ended each arm's guard on the states parked here.
            out.extend(self.breaks.pop().unwrap_or_default());
        }
        self.bound(out)
    }
    /// Walks `stmts` with branch-scoped guard `id`, then ends that guard on every state that
    /// left the region, including states parked by `break` for an enclosing loop or switch.
    fn walk_scoped(&mut self, stmts: &[Stmt], states: Vec<State>, id: usize) -> Vec<State> {
        let marks: Vec<usize> = self.breaks.iter().map(Vec::len).collect();
        let mut out = self.walk(stmts, states);
        for s in &mut out {
            s.scoped.retain(|(b, _, _)| *b != id);
        }
        for (level, mark) in marks.into_iter().enumerate() {
            for s in self.breaks[level].iter_mut().skip(mark) {
                s.scoped.retain(|(b, _, _)| *b != id);
            }
        }
        out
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
        // A helper that always guards before returning guards whichever way it answers.
        let mut called = BTreeSet::new();
        for l in span.clone() {
            if let Some(k) = self.call_guards.get(&l) {
                called.extend(k.iter().copied());
            }
        }
        let first = *span.start();
        let site = format!("{}:{first}", self.location);
        let terms: Vec<Vec<(BTreeSet<&'static str>, bool)>> = dnf(&ctext)
            .iter()
            .map(|d| {
                d.iter()
                    .map(|a| (self.atom_kinds(&a.text), a.negative))
                    .collect()
            })
            .collect();
        // Kinds every set guarantees. Owner-or-admin alternatives satisfy authorization as a
        // class even though neither specific kind holds on its own.
        let intersect = |sets: &mut dyn Iterator<Item = BTreeSet<&'static str>>| {
            let sets: Vec<_> = sets.collect();
            let mut out: BTreeSet<&'static str> = sets
                .iter()
                .cloned()
                .reduce(|a, b| a.intersection(&b).copied().collect())
                .unwrap_or_default();
            let class = ["authorization", "ownership_check"];
            if !sets.is_empty()
                && sets.iter().all(|s| class.iter().any(|k| s.contains(k)))
                && !class.iter().any(|k| out.contains(k))
            {
                out.insert("authorization");
            }
            out
        };
        // Entering `then`: some disjunct holds, i.e. all of its positive atoms passed.
        let then_kinds = intersect(&mut terms.iter().map(|d| {
            d.iter()
                .filter(|(_, neg)| !neg)
                .flat_map(|(k, _)| k.iter().copied())
                .collect()
        }));
        // Leaving on denial: falling through means every disjunct failed, so each failing
        // atom shared by all of a disjunct's conjuncts was checked.
        let fall_kinds: BTreeSet<&'static str> = terms
            .iter()
            .flat_map(|d| intersect(&mut d.iter().map(|(k, _)| k.clone())))
            .collect();
        // Entering `else`: every disjunct failed; a lone negative atom then passed.
        let else_kinds: BTreeSet<&'static str> = terms
            .iter()
            .filter(|d| d.len() == 1 && d[0].1)
            .flat_map(|d| d[0].0.iter().copied())
            .collect();
        let exits = self.always_exits(then);
        // An early success return is not a refusal: authorization is not implied after it,
        // unless the condition itself states the failed check (`if (!owns) return ...`).
        let denial = self.denies(then);
        let mut then_in = self.with_cond(&states, &ctext, true);
        Self::guard(&mut then_in, &called, &site);
        self.branches += 1;
        let id = self.branches;
        if !exits && !then_kinds.is_empty() {
            // The branch body runs only when the check holds; the guard ends with it.
            for s in &mut then_in {
                s.scoped.push((id, then_kinds.clone(), site.clone()));
            }
        }
        let then_out = self.walk_scoped(then, then_in, id);
        let mut else_in = self.with_cond(&states, &ctext, false);
        Self::guard(&mut else_in, &called, &site);
        if exits {
            let all_negative = terms.iter().all(|d| d.iter().all(|(_, n)| *n));
            let kept: BTreeSet<&'static str> = fall_kinds
                .into_iter()
                .filter(|k| {
                    denial || all_negative || !["authorization", "ownership_check"].contains(k)
                })
                .collect();
            // Failing the check leaves the function: the fall-through is guarded.
            Self::guard(&mut else_in, &kept, &site);
        }
        self.branches += 1;
        let else_id = self.branches;
        if !else_kinds.is_empty() && other.is_some() {
            for s in &mut else_in {
                s.scoped.push((else_id, else_kinds.clone(), site.clone()));
            }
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
            Some(o) => self.walk_scoped(o, else_in, else_id),
            None => else_in,
        };
        let mut all = then_out;
        all.extend(else_out);
        self.bound(all)
    }
}

/// Analyses a function whose body spans `lines[start_line-1 .. end_line]` (1-based).
#[cfg(test)]
pub(crate) fn analyze_function(
    lines: &[String],
    start_line: usize,
    end_line: usize,
    language: &str,
    location: &str,
    call_guards: &BTreeMap<usize, BTreeSet<&'static str>>,
    sinks: &BTreeSet<usize>,
) -> FunctionPaths {
    analyze_function_with(
        lines,
        start_line,
        end_line,
        language,
        location,
        call_guards,
        sinks,
        &BTreeMap::new(),
    )
}

/// `analyze_function` with predicate summaries of the function's callees.
#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_function_with(
    lines: &[String],
    start_line: usize,
    end_line: usize,
    language: &str,
    location: &str,
    call_guards: &BTreeMap<usize, BTreeSet<&'static str>>,
    sinks: &BTreeSet<usize>,
    predicates: &BTreeMap<String, BTreeSet<&'static str>>,
) -> FunctionPaths {
    let fp = FunctionPaths::default();
    let Some(syn) = syntax(language) else {
        return fp;
    };
    if start_line == 0 || end_line > lines.len() || start_line > end_line {
        return fp;
    }
    let text = lines[start_line - 1..end_line].join("\n");
    let (code, masked) = mask(&text, syn);
    let mut parser = Parser {
        m: &masked,
        count: 0,
        failed: false,
        syn,
    };
    let stmts = if syn.python {
        // The body is the suite of the first `def` (decorators may precede it).
        let pl = parser.py_lines();
        let Some(i) = pl.iter().position(|l| {
            parser.word(l.start, l.end, "def")
                || (parser.word(l.start, l.end, "async")
                    && parser.word(parser.ws(l.start + 5, l.end), l.end, "def"))
        }) else {
            return fp;
        };
        let Some(colon) = parser.py_colon(&pl[i]) else {
            return fp;
        };
        parser.py_suite(&pl, i, colon, 0).0
    } else {
        // The body is the first brace block after the signature.
        let Some(open) = masked.iter().position(|&c| c == b'{') else {
            return fp;
        };
        let Some(close) = parser.matching(open, masked.len()) else {
            return fp;
        };
        parser.block(open + 1, close - 1, 0)
    };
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
        predicates,
        location,
        fp: FunctionPaths {
            supported: true,
            ..Default::default()
        },
        branches: 0,
        breaks: Vec::new(),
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
        let mut predicates: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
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
                // A predicate helper (service, policy) whose answer is a check.
                let name = e
                    .callee_label
                    .rsplit([':', '.', '>'])
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches("()")
                    .to_string();
                if !fp.returns_checks.is_empty() && !name.is_empty() {
                    predicates
                        .entry(name)
                        .or_default()
                        .extend(fp.returns_checks.iter().copied());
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
        (
            &body,
            &node.language,
            node.start_line,
            &call_guards,
            &sinks,
            &predicates,
        )
            .hash(&mut h);
        let key = h.finish();
        let cached = cache().lock().ok().and_then(|c| c.get(&key).cloned());
        let fp = match cached {
            Some(fp) => fp,
            None => {
                let fp = Arc::new(analyze_function_with(
                    &source,
                    node.start_line,
                    node.end_line,
                    &node.language,
                    &node.path,
                    &call_guards,
                    &sinks,
                    &predicates,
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
    fn contradictory_paths_are_pruned_and_switch_arms_are_analysed() {
        let src = "function f($order, $mode) {\n    if ($mode === 'a') {\n        Gate::authorize('x', $order);\n    }\n    if ($mode === 'a') {\n        $orders->save($order);\n    }\n    switch ($mode) {\n        case 'b': $orders->delete($order); break;\n    }\n}";
        let fp = run(src, &[6, 9]);
        let q = fp.query(6, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (1, 0));
        assert!(fp.pruned >= 1);
        // P2.7: the arm is analysed; the delete is reachable without the guard.
        let d = fp.query(9, AUTH).unwrap();
        assert!(!d.ambiguous && d.unguarded >= 1, "{:?}", d.unguarded_path);
        assert!(d.unguarded_path.iter().any(|c| c == "$mode == 'b' = true"));
        // A switch whose body does not start with `case`/`default` stays opaque.
        let odd = run(
            "function f($o, $m) {\n    switch ($m) {\n        $x = 1;\n        case 1: $orders->delete($o);\n    }\n}",
            &[4],
        );
        assert!(odd.query(4, AUTH).unwrap().ambiguous);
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
        let (_, masked) = mask("this.#x; # php comment", syntax("TypeScript").unwrap());
        assert!(String::from_utf8(masked).unwrap().contains("this.#x"));
        let (_, php) = mask("$a; # comment", syntax("PHP").unwrap());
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

    // ---- P2.7: each source below is an ordinary authorization function; the expected
    // outcome is stated beside it and follows from the code, not from CodeTwin output.

    type Predicates = BTreeMap<String, BTreeSet<&'static str>>;
    fn lang(src: &str, language: &str, sinks: &[usize]) -> FunctionPaths {
        lang_with(src, language, sinks, &BTreeMap::new(), &BTreeMap::new())
    }
    fn lang_with(
        src: &str,
        language: &str,
        sinks: &[usize],
        guards: &BTreeMap<usize, BTreeSet<&'static str>>,
        predicates: &Predicates,
    ) -> FunctionPaths {
        let lines: Vec<String> = src.lines().map(String::from).collect();
        analyze_function_with(
            &lines,
            1,
            lines.len(),
            language,
            "f",
            guards,
            &sinks.iter().copied().collect(),
            predicates,
        )
    }
    const STATE: &[&str] = &["state_check"];

    /// Acceptance: one branch credits cashback without the settlement check that guards
    /// the other; a log-only check of the same fact is not a guard.
    #[test]
    fn cashback_branch_without_settlement_is_found_and_log_only_check_is_not_a_guard() {
        let src = "public function credit(Order $order, Request $request) {\n    if ($request->boolean('instant')) {\n        $this->wallet->credit($order->user, $order->cashback);\n        return;\n    }\n    if ($order->payment->status !== 'settled') {\n        throw new BusinessRuleViolation('payment not settled');\n    }\n    if ($order->payment->status === 'settled') { Log::info('settled'); }\n    $this->wallet->credit($order->user, $order->cashback);\n}";
        let fp = lang(src, "PHP", &[3, 10]);
        let instant = fp.query(3, STATE).unwrap();
        assert_eq!((instant.paths, instant.unguarded), (1, 1));
        assert_eq!(input_hints(&instant.unguarded_path), ["instant"]);
        let standard = fp.query(10, STATE).unwrap();
        assert_eq!(standard.unguarded, 0, "{:?}", standard.unguarded_path);
        assert!(fp
            .non_controlling
            .iter()
            .any(|(_, t)| t.contains("=== 'settled'")));
    }

    #[test]
    fn early_success_return_is_not_an_authorization_guard() {
        // Admins get everything early; everyone else reaches the delete unchecked.
        let src = "function f($user, $doc) {\n    if ($user->isAdmin()) {\n        return $this->repo->all();\n    }\n    $this->repo->delete($doc);\n}";
        assert_eq!(lang(src, "PHP", &[5]).query(5, AUTH).unwrap().unguarded, 1);
        // A refusal on the negated check does guard the fall-through.
        let src = "function f($user, $doc) {\n    if (! $user->isAdmin()) {\n        return response()->json([], 403);\n    }\n    $this->repo->delete($doc);\n}";
        assert_eq!(lang(src, "PHP", &[5]).query(5, AUTH).unwrap().unguarded, 0);
    }

    #[test]
    fn disjunctions_and_conjunctions_are_abstracted_per_atom() {
        // `admin || override flag`: the flag alone opens the branch, so it is unguarded.
        let src = "function f($user, $doc, $request) {\n    if ($user->isAdmin() || $request->has('override')) {\n        $docs->delete($doc);\n    }\n}";
        assert_eq!(lang(src, "PHP", &[3]).query(3, AUTH).unwrap().unguarded, 1);
        // `admin && owner` holds inside the branch.
        let src = "function f($user, $doc) {\n    if ($user->isAdmin() && $doc->owner_id === $user->id) {\n        $docs->delete($doc);\n    }\n}";
        assert_eq!(lang(src, "PHP", &[3]).query(3, AUTH).unwrap().unguarded, 0);
        // Not owner and not admin -> refuse: the fall-through is owner-or-admin.
        let src = "function f($user, $doc) {\n    if ($doc->owner_id !== $user->id && ! $user->isAdmin()) {\n        abort(403);\n    }\n    $docs->delete($doc);\n}";
        let q = lang(src, "PHP", &[5]).query(5, AUTH).unwrap();
        assert_eq!(q.unguarded, 0);
        assert!(q.dominating.contains("authorization"));
    }

    #[test]
    fn switch_arms_fall_through_and_break_to_the_end() {
        // The express arm credits without the settlement assertion the standard arm makes.
        let src = "function f($order, $mode) {\n    switch ($mode) {\n        case 'standard':\n            abort_unless($order->status === 'settled', 409);\n        case 'express':\n            $wallet->credit($order);\n            break;\n        default:\n            throw new InvalidArgumentException();\n    }\n    $wallet->audit($order);\n}";
        let fp = lang(src, "PHP", &[6, 11]);
        let credit = fp.query(6, STATE).unwrap();
        // Entered directly as 'express' (unguarded) or by falling through 'standard'.
        assert_eq!((credit.paths, credit.unguarded), (2, 1));
        assert!(credit
            .unguarded_path
            .iter()
            .any(|c| c == "$mode == 'express' = true"));
        // After the switch only the two `break` paths remain; the default threw.
        let after = fp.query(11, STATE).unwrap();
        assert_eq!((after.paths, after.unguarded), (2, 1));
        // Go arms never fall through.
        let go = "func credit(o *Order, mode string) error {\n\tswitch mode {\n\tcase \"standard\":\n\t\tif o.Status != \"settled\" {\n\t\t\treturn errors.New(\"forbidden\")\n\t\t}\n\tcase \"express\":\n\t\twallet.Credit(o)\n\t}\n\treturn nil\n}";
        let fp = lang(go, "Go", &[8]);
        assert_eq!(fp.query(8, STATE).unwrap().unguarded, 1);
    }

    #[test]
    fn php_match_with_throwing_default_guards_what_follows() {
        let src = "function destroy($user, $doc) {\n    match (true) {\n        $user->isAdmin() => null,\n        $doc->owner_id === $user->id => null,\n        default => throw new AuthorizationException(),\n    };\n    $this->docs->delete($doc);\n}";
        let q = lang(src, "PHP", &[7]).query(7, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (2, 0));
        // Without the throwing default the match is still exhaustive, but one arm lets
        // anyone through.
        let src = "function destroy($user, $doc) {\n    $mode = match ($doc->kind) {\n        'draft' => 'soft',\n        default => 'hard',\n    };\n    $this->docs->delete($doc);\n}";
        assert!(lang(src, "PHP", &[6]).query(6, AUTH).unwrap().unguarded >= 1);
    }

    #[test]
    fn rust_match_and_unparenthesised_conditions() {
        let src = "fn delete(user: &User, doc: &Doc, repo: &Repo) -> Result<(), Error> {\n    match user.role {\n        Role::Admin => {}\n        _ if doc.owner_id == user.id => {}\n        _ => return Err(Error::Forbidden),\n    }\n    repo.delete(doc.id)?;\n    Ok(())\n}";
        let q = lang(src, "Rust", &[7]).query(7, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (2, 0));
        let open = src.replace("_ => return Err(Error::Forbidden),", "_ => {}");
        assert_eq!(
            lang(&open, "Rust", &[7]).query(7, AUTH).unwrap().unguarded,
            1
        );
        // Lifetimes are code, not strings; `if` needs no parentheses.
        let src = "fn update<'a>(user: &'a User, doc: &'a mut Doc) -> Result<(), Error> {\n    if doc.owner_id != user.id {\n        return Err(Error::Forbidden);\n    }\n    doc.save()?;\n    Ok(())\n}";
        assert_eq!(lang(src, "Rust", &[5]).query(5, AUTH).unwrap().unguarded, 0);
    }

    #[test]
    fn python_fastapi_and_django_conditions() {
        let fastapi = "@router.delete(\"/docs/{doc_id}\")\nasync def delete_doc(doc_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):\n    \"\"\"Delete a document (owner or admin).\"\"\"\n    doc = db.get(Doc, doc_id)\n    if doc is None:\n        raise HTTPException(status_code=404)\n    if doc.owner_id != user.id and not user.is_admin:\n        raise HTTPException(status_code=403)\n    db.delete(doc)\n    db.commit()";
        let q = lang(fastapi, "Python", &[9]).query(9, AUTH).unwrap();
        assert_eq!((q.paths, q.unguarded), (1, 0), "{:?}", q.unguarded_path);
        // The same handler with the check inverted into an `elif` chain: the owner branch
        // is guarded, the `else` branch writes for anyone.
        let chain = "def update(request, pk):\n    doc = get_object_or_404(Document, pk=pk)\n    if doc.owner_id == request.user.id:\n        doc.title = request.POST[\"title\"]\n    elif request.user.is_superuser:\n        doc.title = request.POST[\"title\"]\n    else:\n        doc.title = \"\"  # anonymous edit\n    doc.save()";
        let fp = lang(chain, "Python", &[4, 6, 8]);
        assert_eq!(fp.query(4, AUTH).unwrap().unguarded, 0);
        assert_eq!(fp.query(6, AUTH).unwrap().unguarded, 0);
        assert_eq!(fp.query(8, AUTH).unwrap().unguarded, 1);
        let django = "def update_document(request, pk):\n    doc = get_object_or_404(Document, pk=pk)\n    if not request.user.has_perm('docs.change_document', doc):\n        raise PermissionDenied\n    for field in FIELDS:\n        if field not in request.POST:\n            continue\n        setattr(doc, field, request.POST[field])\n    doc.save()";
        let fp = lang(django, "Python", &[9]);
        assert_eq!(fp.query(9, AUTH).unwrap().unguarded, 0);
    }

    #[test]
    fn python_match_case_with_helper_guard() {
        let src = "def apply(action, user, doc, repo):\n    match action:\n        case \"archive\":\n            ensure_owner(user, doc)\n            repo.archive(doc)\n        case \"delete\":\n            repo.delete(doc)\n        case _:\n            raise ValueError(action)";
        let guards = BTreeMap::from([(4, BTreeSet::from(["ownership_check"]))]);
        let fp = lang_with(src, "Python", &[5, 7], &guards, &BTreeMap::new());
        assert_eq!(fp.query(5, AUTH).unwrap().unguarded, 0);
        let delete = fp.query(7, AUTH).unwrap();
        assert_eq!(delete.unguarded, 1);
        assert!(delete
            .unguarded_path
            .contains(&"action == \"delete\" = true".to_string()));
    }

    #[test]
    fn predicate_helpers_lend_their_check_to_conditions() {
        let helper = lang(
            "private function canEdit($user, $doc) {\n    return $doc->owner_id === $user->id;\n}",
            "PHP",
            &[],
        );
        assert!(helper.returns_checks.contains("ownership_check"));
        let src = "function update($user, $doc) {\n    if (! $this->canEdit($user, $doc)) {\n        abort(403);\n    }\n    $this->docs->save($doc);\n}";
        let preds = BTreeMap::from([("canEdit".to_string(), helper.returns_checks.clone())]);
        let with = lang_with(src, "PHP", &[5], &BTreeMap::new(), &preds);
        assert_eq!(with.query(5, AUTH).unwrap().unguarded, 0);
        // Without the summary the opaque helper is not trusted.
        assert_eq!(lang(src, "PHP", &[5]).query(5, AUTH).unwrap().unguarded, 1);
        // A helper with one unchecked return lends nothing.
        let mixed = lang(
            "function canEdit($user, $doc) {\n    if ($user->isAdmin()) { return true; }\n    return $doc->owner_id === $user->id;\n}",
            "PHP",
            &[],
        );
        assert!(mixed.returns_checks.is_empty());
    }

    #[test]
    fn nested_loops_and_breaks_stay_conservative() {
        // The ownership check inside the inner loop may run zero times.
        let src = "async function sync(user, items) {\n  for (const item of items) {\n    for (const r of item.refs) {\n      if (r.owner_id !== user.id) { throw new Error('forbidden') }\n    }\n    await db.update(item)\n  }\n}";
        assert!(
            lang(src, "TypeScript", &[6])
                .query(6, AUTH)
                .unwrap()
                .unguarded
                >= 1
        );
        // A `break` inside a guarded branch does not carry the branch guard out of the loop.
        let src = "function f($user, $docs) {\n    foreach ($docs as $doc) {\n        if ($user->can('update', $doc)) {\n            break;\n        }\n    }\n    $repo->save($doc);\n}";
        assert!(lang(src, "PHP", &[7]).query(7, AUTH).unwrap().unguarded >= 1);
    }

    #[test]
    fn unknown_shapes_remain_unresolved() {
        // A continuation clause without its header cannot be placed on a path.
        let src = "def f(user, doc):\n    elif user.is_admin:\n        doc.delete()";
        let fp = lang(src, "Python", &[3]);
        assert!(!fp.supported && fp.query(3, AUTH).is_none());
        // Kotlin `when` is not modelled; nothing claims it is protected.
        let src = "fun f(user: User, doc: Doc) {\n    when (user.role) { \"admin\" -> repo.delete(doc) }\n}";
        let q = lang(src, "Kotlin", &[2]).query(2, AUTH).unwrap();
        assert_eq!(q.unguarded, 1);
        // Path explosion is reported, never decided.
        let mut many = String::from("function f($a, $doc) {\n");
        for i in 0..8 {
            many.push_str(&format!("    if ($a[{i}]) {{ log({i}); }}\n"));
        }
        many.push_str("    $repo->delete($doc);\n}");
        let q = lang(&many, "PHP", &[10]).query(10, AUTH).unwrap();
        assert!(q.ambiguous);
    }
}
