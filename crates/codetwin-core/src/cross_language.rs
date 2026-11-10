//! Cross-language / FFI relationship analysis (migration 0067).
//!
//! Phase 3A implements the Rust ↔ C/C++ boundary: Rust `extern "C"` imports of C
//! symbols, and Rust `#[no_mangle] extern "C"` exports. Resolution is explicit
//! and evidence-backed — a Rust import is `resolved` only when exactly one
//! in-project C/C++ definition of the symbol exists; multiple definitions are
//! `ambiguous`, a header-only declaration is a `candidate`, and no match is
//! `unresolved`. Target symbols are never invented.
//!
//! The extractor is a pure function over source text (fixture-tested); the
//! persistence layer stores edges snapshot-scoped to an index run.

use crate::identity::deterministic_id;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::BTreeMap;

pub const ANALYZER_ID: &str = "cross_language_ffi";
pub const ANALYZER_VERSION: &str = "rust-c-ffi-v1";

pub const STATE_RESOLVED: &str = "resolved";
pub const STATE_CANDIDATE: &str = "candidate";
pub const STATE_AMBIGUOUS: &str = "ambiguous";
pub const STATE_UNRESOLVED: &str = "unresolved";

/// A source file handed to the pure analyzer.
#[derive(Debug, Clone)]
pub struct SourceFile<'a> {
    pub relative_path: &'a str,
    /// Language name as the indexer reports it: "Rust" | "C" | "C++" | …
    pub language: &'a str,
    pub content: &'a str,
    pub content_hash: &'a str,
}

/// One cross-language relationship with explicit resolution and evidence.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CrossLanguageEdge {
    pub source_relative_path: String,
    pub source_language: String,
    pub source_symbol: Option<String>,
    pub source_start_line: Option<i64>,
    pub source_content_hash: String,
    pub target_relative_path: Option<String>,
    pub target_language: Option<String>,
    /// NULL/`None` unless a concrete target symbol was resolved — never invented.
    pub target_symbol: Option<String>,
    pub boundary_type: String,
    pub trust_boundary: String,
    pub resolution_state: String,
    pub resolution_detail: Option<String>,
    pub confidence: f64,
    pub evidence: String,
}

fn is_c_like(language: &str) -> bool {
    matches!(language, "C" | "C++")
}

/// 1-based line number of a byte offset in `text`.
fn line_of(text: &str, offset: usize) -> i64 {
    (text[..offset.min(text.len())].bytes().filter(|&b| b == b'\n').count() + 1) as i64
}

/// Replace comment content with spaces (newlines preserved), so FFI-looking
/// syntax inside a `//`, `/* */` or `#` comment is not matched as a real edge.
/// String literals are preserved (real extraction needs them, e.g. `#[link]`).
/// Internally consistent for line numbering: matches live in non-comment regions,
/// which are unchanged, and newline positions are kept. The CGo preamble is a
/// comment and must be read from the RAW text before blanking.
fn blank_comments(content: &str, language: &str) -> String {
    let block_comments = language != "Python";
    let chars: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut i = 0usize;
    #[derive(PartialEq)]
    enum S {
        Normal,
        Str,
        Line,
        Block,
    }
    let mut state = S::Normal;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match state {
            S::Normal => {
                let line_start = if language == "Python" {
                    c == '#'
                } else {
                    c == '/' && next == Some('/')
                };
                if c == '"' {
                    state = S::Str;
                    out.push(c);
                } else if line_start {
                    state = S::Line;
                    out.push(' ');
                } else if block_comments && c == '/' && next == Some('*') {
                    state = S::Block;
                    out.push(' ');
                } else {
                    out.push(c);
                }
            }
            S::Str => {
                out.push(c);
                if c == '\\' {
                    // Keep the escaped char verbatim.
                    if let Some(n) = next {
                        out.push(n);
                        i += 2;
                        continue;
                    }
                } else if c == '"' {
                    state = S::Normal;
                }
            }
            S::Line => {
                if c == '\n' {
                    out.push('\n');
                    state = S::Normal;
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
        }
        i += 1;
    }
    out
}

/// A C/C++ function definition or declaration found in the corpus.
#[derive(Debug, Clone)]
struct CSymbol {
    relative_path: String,
    language: String,
    is_definition: bool, // true = defined (has a body); false = header declaration only
}

const C_KEYWORDS: &[&str] = &[
    "if", "for", "while", "switch", "return", "sizeof", "do", "else", "case", "typedef", "struct",
    "union", "enum", "static_assert",
];

/// Collect C/C++ exported function definitions and header declarations, keyed by
/// symbol name. A `static` function is file-local and never an FFI target.
fn collect_c_symbols(files: &[SourceFile]) -> BTreeMap<String, Vec<CSymbol>> {
    // A function signature: a name followed by a (...) argument list, then either
    // a body `{` (definition) or `;` (declaration). `[^;{()]` in the lead avoids
    // spanning a previous statement.
    let def = Regex::new(
        r"(?m)^[ \t]*(?P<lead>[A-Za-z_][A-Za-z0-9_\*\s]*?)\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*\([^;{]*\)[ \t\r\n]*\{",
    )
    .expect("c def regex");
    let decl = Regex::new(
        r"(?m)^[ \t]*(?P<lead>[A-Za-z_][A-Za-z0-9_\*\s]*?)\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*\([^;{]*\)[ \t]*;",
    )
    .expect("c decl regex");

    let mut symbols: BTreeMap<String, Vec<CSymbol>> = BTreeMap::new();
    for file in files.iter().filter(|f| is_c_like(f.language)) {
        let mut record = |name: &str, lead: &str, is_definition: bool| {
            if C_KEYWORDS.contains(&name) {
                return;
            }
            // `static` = file-local linkage, not an exported FFI symbol.
            if lead.split_whitespace().any(|w| w == "static") {
                return;
            }
            symbols.entry(name.to_string()).or_default().push(CSymbol {
                relative_path: file.relative_path.to_string(),
                language: file.language.to_string(),
                is_definition,
            });
        };
        let blanked = blank_comments(file.content, file.language);
        for caps in def.captures_iter(&blanked) {
            record(&caps["name"], &caps["lead"], true);
        }
        for caps in decl.captures_iter(&blanked) {
            record(&caps["name"], &caps["lead"], false);
        }
    }
    symbols
}

/// Extract the Rust side of the Rust↔C boundary and resolve it against the C/C++
/// symbol table. Returns edges in deterministic order.
pub fn analyze_rust_c_ffi(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let c_symbols = collect_c_symbols(files);

    // Rust `extern "C" { ... }` / `extern { ... }` blocks (imports of C symbols).
    let extern_block = Regex::new(r#"(?s)extern\s*(?:"C"\s*)?\{(?P<body>.*?)\}"#).expect("extern block");
    let extern_fn = Regex::new(r"(?m)fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("extern fn");
    // Rust `#[no_mangle] ... extern "C" fn NAME` (export to C/native callers).
    let export = Regex::new(
        r#"(?s)#\[\s*(?:unsafe\s*\(\s*)?no_mangle[\s\S]{0,120}?(?:pub\s+)?(?:unsafe\s+)?extern\s*"C"\s+fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"#,
    )
    .expect("export regex");
    // `#[link(name = "lib")]` preceding/within a file, used as evidence.
    let link = Regex::new(r#"#\[\s*link\s*\(\s*name\s*=\s*"(?P<lib>[^"]+)""#).expect("link regex");

    let mut edges = Vec::new();
    for file in files.iter().filter(|f| f.language == "Rust") {
        // Blank comments so FFI-looking syntax inside a comment is not matched.
        let content = blank_comments(file.content, "Rust");
        let linked_libs: Vec<String> = link
            .captures_iter(&content)
            .filter_map(|c| c.name("lib").map(|m| m.as_str().to_string()))
            .collect();
        let link_note = if linked_libs.is_empty() {
            String::new()
        } else {
            format!(" [#[link]: {}]", linked_libs.join(", "))
        };

        // Imports: fn declarations inside extern blocks.
        for block in extern_block.captures_iter(&content) {
            let body = block.name("body").expect("body");
            let block_offset = body.start();
            for caps in extern_fn.captures_iter(body.as_str()) {
                let name = caps["name"].to_string();
                let line = line_of(&content, block_offset + caps.get(0).unwrap().start());
                let (state, detail, target_path, target_lang, target_symbol, confidence) =
                    resolve_import(&name, &c_symbols);
                edges.push(CrossLanguageEdge {
                    source_relative_path: file.relative_path.to_string(),
                    source_language: "Rust".to_string(),
                    source_symbol: Some(name.clone()),
                    source_start_line: Some(line),
                    source_content_hash: file.content_hash.to_string(),
                    target_relative_path: target_path,
                    target_language: target_lang,
                    target_symbol,
                    boundary_type: "rust_c_import".to_string(),
                    trust_boundary: "managed_to_native".to_string(),
                    resolution_state: state.to_string(),
                    resolution_detail: detail,
                    confidence,
                    evidence: format!("Rust extern \"C\" import of `{name}`{link_note}"),
                });
            }
        }

        // Exports: #[no_mangle] extern "C" fn — an entrypoint exposed to native callers.
        for caps in export.captures_iter(&content) {
            let name = caps["name"].to_string();
            let line = line_of(&content, caps.get(0).unwrap().start());
            edges.push(CrossLanguageEdge {
                source_relative_path: file.relative_path.to_string(),
                source_language: "Rust".to_string(),
                source_symbol: Some(name.clone()),
                source_start_line: Some(line),
                source_content_hash: file.content_hash.to_string(),
                target_relative_path: None,
                target_language: Some("C".to_string()),
                // The exported symbol itself is the concrete, resolved entrypoint;
                // its external callers are outside the source and not invented.
                target_symbol: Some(name.clone()),
                boundary_type: "rust_c_export".to_string(),
                trust_boundary: "exposes_native_entrypoint".to_string(),
                resolution_state: STATE_RESOLVED.to_string(),
                resolution_detail: Some("exported symbol; external callers are outside the source".to_string()),
                confidence: 0.6,
                evidence: format!("Rust `#[no_mangle] extern \"C\" fn {name}` exported to native callers"),
            });
        }
    }

    edges.sort_by(|a, b| {
        (
            &a.source_relative_path,
            &a.boundary_type,
            a.source_start_line,
            &a.source_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                &b.boundary_type,
                b.source_start_line,
                &b.source_symbol,
            ))
    });
    edges
}

/// Phase 3B: detect Python → native boundaries — `ctypes`/`cffi` native library
/// loads. Python binds native symbols dynamically at runtime, so these are
/// `candidate` boundaries (the crossing is real and evidence-backed; the bound
/// symbols are not statically resolvable), never fabricated as resolved edges.
pub fn analyze_python_native(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    // ctypes.CDLL("lib") / CDLL(...) / WinDLL / cdll.LoadLibrary("lib") /
    // cffi ffi.dlopen("lib") / ctypes.util.find_library("name").
    let loaders = [
        Regex::new(r#"(?:ctypes\s*\.\s*)?(?:CDLL|WinDLL|OleDLL|PyDLL)\s*\(\s*["'](?P<lib>[^"']+)["']"#)
            .expect("cdll regex"),
        Regex::new(r#"(?:cdll|windll|oledll)\s*\.\s*LoadLibrary\s*\(\s*["'](?P<lib>[^"']+)["']"#)
            .expect("loadlibrary regex"),
        Regex::new(r#"\.\s*dlopen\s*\(\s*["'](?P<lib>[^"']+)["']"#).expect("dlopen regex"),
        Regex::new(r#"find_library\s*\(\s*["'](?P<lib>[^"']+)["']"#).expect("find_library regex"),
    ];

    let mut edges = Vec::new();
    for file in files.iter().filter(|f| f.language == "Python") {
        let content = blank_comments(file.content, "Python");
        for loader in &loaders {
            for caps in loader.captures_iter(&content) {
                let lib = caps["lib"].to_string();
                let line = line_of(&content, caps.get(0).unwrap().start());
                // A load referring to an in-project path hints at a local native
                // artifact; still a candidate (symbols resolve at runtime).
                let looks_local = lib.starts_with("./") || lib.starts_with("../") || lib.contains('/');
                edges.push(CrossLanguageEdge {
                    source_relative_path: file.relative_path.to_string(),
                    source_language: "Python".to_string(),
                    source_symbol: Some(lib.clone()),
                    source_start_line: Some(line),
                    source_content_hash: file.content_hash.to_string(),
                    target_relative_path: looks_local.then(|| lib.clone()),
                    target_language: Some("Native".to_string()),
                    // Symbols are bound dynamically at runtime — never invented.
                    target_symbol: None,
                    boundary_type: "python_native_load".to_string(),
                    trust_boundary: "managed_to_native".to_string(),
                    resolution_state: STATE_CANDIDATE.to_string(),
                    resolution_detail: Some(
                        "native library loaded by name; bound symbols resolve at runtime"
                            .to_string(),
                    ),
                    confidence: 0.3,
                    evidence: format!("Python native library load of `{lib}`"),
                });
            }
        }
    }
    edges.sort_by(|a, b| {
        (&a.source_relative_path, a.source_start_line, &a.source_symbol).cmp(&(
            &b.source_relative_path,
            b.source_start_line,
            &b.source_symbol,
        ))
    });
    edges
}

/// Phase 3C: Go ↔ CGo. A Go file with `import "C"` crosses to C; `C.<name>(…)`
/// calls reference C symbols defined in the CGo preamble (the `/* … */` comment
/// immediately above `import "C"`) or in the package's C files. Each distinct
/// `C.<name>` used is resolved against those definitions with explicit state.
pub fn analyze_go_cgo(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let project_c = collect_c_symbols(files);
    // The CGo preamble: the /* … */ block directly before `import "C"`.
    let preamble = Regex::new(r#"(?s)/\*(?P<pre>.*?)\*/\s*import\s+"C""#).expect("cgo preamble");
    let import_c = Regex::new(r#"(?m)^\s*(?:import\s+)?"C""#).expect("import C");
    let c_call = Regex::new(r"\bC\.(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("C call");
    // C function name in the preamble (definition `name(...) {` or decl `name(...);`).
    let pre_def = Regex::new(
        r"(?m)^[ \t]*(?:[A-Za-z_][A-Za-z0-9_\*\s]*?)\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*\([^;{]*\)[ \t\r\n]*\{",
    )
    .expect("pre def");
    let pre_decl = Regex::new(
        r"(?m)(?:extern[ \t]+)?(?:[A-Za-z_][A-Za-z0-9_\*\s]*?)\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*\([^;{]*\)[ \t]*;",
    )
    .expect("pre decl");

    let mut edges = Vec::new();
    for file in files.iter().filter(|f| f.language == "Go") {
        if !import_c.is_match(file.content) {
            continue;
        }
        // The CGo preamble IS a comment, so read it from the RAW text; blank the
        // rest so `C.foo()` written inside a Go comment is not matched.
        let blanked = blank_comments(file.content, "Go");
        let mut pre_defined: BTreeMap<String, ()> = BTreeMap::new();
        let mut pre_declared: BTreeMap<String, ()> = BTreeMap::new();
        if let Some(caps) = preamble.captures(file.content) {
            let pre = caps.name("pre").unwrap().as_str();
            for c in pre_def.captures_iter(pre) {
                if !C_KEYWORDS.contains(&&c["name"]) {
                    pre_defined.insert(c["name"].to_string(), ());
                }
            }
            for c in pre_decl.captures_iter(pre) {
                if !C_KEYWORDS.contains(&&c["name"]) {
                    pre_declared.insert(c["name"].to_string(), ());
                }
            }
        }

        // One edge per distinct C.<name> call site (first occurrence's line).
        let mut seen: BTreeMap<String, i64> = BTreeMap::new();
        for caps in c_call.captures_iter(&blanked) {
            let name = caps["name"].to_string();
            let line = line_of(&blanked, caps.get(0).unwrap().start());
            seen.entry(name).or_insert(line);
        }
        for (name, line) in seen {
            let project_defs: usize = project_c
                .get(&name)
                .map(|v| v.iter().filter(|s| s.is_definition).count())
                .unwrap_or(0);
            let defined = pre_defined.contains_key(&name) || project_defs >= 1;
            let declared = pre_declared.contains_key(&name)
                || project_c.get(&name).is_some_and(|v| !v.is_empty());
            let ambiguous = project_defs > 1
                || (project_defs == 1 && pre_defined.contains_key(&name));
            let (state, detail, confidence, target_path, target_lang, target_symbol) = if ambiguous {
                (
                    STATE_AMBIGUOUS,
                    Some("defined in more than one place (preamble and/or C files)".to_string()),
                    0.4,
                    None,
                    None,
                    Some(name.clone()),
                )
            } else if defined {
                let target = project_c
                    .get(&name)
                    .and_then(|v| v.iter().find(|s| s.is_definition))
                    .map(|s| (s.relative_path.clone(), s.language.clone()));
                (
                    STATE_RESOLVED,
                    None,
                    0.7,
                    target.as_ref().map(|t| t.0.clone()),
                    Some(target.map(|t| t.1).unwrap_or_else(|| "C".to_string())),
                    Some(name.clone()),
                )
            } else if declared {
                (
                    STATE_CANDIDATE,
                    Some("declared but not defined in-project".to_string()),
                    0.3,
                    None,
                    Some("C".to_string()),
                    Some(name.clone()),
                )
            } else {
                (
                    STATE_UNRESOLVED,
                    Some("no C definition or declaration found in-project or preamble".to_string()),
                    0.0,
                    None,
                    None,
                    None,
                )
            };
            edges.push(CrossLanguageEdge {
                source_relative_path: file.relative_path.to_string(),
                source_language: "Go".to_string(),
                source_symbol: Some(name.clone()),
                source_start_line: Some(line),
                source_content_hash: file.content_hash.to_string(),
                target_relative_path: target_path,
                target_language: target_lang,
                target_symbol,
                boundary_type: "go_cgo".to_string(),
                trust_boundary: "managed_to_native".to_string(),
                resolution_state: state.to_string(),
                resolution_detail: detail,
                confidence,
                evidence: format!("Go CGo call `C.{name}(…)`"),
            });
        }
    }
    edges.sort_by(|a, b| {
        (&a.source_relative_path, a.source_start_line, &a.source_symbol).cmp(&(
            &b.source_relative_path,
            b.source_start_line,
            &b.source_symbol,
        ))
    });
    edges
}

/// Run every cross-language adapter over the corpus and return all edges.
pub fn analyze(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let mut edges = analyze_rust_c_ffi(files);
    edges.extend(analyze_python_native(files));
    edges.extend(analyze_go_cgo(files));
    edges
}

type Resolution = (
    &'static str,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    f64,
);

/// Resolve a Rust-imported C symbol against the C/C++ symbol table.
fn resolve_import(name: &str, c_symbols: &BTreeMap<String, Vec<CSymbol>>) -> Resolution {
    let Some(matches) = c_symbols.get(name) else {
        return (
            STATE_UNRESOLVED,
            Some("no in-project C/C++ definition or declaration".to_string()),
            None,
            None,
            None,
            0.0,
        );
    };
    let definitions: Vec<&CSymbol> = matches.iter().filter(|s| s.is_definition).collect();
    match definitions.len() {
        1 => {
            let target = definitions[0];
            (
                STATE_RESOLVED,
                None,
                Some(target.relative_path.clone()),
                Some(target.language.clone()),
                Some(name.to_string()),
                0.8,
            )
        }
        0 => {
            // Only header declaration(s) — a candidate, defined elsewhere.
            let header = &matches[0];
            (
                STATE_CANDIDATE,
                Some("only a header declaration found; no in-project definition".to_string()),
                Some(header.relative_path.clone()),
                Some(header.language.clone()),
                Some(name.to_string()),
                0.3,
            )
        }
        n => (
            STATE_AMBIGUOUS,
            Some(format!("{n} in-project C/C++ definitions of `{name}`")),
            None,
            None,
            Some(name.to_string()),
            0.4,
        ),
    }
}

/// Insert (or idempotently update) one edge. The edge identity is deterministic,
/// so a retry of the same analysis rewrites the same row rather than duplicating.
fn insert_edge(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    edge: &CrossLanguageEdge,
) -> Result<(), rusqlite::Error> {
    let id = deterministic_id(
        "cross-lang-edge",
        &[
            project_id,
            run_id,
            &edge.source_relative_path,
            edge.source_symbol.as_deref().unwrap_or(""),
            &edge.boundary_type,
            &edge.source_start_line.unwrap_or(0).to_string(),
        ],
    );
    connection.execute(
        "INSERT INTO cross_language_edges( \
           id, project_id, run_id, source_relative_path, source_language, source_symbol, \
           source_start_line, source_content_hash, target_relative_path, target_language, \
           target_symbol, boundary_type, trust_boundary, resolution_state, resolution_detail, \
           confidence, evidence, analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19) \
         ON CONFLICT(project_id, run_id, source_relative_path, source_symbol, boundary_type, source_start_line) \
         DO UPDATE SET resolution_state=excluded.resolution_state, resolution_detail=excluded.resolution_detail, \
           target_relative_path=excluded.target_relative_path, target_language=excluded.target_language, \
           target_symbol=excluded.target_symbol, confidence=excluded.confidence, evidence=excluded.evidence, \
           source_content_hash=excluded.source_content_hash",
        params![
            id,
            project_id,
            run_id,
            edge.source_relative_path,
            edge.source_language,
            edge.source_symbol,
            edge.source_start_line,
            edge.source_content_hash,
            edge.target_relative_path,
            edge.target_language,
            edge.target_symbol,
            edge.boundary_type,
            edge.trust_boundary,
            edge.resolution_state,
            edge.resolution_detail,
            edge.confidence,
            edge.evidence,
            ANALYZER_ID,
            ANALYZER_VERSION,
        ],
    )?;
    Ok(())
}

/// Persist all edges for a run atomically (idempotent per edge identity). Either
/// the whole edge set commits or none of it does: a failure part-way through
/// rolls back, so a run never has a partially-inserted edge set. `run_id`s are
/// distinct per index run, so edge identities are deterministic and
/// snapshot-isolated across runs.
pub fn persist(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    edges: &[CrossLanguageEdge],
) -> Result<(), rusqlite::Error> {
    let tx = connection.unchecked_transaction()?;
    for edge in edges {
        insert_edge(&tx, project_id, run_id, edge)?;
    }
    tx.commit()?;
    Ok(())
}

/// Persist the run's edges AND its terminal execution record in a single
/// transaction, so the two can never disagree: the `ffi_analysis_runs` state is
/// only advanced to a terminal (`completed`/`partial`) value if — and atomically
/// with — the complete edge set that backs it. If anything fails, both roll back
/// and the record stays in its prior (`running`) state rather than falsely
/// reporting completion over a partial edge set.
#[allow(clippy::too_many_arguments)]
pub fn persist_with_record(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    edges: &[CrossLanguageEdge],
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
        state,
        files_analyzed,
        files_skipped,
        edges.len() as u64,
        reason,
    )?;
    tx.commit()?;
    Ok(())
}

// Non-terminal lifecycle states (migration 0068). `pending` means the analyzer
// is scheduled; `running` means it has started but not yet persisted a terminal
// outcome. A record left in either state after the process stops is an
// interrupted run, recovered explicitly at startup — never read as success.
pub const RUN_PENDING: &str = "pending";
pub const RUN_RUNNING: &str = "running";
pub const RUN_COMPLETED: &str = "completed";
pub const RUN_PARTIAL: &str = "partial";
pub const RUN_FAILED: &str = "failed";
pub const RUN_UNAVAILABLE: &str = "unavailable";

/// The FFI analyzer's execution outcome for one index run (snapshot identity).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FfiAnalysisRun {
    pub run_id: String,
    pub project_id: String,
    pub state: String,
    pub files_analyzed: i64,
    pub files_skipped: i64,
    pub edges_found: i64,
    pub reason: Option<String>,
    pub analyzer_id: String,
    pub analyzer_version: String,
    pub created_at: String,
}

/// Write the FFI analyzer's execution record (insert or update in place).
#[allow(clippy::too_many_arguments)]
fn upsert_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    state: &str,
    files_analyzed: u64,
    files_skipped: u64,
    edges_found: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO ffi_analysis_runs( \
           run_id, project_id, state, files_analyzed, files_skipped, edges_found, reason, \
           analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
         ON CONFLICT(run_id) DO UPDATE SET state=excluded.state, \
           files_analyzed=excluded.files_analyzed, files_skipped=excluded.files_skipped, \
           edges_found=excluded.edges_found, reason=excluded.reason",
        params![
            run_id,
            project_id,
            state,
            files_analyzed as i64,
            files_skipped as i64,
            edges_found as i64,
            reason,
            ANALYZER_ID,
            ANALYZER_VERSION,
        ],
    )?;
    Ok(())
}

/// Record (or update) the FFI analyzer's execution state for a run, so the
/// result is never silently assumed completed. Used to publish the non-terminal
/// `running` marker and the `unavailable`/`failed` outcomes that are not paired
/// with an edge set; a successful terminal state is published atomically with
/// its edges via [`persist_with_record`].
#[allow(clippy::too_many_arguments)]
pub fn record_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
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
        state,
        files_analyzed,
        files_skipped,
        edges_found,
        reason,
    )
}

/// Recover FFI execution records left non-terminal (`pending`/`running`) by an
/// interrupted process. Their true outcome is unknown, so they are transitioned
/// to `failed` with an explicit interruption reason — never left to masquerade
/// as a completed analysis, and never silently deleted. Returns the count
/// recovered. Called once at application startup, alongside the other store
/// recoveries.
pub fn recover_interrupted(connection: &Connection) -> Result<usize, rusqlite::Error> {
    let recovered = connection.execute(
        "UPDATE ffi_analysis_runs SET state = ?1, \
           reason = 'FFI analyzer interrupted before completion; recovered at startup' \
         WHERE state IN (?2, ?3)",
        params![RUN_FAILED, RUN_PENDING, RUN_RUNNING],
    )?;
    Ok(recovered)
}

/// Read the FFI analyzer execution record for a run, if any.
pub fn load_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Option<FfiAnalysisRun>, rusqlite::Error> {
    connection
        .query_row(
            "SELECT run_id, project_id, state, files_analyzed, files_skipped, edges_found, reason, \
                    analyzer_id, analyzer_version, created_at \
             FROM ffi_analysis_runs WHERE project_id = ?1 AND run_id = ?2",
            params![project_id, run_id],
            |row| {
                Ok(FfiAnalysisRun {
                    run_id: row.get(0)?,
                    project_id: row.get(1)?,
                    state: row.get(2)?,
                    files_analyzed: row.get(3)?,
                    files_skipped: row.get(4)?,
                    edges_found: row.get(5)?,
                    reason: row.get(6)?,
                    analyzer_id: row.get(7)?,
                    analyzer_version: row.get(8)?,
                    created_at: row.get(9)?,
                })
            },
        )
        .optional()
}

/// Read the cross-language edges for an index run (deterministic order).
pub fn list_edges(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<CrossLanguageEdge>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT source_relative_path, source_language, source_symbol, source_start_line, \
                source_content_hash, target_relative_path, target_language, target_symbol, \
                boundary_type, trust_boundary, resolution_state, resolution_detail, confidence, evidence \
         FROM cross_language_edges WHERE project_id = ?1 AND run_id = ?2 \
         ORDER BY source_relative_path, boundary_type, source_start_line, source_symbol",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok(CrossLanguageEdge {
            source_relative_path: row.get(0)?,
            source_language: row.get(1)?,
            source_symbol: row.get(2)?,
            source_start_line: row.get(3)?,
            source_content_hash: row.get(4)?,
            target_relative_path: row.get(5)?,
            target_language: row.get(6)?,
            target_symbol: row.get(7)?,
            boundary_type: row.get(8)?,
            trust_boundary: row.get(9)?,
            resolution_state: row.get(10)?,
            resolution_detail: row.get(11)?,
            confidence: row.get(12)?,
            evidence: row.get(13)?,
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

    #[test]
    fn resolves_rust_import_to_single_c_definition() {
        let rust = r#"
#[link(name = "crypto")]
extern "C" {
    fn encrypt(input: *const u8, len: usize) -> i32;
}
"#;
        let c = "int encrypt(const unsigned char* input, unsigned long len) {\n  return 0;\n}\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("native/crypto.c", "C", c)]);
        let import = edges.iter().find(|e| e.boundary_type == "rust_c_import").expect("import edge");
        assert_eq!(import.resolution_state, STATE_RESOLVED);
        assert_eq!(import.source_symbol.as_deref(), Some("encrypt"));
        assert_eq!(import.target_relative_path.as_deref(), Some("native/crypto.c"));
        assert_eq!(import.target_symbol.as_deref(), Some("encrypt"));
        assert!(import.evidence.contains("#[link]: crypto"));
        assert_eq!(import.trust_boundary, "managed_to_native");
    }

    #[test]
    fn unresolved_import_keeps_null_target_never_invented() {
        let rust = "extern \"C\" {\n    fn missing_symbol(x: i32) -> i32;\n}\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust)]);
        let edge = &edges[0];
        assert_eq!(edge.resolution_state, STATE_UNRESOLVED);
        assert!(edge.target_symbol.is_none(), "target symbol must not be invented");
        assert!(edge.resolution_detail.as_deref().unwrap().contains("no in-project"));
    }

    #[test]
    fn multiple_c_definitions_are_ambiguous() {
        let rust = "extern \"C\" { fn dup() -> i32; }\n";
        let c1 = "int dup() { return 1; }\n";
        let c2 = "int dup() { return 2; }\n";
        let edges = analyze_rust_c_ffi(&[
            file("src/lib.rs", "Rust", rust),
            file("a.c", "C", c1),
            file("b.c", "C", c2),
        ]);
        let edge = &edges[0];
        assert_eq!(edge.resolution_state, STATE_AMBIGUOUS);
        assert!(edge.resolution_detail.as_deref().unwrap().contains("2 in-project"));
    }

    #[test]
    fn header_only_declaration_is_a_candidate() {
        let rust = "extern \"C\" { fn declared_only(x: i32) -> i32; }\n";
        let header = "int declared_only(int x);\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("api.h", "C", header)]);
        let edge = &edges[0];
        assert_eq!(edge.resolution_state, STATE_CANDIDATE);
        assert_eq!(edge.target_relative_path.as_deref(), Some("api.h"));
    }

    #[test]
    fn static_c_function_is_not_an_ffi_target() {
        let rust = "extern \"C\" { fn helper() -> i32; }\n";
        let c = "static int helper() { return 0; }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("a.c", "C", c)]);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED, "a static fn is file-local, not exported");
    }

    #[test]
    fn rust_export_is_a_resolved_native_entrypoint() {
        let rust = "#[no_mangle]\npub extern \"C\" fn rust_entry(x: i32) -> i32 { x + 1 }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust)]);
        let export = edges.iter().find(|e| e.boundary_type == "rust_c_export").expect("export edge");
        assert_eq!(export.resolution_state, STATE_RESOLVED);
        assert_eq!(export.source_symbol.as_deref(), Some("rust_entry"));
        assert_eq!(export.trust_boundary, "exposes_native_entrypoint");
    }

    #[test]
    fn python_ctypes_and_cffi_loads_are_candidate_boundaries() {
        let py = r#"
import ctypes
lib = ctypes.CDLL("./native/libcrypto.so")
other = ctypes.cdll.LoadLibrary("libm.so.6")
from cffi import FFI
ffi = FFI()
handle = ffi.dlopen("libz")
"#;
        let edges = analyze_python_native(&[file("app.py", "Python", py)]);
        assert!(edges.len() >= 3, "detects CDLL, LoadLibrary and dlopen");
        assert!(edges.iter().all(|e| e.resolution_state == STATE_CANDIDATE));
        assert!(edges.iter().all(|e| e.target_symbol.is_none()), "runtime symbols never invented");
        // An in-project path is noted as the (local) native artifact.
        let local = edges.iter().find(|e| e.source_symbol.as_deref() == Some("./native/libcrypto.so")).unwrap();
        assert_eq!(local.target_relative_path.as_deref(), Some("./native/libcrypto.so"));
        assert_eq!(local.trust_boundary, "managed_to_native");
        // A bare system library has no in-project target path.
        let system = edges.iter().find(|e| e.source_symbol.as_deref() == Some("libz")).unwrap();
        assert!(system.target_relative_path.is_none());
    }

    #[test]
    fn go_cgo_calls_resolve_against_preamble_with_explicit_states() {
        let go = r#"
package main

/*
int add(int a, int b) { return a + b; }
extern int external_sym(int x);
*/
import "C"

func main() {
    _ = C.add(1, 2)
    _ = C.external_sym(3)
    _ = C.undefined_sym(4)
}
"#;
        let edges = analyze_go_cgo(&[file("main.go", "Go", go)]);
        let state = |name: &str| {
            edges
                .iter()
                .find(|e| e.source_symbol.as_deref() == Some(name))
                .map(|e| e.resolution_state.as_str())
        };
        assert_eq!(state("add"), Some(STATE_RESOLVED), "defined in the CGo preamble");
        assert_eq!(state("external_sym"), Some(STATE_CANDIDATE), "declared, not defined");
        assert_eq!(state("undefined_sym"), Some(STATE_UNRESOLVED));
        let undef = edges.iter().find(|e| e.source_symbol.as_deref() == Some("undefined_sym")).unwrap();
        assert!(undef.target_symbol.is_none(), "unresolved target never invented");
        assert!(edges.iter().all(|e| e.boundary_type == "go_cgo"));
    }

    #[test]
    fn fake_ffi_in_comments_is_not_matched() {
        // Both the import and a bogus export live inside comments → no edges.
        let rust = r#"
// extern "C" { fn fake_import(); }
/* #[no_mangle] pub extern "C" fn fake_export() {} */
fn real() {}
"#;
        assert!(analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust)]).is_empty());

        // A real import is still found alongside a commented decoy.
        let rust2 = "extern \"C\" {\n    // fn decoy();\n    fn real_sym();\n}\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust2)]);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].source_symbol.as_deref(), Some("real_sym"));

        // Go: `C.commented()` inside a line comment is ignored.
        let go = "package main\n/*\nint f(void){return 0;}\n*/\nimport \"C\"\nfunc main(){\n// _ = C.commented()\n_ = C.f()\n}\n";
        let go_edges = analyze_go_cgo(&[file("main.go", "Go", go)]);
        assert_eq!(go_edges.len(), 1);
        assert_eq!(go_edges[0].source_symbol.as_deref(), Some("f"));
    }

    #[test]
    fn non_cgo_go_file_produces_no_edges() {
        let go = "package main\nfunc main() { println(\"hi\") }\n";
        assert!(analyze_go_cgo(&[file("main.go", "Go", go)]).is_empty());
    }

    #[test]
    fn ffi_execution_record_round_trips_with_state_and_reason() {
        let db = Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');",
            )
            .unwrap();
        record_run(db.connection(), "p", "r", RUN_PARTIAL, 3, 1, 5, Some("1 file changed")).unwrap();
        let rec = load_run(db.connection(), "p", "r").unwrap().unwrap();
        assert_eq!(rec.state, RUN_PARTIAL);
        assert_eq!(rec.files_analyzed, 3);
        assert_eq!(rec.files_skipped, 1);
        assert_eq!(rec.edges_found, 5);
        assert_eq!(rec.reason.as_deref(), Some("1 file changed"));
        assert_eq!(rec.analyzer_id, ANALYZER_ID);
        // A later write updates the same run record (e.g. failed → never completed silently).
        record_run(db.connection(), "p", "r", RUN_FAILED, 3, 1, 0, Some("db error")).unwrap();
        assert_eq!(load_run(db.connection(), "p", "r").unwrap().unwrap().state, RUN_FAILED);
        // Unknown run has no record.
        assert!(load_run(db.connection(), "p", "missing").unwrap().is_none());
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
        let rust = "extern \"C\" { fn f() -> i32; }\n";
        let c = "int f() { return 0; }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("a.c", "C", c)]);
        persist(db.connection(), "p", "r", &edges).unwrap();
        // Idempotent re-persist does not duplicate.
        persist(db.connection(), "p", "r", &edges).unwrap();

        let listed = list_edges(db.connection(), "p", "r").unwrap();
        assert_eq!(listed.len(), edges.len());
        assert!(listed.iter().any(|e| e.resolution_state == STATE_RESOLVED && e.target_symbol.as_deref() == Some("f")));
        // Another run has no edges (run-scoped).
        assert!(list_edges(db.connection(), "p", "other").unwrap().is_empty());
    }

    fn seed_run(db: &Database) {
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');",
            )
            .unwrap();
    }

    fn edge(symbol: &str) -> CrossLanguageEdge {
        CrossLanguageEdge {
            source_relative_path: "src/lib.rs".to_string(),
            source_language: "Rust".to_string(),
            source_symbol: Some(symbol.to_string()),
            source_start_line: Some(1),
            source_content_hash: "hash".to_string(),
            target_relative_path: None,
            target_language: None,
            target_symbol: None,
            boundary_type: "rust_c_import".to_string(),
            trust_boundary: "managed_to_native".to_string(),
            resolution_state: STATE_UNRESOLVED.to_string(),
            resolution_detail: None,
            confidence: 0.0,
            evidence: format!("import of `{symbol}`"),
        }
    }

    #[test]
    fn recover_interrupted_flips_running_and_pending_to_failed() {
        let db = Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) VALUES \
                   ('r1','p','completed','v','source_index'),('r2','p','completed','v','source_index'),\
                   ('r3','p','completed','v','source_index'),('r4','p','completed','v','source_index');",
            )
            .unwrap();
        record_run(db.connection(), "p", "r1", RUN_RUNNING, 0, 0, 0, None).unwrap();
        record_run(db.connection(), "p", "r2", RUN_PENDING, 0, 0, 0, None).unwrap();
        record_run(db.connection(), "p", "r3", RUN_COMPLETED, 2, 0, 3, None).unwrap();
        record_run(db.connection(), "p", "r4", RUN_PARTIAL, 1, 1, 0, Some("x")).unwrap();

        let recovered = recover_interrupted(db.connection()).unwrap();
        assert_eq!(recovered, 2, "only the two non-terminal records are recovered");
        assert_eq!(load_run(db.connection(), "p", "r1").unwrap().unwrap().state, RUN_FAILED);
        assert_eq!(load_run(db.connection(), "p", "r2").unwrap().unwrap().state, RUN_FAILED);
        // Terminal records are untouched.
        assert_eq!(load_run(db.connection(), "p", "r3").unwrap().unwrap().state, RUN_COMPLETED);
        assert_eq!(load_run(db.connection(), "p", "r4").unwrap().unwrap().state, RUN_PARTIAL);
        let reason = load_run(db.connection(), "p", "r1").unwrap().unwrap().reason.unwrap();
        assert!(reason.contains("interrupted"));
        // Idempotent: a second recovery finds nothing left to recover.
        assert_eq!(recover_interrupted(db.connection()).unwrap(), 0);
    }

    #[test]
    fn persist_with_record_commits_edges_and_terminal_state_together() {
        let db = Database::open_in_memory().unwrap();
        seed_run(&db);
        // A prior `running` marker exists; a successful terminal write replaces it.
        record_run(db.connection(), "p", "r", RUN_RUNNING, 0, 0, 0, None).unwrap();
        let edges = vec![edge("a"), edge_at("b", 2)];
        persist_with_record(db.connection(), "p", "r", &edges, RUN_COMPLETED, 2, 0, None).unwrap();

        assert_eq!(list_edges(db.connection(), "p", "r").unwrap().len(), 2);
        let rec = load_run(db.connection(), "p", "r").unwrap().unwrap();
        assert_eq!(rec.state, RUN_COMPLETED);
        assert_eq!(rec.edges_found, 2);
        assert_eq!(rec.files_analyzed, 2);
    }

    fn edge_at(symbol: &str, line: i64) -> CrossLanguageEdge {
        let mut e = edge(symbol);
        e.source_start_line = Some(line);
        e
    }

    #[test]
    fn persist_with_record_rolls_back_entire_edge_set_on_fault() {
        let db = Database::open_in_memory().unwrap();
        seed_run(&db);
        // The `running` marker is published before analysis.
        record_run(db.connection(), "p", "r", RUN_RUNNING, 0, 0, 0, None).unwrap();
        // Fault injection: abort the insert of a specific edge AFTER earlier
        // edges in the same batch have already been inserted.
        db.connection()
            .execute_batch(
                "CREATE TRIGGER boom BEFORE INSERT ON cross_language_edges \
                 WHEN NEW.source_symbol = 'BOOM' \
                 BEGIN SELECT RAISE(ABORT, 'injected db failure'); END;",
            )
            .unwrap();

        let edges = vec![edge_at("ok1", 1), edge_at("BOOM", 2), edge_at("ok3", 3)];
        let result = persist_with_record(db.connection(), "p", "r", &edges, RUN_COMPLETED, 3, 0, None);
        assert!(result.is_err(), "the injected failure propagates");

        // Atomicity: no edges were left behind (the earlier `ok1` rolled back too).
        assert!(
            list_edges(db.connection(), "p", "r").unwrap().is_empty(),
            "a faulted persist leaves no partial edge set"
        );
        // The execution record was NOT advanced to completed — it stays `running`
        // (recoverable), never a false `completed` over a partial edge set.
        assert_eq!(load_run(db.connection(), "p", "r").unwrap().unwrap().state, RUN_RUNNING);

        // Retry is idempotent: after removing the fault, a clean persist succeeds
        // and the edge set appears exactly once.
        db.connection().execute_batch("DROP TRIGGER boom;").unwrap();
        let clean = vec![edge_at("ok1", 1), edge_at("ok3", 3)];
        persist_with_record(db.connection(), "p", "r", &clean, RUN_COMPLETED, 2, 0, None).unwrap();
        persist_with_record(db.connection(), "p", "r", &clean, RUN_COMPLETED, 2, 0, None).unwrap();
        assert_eq!(list_edges(db.connection(), "p", "r").unwrap().len(), 2);
        assert_eq!(load_run(db.connection(), "p", "r").unwrap().unwrap().state, RUN_COMPLETED);
    }
}
