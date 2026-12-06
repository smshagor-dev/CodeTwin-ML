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

/// Stage-level identity for the FFI analysis run record (`ffi_analysis_runs`).
/// This names the whole cross-language stage, not any single adapter; each edge
/// carries its OWN adapter identity (see [`adapter_identity`]).
pub const ANALYZER_ID: &str = "cross_language_ffi";
/// Bumped whenever any adapter's extraction/resolution changes, so a run record
/// (and any future cache keyed on it) is never reused across incompatible
/// analyzer versions. `v2`: per-adapter edge versioning, Java/JNI precision
/// (per-class library evidence, nested-class association), and the Node adapter.
pub const ANALYZER_VERSION: &str = "ffi-stage-v2";

/// The adapter identity (id, version) stamped onto each edge, selected by its
/// `boundary_type`. Each adapter is versioned independently so an edge records
/// exactly which analyzer produced it — never a blanket `rust-c-ffi-v1` for all.
/// Bump the relevant adapter's version (and [`ANALYZER_VERSION`]) when its
/// extraction or resolution changes, so stale-version results are distinguishable
/// and never silently reused across incompatible versions.
fn adapter_identity(boundary_type: &str) -> (&'static str, &'static str) {
    match boundary_type {
        // v2: #[link_name]/#[export_name] symbol resolution + C++ extern "C" ABI gating.
        "rust_c_import" | "rust_c_export" => ("cross_language_ffi.rust_c", "rust-c-v2"),
        "python_native_load" => ("cross_language_ffi.python_native", "python-native-v1"),
        "go_cgo" => ("cross_language_ffi.go_cgo", "go-cgo-v1"),
        // v2: per-class (not project-wide) library-load ownership + nested-class
        // (`$`→`_00024`) association.
        "jni_native_method" => ("cross_language_ffi.java_jni", "java-jni-v2"),
        "node_native" => ("cross_language_ffi.node_native", "node-native-v1"),
        _ => (ANALYZER_ID, ANALYZER_VERSION),
    }
}

pub const STATE_RESOLVED: &str = "resolved";
pub const STATE_CANDIDATE: &str = "candidate";
pub const STATE_AMBIGUOUS: &str = "ambiguous";
pub const STATE_UNRESOLVED: &str = "unresolved";
/// A boundary the analyzer recognizes but deliberately does not statically
/// resolve — e.g. a JNI native method that may be bound at runtime through
/// `RegisterNatives`. Reported honestly rather than forced to resolved/unresolved.
pub const STATE_UNSUPPORTED: &str = "unsupported";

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
    (text[..offset.min(text.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1) as i64
}

/// Replace comment content with spaces (newlines preserved), so FFI-looking
/// syntax inside a `//`, `/* */` or `#` comment is not matched as a real edge.
/// String literals are preserved (real extraction needs them, e.g. `#[link]`).
/// Internally consistent for line numbering: matches live in non-comment regions,
/// which are unchanged, and newline positions are kept. The CGo preamble is a
/// comment and must be read from the RAW text before blanking.
pub(crate) fn blank_comments(content: &str, language: &str) -> String {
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
    "if",
    "for",
    "while",
    "switch",
    "return",
    "sizeof",
    "do",
    "else",
    "case",
    "typedef",
    "struct",
    "union",
    "enum",
    "static_assert",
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
        let blanked = blank_comments(file.content, file.language);
        // ABI/linkage: a C function has C linkage. A C++ function does NOT unless
        // it is inside an `extern "C" { … }` block (or `extern "C"`-qualified) —
        // otherwise its symbol is name-mangled and a Rust `extern "C"` import can
        // never link to it. So for C++ we only collect symbols with C linkage;
        // plain C++ functions are deliberately excluded to prevent a false
        // name-based resolution across an incompatible ABI.
        let gated = file.language == "C++";
        let extern_c = if gated {
            extern_c_block_ranges(&blanked)
        } else {
            Vec::new()
        };
        let has_c_linkage = |offset: usize, lead: &str| -> bool {
            if !gated {
                return true;
            }
            extern_c.iter().any(|(a, b)| offset >= *a && offset < *b) || lead.contains("extern")
        };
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
        for caps in def.captures_iter(&blanked) {
            if has_c_linkage(caps.get(0).unwrap().start(), &caps["lead"]) {
                record(&caps["name"], &caps["lead"], true);
            }
        }
        for caps in decl.captures_iter(&blanked) {
            if has_c_linkage(caps.get(0).unwrap().start(), &caps["lead"]) {
                record(&caps["name"], &caps["lead"], false);
            }
        }
    }
    symbols
}

/// Byte ranges of `extern "C" { … }` block bodies (brace-matched), used to tell
/// C-linkage C++ symbols from mangled ones.
fn extern_c_block_ranges(blanked: &str) -> Vec<(usize, usize)> {
    let open = Regex::new(r#"extern\s*"C"\s*\{"#).expect("extern c");
    let bytes = blanked.as_bytes();
    let mut ranges = Vec::new();
    for m in open.find_iter(blanked) {
        let body_open = m.end() - 1; // the `{`
        let mut depth = 0usize;
        let mut close = blanked.len();
        for (idx, &b) in bytes[body_open..].iter().enumerate() {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    close = body_open + idx;
                    break;
                }
            }
        }
        ranges.push((body_open, close));
    }
    ranges
}

/// Extract the Rust side of the Rust↔C boundary and resolve it against the C/C++
/// symbol table. Returns edges in deterministic order.
pub fn analyze_rust_c_ffi(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let c_symbols = collect_c_symbols(files);

    // Rust `extern "C" { ... }` / `extern { ... }` blocks (imports of C symbols).
    let extern_block =
        Regex::new(r#"(?s)extern\s*(?:"C"\s*)?\{(?P<body>.*?)\}"#).expect("extern block");
    // A `fn NAME(` inside an extern block, optionally preceded by
    // `#[link_name = "X"]` — the actual linked C symbol is then X, not NAME.
    let extern_fn = Regex::new(
        r#"(?:#\[\s*link_name\s*=\s*"(?P<link>[^"]+)"\s*\][\s\S]{0,80}?)?(?:pub\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\("#,
    )
    .expect("extern fn");
    // Rust exports: `#[no_mangle]` OR `#[export_name = "Y"]` on an
    // `extern "C" fn NAME` — the exported symbol is Y (export_name) else NAME.
    let export = Regex::new(
        r#"(?s)#\[\s*(?:unsafe\s*\(\s*)?(?:no_mangle|export_name\s*=\s*"(?P<exp>[^"]+)")[\s\S]{0,160}?(?:pub\s+)?(?:unsafe\s+)?extern\s*"C"\s+fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"#,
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
                // `#[link_name = "X"]` means the linked C symbol is X, not the
                // Rust fn name — resolve against X.
                let link_name = caps.name("link").map(|m| m.as_str().to_string());
                let resolve_symbol = link_name.clone().unwrap_or_else(|| name.clone());
                let line = line_of(&content, block_offset + caps.get(0).unwrap().start());
                let (state, detail, target_path, target_lang, target_symbol, confidence) =
                    resolve_import(&resolve_symbol, &c_symbols);
                let link_evidence = match &link_name {
                    Some(l) => format!(" [#[link_name]: {l}]"),
                    None => String::new(),
                };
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
                    evidence: format!(
                        "Rust extern \"C\" import of `{name}`{link_evidence}{link_note}"
                    ),
                });
            }
        }

        // Exports: #[no_mangle] extern "C" fn — an entrypoint exposed to native callers.
        for caps in export.captures_iter(&content) {
            let name = caps["name"].to_string();
            // `#[export_name = "Y"]` sets the exported symbol to Y; otherwise
            // `#[no_mangle]` exports the fn name verbatim.
            let exported = caps
                .name("exp")
                .map(|m| m.as_str().to_string())
                .unwrap_or_else(|| name.clone());
            let line = line_of(&content, caps.get(0).unwrap().start());
            let attr = if caps.name("exp").is_some() {
                format!("#[export_name = \"{exported}\"]")
            } else {
                "#[no_mangle]".to_string()
            };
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
                target_symbol: Some(exported.clone()),
                boundary_type: "rust_c_export".to_string(),
                trust_boundary: "exposes_native_entrypoint".to_string(),
                resolution_state: STATE_RESOLVED.to_string(),
                resolution_detail: Some(
                    "exported symbol; external callers are outside the source".to_string(),
                ),
                confidence: 0.6,
                evidence: format!(
                    "Rust `{attr} extern \"C\" fn {name}` exports native symbol `{exported}`"
                ),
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
        Regex::new(
            r#"(?:ctypes\s*\.\s*)?(?:CDLL|WinDLL|OleDLL|PyDLL)\s*\(\s*["'](?P<lib>[^"']+)["']"#,
        )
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
                let looks_local =
                    lib.starts_with("./") || lib.starts_with("../") || lib.contains('/');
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
        (
            &a.source_relative_path,
            a.source_start_line,
            &a.source_symbol,
        )
            .cmp(&(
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
            let ambiguous =
                project_defs > 1 || (project_defs == 1 && pre_defined.contains_key(&name));
            let (state, detail, confidence, target_path, target_lang, target_symbol) = if ambiguous
            {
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
        (
            &a.source_relative_path,
            a.source_start_line,
            &a.source_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_start_line,
                &b.source_symbol,
            ))
    });
    edges
}

/// JNI symbol mangling for the "short" (non-overloaded) form: `Java_` + each
/// package component, the class simple name, and the method name — joined by `_`,
/// with `_`→`_1` and `$`→`_00024` escapes applied to each component per the JNI
/// spec. The "long" (overloaded) form appends `__` + the mangled argument
/// signature, which this analyzer matches by prefix rather than reconstructing.
fn jni_short_symbol(package: &str, class: &str, method: &str) -> String {
    fn escape(component: &str) -> String {
        let mut out = String::with_capacity(component.len());
        for c in component.chars() {
            match c {
                '_' => out.push_str("_1"),
                '$' => out.push_str("_00024"),
                _ => out.push(c),
            }
        }
        out
    }
    let mut parts: Vec<String> = Vec::new();
    if !package.is_empty() {
        for component in package.split('.') {
            parts.push(escape(component));
        }
    }
    parts.push(escape(class));
    parts.push(escape(method));
    format!("Java_{}", parts.join("_"))
}

/// A Java `native` method declaration.
#[derive(Debug, Clone)]
struct JavaNativeMethod {
    relative_path: String,
    content_hash: String,
    package: String,
    /// The binary class name of the enclosing class, nested classes joined by
    /// `$` (e.g. `Outer$Inner`) — the form the JNI symbol mangles from.
    class: String,
    method: String,
    line: i64,
    /// Native libraries loaded by this method's own class (or an enclosing
    /// class). Empty means no in-scope `System.loadLibrary`/`System.load` was
    /// found — library ownership is then NOT established, so a symbol match stays
    /// a `candidate`. An unrelated load in a different class never counts here.
    libraries: Vec<String>,
}

/// A class/interface/enum body with its `{`…`}` byte range, for nesting analysis.
#[derive(Debug, Clone)]
struct JavaClassScope {
    name: String,
    body_open: usize,
    body_close: usize,
}

/// Blank Java string and char literals (after comments are already blanked),
/// replacing their contents with spaces and preserving length and newlines, so
/// braces inside `"{"` / `'}'` never disturb structural brace matching.
fn blank_java_literals(content: &str) -> String {
    let chars: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut i = 0usize;
    #[derive(PartialEq)]
    enum S {
        Normal,
        Str,
        Chr,
    }
    let mut state = S::Normal;
    while i < chars.len() {
        let c = chars[i];
        let blank = |ch: char| if ch == '\n' { '\n' } else { ' ' };
        match state {
            S::Normal => {
                if c == '"' {
                    state = S::Str;
                    out.push(' ');
                } else if c == '\'' {
                    state = S::Chr;
                    out.push(' ');
                } else {
                    out.push(c);
                }
            }
            S::Str | S::Chr => {
                let closer = if state == S::Str { '"' } else { '\'' };
                if c == '\\' {
                    out.push(' ');
                    if i + 1 < chars.len() {
                        out.push(blank(chars[i + 1]));
                        i += 2;
                        continue;
                    }
                } else if c == closer {
                    state = S::Normal;
                    out.push(' ');
                } else {
                    out.push(blank(c));
                }
            }
        }
        i += 1;
    }
    out
}

/// Class/interface/enum body ranges in `structural` (literals + comments blanked),
/// used to assign each native method to its exact (possibly nested) enclosing
/// class and to scope library-load evidence.
fn java_class_scopes(structural: &str, class_re: &Regex) -> Vec<JavaClassScope> {
    let bytes = structural.as_bytes();
    let mut scopes = Vec::new();
    for caps in class_re.captures_iter(structural) {
        let name = caps["name"].to_string();
        let header_end = caps.get(0).unwrap().end();
        // The class body is the first `{` after the class header.
        let Some(rel) = structural[header_end..].find('{') else {
            continue;
        };
        let body_open = header_end + rel;
        let mut depth = 0usize;
        let mut body_close = structural.len();
        for (idx, &b) in bytes[body_open..].iter().enumerate() {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    body_close = body_open + idx;
                    break;
                }
            }
        }
        scopes.push(JavaClassScope {
            name,
            body_open,
            body_close,
        });
    }
    scopes
}

/// Phase 3D: Java ↔ JNI. A Java `native` method is implemented by a C/C++
/// function named by the JNI convention (`Java_<pkg>_<Class>_<method>`), loaded
/// via `System.loadLibrary`/`System.load`. Each native method is resolved against
/// the in-project C/C++ JNI exports by that EXACT mangled symbol — never by the
/// bare method name — so an unrelated C function with the same short name is not
/// matched. Resolution is explicit: exact single match with library evidence is
/// `resolved`; a match without library evidence, or only an overloaded/declared
/// form, is `candidate`; multiple matches are `ambiguous`; a method with no
/// matching symbol is `unresolved`, or `unsupported` when the project uses
/// `RegisterNatives` (dynamic registration, not statically resolvable).
pub fn analyze_java_jni(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let methods = collect_java_native_methods(files);
    if methods.is_empty() {
        return Vec::new();
    }
    let c_symbols = collect_c_symbols(files);

    // Whether any in-project C/C++ file performs dynamic JNI registration. Such a
    // project may bind native methods at runtime, so a missing `Java_*` symbol is
    // `unsupported` (not resolvable), not simply `unresolved`.
    let register_natives = Regex::new(r"\bRegisterNatives\b").expect("registernatives");
    let uses_register_natives = files
        .iter()
        .filter(|f| is_c_like(f.language))
        .any(|f| register_natives.is_match(&blank_comments(f.content, f.language)));

    // Count overloads per (package, class, method) so an overloaded native method
    // is resolved against the mangled long-form symbols, not the short form.
    let mut overload_counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for m in &methods {
        *overload_counts
            .entry((m.package.clone(), m.class.clone(), m.method.clone()))
            .or_default() += 1;
    }

    let mut edges = Vec::new();
    for m in &methods {
        let short = jni_short_symbol(&m.package, &m.class, &m.method);
        // Library ownership scoped to THIS method's class (see JavaNativeMethod).
        let has_library_evidence = !m.libraries.is_empty();
        let is_overloaded = overload_counts
            .get(&(m.package.clone(), m.class.clone(), m.method.clone()))
            .copied()
            .unwrap_or(1)
            > 1;

        // Definitions of the exact short symbol, and of any overloaded long form
        // (`<short>__<sig>`). Declarations (header-only) are tracked separately.
        let short_defs: Vec<&CSymbol> = c_symbols
            .get(&short)
            .map(|v| v.iter().filter(|s| s.is_definition).collect())
            .unwrap_or_default();
        let short_decls_only = c_symbols
            .get(&short)
            .is_some_and(|v| v.iter().all(|s| !s.is_definition) && !v.is_empty());
        let long_prefix = format!("{short}__");
        let long_defs: Vec<&CSymbol> = c_symbols
            .iter()
            .filter(|(name, _)| name.starts_with(&long_prefix))
            .flat_map(|(_, v)| v.iter().filter(|s| s.is_definition))
            .collect();

        let total_defs = short_defs.len() + long_defs.len();
        let (state, detail, confidence, target): (
            &str,
            Option<String>,
            f64,
            Option<(String, String)>,
        ) = if total_defs > 1 {
            (
                STATE_AMBIGUOUS,
                Some(format!(
                    "{total_defs} in-project JNI definitions match `{short}` (overloads or duplicates); \
                     cannot pin one"
                )),
                0.4,
                None,
            )
        } else if is_overloaded {
            // An overloaded Java method must bind to a mangled long-form symbol;
            // the argument-signature mangling is not reconstructed here, so even a
            // single match stays a candidate rather than a verified resolution.
            match long_defs.first() {
                Some(def) => (
                    STATE_CANDIDATE,
                    Some(
                        "overloaded native method; matched one mangled JNI symbol but the argument \
                         signature was not verified"
                            .to_string(),
                    ),
                    0.5,
                    Some((def.relative_path.clone(), def.language.clone())),
                ),
                None => (
                    STATE_UNRESOLVED,
                    Some(format!(
                        "overloaded native method with no in-project mangled JNI definition `{short}__…`"
                    )),
                    0.0,
                    None,
                ),
            }
        } else if let Some(def) = short_defs.first() {
            // Exactly one exact-symbol definition.
            if has_library_evidence {
                (
                    STATE_RESOLVED,
                    None,
                    0.8,
                    Some((def.relative_path.clone(), def.language.clone())),
                )
            } else {
                (
                    STATE_CANDIDATE,
                    Some(
                        "JNI symbol defined in-project, but no System.loadLibrary/System.load \
                         evidence was found to confirm the library is loaded"
                            .to_string(),
                    ),
                    0.55,
                    Some((def.relative_path.clone(), def.language.clone())),
                )
            }
        } else if let Some(def) = long_defs.first() {
            // Not flagged overloaded in Java, but only a long-form symbol exists.
            (
                STATE_CANDIDATE,
                Some(
                    "matched a mangled (overloaded-form) JNI symbol; argument signature not verified"
                        .to_string(),
                ),
                0.5,
                Some((def.relative_path.clone(), def.language.clone())),
            )
        } else if short_decls_only {
            let decl = c_symbols.get(&short).and_then(|v| v.first());
            (
                STATE_CANDIDATE,
                Some("only a JNI declaration (header) found; no in-project definition".to_string()),
                0.3,
                decl.map(|s| (s.relative_path.clone(), s.language.clone())),
            )
        } else if uses_register_natives {
            (
                STATE_UNSUPPORTED,
                Some(format!(
                    "no `{short}` implementation found; the project uses RegisterNatives, so this \
                     method may be bound dynamically at runtime (not statically resolvable)"
                )),
                0.0,
                None,
            )
        } else {
            (
                STATE_UNRESOLVED,
                Some(format!("no in-project JNI implementation of `{short}`")),
                0.0,
                None,
            )
        };

        let lib_note = if has_library_evidence {
            format!(" [System.load(Library): {}]", m.libraries.join(", "))
        } else {
            String::new()
        };
        // The target symbol is only the concrete JNI symbol when a real in-project
        // definition/declaration backed it — never invented for unresolved/
        // unsupported/ambiguous states.
        let target_symbol = match state {
            STATE_RESOLVED | STATE_CANDIDATE => Some(short.clone()),
            _ => None,
        };
        let (target_path, target_lang) = match target {
            Some((path, lang)) => (Some(path), Some(lang)),
            None => (None, None),
        };
        edges.push(CrossLanguageEdge {
            source_relative_path: m.relative_path.clone(),
            source_language: "Java".to_string(),
            source_symbol: Some(m.method.clone()),
            source_start_line: Some(m.line),
            source_content_hash: m.content_hash.clone(),
            target_relative_path: target_path,
            target_language: target_lang,
            target_symbol,
            boundary_type: "jni_native_method".to_string(),
            trust_boundary: "managed_to_native".to_string(),
            resolution_state: state.to_string(),
            resolution_detail: detail,
            confidence,
            evidence: format!(
                "Java native method `{}.{}` → JNI symbol `{short}`{lib_note}",
                m.class, m.method
            ),
        });
    }

    edges.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_start_line,
            &a.source_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_start_line,
                &b.source_symbol,
            ))
    });
    edges
}

/// Extract Java `native` method declarations with their enclosing package and
/// (nearest-preceding) class. Comments/strings are blanked first so a `native`
/// in a comment is never matched.
fn collect_java_native_methods(files: &[SourceFile]) -> Vec<JavaNativeMethod> {
    let package_re = Regex::new(r"(?m)^\s*package\s+(?P<pkg>[A-Za-z_$][A-Za-z0-9_$.]*)\s*;")
        .expect("package regex");
    let class_re = Regex::new(r"\b(?:class|interface|enum)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)")
        .expect("class regex");
    // The `native` modifier, then (no statement/paren boundary crossed) the method
    // name immediately before its parameter list, then `)` and `;` — a method
    // declaration with no body.
    let native_re = Regex::new(
        r"(?s)\bnative\b(?P<between>[^;{}()]*?)\b(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^;{}()]*\)\s*(?:throws[^;{}]*)?;",
    )
    .expect("native regex");

    // `System.loadLibrary("x")` / `System.load("…")` — read from comment-blanked
    // text so the library NAME (a string literal) survives; located by offset so
    // it can be scoped to an owning class.
    let load_lib = Regex::new(r#"System\s*\.\s*load(?:Library)?\s*\(\s*"(?P<lib>[^"]*)""#)
        .expect("loadlibrary regex");

    let mut methods = Vec::new();
    for file in files.iter().filter(|f| f.language == "Java") {
        // Comments blanked (strings preserved) for reading library names; then a
        // further pass blanks string/char literals for structural matching so a
        // `native`/`class`/`{` inside a literal is never treated as real syntax.
        let content = blank_comments(file.content, "Java");
        let structural = blank_java_literals(&content);
        let package = package_re
            .captures(&structural)
            .map(|c| c["pkg"].to_string())
            .unwrap_or_default();
        let scopes = java_class_scopes(&structural, &class_re);

        let loads: Vec<(usize, String)> = load_lib
            .captures_iter(&content)
            .map(|c| (c.get(0).unwrap().start(), c["lib"].to_string()))
            .collect();

        for caps in native_re.captures_iter(&structural) {
            let whole = caps.get(0).unwrap();
            let name = caps["name"].to_string();
            // Enclosing class chain = every class body containing this method,
            // outermost first. Nested classes form the binary name `Outer$Inner`.
            let mut chain: Vec<&JavaClassScope> = scopes
                .iter()
                .filter(|s| s.body_open < whole.start() && whole.start() < s.body_close)
                .collect();
            chain.sort_by_key(|s| s.body_open);
            if chain.is_empty() {
                // A native method outside any class declaration: cannot form a
                // JNI symbol, so it is not emitted (no fabricated target).
                continue;
            }
            let binary_class = chain
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join("$");

            // Library ownership: only loads located inside an ENCLOSING class body
            // count for this method. An unrelated load in a sibling/other class is
            // never treated as ownership evidence.
            let libraries: Vec<String> = loads
                .iter()
                .filter(|(off, _)| {
                    chain
                        .iter()
                        .any(|s| s.body_open < *off && *off < s.body_close)
                })
                .map(|(_, lib)| lib.clone())
                .collect();

            methods.push(JavaNativeMethod {
                relative_path: file.relative_path.to_string(),
                content_hash: file.content_hash.to_string(),
                package: package.clone(),
                class: binary_class,
                method: name,
                line: line_of(&structural, whole.start()),
                libraries,
            });
        }
    }
    methods
}

/// The module name of this metadata file if it is a Node native-build input we
/// read (as bounded metadata, never parsed as source): `binding.gyp` or
/// `package.json`.
fn node_metadata_basename(relative_path: &str) -> Option<&'static str> {
    match std::path::Path::new(relative_path)
        .file_name()
        .and_then(|n| n.to_str())
    {
        Some("binding.gyp") => Some("binding.gyp"),
        Some("package.json") => Some("package.json"),
        _ => None,
    }
}

/// Blank the INTERIOR of single/double-quoted JS/TS string literals (keeping the
/// quotes), preserving length and newlines — so a `require(...)` written inside a
/// string literal is not mistaken for a real call. Template literals (backticks)
/// are left intact so runtime-constructed `require(\`…\`)` paths remain visible
/// (and are classified as dynamic). Applied to already comment-blanked text.
pub(crate) fn blank_js_strings(content: &str) -> String {
    let chars: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut i = 0usize;
    #[derive(PartialEq)]
    enum S {
        Normal,
        Single,
        Double,
    }
    let mut state = S::Normal;
    while i < chars.len() {
        let c = chars[i];
        match state {
            S::Normal => {
                match c {
                    '\'' => state = S::Single,
                    '"' => state = S::Double,
                    _ => {}
                }
                out.push(c);
            }
            S::Single | S::Double => {
                let closer = if state == S::Single { '\'' } else { '"' };
                if c == '\\' {
                    out.push(' ');
                    if i + 1 < chars.len() {
                        out.push(if chars[i + 1] == '\n' { '\n' } else { ' ' });
                        i += 2;
                        continue;
                    }
                } else if c == closer {
                    state = S::Normal;
                    out.push(c);
                } else {
                    out.push(if c == '\n' { '\n' } else { ' ' });
                }
            }
        }
        i += 1;
    }
    out
}

/// A JavaScript/TypeScript native-addon load site.
#[derive(Debug, Clone)]
struct NodeLoad {
    relative_path: String,
    content_hash: String,
    line: i64,
    /// The addon/module name, when statically determinable (`None` if dynamic or
    /// a bare loader with no determinable name).
    addon: Option<String>,
    /// A locally-referenced artifact (a relative/absolute `.node` path or a
    /// `bindings`/`node-gyp-build` loader) vs. a bare external specifier.
    local: bool,
    /// The addon path/argument was runtime-constructed (template with `${…}`).
    dynamic: bool,
    mechanism: &'static str,
}

/// A native N-API module registration found in C/C++.
#[derive(Debug, Clone)]
struct NodeReg {
    module_name: String,
    init_fn: Option<String>,
    relative_path: String,
    language: String,
}

/// Phase 3 (new prompt): Node.js ↔ native addons. Detects JS/TS native-addon
/// load sites (`require('….node')`, `require('bindings')('addon')`,
/// `require('node-gyp-build')(...)`, ESM `import … from '….node'`, and
/// runtime-constructed template paths) and resolves them against in-project
/// native evidence: C/C++ N-API module registrations (`NODE_API_MODULE` /
/// `NAPI_MODULE` / `NODE_MODULE`) and `binding.gyp` build targets. `.node` files
/// are binary artifacts and are never parsed; `binding.gyp`/`package.json` are
/// read as bounded metadata. Resolution is evidence-based and never fabricated.
pub fn analyze_node_native(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let loads = collect_node_loads(files);
    if loads.is_empty() {
        return Vec::new();
    }
    let regs = collect_node_registrations(files);
    let gyp_targets = collect_binding_gyp_targets(files);
    let package_name = read_package_json_name(files);

    let mut edges = Vec::new();
    for load in &loads {
        // Resolve the addon name: node-gyp-build with no explicit name falls back
        // to package.json "name" or a single binding.gyp target.
        let addon = load.addon.clone().or_else(|| {
            if load.mechanism == "node_gyp_build" {
                package_name.clone().or_else(|| {
                    (gyp_targets.len() == 1).then(|| gyp_targets.keys().next().unwrap().clone())
                })
            } else {
                None
            }
        });

        let (state, detail, confidence, target): (
            &str,
            Option<String>,
            f64,
            Option<(String, String, Option<String>)>,
        ) = resolve_node_load(load, addon.as_deref(), &regs, &gyp_targets);

        let (target_path, target_lang, target_symbol) = match (state, target) {
            // Targets are only attached for states backed by real in-project
            // evidence — never invented for unresolved/ambiguous/unsupported.
            (STATE_RESOLVED | STATE_CANDIDATE, Some((path, lang, sym))) => {
                (Some(path), Some(lang), sym)
            }
            _ => (None, None, None),
        };
        edges.push(CrossLanguageEdge {
            source_relative_path: load.relative_path.clone(),
            source_language: "JavaScript".to_string(),
            source_symbol: addon.clone().or_else(|| Some(load.mechanism.to_string())),
            source_start_line: Some(load.line),
            source_content_hash: load.content_hash.clone(),
            target_relative_path: target_path,
            target_language: target_lang,
            target_symbol,
            boundary_type: "node_native".to_string(),
            trust_boundary: "managed_to_native".to_string(),
            resolution_state: state.to_string(),
            resolution_detail: detail,
            confidence,
            evidence: format!(
                "Node native addon load via {} ({})",
                load.mechanism,
                addon.as_deref().unwrap_or("runtime-determined")
            ),
        });
    }

    edges.sort_by(|a, b| {
        (
            &a.source_relative_path,
            a.source_start_line,
            &a.source_symbol,
        )
            .cmp(&(
                &b.source_relative_path,
                b.source_start_line,
                &b.source_symbol,
            ))
    });
    edges
}

/// Resolve one Node load site against native registrations and binding.gyp.
fn resolve_node_load(
    load: &NodeLoad,
    addon: Option<&str>,
    regs: &[NodeReg],
    gyp_targets: &BTreeMap<String, Vec<String>>,
) -> (
    &'static str,
    Option<String>,
    f64,
    Option<(String, String, Option<String>)>,
) {
    if load.dynamic {
        return (
            STATE_CANDIDATE,
            Some("runtime-constructed native addon path; target resolved at runtime".to_string()),
            0.3,
            None,
        );
    }
    let Some(name) = addon else {
        return (
            STATE_CANDIDATE,
            Some("native addon loader with no statically determinable module name".to_string()),
            0.3,
            None,
        );
    };

    // Primary evidence: a native module registration whose name matches the addon.
    let named: Vec<&NodeReg> = regs.iter().filter(|r| r.module_name == name).collect();
    match named.len() {
        1 => {
            let r = named[0];
            return (
                STATE_RESOLVED,
                None,
                0.8,
                Some((
                    r.relative_path.clone(),
                    r.language.clone(),
                    r.init_fn.clone(),
                )),
            );
        }
        n if n > 1 => {
            return (
                STATE_AMBIGUOUS,
                Some(format!(
                    "{n} in-project native module registrations named `{name}`"
                )),
                0.4,
                None,
            );
        }
        _ => {}
    }

    // Secondary evidence: a binding.gyp target with that name, resolved to its
    // in-project source(s) and any registration therein.
    if let Some(sources) = gyp_targets.get(name) {
        let regs_in_sources: Vec<&NodeReg> = regs
            .iter()
            .filter(|r| {
                sources
                    .iter()
                    .any(|s| s.ends_with(&r.relative_path) || r.relative_path.ends_with(s.as_str()))
            })
            .collect();
        return match regs_in_sources.len() {
            1 => (
                STATE_RESOLVED,
                Some(format!("binding.gyp target `{name}` → registering source")),
                0.7,
                Some((
                    regs_in_sources[0].relative_path.clone(),
                    regs_in_sources[0].language.clone(),
                    regs_in_sources[0].init_fn.clone(),
                )),
            ),
            n if n > 1 => (
                STATE_AMBIGUOUS,
                Some(format!("binding.gyp target `{name}` has {n} registering sources")),
                0.4,
                None,
            ),
            _ => (
                STATE_CANDIDATE,
                Some(format!(
                    "binding.gyp target `{name}` found, but no N-API registration detected in its sources"
                )),
                0.4,
                None,
            ),
        };
    }

    // A single build-named registration (`NODE_GYP_MODULE_NAME`) in a local load:
    // very likely the addon, but the name is build-provided and unconfirmed.
    let build_named: Vec<&NodeReg> = regs
        .iter()
        .filter(|r| r.module_name == "NODE_GYP_MODULE_NAME")
        .collect();
    if load.local && build_named.len() == 1 {
        let r = build_named[0];
        return (
            STATE_CANDIDATE,
            Some(format!(
                "one native registration found; its module name is build-provided (NODE_GYP_MODULE_NAME), \
                 not confirmed to equal `{name}`"
            )),
            0.4,
            Some((r.relative_path.clone(), r.language.clone(), r.init_fn.clone())),
        );
    }

    if load.local {
        (
            STATE_UNRESOLVED,
            Some(format!(
                "no in-project N-API registration or binding.gyp target for local addon `{name}`"
            )),
            0.0,
            None,
        )
    } else {
        (
            STATE_UNRESOLVED,
            Some(format!(
                "external native dependency `{name}`; its native implementation is not in the project"
            )),
            0.0,
            None,
        )
    }
}

/// Detect JS/TS native-addon load sites. String interiors are blanked for
/// detection so a `require(...)` written inside a string is ignored, while the
/// path argument is read from the comment-blanked (strings-preserved) text.
fn collect_node_loads(files: &[SourceFile]) -> Vec<NodeLoad> {
    let require_arg =
        Regex::new(r#"\brequire\s*\(\s*['"](?P<a>[^'"]*)['"]\s*\)"#).expect("require regex");
    let bindings =
        Regex::new(r#"\brequire\s*\(\s*['"]bindings['"]\s*\)\s*\(\s*['"](?P<n>[^'"]+)['"]"#)
            .expect("bindings regex");
    let node_gyp_build =
        Regex::new(r#"\brequire\s*\(\s*['"]node-gyp-build['"]\s*\)"#).expect("ngb regex");
    let import_node = Regex::new(r#"\bimport\b[^;]*?\bfrom\s*['"](?P<p>[^'"]*\.node)['"]"#)
        .expect("import regex");
    let require_tpl = Regex::new(r"\brequire\s*\(\s*`(?P<p>[^`]*)`").expect("tpl regex");

    let is_code = |code: &str, start: usize, kw: &str| code[start..].starts_with(kw);
    let stem = |path: &str| -> String {
        std::path::Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(path)
            .to_string()
    };
    let is_local = |p: &str| p.starts_with('.') || p.starts_with('/');

    let mut loads = Vec::new();
    for file in files
        .iter()
        .filter(|f| matches!(f.language, "JavaScript" | "TypeScript"))
    {
        let cb = blank_comments(file.content, "JavaScript");
        let code = blank_js_strings(&cb);
        let mut push = |line: i64,
                        addon: Option<String>,
                        local: bool,
                        dynamic: bool,
                        mech: &'static str,
                        seen: &mut Vec<(i64, &'static str)>| {
            if seen.contains(&(line, mech)) {
                return;
            }
            seen.push((line, mech));
            loads.push(NodeLoad {
                relative_path: file.relative_path.to_string(),
                content_hash: file.content_hash.to_string(),
                line,
                addon,
                local,
                dynamic,
                mechanism: mech,
            });
        };
        let mut seen: Vec<(i64, &'static str)> = Vec::new();

        // bindings('addon') — check before the generic require('bindings').
        for caps in bindings.captures_iter(&cb) {
            let s = caps.get(0).unwrap().start();
            if !is_code(&code, s, "require") {
                continue;
            }
            let name = caps["n"].trim_end_matches(".node").to_string();
            push(
                line_of(&cb, s),
                Some(name),
                true,
                false,
                "bindings",
                &mut seen,
            );
        }
        // node-gyp-build() — name determined later from package.json / single target.
        for m in node_gyp_build.find_iter(&cb) {
            if !is_code(&code, m.start(), "require") {
                continue;
            }
            push(
                line_of(&cb, m.start()),
                None,
                true,
                false,
                "node_gyp_build",
                &mut seen,
            );
        }
        // Template-literal require(`…`) — dynamic if it interpolates.
        for caps in require_tpl.captures_iter(&cb) {
            let s = caps.get(0).unwrap().start();
            if !is_code(&code, s, "require") {
                continue;
            }
            let p = &caps["p"];
            if !p.contains(".node") && !p.contains("build/Release") && !p.contains("build\\Release")
            {
                continue;
            }
            let dynamic = p.contains("${");
            let addon = (!dynamic).then(|| stem(p));
            push(
                line_of(&cb, s),
                addon,
                true,
                dynamic,
                "require_template",
                &mut seen,
            );
        }
        // require('…') string argument.
        for caps in require_arg.captures_iter(&cb) {
            let s = caps.get(0).unwrap().start();
            if !is_code(&code, s, "require") {
                continue;
            }
            let arg = caps["a"].to_string();
            if arg == "bindings" || arg == "node-gyp-build" {
                continue; // handled above
            }
            if arg.ends_with(".node") {
                push(
                    line_of(&cb, s),
                    Some(stem(&arg)),
                    is_local(&arg),
                    false,
                    "require_node",
                    &mut seen,
                );
            }
            // Other bare requires are not treated as native loads (no evidence).
        }
        // ESM import … from '….node'.
        for caps in import_node.captures_iter(&cb) {
            let s = caps.get(0).unwrap().start();
            if !is_code(&code, s, "import") {
                continue;
            }
            let p = caps["p"].to_string();
            push(
                line_of(&cb, s),
                Some(stem(&p)),
                is_local(&p),
                false,
                "esm_import_node",
                &mut seen,
            );
        }
    }
    loads
}

/// Collect C/C++ N-API module registrations (name + init fn).
fn collect_node_registrations(files: &[SourceFile]) -> Vec<NodeReg> {
    let module = Regex::new(
        r"\b(?:NODE_API_MODULE|NAPI_MODULE|NODE_MODULE)\s*\(\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*,\s*(?P<init>[A-Za-z_][A-Za-z0-9_]*)",
    )
    .expect("node module regex");
    let mut regs = Vec::new();
    for file in files.iter().filter(|f| is_c_like(f.language)) {
        let content = blank_comments(file.content, file.language);
        for caps in module.captures_iter(&content) {
            regs.push(NodeReg {
                module_name: caps["name"].to_string(),
                init_fn: Some(caps["init"].to_string()),
                relative_path: file.relative_path.to_string(),
                language: file.language.to_string(),
            });
        }
    }
    regs
}

/// Parse `binding.gyp` build targets → their declared source files. Lenient
/// (gyp is JSON-ish): target names and the string entries of the following
/// `sources` array. Bounded by the already-bounded file set.
fn collect_binding_gyp_targets(files: &[SourceFile]) -> BTreeMap<String, Vec<String>> {
    let target = Regex::new(r#""target_name"\s*:\s*"(?P<t>[^"]+)""#).expect("gyp target");
    let sources = Regex::new(r#""sources"\s*:\s*\[(?P<body>[^\]]*)\]"#).expect("gyp sources");
    let src_str = Regex::new(r#""(?P<s>[^"]+)""#).expect("gyp src str");
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in files
        .iter()
        .filter(|f| node_metadata_basename(f.relative_path) == Some("binding.gyp"))
    {
        // target name positions and sources-block positions, associated by order.
        let targets: Vec<(usize, String)> = target
            .captures_iter(file.content)
            .map(|c| (c.get(0).unwrap().start(), c["t"].to_string()))
            .collect();
        let source_blocks: Vec<(usize, Vec<String>)> = sources
            .captures_iter(file.content)
            .map(|c| {
                let start = c.get(0).unwrap().start();
                let list = src_str
                    .captures_iter(&c["body"])
                    .map(|s| s["s"].to_string())
                    .collect();
                (start, list)
            })
            .collect();
        for (ti, (toff, tname)) in targets.iter().enumerate() {
            // Associate with the nearest following sources block before the next target.
            let next_target = targets.get(ti + 1).map(|(o, _)| *o).unwrap_or(usize::MAX);
            let srcs = source_blocks
                .iter()
                .find(|(soff, _)| *soff > *toff && *soff < next_target)
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            map.entry(tname.clone()).or_default().extend(srcs);
        }
    }
    map
}

/// Read the `"name"` field from `package.json` (bounded, validated JSON).
fn read_package_json_name(files: &[SourceFile]) -> Option<String> {
    const MAX: usize = 512 * 1024;
    for file in files
        .iter()
        .filter(|f| node_metadata_basename(f.relative_path) == Some("package.json"))
    {
        if file.content.len() > MAX {
            continue;
        }
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(file.content)
        {
            if let Some(serde_json::Value::String(name)) = map.get("name") {
                return Some(name.clone());
            }
        }
    }
    None
}

/// Run every cross-language adapter over the corpus and return all edges.
pub fn analyze(files: &[SourceFile]) -> Vec<CrossLanguageEdge> {
    let mut edges = analyze_rust_c_ffi(files);
    edges.extend(analyze_python_native(files));
    edges.extend(analyze_go_cgo(files));
    edges.extend(analyze_java_jni(files));
    edges.extend(analyze_node_native(files));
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
    let (analyzer_id, analyzer_version) = adapter_identity(&edge.boundary_type);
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
           source_content_hash=excluded.source_content_hash, analyzer_id=excluded.analyzer_id, \
           analyzer_version=excluded.analyzer_version",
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
            analyzer_id,
            analyzer_version,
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
        SourceFile {
            relative_path: path,
            language: lang,
            content,
            content_hash: "hash",
        }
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
        let edges = analyze_rust_c_ffi(&[
            file("src/lib.rs", "Rust", rust),
            file("native/crypto.c", "C", c),
        ]);
        let import = edges
            .iter()
            .find(|e| e.boundary_type == "rust_c_import")
            .expect("import edge");
        assert_eq!(import.resolution_state, STATE_RESOLVED);
        assert_eq!(import.source_symbol.as_deref(), Some("encrypt"));
        assert_eq!(
            import.target_relative_path.as_deref(),
            Some("native/crypto.c")
        );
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
        assert!(
            edge.target_symbol.is_none(),
            "target symbol must not be invented"
        );
        assert!(edge
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("no in-project"));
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
        assert!(edge
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("2 in-project"));
    }

    #[test]
    fn header_only_declaration_is_a_candidate() {
        let rust = "extern \"C\" { fn declared_only(x: i32) -> i32; }\n";
        let header = "int declared_only(int x);\n";
        let edges =
            analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("api.h", "C", header)]);
        let edge = &edges[0];
        assert_eq!(edge.resolution_state, STATE_CANDIDATE);
        assert_eq!(edge.target_relative_path.as_deref(), Some("api.h"));
    }

    #[test]
    fn static_c_function_is_not_an_ffi_target() {
        let rust = "extern \"C\" { fn helper() -> i32; }\n";
        let c = "static int helper() { return 0; }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("a.c", "C", c)]);
        assert_eq!(
            edges[0].resolution_state, STATE_UNRESOLVED,
            "a static fn is file-local, not exported"
        );
    }

    #[test]
    fn rust_export_is_a_resolved_native_entrypoint() {
        let rust = "#[no_mangle]\npub extern \"C\" fn rust_entry(x: i32) -> i32 { x + 1 }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust)]);
        let export = edges
            .iter()
            .find(|e| e.boundary_type == "rust_c_export")
            .expect("export edge");
        assert_eq!(export.resolution_state, STATE_RESOLVED);
        assert_eq!(export.source_symbol.as_deref(), Some("rust_entry"));
        assert_eq!(export.trust_boundary, "exposes_native_entrypoint");
    }

    // ---- Stage 4: FFI precision ----

    #[test]
    fn rust_link_name_resolves_to_renamed_c_symbol_not_the_rust_name() {
        let rust = "extern \"C\" {\n    #[link_name = \"actual_c_name\"]\n    fn rust_alias(x: i32) -> i32;\n}\n";
        let c = "int actual_c_name(int x) { return x; }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("a.c", "C", c)]);
        let import = edges
            .iter()
            .find(|e| e.boundary_type == "rust_c_import")
            .expect("import");
        assert_eq!(import.resolution_state, STATE_RESOLVED);
        assert_eq!(
            import.source_symbol.as_deref(),
            Some("rust_alias"),
            "source keeps the Rust name"
        );
        assert_eq!(
            import.target_symbol.as_deref(),
            Some("actual_c_name"),
            "resolves to the link_name symbol"
        );
        assert_eq!(import.target_relative_path.as_deref(), Some("a.c"));
        assert!(import.evidence.contains("link_name"));
    }

    #[test]
    fn rust_link_name_mismatch_is_unresolved_not_matched_by_rust_name() {
        // A C function named like the Rust alias must NOT match when link_name
        // points elsewhere.
        let rust = "extern \"C\" {\n    #[link_name = \"real_symbol\"]\n    fn rust_alias(x: i32) -> i32;\n}\n";
        let c = "int rust_alias(int x) { return x; }\n"; // matches the Rust name, not the link_name
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust), file("a.c", "C", c)]);
        let import = &edges[0];
        assert_eq!(
            import.resolution_state, STATE_UNRESOLVED,
            "link_name points at `real_symbol`, which is absent"
        );
        assert!(import.target_symbol.is_none());
    }

    #[test]
    fn rust_export_name_sets_the_exported_symbol() {
        let rust = "#[export_name = \"custom_entry\"]\npub extern \"C\" fn internal_name(x: i32) -> i32 { x }\n";
        let edges = analyze_rust_c_ffi(&[file("src/lib.rs", "Rust", rust)]);
        let export = edges
            .iter()
            .find(|e| e.boundary_type == "rust_c_export")
            .expect("export");
        assert_eq!(export.source_symbol.as_deref(), Some("internal_name"));
        assert_eq!(
            export.target_symbol.as_deref(),
            Some("custom_entry"),
            "exported symbol is the export_name"
        );
        assert!(export.evidence.contains("custom_entry"));
    }

    #[test]
    fn cpp_mangled_function_is_not_a_false_ffi_target() {
        // A plain C++ function (name-mangled) must not resolve a Rust extern "C"
        // import by name — the ABI is incompatible.
        let rust = "extern \"C\" { fn compute(x: i32) -> i32; }\n";
        let cpp = "int compute(int x) { return x * 2; }\n"; // NOT extern "C"
        let edges = analyze_rust_c_ffi(&[
            file("src/lib.rs", "Rust", rust),
            file("impl.cpp", "C++", cpp),
        ]);
        assert_eq!(
            edges[0].resolution_state, STATE_UNRESOLVED,
            "mangled C++ is not a C-ABI FFI target"
        );
        assert!(edges[0].target_symbol.is_none());
    }

    #[test]
    fn cpp_extern_c_block_function_is_a_valid_ffi_target() {
        let rust = "extern \"C\" { fn compute(x: i32) -> i32; }\n";
        let cpp = "extern \"C\" {\nint compute(int x) { return x * 2; }\n}\n";
        let edges = analyze_rust_c_ffi(&[
            file("src/lib.rs", "Rust", rust),
            file("impl.cpp", "C++", cpp),
        ]);
        assert_eq!(
            edges[0].resolution_state, STATE_RESOLVED,
            "extern \"C\" C++ has C linkage"
        );
        assert_eq!(edges[0].target_relative_path.as_deref(), Some("impl.cpp"));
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
        assert!(
            edges.iter().all(|e| e.target_symbol.is_none()),
            "runtime symbols never invented"
        );
        // An in-project path is noted as the (local) native artifact.
        let local = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("./native/libcrypto.so"))
            .unwrap();
        assert_eq!(
            local.target_relative_path.as_deref(),
            Some("./native/libcrypto.so")
        );
        assert_eq!(local.trust_boundary, "managed_to_native");
        // A bare system library has no in-project target path.
        let system = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("libz"))
            .unwrap();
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
        assert_eq!(
            state("add"),
            Some(STATE_RESOLVED),
            "defined in the CGo preamble"
        );
        assert_eq!(
            state("external_sym"),
            Some(STATE_CANDIDATE),
            "declared, not defined"
        );
        assert_eq!(state("undefined_sym"), Some(STATE_UNRESOLVED));
        let undef = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("undefined_sym"))
            .unwrap();
        assert!(
            undef.target_symbol.is_none(),
            "unresolved target never invented"
        );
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
        record_run(
            db.connection(),
            "p",
            "r",
            RUN_PARTIAL,
            3,
            1,
            5,
            Some("1 file changed"),
        )
        .unwrap();
        let rec = load_run(db.connection(), "p", "r").unwrap().unwrap();
        assert_eq!(rec.state, RUN_PARTIAL);
        assert_eq!(rec.files_analyzed, 3);
        assert_eq!(rec.files_skipped, 1);
        assert_eq!(rec.edges_found, 5);
        assert_eq!(rec.reason.as_deref(), Some("1 file changed"));
        assert_eq!(rec.analyzer_id, ANALYZER_ID);
        // A later write updates the same run record (e.g. failed → never completed silently).
        record_run(
            db.connection(),
            "p",
            "r",
            RUN_FAILED,
            3,
            1,
            0,
            Some("db error"),
        )
        .unwrap();
        assert_eq!(
            load_run(db.connection(), "p", "r").unwrap().unwrap().state,
            RUN_FAILED
        );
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
        assert!(listed.iter().any(
            |e| e.resolution_state == STATE_RESOLVED && e.target_symbol.as_deref() == Some("f")
        ));
        // Another run has no edges (run-scoped).
        assert!(list_edges(db.connection(), "p", "other")
            .unwrap()
            .is_empty());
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
        assert_eq!(
            recovered, 2,
            "only the two non-terminal records are recovered"
        );
        assert_eq!(
            load_run(db.connection(), "p", "r1").unwrap().unwrap().state,
            RUN_FAILED
        );
        assert_eq!(
            load_run(db.connection(), "p", "r2").unwrap().unwrap().state,
            RUN_FAILED
        );
        // Terminal records are untouched.
        assert_eq!(
            load_run(db.connection(), "p", "r3").unwrap().unwrap().state,
            RUN_COMPLETED
        );
        assert_eq!(
            load_run(db.connection(), "p", "r4").unwrap().unwrap().state,
            RUN_PARTIAL
        );
        let reason = load_run(db.connection(), "p", "r1")
            .unwrap()
            .unwrap()
            .reason
            .unwrap();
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
        let result =
            persist_with_record(db.connection(), "p", "r", &edges, RUN_COMPLETED, 3, 0, None);
        assert!(result.is_err(), "the injected failure propagates");

        // Atomicity: no edges were left behind (the earlier `ok1` rolled back too).
        assert!(
            list_edges(db.connection(), "p", "r").unwrap().is_empty(),
            "a faulted persist leaves no partial edge set"
        );
        // The execution record was NOT advanced to completed — it stays `running`
        // (recoverable), never a false `completed` over a partial edge set.
        assert_eq!(
            load_run(db.connection(), "p", "r").unwrap().unwrap().state,
            RUN_RUNNING
        );

        // Retry is idempotent: after removing the fault, a clean persist succeeds
        // and the edge set appears exactly once.
        db.connection().execute_batch("DROP TRIGGER boom;").unwrap();
        let clean = vec![edge_at("ok1", 1), edge_at("ok3", 3)];
        persist_with_record(db.connection(), "p", "r", &clean, RUN_COMPLETED, 2, 0, None).unwrap();
        persist_with_record(db.connection(), "p", "r", &clean, RUN_COMPLETED, 2, 0, None).unwrap();
        assert_eq!(list_edges(db.connection(), "p", "r").unwrap().len(), 2);
        assert_eq!(
            load_run(db.connection(), "p", "r").unwrap().unwrap().state,
            RUN_COMPLETED
        );
    }

    // ---- Java ↔ JNI (phase 3D) ----

    #[test]
    fn jni_short_symbol_mangles_package_class_and_escapes_underscores() {
        assert_eq!(
            jni_short_symbol("com.example", "Crypto", "crc32"),
            "Java_com_example_Crypto_crc32"
        );
        assert_eq!(jni_short_symbol("", "Main", "run"), "Java_Main_run");
        // Underscores in identifiers escape to `_1`.
        assert_eq!(jni_short_symbol("a.b", "C_D", "f_g"), "Java_a_b_C_1D_f_1g");
    }

    #[test]
    fn jni_resolves_native_method_with_matching_export_and_library_evidence() {
        let java = r#"
package com.example;
class Crypto {
    static { System.loadLibrary("crypto"); }
    public static native int crc32(byte[] data);
}
"#;
        let c = "#include <jni.h>\nJNIEXPORT jint JNICALL Java_com_example_Crypto_crc32(JNIEnv *env, jclass c, jbyteArray d) { return 0; }\n";
        let edges =
            analyze_java_jni(&[file("Crypto.java", "Java", java), file("crypto.c", "C", c)]);
        assert_eq!(edges.len(), 1);
        let e = &edges[0];
        assert_eq!(e.resolution_state, STATE_RESOLVED);
        assert_eq!(e.boundary_type, "jni_native_method");
        assert_eq!(e.source_symbol.as_deref(), Some("crc32"));
        assert_eq!(e.target_relative_path.as_deref(), Some("crypto.c"));
        assert_eq!(
            e.target_symbol.as_deref(),
            Some("Java_com_example_Crypto_crc32")
        );
        assert!(e.evidence.contains("System.load"));
    }

    #[test]
    fn jni_without_library_evidence_is_only_a_candidate() {
        let java = "package p;\nclass N {\n  public native int go();\n}\n";
        let c = "JNIEXPORT jint JNICALL Java_p_N_go(void* env, void* obj) { return 1; }\n";
        let edges = analyze_java_jni(&[file("N.java", "Java", java), file("n.c", "C", c)]);
        assert_eq!(edges[0].resolution_state, STATE_CANDIDATE);
        assert!(edges[0]
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("loadLibrary"));
        // The matched symbol is real, so the target is set (not invented).
        assert_eq!(edges[0].target_symbol.as_deref(), Some("Java_p_N_go"));
    }

    #[test]
    fn jni_does_not_match_unrelated_c_function_by_bare_name() {
        let java = "package com.example;\nclass Crypto {\n  static { System.loadLibrary(\"x\"); }\n  native int compute();\n}\n";
        // A plain C function named `compute` — NOT the JNI-mangled symbol.
        let c = "int compute() { return 0; }\n";
        let edges = analyze_java_jni(&[file("Crypto.java", "Java", java), file("util.c", "C", c)]);
        assert_eq!(
            edges[0].resolution_state, STATE_UNRESOLVED,
            "bare-name C function is not a JNI match"
        );
        assert!(edges[0].target_symbol.is_none(), "no invented target");
        assert!(edges[0].target_relative_path.is_none());
    }

    #[test]
    fn jni_missing_impl_with_register_natives_is_unsupported() {
        let java = "package p;\nclass Dyn {\n  static { System.loadLibrary(\"dyn\"); }\n  native void handshake();\n}\n";
        // No Java_* symbol, but the project registers natives dynamically.
        let c = "#include <jni.h>\nstatic void setup(JNIEnv* env, jclass cls) { (*env)->RegisterNatives(env, cls, 0, 0); }\n";
        let edges = analyze_java_jni(&[file("Dyn.java", "Java", java), file("reg.c", "C", c)]);
        assert_eq!(edges[0].resolution_state, STATE_UNSUPPORTED);
        assert!(edges[0]
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("RegisterNatives"));
        assert!(edges[0].target_symbol.is_none());
    }

    #[test]
    fn jni_overloaded_native_methods_are_ambiguous() {
        let java = r#"
package p;
class N {
    static { System.loadLibrary("n"); }
    native void process(int x);
    native void process(String s);
}
"#;
        let c = r#"
JNIEXPORT void JNICALL Java_p_N_process__I(void* e, void* o, int x) {}
JNIEXPORT void JNICALL Java_p_N_process__Ljava_lang_String_2(void* e, void* o, void* s) {}
"#;
        let edges = analyze_java_jni(&[file("N.java", "Java", java), file("n.c", "C", c)]);
        assert_eq!(edges.len(), 2, "one edge per overloaded declaration");
        assert!(
            edges.iter().all(|e| e.resolution_state == STATE_AMBIGUOUS),
            "multiple mangled defs → ambiguous, never a guessed resolution"
        );
        assert!(edges.iter().all(|e| e.target_symbol.is_none()));
    }

    #[test]
    fn jni_unresolved_when_no_impl_and_no_register_natives() {
        let java = "package p;\nclass N {\n  static { System.loadLibrary(\"n\"); }\n  native int lonely();\n}\n";
        let edges = analyze_java_jni(&[file("N.java", "Java", java)]);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert!(
            edges[0].target_symbol.is_none(),
            "unresolved never invents a target"
        );
    }

    #[test]
    fn jni_ignores_native_keyword_inside_comments() {
        let java = "package p;\nclass N {\n  // native int fake();\n  /* native int alsoFake(); */\n  int real() { return 0; }\n}\n";
        assert!(analyze_java_jni(&[file("N.java", "Java", java)]).is_empty());
    }

    // ---- Java/JNI precision (v2) ----

    #[test]
    fn jni_unrelated_library_load_in_another_class_is_not_ownership() {
        // `Loader` loads a native library but declares no native methods.
        // `Crypto` declares the native method and has a matching C export but does
        // NOT load any library itself. The unrelated load must NOT make it resolved.
        let java = r#"
package com.example;

class Loader {
    static { System.loadLibrary("unrelated"); }
}

class Crypto {
    public static native int crc32(byte[] data);
}
"#;
        let c = "JNIEXPORT jint JNICALL Java_com_example_Crypto_crc32(void* e, void* c, void* d) { return 0; }\n";
        let edges = analyze_java_jni(&[file("A.java", "Java", java), file("c.c", "C", c)]);
        let e = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("crc32"))
            .unwrap();
        assert_eq!(
            e.resolution_state, STATE_CANDIDATE,
            "a load in an unrelated class is not ownership evidence → candidate, not resolved"
        );
        // The symbol match is real, so the target is still recorded.
        assert_eq!(
            e.target_symbol.as_deref(),
            Some("Java_com_example_Crypto_crc32")
        );
    }

    #[test]
    fn jni_nested_class_uses_binary_name_mangling_and_enclosing_library_evidence() {
        // Inner's native method mangles with the binary name `Outer$Inner`
        // (`$`→`_00024`), and the library load in the ENCLOSING Outer class counts
        // as ownership for the nested method.
        let java = r#"
package com.example;

class Outer {
    static { System.loadLibrary("nested"); }
    static class Inner {
        public static native int ping();
    }
}
"#;
        let c = "JNIEXPORT jint JNICALL Java_com_example_Outer_00024Inner_ping(void* e, void* c) { return 7; }\n";
        let edges = analyze_java_jni(&[file("Outer.java", "Java", java), file("n.c", "C", c)]);
        let e = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("ping"))
            .unwrap();
        assert_eq!(
            e.resolution_state, STATE_RESOLVED,
            "nested-class symbol resolves with enclosing library evidence"
        );
        assert_eq!(
            e.target_symbol.as_deref(),
            Some("Java_com_example_Outer_00024Inner_ping")
        );
        assert_eq!(e.target_relative_path.as_deref(), Some("n.c"));
    }

    #[test]
    fn jni_method_after_nested_class_associates_with_outer_class() {
        // `top()` appears textually after Inner's body but belongs to Outer — the
        // old nearest-preceding-class heuristic would have mis-associated it.
        let java = r#"
package p;
class Outer {
    static { System.loadLibrary("x"); }
    static class Inner {
        native void deep();
    }
    native void top();
}
"#;
        let c = r#"
JNIEXPORT void JNICALL Java_p_Outer_00024Inner_deep(void* e, void* o) {}
JNIEXPORT void JNICALL Java_p_Outer_top(void* e, void* o) {}
"#;
        let edges = analyze_java_jni(&[file("Outer.java", "Java", java), file("x.c", "C", c)]);
        let top = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("top"))
            .unwrap();
        assert_eq!(top.resolution_state, STATE_RESOLVED);
        assert_eq!(top.target_symbol.as_deref(), Some("Java_p_Outer_top"));
        let deep = edges
            .iter()
            .find(|e| e.source_symbol.as_deref() == Some("deep"))
            .unwrap();
        assert_eq!(deep.resolution_state, STATE_RESOLVED);
        assert_eq!(
            deep.target_symbol.as_deref(),
            Some("Java_p_Outer_00024Inner_deep")
        );
    }

    // ---- per-adapter analyzer versioning ----

    #[test]
    fn adapter_identity_is_per_adapter_not_blanket() {
        assert_eq!(
            adapter_identity("rust_c_import"),
            ("cross_language_ffi.rust_c", "rust-c-v2")
        );
        assert_eq!(
            adapter_identity("rust_c_export"),
            ("cross_language_ffi.rust_c", "rust-c-v2")
        );
        assert_eq!(
            adapter_identity("python_native_load"),
            ("cross_language_ffi.python_native", "python-native-v1")
        );
        assert_eq!(
            adapter_identity("go_cgo"),
            ("cross_language_ffi.go_cgo", "go-cgo-v1")
        );
        assert_eq!(
            adapter_identity("jni_native_method"),
            ("cross_language_ffi.java_jni", "java-jni-v2")
        );
        assert_eq!(
            adapter_identity("node_native"),
            ("cross_language_ffi.node_native", "node-native-v1")
        );
    }

    #[test]
    fn persisted_edges_carry_their_adapter_version_not_a_blanket_one() {
        let db = Database::open_in_memory().unwrap();
        seed_run(&db);
        let mut jni = edge("crc32");
        jni.boundary_type = "jni_native_method".to_string();
        let edges = vec![edge("rust_sym"), jni];
        persist(db.connection(), "p", "r", &edges).unwrap();
        let version_of = |boundary: &str| -> String {
            db.connection()
                .query_row(
                    "SELECT analyzer_version FROM cross_language_edges WHERE run_id='r' AND boundary_type=?1",
                    [boundary],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
        };
        assert_eq!(version_of("rust_c_import"), "rust-c-v2");
        assert_eq!(version_of("jni_native_method"), "java-jni-v2");
        // The stage-level run record carries the bumped stage version.
        record_run(db.connection(), "p", "r", RUN_COMPLETED, 2, 0, 2, None).unwrap();
        let stage_version: String = db
            .connection()
            .query_row(
                "SELECT analyzer_version FROM ffi_analysis_runs WHERE run_id='r'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stage_version, "ffi-stage-v2");
    }

    // ---- Node.js ↔ native (phase 3) ----

    const GREETER_C: &str =
        "#include <node_api.h>\nnapi_value Init(napi_env e, napi_value ex){ return ex; }\nNODE_API_MODULE(greeter, Init)\n";

    #[test]
    fn node_local_dotnode_require_resolves_to_matching_registration() {
        let js = "const addon = require('./build/Release/greeter.node');\n";
        let edges = analyze_node_native(&[
            file("index.js", "JavaScript", js),
            file("greeter.c", "C", GREETER_C),
        ]);
        assert_eq!(edges.len(), 1);
        let e = &edges[0];
        assert_eq!(e.resolution_state, STATE_RESOLVED);
        assert_eq!(e.boundary_type, "node_native");
        assert_eq!(e.source_symbol.as_deref(), Some("greeter"));
        assert_eq!(e.target_relative_path.as_deref(), Some("greeter.c"));
        assert_eq!(e.target_symbol.as_deref(), Some("Init"));
        // Structural boundary only — never a confirmed vulnerability.
        assert!(e.confidence < 1.0);
    }

    #[test]
    fn node_bindings_loader_resolves_local_addon() {
        let js = "const greeter = require('bindings')('greeter');\n";
        let edges = analyze_node_native(&[
            file("app.js", "JavaScript", js),
            file("greeter.c", "C", GREETER_C),
        ]);
        assert_eq!(
            edges.len(),
            1,
            "require('bindings') is not double-counted as a plain require"
        );
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert_eq!(edges[0].target_relative_path.as_deref(), Some("greeter.c"));
    }

    #[test]
    fn node_addon_with_multiple_exports_still_resolves_to_the_module() {
        let c = "#include <node_api.h>\nnapi_value Init(napi_env e, napi_value ex){\n  napi_define_properties(e, ex, 2, 0);\n  return ex;\n}\nNODE_API_MODULE(mathy, Init)\n";
        let js = "const m = require('./mathy.node');\n";
        let edges = analyze_node_native(&[file("m.js", "JavaScript", js), file("mathy.c", "C", c)]);
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
        assert_eq!(edges[0].target_symbol.as_deref(), Some("Init"));
    }

    #[test]
    fn node_external_dependency_without_local_source_is_unresolved() {
        let js = "const db = require('leveldown/build/Release/leveldown.node');\n";
        let edges = analyze_node_native(&[file("db.js", "JavaScript", js)]);
        assert_eq!(edges[0].resolution_state, STATE_UNRESOLVED);
        assert!(
            edges[0].target_symbol.is_none(),
            "no invented target for an external dep"
        );
        assert!(edges[0]
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("external"));
    }

    #[test]
    fn node_dynamically_constructed_path_is_a_candidate() {
        let js = "const name = 'greeter';\nconst a = require(`./build/Release/${name}.node`);\n";
        let edges = analyze_node_native(&[
            file("dyn.js", "JavaScript", js),
            file("greeter.c", "C", GREETER_C),
        ]);
        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges[0].resolution_state, STATE_CANDIDATE,
            "runtime-constructed path is not resolved"
        );
        assert!(edges[0].target_symbol.is_none());
        assert!(edges[0]
            .resolution_detail
            .as_deref()
            .unwrap()
            .contains("runtime"));
    }

    #[test]
    fn node_ambiguous_when_multiple_registrations_share_a_name() {
        let c1 = "#include <node_api.h>\nnapi_value A(napi_env e, napi_value ex){return ex;}\nNODE_API_MODULE(greeter, A)\n";
        let c2 = "#include <node_api.h>\nnapi_value B(napi_env e, napi_value ex){return ex;}\nNODE_API_MODULE(greeter, B)\n";
        let js = "const g = require('./greeter.node');\n";
        let edges = analyze_node_native(&[
            file("g.js", "JavaScript", js),
            file("a.c", "C", c1),
            file("b.c", "C", c2),
        ]);
        assert_eq!(edges[0].resolution_state, STATE_AMBIGUOUS);
        assert!(edges[0].target_symbol.is_none());
    }

    #[test]
    fn node_ignores_require_inside_comments_and_strings() {
        let js = r#"
// const fake = require('./fake.node');
/* const also = require('./also.node'); */
const s = "require('./instr.node')";
const t = 'require("./instr2.node")';
const real = require('./real.node');
"#;
        let c = "#include <node_api.h>\nnapi_value Init(napi_env e, napi_value ex){return ex;}\nNODE_API_MODULE(real, Init)\n";
        let edges = analyze_node_native(&[file("i.js", "JavaScript", js), file("real.c", "C", c)]);
        assert_eq!(edges.len(), 1, "only the real require is detected");
        assert_eq!(edges[0].source_symbol.as_deref(), Some("real"));
        assert_eq!(edges[0].resolution_state, STATE_RESOLVED);
    }

    #[test]
    fn node_binding_gyp_target_resolves_to_its_registering_source() {
        // Registration uses the build-provided macro name; binding.gyp maps the
        // addon name to the source that registers it.
        let c = "#include <node_api.h>\nnapi_value Init(napi_env e, napi_value ex){return ex;}\nNODE_API_MODULE(NODE_GYP_MODULE_NAME, Init)\n";
        let gyp = "{\n  \"targets\": [\n    { \"target_name\": \"greeter\", \"sources\": [ \"src/greeter.c\" ] }\n  ]\n}\n";
        let js = "const g = require('bindings')('greeter');\n";
        let edges = analyze_node_native(&[
            file("app.js", "JavaScript", js),
            file("src/greeter.c", "C", c),
            file("binding.gyp", "NodeBuildMeta", gyp),
        ]);
        assert_eq!(
            edges[0].resolution_state, STATE_RESOLVED,
            "gyp target → registering source"
        );
        assert_eq!(
            edges[0].target_relative_path.as_deref(),
            Some("src/greeter.c")
        );
    }

    #[test]
    fn node_no_loads_means_no_edges() {
        let js = "const x = 1; function f(){ return require; }\n";
        assert!(analyze_node_native(&[file("plain.js", "JavaScript", js)]).is_empty());
    }
}
