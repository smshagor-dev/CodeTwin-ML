//! Universal language detection and analyzer-capability registry.
//!
//! This module replaces the previous extension-only, nine-language allow-list
//! with an extensible registry that:
//!
//! * detects a language from extension, shebang, content signature, or a
//!   well-known file name, in that order of confidence;
//! * **never silently discards an unknown file** — anything unrecognised is
//!   reported as [`Detection`] with language `"Unknown"` and an explicit
//!   [`AnalysisTier::Unresolved`], so it stays visible in the inventory and the
//!   coverage manifest;
//! * expresses capability as an [`AnalysisTier`] (Native / Structural /
//!   Lexical / Unresolved) per language, **not** a misleading
//!   supported/unsupported boolean.
//!
//! The registry is pure (no I/O, no database) so it is cheap to call per file
//! during inventory and trivial to unit-test. Analyzer crates consume it to
//! decide which pipeline stage applies and to record what was actually
//! exercised against each file.

use serde::{Deserialize, Serialize};

/// How a file's language was determined. Higher variants are higher confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionMethod {
    /// No signal matched; the file is recorded as `Unknown` but still inventoried.
    Unresolved,
    /// Matched a known interpreter directive (`#!/usr/bin/env python3`).
    Shebang,
    /// Matched a content signature (e.g. an ELF magic, `<?php`, XML prolog).
    ContentSignature,
    /// Matched a well-known bare file name (`Dockerfile`, `Makefile`, `go.mod`).
    FileName,
    /// Matched a file extension against the registry table.
    Extension,
}

impl DetectionMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            DetectionMethod::Unresolved => "unresolved",
            DetectionMethod::Shebang => "shebang",
            DetectionMethod::ContentSignature => "content_signature",
            DetectionMethod::FileName => "file_name",
            DetectionMethod::Extension => "extension",
        }
    }
}

/// The strongest analysis pipeline available for a language.
///
/// This is deliberately ordered from weakest to strongest so callers can
/// compare tiers and so the coverage manifest can distinguish, for example, a
/// semantically-analysed Rust file from a lexically-inspected COBOL file. The
/// fallback ladder a scanner walks is:
///
/// `Native → Structural → Lexical → Unresolved`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisTier {
    /// Recognised, but no analyzer can inspect its contents (binary, opaque,
    /// or a language with no grammar and no meaningful lexical structure).
    /// Recorded explicitly as unresolved coverage — never a silent skip.
    Unresolved,
    /// Token-level inspection: strings/comments stripped, regex security probes
    /// run, every line given a disposition. Works for any text source.
    Lexical,
    /// Block/brace/indentation structure recoverable without a full grammar.
    Structural,
    /// Full tree-sitter (or equivalent) AST: symbols, routes, data-flow.
    Native,
}

impl AnalysisTier {
    pub fn as_str(self) -> &'static str {
        match self {
            AnalysisTier::Unresolved => "unresolved",
            AnalysisTier::Lexical => "lexical",
            AnalysisTier::Structural => "structural",
            AnalysisTier::Native => "native",
        }
    }
}

/// A language the registry knows about, with its best available capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageProfile {
    /// Canonical display name (`"Python"`, `"Solidity"`, `"Assembly"`).
    pub name: &'static str,
    /// Best analysis tier available today for this language.
    pub tier: AnalysisTier,
    /// Whether a native tree-sitter grammar is wired for parsing.
    pub tree_sitter: bool,
    /// Comment family used by the lexical scanner to strip comments.
    pub comment_style: CommentStyle,
}

/// Comment syntax family, used by the lexical fallback to strip comments before
/// running security probes so string/comment text does not create noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentStyle {
    /// `//` line and `/* */` block (C, Rust, Go, Java, JS, Solidity, ...).
    CFamily,
    /// `#` line (Python, Ruby, Shell, Perl, R, YAML, ...).
    Hash,
    /// `--` line (SQL, Haskell, Lua, Ada).
    DoubleDash,
    /// `;` line (Assembly, Lisp, ini).
    Semicolon,
    /// `!` or `C`/`*` column-1 (Fortran) and other fixed-form legacy styles.
    Fortran,
    /// `<!-- -->` (HTML, XML, Markdown-ish templates).
    Xml,
    /// No recognised comment syntax; nothing is stripped.
    None,
}

/// The result of detecting a single file's language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// Canonical language name, or `"Unknown"` — never empty, never dropped.
    pub language: String,
    /// How the language was determined.
    pub method: DetectionMethod,
    /// Best analysis tier available for this language.
    pub tier: AnalysisTier,
    /// Comment family for the lexical fallback.
    pub comment_style: CommentStyle,
    /// Whether this file looks like binary / non-text content.
    pub is_binary: bool,
}

impl Detection {
    fn unknown(is_binary: bool) -> Self {
        Detection {
            language: "Unknown".to_string(),
            method: DetectionMethod::Unresolved,
            tier: AnalysisTier::Unresolved,
            comment_style: CommentStyle::None,
            is_binary,
        }
    }

    fn from_profile(profile: &LanguageProfile, method: DetectionMethod) -> Self {
        Detection {
            language: profile.name.to_string(),
            method,
            tier: profile.tier,
            comment_style: profile.comment_style,
            is_binary: false,
        }
    }
}

const fn p(
    name: &'static str,
    tier: AnalysisTier,
    tree_sitter: bool,
    comment_style: CommentStyle,
) -> LanguageProfile {
    LanguageProfile {
        name,
        tier,
        tree_sitter,
        comment_style,
    }
}

use AnalysisTier::{Lexical, Native, Structural};
use CommentStyle::{CFamily, DoubleDash, Fortran, Hash, Semicolon, Xml};

/// Native (tree-sitter) tier shorthand for the languages with a wired grammar.
const NATIVE_TS: AnalysisTier = Native;

/// Look up the registered profile for a canonical extension (already
/// lower-cased, no leading dot). Returns `None` if the extension is unknown;
/// callers must then fall through to shebang / content / filename detection and
/// finally to `Unknown` — they must not drop the file.
pub fn profile_for_extension(ext: &str) -> Option<LanguageProfile> {
    let profile = match ext {
        // ---- Native (tree-sitter) tier: full AST analysis available ----
        "ts" => p("TypeScript", NATIVE_TS, true, CFamily),
        "tsx" => p("TypeScript TSX", NATIVE_TS, true, CFamily),
        "js" | "jsx" | "mjs" | "cjs" => p("JavaScript", NATIVE_TS, true, CFamily),
        "py" | "pyi" | "pyw" => p("Python", NATIVE_TS, true, Hash),
        "rs" => p("Rust", NATIVE_TS, true, CFamily),
        "go" => p("Go", NATIVE_TS, true, CFamily),
        "c" | "h" => p("C", NATIVE_TS, true, CFamily),
        "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" => p("C++", NATIVE_TS, true, CFamily),
        "java" => p("Java", NATIVE_TS, true, CFamily),
        "php" | "php3" | "php4" | "php5" | "phtml" => p("PHP", NATIVE_TS, true, CFamily),

        // ---- Lexical tier: recognised, no grammar wired yet, but genuinely
        //      inspectable token-by-token by the lexical fallback scanner ----
        "cs" => p("C#", Lexical, false, CFamily),
        "kt" | "kts" => p("Kotlin", Lexical, false, CFamily),
        "scala" | "sc" => p("Scala", Lexical, false, CFamily),
        "swift" => p("Swift", Lexical, false, CFamily),
        "m" | "mm" => p("Objective-C", Lexical, false, CFamily),
        "rb" | "rake" | "gemspec" => p("Ruby", Lexical, false, Hash),
        "pl" | "pm" | "t" => p("Perl", Lexical, false, Hash),
        "lua" => p("Lua", Lexical, false, DoubleDash),
        "dart" => p("Dart", Lexical, false, CFamily),
        "zig" => p("Zig", Lexical, false, CFamily),
        "sol" => p("Solidity", Lexical, false, CFamily),
        "vy" => p("Vyper", Lexical, false, Hash),
        "r" | "rmd" => p("R", Lexical, false, Hash),
        "jl" => p("Julia", Lexical, false, Hash),
        "ml" | "mli" => p("OCaml", Lexical, false, CFamily),
        "hs" => p("Haskell", Lexical, false, DoubleDash),
        "ex" | "exs" => p("Elixir", Lexical, false, Hash),
        "erl" | "hrl" => p("Erlang", Lexical, false, CFamily),
        "clj" | "cljs" | "cljc" => p("Clojure", Lexical, false, Semicolon),
        "groovy" | "gradle" => p("Groovy", Lexical, false, CFamily),
        "f" | "for" | "f77" => p("Fortran (fixed)", Lexical, false, Fortran),
        "f90" | "f95" | "f03" | "f08" => p("Fortran (free)", Lexical, false, Fortran),
        "pas" | "pp" | "dpr" => p("Pascal/Delphi", Lexical, false, CFamily),
        "adb" | "ads" => p("Ada", Lexical, false, DoubleDash),
        "cob" | "cbl" | "cpy" => p("COBOL", Lexical, false, Fortran),
        "d" => p("D", Lexical, false, CFamily),
        "nim" => p("Nim", Lexical, false, Hash),
        "cr" => p("Crystal", Lexical, false, Hash),
        "vb" => p("Visual Basic", Lexical, false, Semicolon),
        "fs" | "fsx" => p("F#", Lexical, false, CFamily),

        // Shell / scripting
        "sh" | "bash" | "zsh" | "ksh" => p("Shell", Lexical, false, Hash),
        "ps1" | "psm1" | "psd1" => p("PowerShell", Lexical, false, Hash),
        "bat" | "cmd" => p("Batch", Lexical, false, Semicolon),
        "awk" => p("Awk", Lexical, false, Hash),

        // Assembly dialects (structural blocks are weak; lexical probes apply)
        "asm" | "s" | "nasm" => p("Assembly", Lexical, false, Semicolon),
        "wat" => p("WebAssembly Text", Lexical, false, Semicolon),

        // Data / query / config — analysed structurally where it helps
        "sql" | "ddl" | "dml" => p("SQL", Lexical, false, DoubleDash),
        "html" | "htm" | "xhtml" => p("HTML", Structural, false, Xml),
        "xml" | "xsd" | "xsl" | "svg" => p("XML", Structural, false, Xml),
        "css" | "scss" | "sass" | "less" => p("CSS", Lexical, false, CFamily),
        "vue" => p("Vue", Structural, false, Xml),
        "svelte" => p("Svelte", Structural, false, Xml),
        "json" | "jsonc" => p("JSON", Structural, false, CommentStyle::None),
        "yaml" | "yml" => p("YAML", Structural, false, Hash),
        "toml" => p("TOML", Structural, false, Hash),
        "ini" | "cfg" | "conf" => p("INI/Config", Lexical, false, Semicolon),
        "tf" | "tfvars" => p("Terraform (HCL)", Lexical, false, Hash),
        "hcl" => p("HCL", Lexical, false, Hash),
        "proto" => p("Protobuf", Structural, false, CFamily),
        "graphql" | "gql" => p("GraphQL", Structural, false, Hash),
        "md" | "markdown" => p("Markdown", Lexical, false, Xml),

        _ => return None,
    };
    Some(profile)
}

/// Look up a profile by a well-known bare file name (no extension).
pub fn profile_for_filename(name: &str) -> Option<LanguageProfile> {
    let lower = name.to_ascii_lowercase();
    let profile = match lower.as_str() {
        "dockerfile" | "containerfile" => p("Dockerfile", Lexical, false, Hash),
        "makefile" | "gnumakefile" => p("Makefile", Lexical, false, Hash),
        "cmakelists.txt" => p("CMake", Lexical, false, Hash),
        "rakefile" => p("Ruby", Lexical, false, Hash),
        "gemfile" => p("Ruby", Lexical, false, Hash),
        "vagrantfile" => p("Ruby", Lexical, false, Hash),
        "jenkinsfile" => p("Groovy", Lexical, false, CFamily),
        "go.mod" | "go.sum" => p("Go modules", Structural, false, Hash),
        ".gitlab-ci.yml" | ".travis.yml" => p("YAML", Structural, false, Hash),
        _ => return None,
    };
    Some(profile)
}

/// Map a shebang interpreter token to a profile. `interp` is the interpreter
/// path or basename (e.g. `python3`, `node`, `/bin/bash`).
pub fn profile_for_interpreter(interp: &str) -> Option<LanguageProfile> {
    let base = interp.rsplit(['/', '\\']).next().unwrap_or(interp);
    // Strip a trailing version suffix: python3.11 -> python3 -> python.
    let stripped = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let key = if stripped.is_empty() { base } else { stripped };
    let profile = match key {
        "python" => p("Python", NATIVE_TS, true, Hash),
        "node" | "nodejs" | "deno" | "bun" => p("JavaScript", NATIVE_TS, true, CFamily),
        "ruby" => p("Ruby", Lexical, false, Hash),
        "perl" => p("Perl", Lexical, false, Hash),
        "php" => p("PHP", NATIVE_TS, true, CFamily),
        "bash" | "sh" | "zsh" | "ksh" | "dash" => p("Shell", Lexical, false, Hash),
        "pwsh" | "powershell" => p("PowerShell", Lexical, false, Hash),
        "lua" => p("Lua", Lexical, false, DoubleDash),
        "Rscript" | "rscript" => p("R", Lexical, false, Hash),
        "julia" => p("Julia", Lexical, false, Hash),
        "awk" | "gawk" => p("Awk", Lexical, false, Hash),
        "groovy" => p("Groovy", Lexical, false, CFamily),
        _ => return None,
    };
    Some(profile)
}

/// Content-signature (magic) detection for files whose name/extension did not
/// resolve. Inspects the leading bytes only. Returns `(profile, is_binary)`.
fn profile_for_signature(head: &[u8]) -> Option<(LanguageProfile, bool)> {
    if head.starts_with(b"\x7fELF") {
        return Some((
            p(
                "ELF binary",
                AnalysisTier::Unresolved,
                false,
                CommentStyle::None,
            ),
            true,
        ));
    }
    if head.starts_with(b"MZ") {
        return Some((
            p(
                "PE/DOS binary",
                AnalysisTier::Unresolved,
                false,
                CommentStyle::None,
            ),
            true,
        ));
    }
    if head.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) || head.starts_with(&[0xFE, 0xED, 0xFA, 0xCE]) {
        return Some((
            p(
                "Mach-O/Java class",
                AnalysisTier::Unresolved,
                false,
                CommentStyle::None,
            ),
            true,
        ));
    }
    if head.starts_with(b"\0asm") {
        return Some((
            p(
                "WebAssembly binary",
                AnalysisTier::Unresolved,
                false,
                CommentStyle::None,
            ),
            true,
        ));
    }
    let text = String::from_utf8_lossy(&head[..head.len().min(256)]);
    let trimmed = text.trim_start();
    if trimmed.starts_with("<?php") {
        return Some((p("PHP", NATIVE_TS, true, CFamily), false));
    }
    if trimmed.starts_with("<?xml") {
        return Some((p("XML", Structural, false, Xml), false));
    }
    if trimmed.starts_with("<!DOCTYPE html") || trimmed.starts_with("<html") {
        return Some((p("HTML", Structural, false, Xml), false));
    }
    None
}

/// Heuristic: does this byte slice look like binary (non-text) content?
/// A NUL byte in the sampled head is the standard, cheap signal.
pub fn looks_binary(head: &[u8]) -> bool {
    head.contains(&0)
}

/// Detect a file's language without reading its contents (extension / filename
/// only). Always returns a [`Detection`]; unknown files become `Unknown` with
/// [`AnalysisTier::Unresolved`] rather than being dropped.
pub fn detect_by_path(path_str: &str) -> Detection {
    let file_name = path_str
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path_str)
        .to_string();

    if let Some(profile) = profile_for_filename(&file_name) {
        return Detection::from_profile(&profile, DetectionMethod::FileName);
    }
    if file_name.contains('.') {
        if let Some(ext) = file_name.rsplit('.').next() {
            if !ext.is_empty() {
                if let Some(profile) = profile_for_extension(&ext.to_ascii_lowercase()) {
                    return Detection::from_profile(&profile, DetectionMethod::Extension);
                }
            }
        }
    }
    Detection::unknown(false)
}

/// Full detection using the path **and** a sample of the file's leading bytes.
/// Order of precedence: extension → filename → shebang → content signature →
/// `Unknown`. The content sample lets us recover extensionless scripts (via
/// shebang) and classify binaries, while still never dropping a file.
pub fn detect(path_str: &str, head: &[u8]) -> Detection {
    // 1 & 2: path-based detection is the most reliable for source trees.
    let by_path = detect_by_path(path_str);
    if by_path.method != DetectionMethod::Unresolved {
        return by_path;
    }

    // 3: shebang on the first line.
    if head.starts_with(b"#!") {
        let first_line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
        let line = String::from_utf8_lossy(&head[2..first_line_end]);
        // `#!/usr/bin/env python3` -> interp token is after `env`; otherwise the
        // first whitespace-separated token is the interpreter path.
        let mut tokens = line.split_whitespace();
        let first = tokens.next().unwrap_or("");
        let interp = if first.ends_with("env") {
            tokens.next().unwrap_or(first)
        } else {
            first
        };
        if let Some(profile) = profile_for_interpreter(interp) {
            return Detection::from_profile(&profile, DetectionMethod::Shebang);
        }
    }

    // 4: content signature / magic bytes.
    if let Some((profile, is_binary)) = profile_for_signature(head) {
        let mut d = Detection::from_profile(&profile, DetectionMethod::ContentSignature);
        d.is_binary = is_binary;
        return d;
    }

    // 5: last resort — unknown, but classify binary vs text so the coverage
    //    manifest can say *why* it is unresolved.
    Detection::unknown(looks_binary(head))
}

/// Honest, per-language capability record. `detection` is always true for a
/// registered language; the analysis capabilities reflect what is *actually*
/// implemented today, so support is never overstated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageCapability {
    pub language: String,
    pub example_extension: String,
    /// The language is recognised by the registry.
    pub detection: bool,
    /// A native (tree-sitter) grammar parses it into an AST.
    pub native_parsing: bool,
    /// Block/structure recoverable (native parse or structural tier).
    pub structural_analysis: bool,
    /// Cross-file data-flow / semantic analysis — not yet implemented for any
    /// language, so this is honestly `false` everywhere until real data-flow
    /// lands. Detecting a language is not the same as semantically analysing it.
    pub semantic_dataflow: bool,
    /// Token-level lexical inspection + security probes are available.
    pub lexical_fallback: bool,
    /// Dedicated native security rules exist for this language's AST.
    pub native_security_rules: bool,
    pub tier: AnalysisTier,
}

/// Representative extensions worth reporting capabilities for. Detection covers
/// far more than this; these are the languages a capability matrix should name.
const CAPABILITY_SAMPLE_EXTS: &[&str] = &[
    // Native (tree-sitter) tier
    "rs", "go", "py", "ts", "js", "c", "cpp", "java", "php",
    // Lexical tier (recognised, no grammar wired yet)
    "cs", "kt", "rb", "swift", "dart", "scala", "sol", "asm", "lua", "pl", "r", "jl",
    // Structural data/config/markup
    "html", "xml", "json", "yaml", "sql",
];

/// Produce an honest capability matrix for the registry's notable languages.
pub fn language_capabilities() -> Vec<LanguageCapability> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for ext in CAPABILITY_SAMPLE_EXTS {
        if let Some(profile) = profile_for_extension(ext) {
            if !seen.insert(profile.name) {
                continue;
            }
            out.push(LanguageCapability {
                language: profile.name.to_string(),
                example_extension: (*ext).to_string(),
                detection: true,
                native_parsing: profile.tree_sitter,
                structural_analysis: profile.tier >= AnalysisTier::Structural,
                // No cross-file data-flow engine exists yet for any language.
                semantic_dataflow: false,
                lexical_fallback: profile.tier >= AnalysisTier::Lexical,
                // Dedicated AST security rules currently track the native parsers.
                native_security_rules: profile.tree_sitter,
                tier: profile.tier,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_languages_detected_by_extension() {
        for (path, lang) in [
            ("src/main.rs", "Rust"),
            ("app/server.ts", "TypeScript"),
            ("pkg/util.go", "Go"),
            ("lib/parser.py", "Python"),
            ("src/Main.java", "Java"),
            ("web/index.php", "PHP"),
        ] {
            let d = detect_by_path(path);
            assert_eq!(d.language, lang, "{path}");
            assert_eq!(d.tier, AnalysisTier::Native, "{path}");
            assert_eq!(d.method, DetectionMethod::Extension);
        }
    }

    #[test]
    fn previously_unsupported_languages_are_recognised_not_dropped() {
        // These all returned the equivalent of `None`/`return` before and were
        // invisible. Now they are inventoried with a real lexical tier.
        for (path, lang) in [
            ("contracts/Token.sol", "Solidity"),
            ("src/Program.cs", "C#"),
            ("app/model.rb", "Ruby"),
            ("ios/App.swift", "Swift"),
            ("android/Main.kt", "Kotlin"),
            ("legacy/payroll.cob", "COBOL"),
            ("sci/sim.f90", "Fortran (free)"),
            ("analysis/stats.jl", "Julia"),
            ("boot/start.asm", "Assembly"),
        ] {
            let d = detect_by_path(path);
            assert_eq!(d.language, lang, "{path}");
            assert_eq!(
                d.tier,
                AnalysisTier::Lexical,
                "{path} should be lexical tier"
            );
            assert_ne!(
                d.tier,
                AnalysisTier::Unresolved,
                "{path} must not be dropped"
            );
        }
    }

    #[test]
    fn unknown_extension_is_unknown_never_dropped() {
        let d = detect_by_path("data/mystery.qqq");
        assert_eq!(d.language, "Unknown");
        assert_eq!(d.tier, AnalysisTier::Unresolved);
        assert_eq!(d.method, DetectionMethod::Unresolved);
        // The crucial invariant: we still returned a record.
        assert!(!d.language.is_empty());
    }

    #[test]
    fn extensionless_script_detected_by_shebang() {
        let d = detect("scripts/deploy", b"#!/usr/bin/env python3\nimport os\n");
        assert_eq!(d.language, "Python");
        assert_eq!(d.method, DetectionMethod::Shebang);
        assert_eq!(d.tier, AnalysisTier::Native);
    }

    #[test]
    fn direct_interpreter_shebang_without_env() {
        let d = detect("hooks/pre-commit", b"#!/bin/bash\nset -e\n");
        assert_eq!(d.language, "Shell");
        assert_eq!(d.method, DetectionMethod::Shebang);
    }

    #[test]
    fn versioned_interpreter_is_stripped() {
        let d = detect("x", b"#!/usr/local/bin/python3.11\n");
        assert_eq!(d.language, "Python");
    }

    #[test]
    fn well_known_filenames_without_extension() {
        assert_eq!(detect_by_path("Dockerfile").language, "Dockerfile");
        assert_eq!(detect_by_path("project/Makefile").language, "Makefile");
        assert_eq!(detect_by_path("Jenkinsfile").language, "Groovy");
    }

    #[test]
    fn binary_is_classified_not_parsed() {
        let d = detect("bin/app", b"\x7fELF\x02\x01\x01\0rest");
        assert!(d.is_binary);
        assert_eq!(d.tier, AnalysisTier::Unresolved);
        assert_eq!(d.language, "ELF binary");
    }

    #[test]
    fn php_detected_by_content_signature_when_no_extension() {
        let d = detect("weird", b"<?php echo 1; ?>");
        assert_eq!(d.language, "PHP");
        assert_eq!(d.method, DetectionMethod::ContentSignature);
    }

    #[test]
    fn unknown_binary_blob_marked_binary_and_unresolved() {
        let d = detect("blob.dat", &[0x00, 0x01, 0x02, 0xFF, 0x00]);
        assert_eq!(d.language, "Unknown");
        assert!(d.is_binary);
        assert_eq!(d.tier, AnalysisTier::Unresolved);
    }

    #[test]
    fn tier_ordering_is_native_strongest() {
        assert!(AnalysisTier::Native > AnalysisTier::Structural);
        assert!(AnalysisTier::Structural > AnalysisTier::Lexical);
        assert!(AnalysisTier::Lexical > AnalysisTier::Unresolved);
    }

    #[test]
    fn capability_matrix_is_honest() {
        let caps = language_capabilities();
        let rust = caps.iter().find(|c| c.language == "Rust").expect("rust");
        assert!(rust.native_parsing && rust.structural_analysis);
        assert!(rust.native_security_rules);
        // No language claims semantic data-flow yet — detection != analysis.
        assert!(!rust.semantic_dataflow, "no cross-file data-flow claimed");

        let ruby = caps.iter().find(|c| c.language == "Ruby").expect("ruby");
        assert!(!ruby.native_parsing, "Ruby is lexical, not native");
        assert!(ruby.lexical_fallback && !ruby.native_security_rules);
        assert_eq!(ruby.tier, AnalysisTier::Lexical);

        // No language is reported as semantically analysed anywhere (honest).
        assert!(caps.iter().all(|c| !c.semantic_dataflow));
    }
}
