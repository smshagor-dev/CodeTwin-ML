//! Lexical fallback analyzer and per-line coverage ledger.
//!
//! This is the second-to-last rung of the analyzer fallback ladder
//! (`Native → Structural → Lexical → Unresolved`). It exists so that a file in
//! a language with no native grammar is **actually inspected**, token by token,
//! instead of being marked "scanned" and ignored.
//!
//! It does two things for every in-scope text source file:
//!
//! 1. **Classifies every line** into a [`LineDisposition`] (blank / comment /
//!    lexically-analysed / not-applicable / blocked) and stores the result as
//!    compact run-length intervals — the per-line coverage ledger required by
//!    the coverage manifest. Blank and comment lines are accounted for but
//!    never counted as "security-verified".
//! 2. **Runs language-agnostic security probes** against code lines (comments
//!    and blank lines are skipped to avoid firing on commented-out code),
//!    producing [`LexicalFinding`]s with a CWE, a line number, and the exact
//!    evidence line. Confidence is always `lexical` — these are leads for the
//!    verification engine, never asserted as confirmed semantic findings.
//!
//! The pass is deterministic and dependency-light so it can run on any file in
//! any project without executing project code.

use crate::language_registry::{AnalysisTier, CommentStyle, Detection};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// The disposition recorded for a single source line by the lexical pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineDisposition {
    /// Empty or whitespace-only. Accounted for; never security-relevant.
    Blank,
    /// Pure comment (or inside a block comment). Accounted for; not verified.
    Comment,
    /// A code line the lexical probes were actually run against.
    LexicallyAnalyzed,
    /// A code line inspected structurally (e.g. a native tree-sitter parse that
    /// extracted symbols/imports/routes but not full data-flow).
    StructurallyAnalyzed,
    /// A code line inspected with data-flow / semantic analysis.
    SemanticallyAnalyzed,
    /// A code line in a file that parsed only partially (parse errors), so its
    /// analysis is incomplete but it was not skipped.
    PartiallyAnalyzed,
    /// Recognised text, but the lexical pass does not apply (reason recorded).
    NotApplicable,
    /// Could not inspect (binary / unresolved tier). Reason recorded.
    Blocked,
}

impl LineDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            LineDisposition::Blank => "blank",
            LineDisposition::Comment => "comment",
            LineDisposition::LexicallyAnalyzed => "lexically_analyzed",
            LineDisposition::StructurallyAnalyzed => "structurally_analyzed",
            LineDisposition::SemanticallyAnalyzed => "semantically_analyzed",
            LineDisposition::PartiallyAnalyzed => "partially_analyzed",
            LineDisposition::NotApplicable => "not_applicable",
            LineDisposition::Blocked => "blocked",
        }
    }

    /// True for dispositions that represent some real inspection of a code line.
    pub fn is_analyzed(self) -> bool {
        matches!(
            self,
            LineDisposition::LexicallyAnalyzed
                | LineDisposition::StructurallyAnalyzed
                | LineDisposition::SemanticallyAnalyzed
                | LineDisposition::PartiallyAnalyzed
        )
    }
}

/// A run of consecutive lines sharing one disposition (inclusive, 1-based).
/// Compact storage: a 10,000-line file of code is a single run, not 10,000 rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineRun {
    pub start: u32,
    pub end: u32,
    pub disposition: LineDisposition,
}

/// Per-file line coverage ledger with run-length intervals and roll-up counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LineLedger {
    pub total_lines: u32,
    pub blank: u32,
    pub comment: u32,
    pub lexically_analyzed: u32,
    pub structurally_analyzed: u32,
    pub semantically_analyzed: u32,
    pub partially_analyzed: u32,
    pub not_applicable: u32,
    pub blocked: u32,
    pub runs: Vec<LineRun>,
}

impl LineLedger {
    /// Total code lines that received some real inspection at any tier.
    pub fn analyzed(&self) -> u32 {
        self.lexically_analyzed
            + self.structurally_analyzed
            + self.semantically_analyzed
            + self.partially_analyzed
    }

    /// Sum of every disposition — must equal `total_lines`.
    pub fn accounted(&self) -> u32 {
        self.blank + self.comment + self.analyzed() + self.not_applicable + self.blocked
    }

    /// Every line is accounted for exactly once iff this holds.
    pub fn is_fully_accounted(&self) -> bool {
        self.accounted() == self.total_lines
    }

    /// Increment the count for one disposition.
    fn tally(&mut self, disposition: LineDisposition) {
        match disposition {
            LineDisposition::Blank => self.blank += 1,
            LineDisposition::Comment => self.comment += 1,
            LineDisposition::LexicallyAnalyzed => self.lexically_analyzed += 1,
            LineDisposition::StructurallyAnalyzed => self.structurally_analyzed += 1,
            LineDisposition::SemanticallyAnalyzed => self.semantically_analyzed += 1,
            LineDisposition::PartiallyAnalyzed => self.partially_analyzed += 1,
            LineDisposition::NotApplicable => self.not_applicable += 1,
            LineDisposition::Blocked => self.blocked += 1,
        }
    }
}

/// A security lead produced by the lexical pass. Always low/medium confidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LexicalFinding {
    pub rule_id: String,
    pub cwe: String,
    pub title: String,
    pub severity: String,
    /// Always `"lexical"` — a lead for verification, not a confirmed finding.
    pub confidence: String,
    /// 1-based line number.
    pub line: u32,
    /// The matched source line, trimmed and length-capped.
    pub evidence: String,
}

/// Result of a lexical scan of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LexicalScanResult {
    pub language: String,
    pub tier: AnalysisTier,
    pub findings: Vec<LexicalFinding>,
    pub ledger: LineLedger,
}

struct Probe {
    rule_id: &'static str,
    cwe: &'static str,
    title: &'static str,
    severity: &'static str,
    re: Regex,
}

fn probes() -> &'static [Probe] {
    static PROBES: OnceLock<Vec<Probe>> = OnceLock::new();
    PROBES.get_or_init(|| {
        // Each pattern is case-insensitive where that matters. These are
        // deliberately conservative, language-agnostic lexical signals.
        vec![
            Probe {
                rule_id: "lexical.hardcoded_secret",
                cwe: "CWE-798",
                title: "Possible hardcoded credential or API key",
                severity: "high",
                re: Regex::new(
                    r#"(?i)(pass(word|wd)?|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret)\s*[:=]\s*["'][^"'\s]{6,}["']"#,
                )
                .unwrap(),
            },
            Probe {
                rule_id: "lexical.private_key_material",
                cwe: "CWE-321",
                title: "Embedded private key material",
                severity: "critical",
                // Construct the detector pattern without embedding a literal key header.
                re: Regex::new(concat!(r"-----", r"BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"))
                    .unwrap(),
            },
            Probe {
                rule_id: "lexical.command_execution",
                cwe: "CWE-78",
                title: "Potential OS command execution sink",
                severity: "high",
                re: Regex::new(
                    r"(?i)\b(system|popen|execv?p?|shell_exec|os\.system|subprocess\.(?:Popen|call|run|check_output)|Runtime\.getRuntime|ProcessBuilder|child_process\.(?:exec|spawn))\s*\(",
                )
                .unwrap(),
            },
            Probe {
                rule_id: "lexical.dynamic_code_eval",
                cwe: "CWE-95",
                title: "Dynamic code evaluation",
                severity: "high",
                re: Regex::new(r"(?i)\b(eval|Function|new Function|exec|compile)\s*\(").unwrap(),
            },
            Probe {
                rule_id: "lexical.weak_crypto",
                cwe: "CWE-327",
                title: "Weak or broken cryptographic primitive",
                severity: "medium",
                re: Regex::new(r"(?i)\b(md5|sha1|des|rc4|md4|ecb)\b").unwrap(),
            },
            Probe {
                rule_id: "lexical.insecure_random",
                cwe: "CWE-330",
                title: "Insecure randomness for security-sensitive value",
                severity: "low",
                re: Regex::new(
                    r"(?i)\b(math\.random|mt_rand|srand|rand\(\)|random\.random|Random\(\))",
                )
                .unwrap(),
            },
            Probe {
                rule_id: "lexical.tls_verification_disabled",
                cwe: "CWE-295",
                title: "TLS/certificate verification disabled",
                severity: "high",
                re: Regex::new(
                    r"(?i)(verify\s*=\s*false|insecureskipverify\s*:?=\s*true|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)|NODE_TLS_REJECT_UNAUTHORIZED)",
                )
                .unwrap(),
            },
            Probe {
                rule_id: "lexical.sql_string_concat",
                cwe: "CWE-89",
                title: "SQL statement assembled by string concatenation",
                severity: "medium",
                re: Regex::new(
                    r#"(?i)(select|insert into|update |delete from).{0,80}(\+\s*["'$]|\|\|\s*|["']\s*\.\s*\$|%s|\{[a-z0-9_]+\}|f["'])"#,
                )
                .unwrap(),
            },
        ]
    })
}

#[derive(Clone, Copy)]
struct CommentMarkers {
    line: &'static [&'static str],
    block: Option<(&'static str, &'static str)>,
    fortran_fixed: bool,
}

fn markers(style: CommentStyle) -> CommentMarkers {
    match style {
        CommentStyle::CFamily => CommentMarkers {
            line: &["//"],
            block: Some(("/*", "*/")),
            fortran_fixed: false,
        },
        CommentStyle::Hash => CommentMarkers {
            line: &["#"],
            block: None,
            fortran_fixed: false,
        },
        CommentStyle::DoubleDash => CommentMarkers {
            line: &["--"],
            block: None,
            fortran_fixed: false,
        },
        CommentStyle::Semicolon => CommentMarkers {
            line: &[";"],
            block: None,
            fortran_fixed: false,
        },
        CommentStyle::Fortran => CommentMarkers {
            line: &["!"],
            block: None,
            fortran_fixed: true,
        },
        CommentStyle::Xml => CommentMarkers {
            line: &[],
            block: Some(("<!--", "-->")),
            fortran_fixed: false,
        },
        CommentStyle::None => CommentMarkers {
            line: &[],
            block: None,
            fortran_fixed: false,
        },
    }
}

/// Classify one line, given whether we are currently inside a block comment.
/// Returns `(disposition, still_in_block_after_this_line, code_fragment)` where
/// `code_fragment` is the non-comment text the probes should run against.
fn classify_line<'a>(
    line: &'a str,
    m: &CommentMarkers,
    in_block: bool,
) -> (LineDisposition, bool, &'a str) {
    if line.trim().is_empty() {
        return (LineDisposition::Blank, in_block, "");
    }

    // Inside an open block comment: stays comment until the terminator.
    if in_block {
        if let Some((_, close)) = m.block {
            if let Some(idx) = line.find(close) {
                // Block ends mid-line; remainder is code.
                let rest = &line[idx + close.len()..];
                if rest.trim().is_empty() {
                    return (LineDisposition::Comment, false, "");
                }
                return (LineDisposition::LexicallyAnalyzed, false, rest);
            }
        }
        return (LineDisposition::Comment, true, "");
    }

    // Fortran fixed-form: a comment marker in column 1.
    if m.fortran_fixed {
        if let Some(first) = line.chars().next() {
            if matches!(first, 'C' | 'c' | '*') {
                return (LineDisposition::Comment, false, "");
            }
        }
    }

    let trimmed_start = line.trim_start();

    // Whole-line comment?
    for marker in m.line {
        if trimmed_start.starts_with(marker) {
            return (LineDisposition::Comment, false, "");
        }
    }

    // A block comment that opens on this line.
    if let Some((open, close)) = m.block {
        if let Some(open_idx) = line.find(open) {
            let before = &line[..open_idx];
            let after_open = &line[open_idx + open.len()..];
            if let Some(close_rel) = after_open.find(close) {
                // Opens and closes on the same line; code = before + after close.
                let after = &after_open[close_rel + close.len()..];
                let code_is_blank = before.trim().is_empty() && after.trim().is_empty();
                if code_is_blank {
                    return (LineDisposition::Comment, false, "");
                }
                // Return the `before` fragment for probing (the common case:
                // `code(); /* note */`). The trailing fragment is rarer.
                let frag = if before.trim().is_empty() {
                    after
                } else {
                    before
                };
                return (LineDisposition::LexicallyAnalyzed, false, frag);
            }
            // Opens but does not close: before is code, block continues.
            if before.trim().is_empty() {
                return (LineDisposition::Comment, true, "");
            }
            return (LineDisposition::LexicallyAnalyzed, true, before);
        }
    }

    // Trailing line comment: strip it off the code fragment.
    let mut code = line;
    for marker in m.line {
        if let Some(idx) = line.find(marker) {
            // Only treat as a comment if it is not the very start (handled above).
            code = &line[..idx];
            break;
        }
    }

    (LineDisposition::LexicallyAnalyzed, false, code)
}

fn push_run(runs: &mut Vec<LineRun>, line_no: u32, disposition: LineDisposition) {
    if let Some(last) = runs.last_mut() {
        if last.disposition == disposition && last.end + 1 == line_no {
            last.end = line_no;
            return;
        }
    }
    runs.push(LineRun {
        start: line_no,
        end: line_no,
        disposition,
    });
}

fn truncate_evidence(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() > 200 {
        let capped: String = t.chars().take(197).collect();
        format!("{capped}...")
    } else {
        t.to_string()
    }
}

/// Run the lexical fallback over a single file's text, producing per-line
/// coverage and security leads. `detection` supplies the language, comment
/// style, and whether the file is binary.
pub fn scan_lexical(source: &str, detection: &Detection) -> LexicalScanResult {
    // Binary / unresolved-tier content cannot be lexically inspected; record it
    // as blocked rather than silently skipping it.
    if detection.is_binary {
        let total = source.lines().count() as u32;
        let mut ledger = LineLedger {
            total_lines: total,
            blocked: total,
            ..Default::default()
        };
        if total > 0 {
            ledger.runs.push(LineRun {
                start: 1,
                end: total,
                disposition: LineDisposition::Blocked,
            });
        }
        return LexicalScanResult {
            language: detection.language.clone(),
            tier: detection.tier,
            findings: Vec::new(),
            ledger,
        };
    }

    let m = markers(detection.comment_style);
    let mut ledger = LineLedger::default();
    let mut findings = Vec::new();
    let mut in_block = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        ledger.total_lines = line_no;

        let (disposition, next_in_block, code) = classify_line(raw_line, &m, in_block);
        in_block = next_in_block;

        ledger.tally(disposition);
        push_run(&mut ledger.runs, line_no, disposition);

        // Only probe actual code fragments.
        if disposition == LineDisposition::LexicallyAnalyzed && !code.trim().is_empty() {
            for probe in probes() {
                if probe.re.is_match(code) {
                    findings.push(LexicalFinding {
                        rule_id: probe.rule_id.to_string(),
                        cwe: probe.cwe.to_string(),
                        title: probe.title.to_string(),
                        severity: probe.severity.to_string(),
                        confidence: "lexical".to_string(),
                        line: line_no,
                        evidence: truncate_evidence(raw_line),
                    });
                }
            }
        }
    }

    LexicalScanResult {
        language: detection.language.clone(),
        tier: detection.tier,
        findings,
        ledger,
    }
}

/// Classify every line of a text file into a coverage ledger **without** running
/// security probes. Code lines receive the caller-supplied `analyzed`
/// disposition (e.g. `StructurallyAnalyzed` for a native tree-sitter parse, or
/// `PartiallyAnalyzed` for a file that parsed with errors). Used by the indexer
/// to give natively-parsed files a per-line ledger, so every in-scope line is
/// accounted for regardless of which analyzer tier ran.
pub fn classify_lines(
    source: &str,
    comment_style: CommentStyle,
    is_binary: bool,
    analyzed: LineDisposition,
) -> LineLedger {
    if is_binary {
        let total = source.lines().count() as u32;
        let mut ledger = LineLedger {
            total_lines: total,
            blocked: total,
            ..Default::default()
        };
        if total > 0 {
            ledger.runs.push(LineRun {
                start: 1,
                end: total,
                disposition: LineDisposition::Blocked,
            });
        }
        return ledger;
    }

    let m = markers(comment_style);
    let mut ledger = LineLedger::default();
    let mut in_block = false;
    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        ledger.total_lines = line_no;
        let (classified, next_in_block, _code) = classify_line(raw_line, &m, in_block);
        in_block = next_in_block;
        // Remap a "code" line to the analyzer tier that actually ran over it.
        let disposition = if classified == LineDisposition::LexicallyAnalyzed {
            analyzed
        } else {
            classified
        };
        ledger.tally(disposition);
        push_run(&mut ledger.runs, line_no, disposition);
    }
    ledger
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language_registry::detect_by_path;

    fn det(path: &str) -> Detection {
        detect_by_path(path)
    }

    #[test]
    fn every_line_is_accounted_for() {
        let src = "fn main() {\n\n    // a comment\n    let x = 1;\n}\n";
        let res = scan_lexical(src, &det("a.rs"));
        assert_eq!(res.ledger.total_lines, 5);
        assert!(
            res.ledger.is_fully_accounted(),
            "ledger must account for every line exactly once: {:?}",
            res.ledger
        );
        assert_eq!(res.ledger.blank, 1);
        assert_eq!(res.ledger.comment, 1);
        assert_eq!(res.ledger.lexically_analyzed, 3);
    }

    #[test]
    fn detects_hardcoded_secret_in_unsupported_language() {
        // C# was previously unsupported; the lexical pass now inspects it.
        let src = "public class C {\n  string apiKey = \"abcdef123456\";\n}\n";
        let res = scan_lexical(src, &det("Program.cs"));
        assert_eq!(res.language, "C#");
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id == "lexical.hardcoded_secret"),
            "expected hardcoded secret finding, got {:?}",
            res.findings
        );
        let f = res
            .findings
            .iter()
            .find(|f| f.rule_id == "lexical.hardcoded_secret")
            .unwrap();
        assert_eq!(f.cwe, "CWE-798");
        assert_eq!(f.line, 2);
        assert_eq!(f.confidence, "lexical");
    }

    #[test]
    fn detects_command_execution_in_ruby() {
        let src = "def run(cmd)\n  system(\"ls \" + cmd)\nend\n";
        let res = scan_lexical(src, &det("run.rb"));
        assert!(res.findings.iter().any(|f| f.cwe == "CWE-78"));
    }

    #[test]
    fn detects_private_key_material() {
        // Synthetic non-key fixture; reconstruct the exact marker at runtime.
        let src = concat!(
            "key = \"\"\"-----",
            "BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----",
            "END RSA PRIVATE KEY-----\"\"\"\n"
        );
        let res = scan_lexical(src, &det("keys.py"));
        assert!(res
            .findings
            .iter()
            .any(|f| f.rule_id == "lexical.private_key_material"));
    }

    #[test]
    fn commented_out_code_does_not_fire() {
        // The eval call is inside a comment and must be skipped.
        let src = "x = 1\n# result = eval(user_input)\ny = 2\n";
        let res = scan_lexical(src, &det("a.py"));
        assert!(
            !res.findings
                .iter()
                .any(|f| f.rule_id == "lexical.dynamic_code_eval"),
            "probe must not fire on commented-out code"
        );
        assert_eq!(res.ledger.comment, 1);
    }

    #[test]
    fn block_comment_spanning_lines_is_classified() {
        let src = "code();\n/* start\n still comment\n end */\nmore();\n";
        let res = scan_lexical(src, &det("a.c"));
        assert_eq!(
            res.ledger.comment, 3,
            "three comment lines: {:?}",
            res.ledger
        );
        assert_eq!(res.ledger.lexically_analyzed, 2);
        assert!(res.ledger.is_fully_accounted());
    }

    #[test]
    fn binary_file_is_blocked_not_skipped() {
        let mut d = det("x.bin");
        d.is_binary = true;
        let res = scan_lexical("\u{0}\u{1}\u{2}\nmore\n", &d);
        assert_eq!(res.ledger.blocked, res.ledger.total_lines);
        assert_eq!(res.findings.len(), 0);
        assert!(res.ledger.is_fully_accounted());
    }

    #[test]
    fn weak_crypto_flagged() {
        let src = "digest = MD5.new()\n";
        let res = scan_lexical(src, &det("h.rb"));
        assert!(res.findings.iter().any(|f| f.cwe == "CWE-327"));
    }

    #[test]
    fn runs_are_compact() {
        // 100 identical code lines should collapse to a single run.
        let src = "let a = 1;\n".repeat(100);
        let res = scan_lexical(&src, &det("a.rs"));
        assert_eq!(res.ledger.lexically_analyzed, 100);
        let code_runs = res
            .ledger
            .runs
            .iter()
            .filter(|r| r.disposition == LineDisposition::LexicallyAnalyzed)
            .count();
        assert_eq!(code_runs, 1, "100 code lines must compress to one run");
    }

    #[test]
    fn empty_file_is_consistent() {
        let res = scan_lexical("", &det("a.py"));
        assert_eq!(res.ledger.total_lines, 0);
        assert!(res.ledger.is_fully_accounted());
        assert!(res.findings.is_empty());
    }
}
