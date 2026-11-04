//! Multi-file remediation planning for a runtime finding with a source root-cause candidate.
//! The plan names the files and symbols to review and the project's own regression tests;
//! it never contains or applies an edit. Edits are previewed, approved by digest and verified
//! by the P2.3 remediation loop.
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{confined, sha256_hex, RootCause, RouteTrace, SecurityTraceService};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanFile {
    pub path: String,
    /// decision_point | sink | entry
    pub role: String,
    pub symbol: String,
    pub location: String,
    /// Current content hash; a preview is rejected later if the file changes again.
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegressionTest {
    pub path: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemediationPlan {
    pub project_id: String,
    /// From the indexed project record, never from user input.
    pub project_root: String,
    pub finding_id: String,
    pub rule: String,
    pub hypothesis_kind: Option<String>,
    pub files: Vec<PlanFile>,
    pub affected_symbols: Vec<String>,
    pub call_path: Vec<String>,
    pub regression_tests: Vec<RegressionTest>,
    /// Suggestions only; a command runs only when the owner submits it with the approval.
    pub suggested_test_commands: Vec<Vec<String>>,
    pub recommendation: String,
    pub acceptance: Vec<String>,
    pub limitations: Vec<String>,
}

fn is_test_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or_default();
    p.starts_with("tests/")
        || p.starts_with("test/")
        || p.contains("/tests/")
        || p.contains("/test/")
        || p.contains("__tests__")
        || name.starts_with("test_")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with("test.php")
}

fn python() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

fn suggested_commands(root: &Path, tests: &[RegressionTest]) -> Vec<Vec<String>> {
    let has = |name: &str| root.join(name).exists();
    let mut out: Vec<Vec<String>> = Vec::new();
    let py_tests = tests.iter().any(|t| t.path.ends_with(".py"));
    if has("pytest.ini") || has("conftest.py") {
        out.push(vec![
            python().into(),
            "-m".into(),
            "pytest".into(),
            "-q".into(),
        ]);
    } else if py_tests {
        out.push(vec![
            python().into(),
            "-B".into(),
            "-m".into(),
            "unittest".into(),
            "-q".into(),
        ]);
    }
    // `artisan test` is provided by Collision; Composer's bin proxy is a PHP script, so it
    // runs through `php` (no shell, and also on Windows).
    if has("artisan") && has("vendor/nunomaduro/collision") {
        out.push(vec!["php".into(), "artisan".into(), "test".into()]);
    } else if has("phpunit.xml") || has("phpunit.xml.dist") {
        out.push(vec!["php".into(), "vendor/bin/phpunit".into()]);
    }
    if has("package.json") {
        out.push(vec!["npm".into(), "test".into()]);
    }
    if has("go.mod") {
        out.push(vec!["go".into(), "test".into(), "./...".into()]);
    }
    if has("Cargo.toml") {
        out.push(vec!["cargo".into(), "test".into()]);
    }
    out
}

/// `path:12`, `path:3-9` or `path:12 (UPDATE wallets)` -> `path`.
fn path_of(location: &str) -> &str {
    let location = location.split(" (").next().unwrap_or(location);
    location
        .rsplit_once(':')
        .map_or(location, |(p, _)| p)
        .trim()
}

impl SecurityTraceService<'_> {
    pub fn remediation_plan(
        &self,
        project_id: &str,
        cause: &RootCause,
        trace: &RouteTrace,
    ) -> Result<RemediationPlan, String> {
        let root = self.root(project_id)?;
        let mut limitations = Vec::new();
        let hypothesis = cause.hypothesis.as_ref();
        let mut files: Vec<PlanFile> = Vec::new();
        let mut add = |role: &str, symbol: &str, location: &str| {
            let path = path_of(location).to_string();
            if path.is_empty() || files.iter().any(|f| f.path == path) {
                return;
            }
            let sha256 = confined(&root, &path)
                .and_then(|p| std::fs::read(p).ok())
                .map(|b| sha256_hex(&b));
            files.push(PlanFile {
                path,
                role: role.into(),
                symbol: symbol.into(),
                location: location.into(),
                sha256,
            });
        };
        match hypothesis {
            Some(h) => {
                add("decision_point", &h.decision_function, &h.decision_point);
                if let Some(sink) = &h.sink {
                    let function = trace
                        .data_operations
                        .iter()
                        .find(|o| sink.starts_with(&o.location))
                        .map_or_else(String::new, |o| o.function.clone());
                    add("sink", &function, sink);
                }
            }
            None => limitations.push("No source hypothesis explains this finding; the plan lists only the route entry point.".into()),
        }
        if let Some(entry) = trace.nodes.first() {
            add("entry", &entry.label, &entry.location);
        }
        let call_path = hypothesis.map(|h| h.call_path.clone()).unwrap_or_default();
        let mut affected_symbols: Vec<String> = call_path.clone();
        affected_symbols.sort();
        affected_symbols.dedup();
        // Names a test would mention: method names, class names and the route path.
        let mut needles: Vec<String> = affected_symbols
            .iter()
            .flat_map(|s| s.split('.').map(str::to_string).collect::<Vec<_>>())
            .filter(|s| s.len() >= 4)
            .collect();
        needles.push(trace.route.path_template.clone());
        needles.sort();
        needles.dedup();
        let mut regression_tests = Vec::new();
        let files_in_index = self.active_files(project_id)?;
        for f in files_in_index.iter().filter(|f| is_test_path(&f.path)) {
            let Some(text) = confined(&root, &f.path).and_then(|p| std::fs::read_to_string(p).ok())
            else {
                continue;
            };
            let references: Vec<String> = needles
                .iter()
                .filter(|n| text.contains(n.as_str()))
                .cloned()
                .collect();
            if !references.is_empty() {
                regression_tests.push(RegressionTest {
                    path: f.path.clone(),
                    references,
                });
            }
        }
        if regression_tests.is_empty() {
            limitations.push("No indexed test references the affected symbols or route; add a regression test with the fix.".into());
        }
        let suggested_test_commands = suggested_commands(&root, &regression_tests);
        Ok(RemediationPlan {
            project_id: project_id.into(),
            project_root: root.to_string_lossy().into_owned(),
            finding_id: cause.finding_id.clone(),
            rule: cause.rule.clone(),
            hypothesis_kind: hypothesis.map(|h| h.kind.clone()),
            files,
            affected_symbols,
            call_path,
            regression_tests,
            suggested_test_commands,
            recommendation: cause.recommendation.clone(),
            acceptance: vec![
                "the exact reviewed patch digest is approved by a named person and applied unchanged".into(),
                "the project's required tests pass after the patch".into(),
                format!("the failing runtime case(s) for {} are re-executed in a fresh synthetic namespace", cause.rule),
                "the original invariant or policy violation is no longer reproducible".into(),
                "the outcome is persisted with its evidence; anything less stays not_fixed or inconclusive".into(),
            ],
            limitations,
        })
    }
}
