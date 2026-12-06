//! HTML and SARIF exports built from real persisted assessment findings.
//!
//! Both renderers consume [`AssessmentReport`], which is assembled from the
//! same [`AssessmentStream`] finding cards and summary the live terminal shows.
//! Nothing here is synthesised: every finding comes from persisted analyzer
//! output. The renderers are pure functions over the report struct so they can
//! be unit-tested without a database.
use rusqlite::OptionalExtension;
use serde::Serialize;
use serde_json::{json, Value};

use crate::assessment_stream::{AssessmentStream, AssessmentSummary, FindingCard, RunHeader};
use crate::coverage_metrics::{CoverageMetrics, CoverageValue};
use crate::Database;

/// A self-contained, format-agnostic view of a finished (or in-progress) run,
/// ready to be rendered as SARIF or HTML.
#[derive(Debug, Clone, Serialize)]
pub struct AssessmentReport {
    pub header: RunHeader,
    pub summary: AssessmentSummary,
    pub findings: Vec<FindingCard>,
    /// Epoch milliseconds the report was generated.
    pub generated_ms: i64,
    /// Tool version string embedded in SARIF / HTML provenance.
    pub tool_version: String,
    /// The persisted, run-scoped coverage snapshot for the assessment this run
    /// belongs to, if any. `None` for a standalone run with no assessment
    /// snapshot — the report then states coverage is unavailable rather than
    /// fabricating numbers from mutable project-wide tables.
    pub coverage: Option<CoverageMetrics>,
}

const TOOL_NAME: &str = "CodeTwin ML";
const TOOL_URI: &str = "https://github.com/smshagor-dev/CodeTwin-ML";

impl AssessmentReport {
    /// Build a report from persisted state for `run_id`.
    pub fn build(db: &Database, run_id: &str, generated_ms: i64) -> Result<Self, String> {
        let stream = AssessmentStream::new(db);
        Ok(Self {
            header: stream.run_header(run_id)?,
            summary: stream.summary(run_id)?,
            findings: stream.findings(run_id)?,
            generated_ms,
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            coverage: coverage_for_run(db, run_id)?,
        })
    }
}

/// Resolve the persisted, immutable coverage snapshot for the assessment this
/// run belongs to. A run that was a step of an assessment job carries that job's
/// stored snapshot; a standalone run has none. The snapshot is read, never
/// recomputed, so a historical report shows exactly the coverage it was built
/// with.
fn coverage_for_run(db: &Database, run_id: &str) -> Result<Option<CoverageMetrics>, String> {
    // 1. A run that was a step of a passive assessment carries that job's snapshot.
    let job_id: Option<String> = db
        .connection()
        .query_row(
            "SELECT job_id FROM assessment_steps WHERE run_id = ?1 LIMIT 1",
            [run_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(job_id) = job_id {
        return Ok(
            crate::coverage_snapshot::load_for_assessment(db.connection(), &job_id)
                .map_err(|e| e.to_string())?
                .map(|snapshot| snapshot.metrics),
        );
    }
    // 2. Otherwise accept ONLY an unambiguous run→snapshot link: the run is itself
    //    the index run exactly one snapshot was computed against. There is NO
    //    project-latest fallback — a historical/standalone run must never inherit
    //    a newer, unrelated assessment's coverage. No verified link ⇒ None, and
    //    the report states coverage unavailable.
    Ok(
        crate::coverage_snapshot::load_unique_for_index_run(db.connection(), run_id)
            .map_err(|e| e.to_string())?
            .map(|snapshot| snapshot.metrics),
    )
}

/// The coverage section as a SARIF `run.properties.coverage` value — the exact
/// stored metrics, or an explicit unavailable marker.
fn coverage_sarif(report: &AssessmentReport) -> Value {
    match &report.coverage {
        Some(coverage) => json!({
            "available": true,
            "indexRun": coverage.run_id,
            "metrics": coverage.metrics,
        }),
        None => json!({
            "available": false,
            "reason": "no persisted coverage snapshot for this run",
        }),
    }
}

/// The coverage section as HTML: the seven metrics with their honest state
/// (ratio / count-only / unmeasured) and scope.
fn coverage_html(report: &AssessmentReport) -> String {
    let Some(coverage) = &report.coverage else {
        return "<section class=\"coverage-metrics\"><h2>Coverage</h2>\
                <p class=\"coverage\">No persisted coverage snapshot for this run.</p></section>"
            .to_owned();
    };
    let mut out = String::from(
        "<section class=\"coverage-metrics\"><h2>Coverage (7 metrics)</h2>\
         <table class=\"cov\"><thead><tr><th>Metric</th><th>Value</th><th>Scope</th></tr></thead><tbody>",
    );
    for metric in &coverage.metrics {
        let value = match &metric.value {
            CoverageValue::Ratio {
                numerator,
                denominator,
                percentage,
            } => format!("{numerator}/{denominator} ({percentage:.1}%)"),
            CoverageValue::CountOnly { numerator } => {
                format!("{numerator} (count; denominator unknown)")
            }
            CoverageValue::Unmeasured { reason } => format!("unmeasured — {}", esc(reason)),
        };
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&metric.name),
            value,
            esc(&metric.scope),
        ));
    }
    out.push_str("</tbody></table></section>");
    out
}

/// SARIF `result.level` for a finding severity. Critical/high are errors,
/// medium is a warning, low/info are notes.
fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

/// SARIF `security-severity` (a 0.0–10.0 string). Prefer a real CVSS when the
/// analyzer supplied one; otherwise map the severity band to a representative
/// value. Returned as a string per the SARIF property convention.
fn security_severity(card: &FindingCard) -> String {
    let score = card.cvss.unwrap_or(match card.severity.as_str() {
        "critical" => 9.0,
        "high" => 7.0,
        "medium" => 5.0,
        "low" => 3.0,
        _ => 0.0,
    });
    format!("{score:.1}")
}

/// Split a finding `location` into a SARIF artifact URI and an optional 1-based
/// start line. A trailing `:<digits>` is treated as the line; anything else
/// (including bare URLs) stays whole as the URI.
fn split_location(location: &str) -> (String, Option<i64>) {
    if let Some((left, right)) = location.rsplit_once(':') {
        if !left.is_empty() && !right.is_empty() {
            if let Ok(line) = right.parse::<i64>() {
                if line > 0 {
                    return (left.to_owned(), Some(line));
                }
            }
        }
    }
    (location.to_owned(), None)
}

/// The rule id a finding contributes to (falls back to its source family).
fn rule_id_of(card: &FindingCard) -> String {
    if card.rule_id.is_empty() {
        card.source.clone()
    } else {
        card.rule_id.clone()
    }
}

/// Render the report as SARIF 2.1.0 (JSON).
///
/// One run with a single tool driver; a deduplicated rule per `rule_id`; one
/// result per finding, carrying severity, confidence, verification status,
/// CWE/OWASP/CVE and the source location in `properties`.
pub fn render_sarif(report: &AssessmentReport) -> String {
    // Deduplicate rules by rule_id, preserving first-seen metadata.
    let mut rule_index: Vec<String> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    for card in &report.findings {
        let rule_id = rule_id_of(card);
        if rule_index.iter().any(|r| r == &rule_id) {
            continue;
        }
        let mut tags = vec![
            Value::String("security".into()),
            Value::String(card.source.clone()),
        ];
        if let Some(cwe) = &card.cwe {
            tags.push(Value::String(format!(
                "external/cwe/{}",
                cwe.to_ascii_lowercase()
            )));
        }
        if let Some(owasp) = &card.owasp {
            tags.push(Value::String(owasp.clone()));
        }
        let mut props = json!({ "tags": tags, "security-severity": security_severity(card) });
        if let Some(cwe) = &card.cwe {
            props["cwe"] = Value::String(cwe.clone());
        }
        let name = if card.title.is_empty() {
            rule_id.clone()
        } else {
            card.title.clone()
        };
        rules.push(json!({
            "id": rule_id,
            "name": name,
            "shortDescription": { "text": name },
            "fullDescription": { "text": card.description.clone() },
            "defaultConfiguration": { "level": sarif_level(&card.severity) },
            "properties": props,
        }));
        rule_index.push(rule_id);
    }

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|card| {
            let rule_id = rule_id_of(card);
            let rule_idx = rule_index.iter().position(|r| r == &rule_id).unwrap_or(0);
            let message = if card.description.is_empty() {
                card.title.clone()
            } else {
                format!("{}: {}", card.title, card.description)
            };
            let mut result = json!({
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": sarif_level(&card.severity),
                "message": { "text": message },
                "properties": {
                    "severity": card.severity,
                    "verification": card.verification,
                    "source": card.source,
                    "findingId": card.finding_id,
                    "confidence": card.confidence,
                    "cwe": card.cwe,
                    "owasp": card.owasp,
                    "cve": card.cve,
                    "cvss": card.cvss,
                },
            });
            if let Some(loc) = card.location.as_deref().filter(|s| !s.is_empty()) {
                let (uri, line) = split_location(loc);
                let mut physical = json!({ "artifactLocation": { "uri": uri } });
                if let Some(line) = line {
                    physical["region"] = json!({ "startLine": line });
                }
                result["locations"] = json!([{ "physicalLocation": physical }]);
            }
            result
        })
        .collect();

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "informationUri": TOOL_URI,
                    "version": report.tool_version,
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": report.header.outcome.as_deref() != Some("failed"),
                "properties": {
                    "runId": report.header.run_id,
                    "runState": report.header.run_state,
                    "outcome": report.header.outcome,
                    "checksCompleted": report.summary.checks_completed,
                    "checksTotal": report.summary.checks_total,
                    "checksFailed": report.summary.failed,
                    "checksBlocked": report.summary.blocked,
                    "checksSkipped": report.summary.skipped,
                    "checksNotTested": report.summary.not_tested,
                }
            }],
            "results": results,
            "properties": { "coverage": coverage_sarif(report) },
        }],
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

/// Minimal, correct HTML-attribute/text escaping for untrusted strings.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn provenance(ms: i64) -> String {
    // Avoid a chrono dependency here: record the raw instant. The desktop/web
    // layer localises display; the report keeps the unambiguous epoch value.
    format!("{ms} (epoch ms, UTC)")
}

/// Render a self-contained dark-theme HTML report (no external assets).
pub fn render_html(report: &AssessmentReport) -> String {
    let s = &report.summary;
    let h = &report.header;
    let mut body = String::new();

    body.push_str(&format!(
        "<header class=\"hd\"><h1>CodeTwin ML — Assessment Report</h1>\
         <dl class=\"meta\">\
         <div><dt>Target</dt><dd>{}</dd></div>\
         <div><dt>Goal</dt><dd>{}</dd></div>\
         <div><dt>Run</dt><dd class=\"mono\">{}</dd></div>\
         <div><dt>State</dt><dd>{}{}</dd></div>\
         <div><dt>Generated</dt><dd>{}</dd></div>\
         <div><dt>Tool</dt><dd>{} v{}</dd></div>\
         </dl></header>",
        esc(&h.project),
        esc(&h.goal),
        esc(&h.run_id),
        esc(&h.run_state),
        h.outcome
            .as_deref()
            .map(|o| format!(" · outcome {}", esc(o)))
            .unwrap_or_default(),
        provenance(report.generated_ms),
        esc(TOOL_NAME),
        esc(&report.tool_version),
    ));

    // Severity + coverage summary.
    body.push_str("<section class=\"cards\">");
    for (label, n, cls) in [
        ("Total", s.total, "total"),
        ("Critical", s.critical, "critical"),
        ("High", s.high, "high"),
        ("Medium", s.medium, "medium"),
        ("Low", s.low, "low"),
        ("Info", s.info, "info"),
        ("Passed", s.passed, "passed"),
    ] {
        body.push_str(&format!(
            "<div class=\"card c-{cls}\"><span class=\"num\">{n}</span><span class=\"lbl\">{label}</span></div>"
        ));
    }
    body.push_str("</section>");
    body.push_str(&format!(
        "<p class=\"coverage\">Checks completed {}/{} · confirmed {} · validating {} · potential {} · false positive {} · resolved {}</p>",
        s.checks_completed, s.checks_total, s.confirmed, s.validating, s.potential, s.false_positive, s.resolved,
    ));
    body.push_str(&format!(
        "<p class=\"coverage\">Coverage ledger: completed {} · failed {} · blocked {} · skipped {} · not tested {} · total {} checks</p>",
        s.checks_completed, s.failed, s.blocked, s.skipped, s.not_tested, s.checks_total,
    ));

    // The seven persisted coverage metrics (run-scoped snapshot).
    body.push_str(&coverage_html(report));

    // Findings.
    body.push_str("<section class=\"findings\"><h2>Findings</h2>");
    if report.findings.is_empty() {
        body.push_str("<p class=\"empty\">No findings recorded. Zero findings is not a guarantee of security — review skipped and unsupported checks.</p>");
    }
    for card in &report.findings {
        body.push_str(&format!(
            "<article class=\"finding sev-{sev}\">\
             <h3><span class=\"badge sev-{sev}\">{sev}</span>\
             <span class=\"badge ver\">{ver}</span>{title}</h3>\
             <dl class=\"facts\">\
             <div><dt>Finding</dt><dd class=\"mono\">{fid}</dd></div>\
             <div><dt>Rule</dt><dd class=\"mono\">{rule}</dd></div>\
             <div><dt>Source</dt><dd>{source}</dd></div>\
             <div><dt>Location</dt><dd class=\"mono\">{loc}</dd></div>",
            sev = esc(&card.severity),
            ver = esc(&card.verification),
            title = esc(&card.title),
            fid = esc(&card.finding_id),
            rule = esc(&card.rule_id),
            source = esc(&card.source),
            loc = esc(card.location.as_deref().unwrap_or(&card.target)),
        ));
        if let Some(cwe) = &card.cwe {
            body.push_str(&format!(
                "<div><dt>CWE</dt><dd>{}{}</dd></div>",
                esc(cwe),
                card.owasp
                    .as_deref()
                    .map(|o| format!(" · {}", esc(o)))
                    .unwrap_or_default(),
            ));
        }
        if let Some(conf) = card.confidence {
            body.push_str(&format!(
                "<div><dt>Confidence</dt><dd>{}%</dd></div>",
                (conf * 100.0).round() as i64
            ));
        }
        if !card.cve.is_empty() {
            body.push_str(&format!(
                "<div><dt>CVE</dt><dd>{}</dd></div>",
                esc(&card.cve.join(", "))
            ));
        }
        body.push_str("</dl>");
        if !card.description.is_empty() {
            body.push_str(&format!("<p class=\"desc\">{}</p>", esc(&card.description)));
        }
        if !card.evidence.is_empty() {
            body.push_str("<h4>Evidence</h4><ul class=\"evidence\">");
            for e in &card.evidence {
                body.push_str(&format!(
                    "<li><span class=\"mono\">{}{}</span><pre>{}</pre></li>",
                    esc(&e.kind),
                    e.location
                        .as_deref()
                        .map(|l| format!(" · {}", esc(l)))
                        .unwrap_or_default(),
                    esc(&e.summary),
                ));
            }
            body.push_str("</ul>");
        }
        if !card.remediation.is_empty() {
            body.push_str("<h4>Remediation</h4><ol class=\"rem\">");
            for r in &card.remediation {
                body.push_str(&format!("<li>{}</li>", esc(r)));
            }
            body.push_str(&format!(
                "</ol><p class=\"basis\">Basis: {}</p>",
                esc(&card.remediation_basis)
            ));
        }
        if !card.limitations.is_empty() {
            body.push_str("<h4>Verification limits</h4><ul class=\"lim\">");
            for l in &card.limitations {
                body.push_str(&format!("<li>{}</li>", esc(l)));
            }
            body.push_str("</ul>");
        }
        body.push_str("</article>");
    }
    body.push_str("</section>");

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>CodeTwin ML Assessment Report</title><style>{css}</style></head>\
         <body>{body}<footer class=\"ft\">Generated by {tool} v{ver}. \
         Findings are derived from persisted analyzer output; static detection is reported as \
         potential until reviewed.</footer></body></html>",
        css = REPORT_CSS,
        body = body,
        tool = esc(TOOL_NAME),
        ver = esc(&report.tool_version),
    )
}

const REPORT_CSS: &str = "\
:root{color-scheme:dark;--bg:#0b0f14;--panel:#121820;--line:#243040;--fg:#dce3ea;--muted:#8a97a6;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}\
*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1100px;margin-inline:auto}\
h1{font-size:20px;margin:0 0 12px}h2{font-size:16px;border-bottom:1px solid var(--line);padding-bottom:6px;margin-top:28px}h3{font-size:15px;margin:0 0 8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}h4{font-size:13px;color:var(--muted);margin:12px 0 4px;text-transform:uppercase;letter-spacing:.04em}\
.mono{font-family:var(--mono);font-size:12px}\
.cov{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}\
.cov th,.cov td{border:1px solid var(--line);padding:6px 8px;text-align:left}\
.cov th{color:var(--muted);font-weight:600}\
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:4px 20px;margin:0}.meta div{display:flex;gap:8px}.meta dt{color:var(--muted);min-width:72px}.meta dd{margin:0}\
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:20px 0 8px}.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:92px;display:flex;flex-direction:column}.card .num{font-size:22px;font-weight:700}.card .lbl{color:var(--muted);font-size:12px}\
.c-critical .num{color:#ff6b6b}.c-high .num{color:#ff9f43}.c-medium .num{color:#feca57}.c-low .num{color:#54a0ff}.c-passed .num{color:#1dd1a1}\
.coverage{color:var(--muted);font-size:12px}\
.finding{background:var(--panel);border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:14px;margin:12px 0}\
.finding.sev-critical{border-left-color:#ff6b6b}.finding.sev-high{border-left-color:#ff9f43}.finding.sev-medium{border-left-color:#feca57}.finding.sev-low{border-left-color:#54a0ff}.finding.sev-info{border-left-color:#576574}\
.badge{font-size:11px;padding:2px 8px;border-radius:999px;border:1px solid var(--line);text-transform:uppercase;letter-spacing:.03em}\
.badge.sev-critical{background:#3a1416;color:#ff6b6b}.badge.sev-high{background:#3a2410;color:#ff9f43}.badge.sev-medium{background:#3a3410;color:#feca57}.badge.sev-low{background:#10243a;color:#54a0ff}.badge.ver{color:var(--muted)}\
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:2px 18px;margin:8px 0}.facts div{display:flex;gap:8px}.facts dt{color:var(--muted);min-width:70px}.facts dd{margin:0;word-break:break-word}\
.desc{margin:6px 0}pre{background:#0a0e13;border:1px solid var(--line);border-radius:6px;padding:8px;overflow:auto;font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-word}\
.evidence{list-style:none;padding:0;margin:0}.evidence li{margin:6px 0}ol.rem{margin:4px 0;padding-left:20px}ul.lim{margin:4px 0;padding-left:20px;color:var(--muted)}.basis{color:var(--muted);font-size:12px}\
.empty{color:var(--muted)}.ft{color:var(--muted);font-size:12px;border-top:1px solid var(--line);margin-top:28px;padding-top:12px}";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assessment_stream::{EvidenceItem, RunHeader};

    fn card(finding_id: &str, severity: &str, location: Option<&str>) -> FindingCard {
        FindingCard {
            key: format!("f:{finding_id}"),
            seq: 0,
            ts_ms: 0,
            run_id: "run-1".into(),
            task_id: "task-1".into(),
            agent: "security_reviewer".into(),
            finding_id: finding_id.into(),
            source: "appsec".into(),
            title: "Possible SQL injection".into(),
            severity: severity.into(),
            verification: "potential".into(),
            rule_id: "sql-injection".into(),
            description: "User input flows into a query.".into(),
            target: "demo".into(),
            location: location.map(str::to_owned),
            first_seen: String::new(),
            cwe: Some("CWE-89".into()),
            owasp: Some("A03:2021".into()),
            cve: vec![],
            cvss: None,
            confidence: Some(0.8),
            evidence: vec![EvidenceItem {
                kind: "source".into(),
                location: Some("src/db.ts:12".into()),
                summary: "query(`SELECT * FROM u WHERE id=${id}`)".into(),
            }],
            impact: "Data exposure.".into(),
            remediation: vec!["Use parameterized queries.".into()],
            remediation_basis: "general CWE guidance".into(),
            limitations: vec!["Static detection; reachability not confirmed.".into()],
            review: None,
            scan_run_id: None,
            file_sha256: None,
            reviewable: true,
        }
    }

    fn report(findings: Vec<FindingCard>) -> AssessmentReport {
        let mut summary = AssessmentSummary {
            total: findings.len(),
            checks_total: 5,
            checks_completed: 4,
            ..Default::default()
        };
        for f in &findings {
            match f.severity.as_str() {
                "critical" => summary.critical += 1,
                "high" => summary.high += 1,
                "medium" => summary.medium += 1,
                "low" => summary.low += 1,
                _ => summary.info += 1,
            }
        }
        AssessmentReport {
            header: RunHeader {
                run_id: "run-1".into(),
                project: "demo".into(),
                goal: "Full read-only security assessment".into(),
                run_state: "completed".into(),
                outcome: Some("unverified".into()),
            },
            summary,
            findings,
            generated_ms: 1_762_000_000_000,
            tool_version: "0.0.0-test".into(),
            coverage: None,
        }
    }

    fn report_with_coverage(findings: Vec<FindingCard>) -> AssessmentReport {
        use crate::coverage_metrics::{CoverageMetric, CoverageMetrics};
        let mut r = report(findings);
        r.coverage = Some(CoverageMetrics {
            project_id: "p".into(),
            run_id: "idx-run".into(),
            metrics: vec![
                CoverageMetric {
                    id: "route_discovery".into(),
                    name: "Route discovery coverage".into(),
                    value: CoverageValue::CountOnly { numerator: 3 },
                    scope: "this index run's snapshot".into(),
                    method: "m".into(),
                    unresolved: 0,
                    notes: "n".into(),
                    details: serde_json::json!({}),
                },
                CoverageMetric {
                    id: "vulnerability_verification".into(),
                    name: "Vulnerability verification coverage".into(),
                    value: CoverageValue::Ratio {
                        numerator: 1,
                        denominator: 2,
                        percentage: 50.0,
                    },
                    scope: "this assessment's runs".into(),
                    method: "m".into(),
                    unresolved: 1,
                    notes: "n".into(),
                    details: serde_json::json!({}),
                },
            ],
        });
        r
    }

    #[test]
    fn sarif_is_valid_2_1_0_shape() {
        let r = report(vec![
            card("f1", "critical", Some("src/db.ts:87")),
            card("f2", "medium", None),
        ]);
        let sarif = render_sarif(&r);
        let v: Value = serde_json::from_str(&sarif).expect("valid JSON");
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], TOOL_NAME);
        // Both findings share rule_id "sql-injection" → a single deduplicated rule.
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 1);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "one result per finding");
        assert_eq!(results[0]["level"], "error", "critical → error");
        assert_eq!(results[1]["level"], "warning", "medium → warning");
        // Location with a trailing line is parsed into uri + startLine.
        let loc = &results[0]["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "src/db.ts");
        assert_eq!(loc["region"]["startLine"], 87);
        // A finding without a location emits no locations array.
        assert!(results[1].get("locations").is_none());
        // Security properties are carried through.
        assert_eq!(results[0]["properties"]["cwe"], "CWE-89");
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "9.0"
        );
        // Coverage ledger is carried in the invocation properties.
        let inv = &run["invocations"][0]["properties"];
        assert_eq!(inv["checksCompleted"], 4);
        assert_eq!(inv["checksTotal"], 5);
        assert_eq!(inv["checksFailed"], 0);
        assert_eq!(inv["checksNotTested"], 0);
    }

    #[test]
    fn sarif_handles_empty_findings() {
        let sarif = render_sarif(&report(vec![]));
        let v: Value = serde_json::from_str(&sarif).expect("valid JSON");
        assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(), 0);
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn html_escapes_untrusted_text() {
        let mut c = card("f1", "high", Some("src/x.ts:3"));
        c.title = "<script>alert(1)</script>".into();
        c.description = "a & b < c > d \"quoted\"".into();
        let html = render_html(&report(vec![c]));
        assert!(
            html.contains("&lt;script&gt;"),
            "script tag must be escaped"
        );
        assert!(!html.contains("<script>alert"), "no raw script injection");
        assert!(
            html.contains("a &amp; b &lt; c &gt; d"),
            "ampersand and angles escaped"
        );
    }

    #[test]
    fn html_contains_summary_and_findings() {
        let html = render_html(&report(vec![
            card("f1", "critical", Some("a:1")),
            card("f2", "low", Some("b:2")),
        ]));
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("Assessment Report"));
        assert!(html.contains("Checks completed 4/5"));
        assert!(html.contains("Coverage ledger: completed 4 · failed 0 · blocked 0 · skipped 0 · not tested 0 · total 5 checks"));
        assert!(html.contains("Possible SQL injection"));
        assert!(html.contains("Use parameterized queries."));
        assert!(html.contains("CWE-89"));
    }

    #[test]
    fn split_location_parses_line_and_leaves_urls_whole() {
        assert_eq!(split_location("src/a.ts:87"), ("src/a.ts".into(), Some(87)));
        assert_eq!(
            split_location("https://example.com/api"),
            ("https://example.com/api".into(), None)
        );
        assert_eq!(split_location("nofile"), ("nofile".into(), None));
        assert_eq!(
            split_location("a:0"),
            ("a:0".into(), None),
            "line 0 is not a valid 1-based line"
        );
    }

    #[test]
    fn sarif_and_html_include_persisted_coverage_snapshot() {
        let r = report_with_coverage(vec![card("f1", "high", Some("src/a.ts:1"))]);
        let sarif: Value = serde_json::from_str(&render_sarif(&r)).expect("valid JSON");
        let cov = &sarif["runs"][0]["properties"]["coverage"];
        assert_eq!(cov["available"], true);
        assert_eq!(cov["indexRun"], "idx-run");
        assert!(cov["metrics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "route_discovery"));

        let html = render_html(&r);
        assert!(html.contains("Coverage (7 metrics)"));
        assert!(html.contains("Route discovery coverage"));
        assert!(html.contains("3 (count"), "CountOnly rendered");
        assert!(html.contains("1/2 (50.0%)"), "Ratio rendered");
    }

    #[test]
    fn report_without_assessment_states_coverage_unavailable() {
        let r = report(vec![]);
        let sarif: Value = serde_json::from_str(&render_sarif(&r)).unwrap();
        assert_eq!(
            sarif["runs"][0]["properties"]["coverage"]["available"],
            false
        );
        assert!(render_html(&r).contains("No persisted coverage snapshot"));
    }

    #[test]
    fn coverage_for_run_resolves_only_verified_links_never_project_latest() {
        let db = Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version) VALUES ('idx','p','completed','v');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version) VALUES ('rep','p','completed','v');
                 INSERT INTO coverage_snapshots(id,project_id,index_run_id,source_snapshot_hash,metrics_json) \
                   VALUES ('c','p','idx','h','{\"project_id\":\"p\",\"run_id\":\"idx\",\"metrics\":[]}');",
            )
            .unwrap();
        // The index run the snapshot was computed against resolves it (verified link).
        let on_index = super::coverage_for_run(&db, "idx").unwrap();
        assert!(on_index.is_some());
        assert_eq!(on_index.unwrap().run_id, "idx");

        // An UNRELATED standalone run of the same project must NOT inherit the
        // project's latest snapshot — the contamination this fix prevents.
        assert!(
            super::coverage_for_run(&db, "rep").unwrap().is_none(),
            "a standalone run must not borrow another run's snapshot"
        );

        // A missing run has no coverage.
        assert!(super::coverage_for_run(&db, "unknown-run")
            .unwrap()
            .is_none());

        // If several assessments pin the same index run, the link is ambiguous,
        // so no single snapshot is attributed to the index run.
        db.connection()
            .execute(
                "INSERT INTO coverage_snapshots(id,project_id,index_run_id,source_snapshot_hash,metrics_json) \
                 VALUES ('c2','p','idx','h2','{\"project_id\":\"p\",\"run_id\":\"idx\",\"metrics\":[]}')",
                [],
            )
            .unwrap();
        assert!(
            super::coverage_for_run(&db, "idx").unwrap().is_none(),
            "an ambiguous index-run link resolves to no coverage"
        );
    }
}
