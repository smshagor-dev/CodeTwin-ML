//! P2.4 investigation: joins a P2 session's runtime evidence (findings and per-route test
//! results) with the interprocedural source trace of the linked project. Runtime results
//! stay authoritative; the source trace only explains where a confirmed behaviour comes from.
use super::*;
use codetwin_core::security_trace::{
    authorization_matrix, root_causes, route_matches, AuthorizationRow, GraphStats, RootCause,
    RouteRuntime, RouteTrace, RuntimeFinding, SecurityTraceService, TraceOptions, TraceRun,
};
use codetwin_core::Database;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Investigation {
    pub project_id: Option<String>,
    pub generated_ms: u64,
    pub run: Option<TraceRun>,
    pub graph: Option<GraphStats>,
    /// Traces of the routes this session exercised (all traced routes when none matched).
    pub traces: Vec<RouteTrace>,
    pub root_causes: Vec<RootCause>,
    pub authorization: Vec<AuthorizationRow>,
    pub limitations: Vec<String>,
}

fn test_of<'p>(plan: &'p Plan, id: &str) -> Option<&'p TestCase> {
    plan.tests.iter().find(|t| t.id == id)
}

/// Confirmed runtime findings with the request that reproduced them.
pub fn runtime_findings(plan: &Plan, report: &Report) -> Vec<RuntimeFinding> {
    report
        .findings
        .iter()
        .filter_map(|f| {
            let t = test_of(plan, &f.test_id)?;
            Some(RuntimeFinding {
                id: f.id.clone(),
                rule: f.rule.clone(),
                test_kind: t.kind.clone(),
                method: t.method.clone(),
                path: t.path.clone(),
                impact: f.impact.clone(),
            })
        })
        .collect()
}

/// Runtime case statuses and finding rules grouped by the route each case exercised.
pub fn route_runtime(plan: &Plan, report: &Report) -> Vec<RouteRuntime> {
    let mut by_route: BTreeMap<(String, String), RouteRuntime> = BTreeMap::new();
    for r in &report.results {
        let Some(t) = test_of(plan, &r.test_id) else {
            continue;
        };
        let entry = by_route
            .entry((t.method.clone(), t.path.clone()))
            .or_insert_with(|| RouteRuntime {
                method: t.method.clone(),
                path: t.path.split('?').next().unwrap_or_default().to_string(),
                results: Vec::new(),
                findings: Vec::new(),
            });
        entry.results.push(r.status.clone());
        entry.findings.extend(
            report
                .findings
                .iter()
                .filter(|f| f.test_id == r.test_id)
                .map(|f| f.rule.clone()),
        );
    }
    by_route
        .into_values()
        .map(|mut r| {
            r.findings.sort();
            r.findings.dedup();
            r
        })
        .collect()
}

/// Deterministic investigation; works without any model. A missing project, index or
/// report yields an investigation that says what is missing instead of an error.
pub fn investigate(
    db: &Database,
    project_id: Option<&str>,
    plan: &Plan,
    report: Option<&Report>,
    cancel: &AtomicBool,
) -> Result<Investigation, String> {
    let mut limitations = Vec::new();
    let Some(project_id) = project_id else {
        limitations.push(
            "No source project is linked to this assessment; only runtime evidence is available."
                .into(),
        );
        return Ok(Investigation {
            project_id: None,
            generated_ms: now_ms(),
            run: None,
            graph: None,
            traces: Vec::new(),
            root_causes: Vec::new(),
            authorization: Vec::new(),
            limitations,
        });
    };
    let svc = SecurityTraceService::new(db);
    let all = svc.traces(project_id, None, TraceOptions::default(), cancel)?;
    limitations.extend(all.limitations.iter().cloned());
    if all.run.is_none() {
        limitations.push(
            "Call-site facts have never been refreshed for this project; run the trace refresh."
                .into(),
        );
    }
    let exercised: Vec<(String, String)> = plan
        .tests
        .iter()
        .map(|t| {
            let path = t.path.replace("{{case_id}}", "case");
            (
                t.method.clone(),
                path.split('?').next().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let mut traces: Vec<RouteTrace> = all
        .traces
        .iter()
        .filter(|t| {
            exercised.iter().any(|(m, p)| {
                t.route.method.eq_ignore_ascii_case(m) && route_matches(&t.route.path_template, p)
            })
        })
        .cloned()
        .collect();
    if traces.is_empty() {
        limitations.push(
            "No traced source route matches a route this session exercised; showing all traced routes."
                .into(),
        );
        traces = all.traces.clone();
    }
    let (causes, runtime) = match report {
        Some(r) => (
            root_causes(&traces, &runtime_findings(plan, r)),
            route_runtime(plan, r),
        ),
        None => {
            limitations.push(
                "The session has no completed report; root causes need confirmed runtime findings."
                    .into(),
            );
            (Vec::new(), Vec::new())
        }
    };
    Ok(Investigation {
        project_id: Some(project_id.into()),
        generated_ms: now_ms(),
        run: all.run,
        graph: Some(all.graph),
        authorization: authorization_matrix(&traces, &runtime),
        traces,
        root_causes: causes,
        limitations,
    })
}
