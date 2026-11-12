//! P2.5 coverage ledger: what was actually tested, per route and per workflow, from
//! executed cases and recorded evidence. A route that was only discovered never counts as
//! tested; every metric is a measured ratio with its basis, and what is not measured is
//! listed instead of estimated.
use super::*;
use codetwin_core::security_trace::{route_matches, RouteTrace, RuntimeReport};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LedgerRoute {
    pub method: String,
    pub path: String,
    /// source_index | contract | browser_observed | runtime_observed
    pub sources: Vec<String>,
    /// tested | inconclusive | skipped | discovered_only | out_of_scope
    pub state: String,
    pub reason: Option<String>,
    pub identities_tested: Vec<String>,
    pub roles_tested: Vec<String>,
    pub cases: BTreeMap<String, usize>,
    pub confirmed: Vec<String>,
    /// Source-only hypotheses on this route; potential until runtime evidence confirms them.
    pub potential: Vec<String>,
    pub runtime_requests: usize,
    pub inconclusive_reasons: Vec<String>,
    /// Why an untested route is untested: out_of_scope | test_instrumentation |
    /// insufficient_evidence | unsafe_state_change_not_approved | planned_not_executed |
    /// missing_expected_policy | skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap_class: Option<String>,
    /// Exactly which identity, in which relation to which object, was tested and how.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization: Vec<LedgerAuthzCell>,
    /// Static path-sensitive verdicts on this route: status -> count.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_verdicts: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LedgerAuthzCell {
    pub test_id: String,
    pub kind: String,
    pub identity: String,
    pub role: String,
    pub relation: Option<String>,
    /// Synthetic object kind (from the owner's object model), when the case acts on one.
    pub resource: Option<String>,
    pub owner: Option<String>,
    pub transition: Option<String>,
    /// allow | deny, from the owner contract.
    pub expected: String,
    pub status: String,
    pub response_status: Option<u16>,
    pub object_prepared: bool,
}

/// Authorization evidence for one identity-to-object relation across the plan.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LedgerRelation {
    pub relation: String,
    pub cases: usize,
    pub definitive: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LedgerTransition {
    pub id: String,
    /// case kind -> worst status (failed < inconclusive < skipped < passed)
    pub kinds: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LedgerInvariant {
    pub id: String,
    /// Workflow cases whose state readback evaluated this invariant definitively.
    pub evaluated: usize,
    pub violated: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LedgerWorkflow {
    pub id: String,
    pub transitions: Vec<LedgerTransition>,
    pub invariants: Vec<LedgerInvariant>,
    pub inconclusive: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Metric {
    pub covered: usize,
    pub total: usize,
    pub basis: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CoverageLedger {
    pub version: String,
    pub generated_ms: u64,
    pub routes: Vec<LedgerRoute>,
    pub workflows: Vec<LedgerWorkflow>,
    pub metrics: BTreeMap<String, Metric>,
    pub not_measured: Vec<String>,
    pub gaps: Vec<String>,
    pub recommendations: Vec<String>,
    #[serde(default)]
    pub relations: Vec<LedgerRelation>,
}

const ORDER: [&str; 5] = ["failed", "inconclusive", "skipped", "planned", "passed"];
fn worse(a: &str, b: &str) -> bool {
    ORDER.iter().position(|x| *x == a) < ORDER.iter().position(|x| *x == b)
}
fn definite(status: &str) -> bool {
    matches!(status, "passed" | "failed")
}

fn display_path(p: &str) -> String {
    p.split('?')
        .next()
        .unwrap_or_default()
        .replace("{{case_id}}", "{case_id}")
}

fn row<'r>(routes: &'r mut Vec<LedgerRoute>, method: &str, path: &str) -> &'r mut LedgerRoute {
    if let Some(i) = routes
        .iter()
        .position(|r| r.method == method && r.path == path)
    {
        return &mut routes[i];
    }
    routes.push(LedgerRoute {
        method: method.to_string(),
        path: path.to_string(),
        sources: Vec::new(),
        state: "discovered_only".into(),
        reason: None,
        identities_tested: Vec::new(),
        roles_tested: Vec::new(),
        cases: BTreeMap::new(),
        confirmed: Vec::new(),
        potential: Vec::new(),
        runtime_requests: 0,
        inconclusive_reasons: Vec::new(),
        gap_class: None,
        authorization: Vec::new(),
        path_verdicts: BTreeMap::new(),
    });
    routes.last_mut().expect("just pushed")
}

fn add_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|x| x == value) {
        list.push(value.to_string());
    }
}

pub fn coverage_ledger(
    a: &Assessment,
    plan: &Plan,
    report: Option<&Report>,
    source: &[RouteTrace],
    observations: &[Value],
    runtime: Option<&RuntimeReport>,
) -> CoverageLedger {
    let mut routes: Vec<LedgerRoute> = Vec::new();
    // Routes whose cases were skipped only because state changes were not approved.
    let mut unapproved: BTreeSet<(String, String)> = BTreeSet::new();
    // Rows are keyed by the source template when one matches, so contract paths
    // (`{{case_id}}`), browser URLs and source routes land on the same row.
    let template_for = |method: &str, path: &str| -> String {
        let concrete = path.replace("{{case_id}}", "case");
        let concrete = concrete.split('?').next().unwrap_or_default();
        source
            .iter()
            .find(|t| {
                t.route.method.eq_ignore_ascii_case(method)
                    && route_matches(&t.route.path_template, concrete)
            })
            .map(|t| t.route.path_template.clone())
            .unwrap_or_else(|| display_path(path))
    };
    for t in source {
        let r = row(&mut routes, &t.route.method, &t.route.path_template);
        add_unique(&mut r.sources, "source_index");
        for h in &t.hypotheses {
            add_unique(&mut r.potential, &h.kind);
        }
        for v in &t.path_verdicts {
            *r.path_verdicts.entry(v.status.clone()).or_default() += 1;
        }
    }
    let results: BTreeMap<&str, &TestResult> = report
        .map(|r| r.results.iter().map(|x| (x.test_id.as_str(), x)).collect())
        .unwrap_or_default();
    let findings: Vec<&Finding> = report.into_iter().flat_map(|r| &r.findings).collect();
    for t in &plan.tests {
        let path = template_for(&t.method, &t.path);
        let r = row(&mut routes, &t.method, &path);
        add_unique(&mut r.sources, "contract");
        let result = results.get(t.id.as_str());
        let status = result.map_or("planned", |x| x.status.as_str());
        if status == "skipped"
            && result
                .and_then(|x| x.reason.as_deref())
                .is_some_and(|m| m.starts_with("state-changing tests require"))
        {
            unapproved.insert((t.method.clone(), path.clone()));
        }
        *r.cases.entry(status.to_string()).or_default() += 1;
        if definite(status) {
            add_unique(&mut r.identities_tested, &t.identity_id);
            if let Some(i) = a.identities.iter().find(|i| i.id == t.identity_id) {
                add_unique(&mut r.roles_tested, &i.role);
            }
        }
        if let Some(reason) = result
            .filter(|x| x.status == "inconclusive")
            .and_then(|x| x.reason.as_deref())
        {
            if r.inconclusive_reasons.len() < 8 {
                add_unique(&mut r.inconclusive_reasons, reason);
            }
        }
        for f in findings.iter().filter(|f| f.test_id == t.id) {
            add_unique(&mut r.confirmed, &f.rule);
        }
        if ["authorization_matrix", "cross_route_access"].contains(&t.kind.as_str())
            && r.authorization.len() < 64
        {
            let workflow = t
                .workflow_id
                .as_ref()
                .or(t.setup_workflow_id.as_ref())
                .and_then(|id| a.workflows.iter().find(|w| &w.id == id));
            let owner = a
                .authorization
                .iter()
                .find(|p| p.method == t.method && p.path == t.path)
                .and_then(|p| p.owner_identity.clone())
                .or_else(|| workflow.map(|w| w.actor_id.clone()));
            r.authorization.push(LedgerAuthzCell {
                test_id: t.id.clone(),
                kind: t.kind.clone(),
                identity: t.identity_id.clone(),
                role: a
                    .identities
                    .iter()
                    .find(|i| i.id == t.identity_id)
                    .map(|i| i.role.clone())
                    .unwrap_or_default(),
                relation: t.relation.map(|x| x.as_str().to_string()),
                resource: workflow
                    .and_then(|w| w.object.as_ref())
                    .map(|o| o.resource.clone()),
                owner: owner.filter(|_| t.relation.is_some()),
                transition: t.transition_id.clone(),
                expected: if t.expected_allowed { "allow" } else { "deny" }.into(),
                status: status.to_string(),
                response_status: result.and_then(|x| x.response_status),
                object_prepared: t.object_bound && !t.setup.is_empty(),
            });
        }
    }
    let target = url::Url::parse(&a.scope.target_url).ok();
    for o in observations {
        let (Some(method), Some(u)) = (
            o["method"].as_str(),
            o["url"].as_str().and_then(|u| url::Url::parse(u).ok()),
        ) else {
            continue;
        };
        if target.as_ref().is_none_or(|t| t.origin() != u.origin())
            || o["api_kind"] != "ajax_or_rest"
        {
            continue;
        }
        let path = template_for(method, u.path());
        add_unique(
            &mut row(&mut routes, method, &path).sources,
            "browser_observed",
        );
    }
    for c in runtime.into_iter().flat_map(|r| &r.routes) {
        let r = row(&mut routes, &c.method, &c.path_template);
        add_unique(&mut r.sources, "runtime_observed");
        r.runtime_requests += c.requests;
    }
    let policy = ScopePolicy::new(a.scope.clone()).ok();
    for r in &mut routes {
        let count = |s: &str| r.cases.get(s).copied().unwrap_or(0);
        let in_scope = policy.as_ref().is_some_and(|p| {
            p.target()
                .join(&r.path.replace(['{', '}'], ""))
                .is_ok_and(|u| p.assert_url(&u).is_ok())
        });
        let (state, reason) = if count("passed") + count("failed") > 0 {
            ("tested", None)
        } else if count("inconclusive") > 0 {
            (
                "inconclusive",
                Some("every executed case lacked definitive evidence"),
            )
        } else if count("skipped") > 0 {
            (
                "skipped",
                Some("cases were skipped (approval, cancellation or scope)"),
            )
        } else if !in_scope {
            (
                "out_of_scope",
                Some("outside the authorized scope of this assessment"),
            )
        } else if r.sources.iter().any(|s| s == "contract") {
            ("discovered_only", Some("planned but not executed"))
        } else if r.sources == ["browser_observed"] {
            (
                "discovered_only",
                Some("observed in the browser only; no owner contract covers it"),
            )
        } else {
            (
                "discovered_only",
                Some("no owner contract policy or workflow exercises this route"),
            )
        };
        let oracle = a
            .workflows
            .iter()
            .any(|w| route_matches(&r.path, &w.state_path.replace("{{case_id}}", "case")));
        r.gap_class = match state {
            "tested" => None,
            "inconclusive" => Some("insufficient_evidence"),
            "skipped" if unapproved.contains(&(r.method.clone(), r.path.clone())) => {
                Some("unsafe_state_change_not_approved")
            }
            "skipped" => Some("skipped"),
            "out_of_scope" => Some("out_of_scope"),
            _ if oracle => Some("test_instrumentation"),
            _ if r.sources.iter().any(|s| s == "contract") => Some("planned_not_executed"),
            _ => Some("missing_expected_policy"),
        }
        .map(str::to_string);
        let reason = if oracle && state == "discovered_only" {
            Some("the synthetic state oracle: read as evidence by every workflow case, never a target")
        } else {
            reason
        };
        r.state = state.into();
        r.reason = reason.map(str::to_string);
        r.sources.sort();
        r.confirmed.sort();
        r.potential.sort();
    }
    routes.sort_by(|x, y| (&x.path, &x.method).cmp(&(&y.path, &y.method)));

    let mut workflows = Vec::new();
    for w in &a.workflows {
        let cases: Vec<(&TestCase, &str)> = plan
            .tests
            .iter()
            .filter(|t| t.workflow_id.as_deref() == Some(w.id.as_str()))
            .map(|t| {
                (
                    t,
                    results
                        .get(t.id.as_str())
                        .map_or("planned", |r| r.status.as_str()),
                )
            })
            .collect();
        let transitions = w
            .transitions
            .iter()
            .map(|tr| {
                let mut kinds: BTreeMap<String, String> = BTreeMap::new();
                for (t, status) in cases
                    .iter()
                    .filter(|(t, _)| t.transition_id.as_deref() == Some(tr.id.as_str()))
                {
                    let current = kinds
                        .entry(t.kind.clone())
                        .or_insert_with(|| (*status).into());
                    if worse(status, current) {
                        *current = (*status).into();
                    }
                }
                LedgerTransition {
                    id: tr.id.clone(),
                    kinds,
                }
            })
            .collect();
        let evaluated = cases.iter().filter(|(_, s)| definite(s)).count();
        workflows.push(LedgerWorkflow {
            id: w.id.clone(),
            transitions,
            invariants: w
                .invariants
                .iter()
                .map(|inv| LedgerInvariant {
                    id: inv.id.clone(),
                    evaluated,
                    violated: findings.iter().filter(|f| f.rule == inv.id).count(),
                })
                .collect(),
            inconclusive: cases.iter().filter(|(_, s)| *s == "inconclusive").count(),
        });
    }

    let mut metrics = BTreeMap::new();
    let metric = |covered, total, basis: &str| Metric {
        covered,
        total,
        basis: basis.into(),
    };
    metrics.insert(
        "route_coverage".to_string(),
        metric(
            routes.iter().filter(|r| r.state == "tested").count(),
            routes.iter().filter(|r| r.state != "out_of_scope").count(),
            "in-scope discovered routes with at least one case that passed or failed",
        ),
    );
    let authz: Vec<&TestCase> = plan
        .tests
        .iter()
        .filter(|t| t.kind == "authorization_matrix")
        .collect();
    metrics.insert(
        "authorization_coverage".into(),
        metric(
            authz
                .iter()
                .filter(|t| {
                    results
                        .get(t.id.as_str())
                        .is_some_and(|r| definite(&r.status))
                })
                .count(),
            authz.len(),
            "route x identity authorization cases with definitive evidence",
        ),
    );
    let object_cases: Vec<&TestCase> = plan.tests.iter().filter(|t| t.object_bound).collect();
    metrics.insert(
        "object_authorization_coverage".into(),
        metric(
            object_cases
                .iter()
                .filter(|t| {
                    results
                        .get(t.id.as_str())
                        .is_some_and(|r| definite(&r.status))
                })
                .count(),
            object_cases.len(),
            "identity x owner-prepared object cases with definitive evidence",
        ),
    );
    let mut relations: BTreeMap<String, LedgerRelation> = BTreeMap::new();
    for t in &plan.tests {
        let Some(rel) = t.relation else { continue };
        if !["authorization_matrix", "cross_route_access"].contains(&t.kind.as_str()) {
            continue;
        }
        let e = relations
            .entry(rel.as_str().to_string())
            .or_insert_with(|| LedgerRelation {
                relation: rel.as_str().into(),
                cases: 0,
                definitive: 0,
                failed: 0,
            });
        e.cases += 1;
        match results.get(t.id.as_str()).map(|r| r.status.as_str()) {
            Some("passed") => e.definitive += 1,
            Some("failed") => {
                e.definitive += 1;
                e.failed += 1;
            }
            _ => {}
        }
    }
    let relations: Vec<LedgerRelation> = relations.into_values().collect();
    metrics.insert(
        "relation_coverage".into(),
        metric(
            relations.iter().filter(|r| r.definitive > 0).count(),
            relations.len(),
            "identity-to-object relations with at least one definitive authorization case",
        ),
    );
    let verdicts: Vec<&codetwin_core::security_trace::paths::PathVerdict> =
        source.iter().flat_map(|t| &t.path_verdicts).collect();
    if !verdicts.is_empty() {
        metrics.insert(
            "path_verdicts_resolved".into(),
            metric(
                verdicts
                    .iter()
                    .filter(|v| {
                        ["statically_protected", "potentially_unprotected"]
                            .contains(&v.status.as_str())
                    })
                    .count(),
                verdicts.len(),
                "static path verdicts that are protected or potentially unprotected (not ambiguous or unsupported)",
            ),
        );
    }
    let transitions: Vec<&LedgerTransition> =
        workflows.iter().flat_map(|w| &w.transitions).collect();
    metrics.insert(
        "workflow_coverage".into(),
        metric(
            transitions
                .iter()
                .filter(|t| t.kinds.values().any(|s| definite(s)))
                .count(),
            transitions.len(),
            "declared transitions with at least one definitive case",
        ),
    );
    let invariants: Vec<&LedgerInvariant> = workflows.iter().flat_map(|w| &w.invariants).collect();
    metrics.insert(
        "invariant_coverage".into(),
        metric(
            invariants.iter().filter(|i| i.evaluated > 0).count(),
            invariants.len(),
            "owner invariants evaluated by at least one definitive state readback",
        ),
    );
    let mut not_measured = vec![
        "line and branch code coverage".to_string(),
        "vulnerability-detection effectiveness (needs ground truth; see the P2.5 lab results)"
            .into(),
    ];
    match runtime {
        Some(rt) => {
            let mut on_paths = BTreeSet::new();
            let mut executed = BTreeSet::new();
            for c in &rt.routes {
                if let Some(t) = source.iter().find(|t| {
                    t.route.method == c.method && t.route.path_template == c.path_template
                }) {
                    on_paths.extend(t.nodes.iter().map(|n| n.label.clone()));
                }
                for e in &c.edges {
                    executed.insert(e.caller.clone());
                    executed.insert(e.callee.clone());
                }
                executed.extend(c.operations.iter().filter_map(|o| o.function.clone()));
            }
            metrics.insert(
                "runtime_function_coverage".into(),
                metric(
                    on_paths.intersection(&executed).count(),
                    on_paths.len(),
                    "functions on the static traces of requested routes that appear in recorded call stacks (functions that issue no SQL are not observable by the adapter)",
                ),
            );
        }
        None => {
            not_measured.push("runtime function coverage (no runtime trace was supplied)".into())
        }
    }

    let mut gaps = Vec::new();
    let mut recommendations = Vec::new();
    for r in routes
        .iter()
        .filter(|r| r.state != "tested" && r.state != "out_of_scope")
    {
        gaps.push(format!(
            "{} {}: {} ({})",
            r.method,
            r.path,
            r.state,
            r.reason.clone().unwrap_or_default()
        ));
        if !r.potential.is_empty() && r.confirmed.is_empty() {
            recommendations.push(format!(
                "{} {} has source-only hypotheses ({}); add an owner policy or workflow so runtime evidence can confirm or clear them.",
                r.method,
                r.path,
                r.potential.join(", ")
            ));
        }
    }
    for w in &workflows {
        for i in w.invariants.iter().filter(|i| i.evaluated == 0) {
            gaps.push(format!(
                "workflow {}: invariant {} was never evaluated",
                w.id, i.id
            ));
        }
        if w.inconclusive > 0 {
            recommendations.push(format!(
                "workflow {}: {} case(s) were inconclusive; check the state oracle and prerequisites.",
                w.id, w.inconclusive
            ));
        }
    }
    CoverageLedger {
        version: "p26-ledger-1".into(),
        generated_ms: now_ms(),
        routes,
        workflows,
        metrics,
        not_measured,
        gaps,
        recommendations,
        relations,
    }
}
