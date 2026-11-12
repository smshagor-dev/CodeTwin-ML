//! P2.3 evidence-grounded reasoning over the owner contract, discovered routes and
//! executed evidence. Everything here is deterministic; optional model output is only
//! accepted as typed, scope-checked hypotheses and never executes anything.
use super::planner::expected_route_access;
use super::*;

pub const TEST_SCHEMA_VERSION: &str = "p2.3.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Confirmed,
    Potential,
    Passed,
    Skipped,
    Inconclusive,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthzDecision {
    pub test_id: String,
    pub method: String,
    pub path: String,
    pub permission: String,
    pub identity_id: String,
    pub role: String,
    pub tenant: String,
    pub expected: String,
    pub observed: Option<String>,
    pub response_status: Option<u16>,
    pub category: String,
    pub consistent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<Relation>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorizationGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub decisions: Vec<AuthzDecision>,
    pub inconsistencies: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvariantRecord {
    pub id: String,
    pub workflow_id: String,
    pub description: String,
    pub provenance: String,
    pub status: String,
    pub evaluation: String,
    pub evidence: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowGraph {
    pub id: String,
    pub actor_id: String,
    pub owner_tenant: String,
    pub states: Vec<String>,
    pub transitions: Vec<Transition>,
    pub state_oracle: String,
    pub invariants: Vec<InvariantRecord>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestRecord {
    pub test_id: String,
    pub version: String,
    pub kind: String,
    pub method: String,
    pub route: String,
    pub workflow_id: Option<String>,
    pub transition_id: Option<String>,
    pub timestamp_ms: u64,
    pub identity_id: String,
    pub role: String,
    pub tenant: String,
    pub permission_context: String,
    pub expected_state: String,
    pub actual_state: String,
    pub evidence: Vec<String>,
    pub verdict: Verdict,
    pub confidence: String,
    pub business_impact: String,
    pub limitations: Vec<String>,
    pub retest_status: String,
    pub rules: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub origin: String,
    pub kind: String,
    pub statement: String,
    pub route: Option<String>,
    pub identity_id: Option<String>,
    pub impact: u8,
    pub testability: u8,
    pub evidence: u8,
    pub score: u16,
    pub status: String,
    pub linked_tests: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteIntel {
    pub method: String,
    pub url: String,
    pub sources: Vec<String>,
    pub classifications: Vec<String>,
    pub tests: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Remediation {
    pub finding_rule: String,
    pub test_id: String,
    pub trace: Vec<String>,
    pub root_cause: String,
    pub suggested_change: String,
    pub regression_test: Value,
    pub requires_human_approval: bool,
    /// Browser -> route -> handler -> data -> table links from the source index, when a
    /// project is linked. Filled by the desktop, which owns the index.
    #[serde(default)]
    pub evidence: Vec<EvidenceLink>,
    #[serde(default)]
    pub evidence_limitations: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceLink {
    pub kind: String,
    pub label: String,
    pub location: Option<String>,
    pub provenance: String,
    pub confidence: f64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetestOutcome {
    pub test_id: String,
    pub rules: Vec<String>,
    pub outcome: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Intelligence {
    pub version: String,
    pub generated_ms: u64,
    pub routes: Vec<RouteIntel>,
    pub authorization: AuthorizationGraph,
    pub workflows: Vec<WorkflowGraph>,
    pub records: Vec<TestRecord>,
    pub hypotheses: Vec<Hypothesis>,
    pub remediation: Vec<Remediation>,
    pub verdicts: BTreeMap<String, usize>,
    pub limitations: Vec<String>,
}

pub(super) fn permission(method: &str, path: &str) -> String {
    let resource = path
        .split(['/', '?'])
        .rfind(|s| {
            !s.is_empty()
                && !s.contains("{{")
                && !s.starts_with("tenant-")
                && !["api", "admin", "legacy", "internal"].contains(s)
                && !(s.starts_with('v') && s[1..].chars().all(|c| c.is_ascii_digit()))
        })
        .unwrap_or("root");
    let action = match method {
        "GET" | "HEAD" | "OPTIONS" => "read",
        "DELETE" => "delete",
        _ => "write",
    };
    format!("{resource}:{action}")
}
fn rank(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "privileged" => 2,
        "user" | "cross_tenant" => 1,
        _ => 0,
    }
}
fn deny_category(p: &RoutePolicy, i: &Identity) -> &'static str {
    if i.role == "expired_session" {
        "session_state"
    } else if i.role == "anonymous" {
        "missing_authentication"
    } else if p.tenant_isolated && p.owner_tenant.as_deref() != Some(&i.tenant) {
        "cross_tenant"
    } else if p.allowed_roles.contains(&i.role) && p.owner_identity.is_some() {
        "object_level_horizontal"
    } else if p.allowed_roles.iter().all(|r| rank(r) > rank(&i.role)) {
        "function_level_vertical"
    } else {
        "function_level"
    }
}

fn authorization_graph(a: &Assessment, plan: &Plan, report: Option<&Report>) -> AuthorizationGraph {
    let mut nodes = BTreeMap::new();
    let mut edges = BTreeSet::new();
    let mut node = |id: String, kind: &str, label: &str| {
        nodes.entry(id.clone()).or_insert(GraphNode {
            id: id.clone(),
            kind: kind.into(),
            label: label.into(),
        });
        id
    };
    for i in &a.identities {
        let n = node(format!("identity:{}", i.id), "identity", &i.id);
        let r = node(format!("role:{}", i.role), "role", &i.role);
        edges.insert((n.clone(), r, "has_role".to_string()));
        if !i.tenant.is_empty() {
            let t = node(format!("tenant:{}", i.tenant), "tenant", &i.tenant);
            edges.insert((n, t, "member_of".into()));
        }
    }
    let mut routes: Vec<(String, String, Vec<String>, Option<String>, Option<String>)> = a
        .authorization
        .iter()
        .map(|p| {
            (
                p.method.clone(),
                p.path.clone(),
                p.allowed_roles.clone(),
                p.owner_tenant.clone(),
                p.owner_identity.clone(),
            )
        })
        .collect();
    for w in &a.workflows {
        for t in &w.transitions {
            routes.push((
                t.method.clone(),
                t.path.clone(),
                t.allowed_roles.clone(),
                Some(w.owner_tenant.clone()),
                None,
            ));
        }
    }
    for (method, path, roles, tenant, owner) in &routes {
        let perm = permission(method, path);
        let resource = perm.split(':').next().unwrap_or("root").to_string();
        let route = node(
            format!("route:{method} {path}"),
            "route",
            &format!("{method} {path}"),
        );
        let action = node(format!("action:{perm}"), "action", &perm);
        let res = node(format!("resource:{resource}"), "resource", &resource);
        let permn = node(format!("permission:{perm}"), "permission", &perm);
        edges.insert((route.clone(), action.clone(), "performs".into()));
        edges.insert((action.clone(), res.clone(), "on".into()));
        edges.insert((route.clone(), permn.clone(), "requires".into()));
        for r in roles {
            edges.insert((format!("role:{r}"), permn.clone(), "granted".into()));
        }
        if let Some(t) = tenant {
            let tn = node(format!("tenant:{t}"), "tenant", t);
            edges.insert((res.clone(), tn, "owned_by_tenant".into()));
        }
        if let Some(o) = owner {
            edges.insert((
                res.clone(),
                format!("identity:{o}"),
                "owned_by_identity".into(),
            ));
        }
    }
    let results: BTreeMap<&str, &TestResult> = report
        .map(|r| r.results.iter().map(|x| (x.test_id.as_str(), x)).collect())
        .unwrap_or_default();
    let mut decisions = Vec::new();
    for t in plan
        .tests
        .iter()
        .filter(|t| ["authorization_matrix", "cross_route_access"].contains(&t.kind.as_str()))
    {
        let Some(i) = a.identities.iter().find(|i| i.id == t.identity_id) else {
            continue;
        };
        let policy = a
            .authorization
            .iter()
            .find(|p| p.path == t.path && p.method == t.method)
            .cloned()
            .or_else(|| {
                let w = a
                    .workflows
                    .iter()
                    .find(|w| Some(&w.id) == t.workflow_id.as_ref())?;
                let tr = w
                    .transitions
                    .iter()
                    .find(|x| Some(&x.id) == t.transition_id.as_ref())?;
                Some(RoutePolicy {
                    method: tr.method.clone(),
                    path: tr.path.clone(),
                    allowed_roles: tr.allowed_roles.clone(),
                    tenant_isolated: true,
                    read_only: false,
                    owner_tenant: Some(w.owner_tenant.clone()),
                    owner_identity: None,
                    setup: None,
                    delegates: Vec::new(),
                })
            });
        let Some(policy) = policy else { continue };
        let r = results.get(t.id.as_str());
        let observed = r.and_then(|r| r.response_status).map(|s| {
            if (200..300).contains(&s) {
                "allow"
            } else if [401, 403].contains(&s)
                || (s == 404 && t.object_bound && r.is_some_and(|r| r.status == "passed"))
            {
                "deny"
            } else {
                "other"
            }
            .to_string()
        });
        let expected = if t.expected_allowed { "allow" } else { "deny" };
        decisions.push(AuthzDecision {
            test_id: t.id.clone(),
            method: t.method.clone(),
            path: t.path.clone(),
            permission: permission(&t.method, &t.path),
            identity_id: i.id.clone(),
            role: i.role.clone(),
            tenant: i.tenant.clone(),
            expected: expected.into(),
            consistent: observed
                .as_deref()
                .filter(|o| *o != "other")
                .map(|o| o == expected)
                .or_else(|| r.filter(|r| r.status == "failed").map(|_| false)),
            observed,
            response_status: r.and_then(|r| r.response_status),
            category: if t.expected_allowed {
                "permitted".into()
            } else if matches!(
                t.relation,
                Some(Relation::SameTenantNonOwner | Relation::Delegate)
            ) && policy.allowed_roles.contains(&i.role)
            {
                "object_level_horizontal".into()
            } else {
                deny_category(&policy, i).into()
            },
            relation: t.relation,
        });
        debug_assert!(
            t.kind != "authorization_matrix"
                || expected_route_access(&policy, i, planner::route_relation(a, &policy, i))
                    == t.expected_allowed
        );
    }
    // Same expected decision for the same permission and identity, different backend outcome.
    let mut inconsistencies = Vec::new();
    let mut groups: BTreeMap<(String, String, String), Vec<&AuthzDecision>> = BTreeMap::new();
    for d in &decisions {
        groups
            .entry((
                d.permission.clone(),
                d.identity_id.clone(),
                d.expected.clone(),
            ))
            .or_default()
            .push(d);
    }
    for ((perm, identity, expected), ds) in groups {
        let outcomes: BTreeSet<_> = ds.iter().filter_map(|d| d.observed.clone()).collect();
        if outcomes.contains("allow") && outcomes.contains("deny") {
            let routes: Vec<_> = ds
                .iter()
                .map(|d| format!("{} {}", d.method, d.path))
                .collect();
            inconsistencies.push(format!(
                "{identity} is expected to be {expected}ed for {perm}, but routes {} enforce it differently",
                routes.join(", ")
            ));
        }
    }
    AuthorizationGraph {
        nodes: nodes.into_values().collect(),
        edges: edges
            .into_iter()
            .map(|(from, to, relation)| GraphEdge { from, to, relation })
            .collect(),
        decisions,
        inconsistencies,
    }
}

fn workflow_graphs(a: &Assessment, plan: &Plan, report: Option<&Report>) -> Vec<WorkflowGraph> {
    let failed_rules: BTreeMap<&str, Vec<String>> = report
        .map(|r| {
            let mut m: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            for f in &r.findings {
                m.entry(f.rule.as_str())
                    .or_default()
                    .push(f.test_id.clone());
            }
            m
        })
        .unwrap_or_default();
    a.workflows
        .iter()
        .map(|w| {
            let mut states = BTreeSet::new();
            for t in &w.transitions {
                states.insert(t.from.clone());
                states.insert(t.to.clone());
            }
            let tests_for = |kind: &str, transition: &str| -> Vec<String> {
                plan.tests
                    .iter()
                    .filter(|t| {
                        t.workflow_id.as_deref() == Some(&w.id)
                            && t.kind == kind
                            && t.transition_id.as_deref() == Some(transition)
                    })
                    .map(|t| t.id.clone())
                    .collect()
            };
            let executed = report.is_some();
            let mut invariants: Vec<InvariantRecord> = w
                .invariants
                .iter()
                .map(|i| {
                    let ev = failed_rules.get(i.id.as_str()).cloned().unwrap_or_default();
                    InvariantRecord {
                        id: i.id.clone(),
                        workflow_id: w.id.clone(),
                        description: i.description.clone(),
                        provenance: "owner_confirmed".into(),
                        status: "confirmed_rule".into(),
                        evaluation: if !ev.is_empty() {
                            "violated".into()
                        } else if executed {
                            "held_in_executed_cases".into()
                        } else {
                            "not_evaluated".into()
                        },
                        evidence: ev,
                    }
                })
                .collect();
            let observed = |ids: &[String], accepted: bool| -> Option<bool> {
                let r = report?;
                let hits: Vec<_> = r
                    .results
                    .iter()
                    .filter(|x| ids.contains(&x.test_id))
                    .collect();
                if hits.is_empty() || hits.iter().any(|x| x.response_status.is_none()) {
                    return None;
                }
                Some(hits.iter().any(|x| {
                    x.response_status
                        .is_some_and(|s| (200..300).contains(&s) == accepted)
                }))
            };
            for t in &w.transitions {
                for p in &t.prerequisites {
                    let ids = tests_for("skip_prerequisites", &t.id);
                    invariants.push(InvariantRecord {
                        id: format!("inferred:{}:requires:{p}", t.id),
                        workflow_id: w.id.clone(),
                        description: format!(
                            "'{}' should only succeed after '{p}' (inferred from workflow graph)",
                            t.id
                        ),
                        provenance: "inferred".into(),
                        status: "unconfirmed_hypothesis".into(),
                        evaluation: match observed(&ids, true) {
                            Some(true) => "contradicted_by_observation_needs_owner_confirmation",
                            Some(false) => "consistent_with_observation",
                            None => "not_evaluated",
                        }
                        .into(),
                        evidence: ids,
                    });
                }
                if t.method != "GET" {
                    let ids = tests_for("duplicate_replay", &t.id);
                    invariants.push(InvariantRecord {
                        id: format!("inferred:{}:idempotent", t.id),
                        workflow_id: w.id.clone(),
                        description: format!(
                            "Replaying '{}' should not repeat its business effect (inferred)",
                            t.id
                        ),
                        provenance: "inferred".into(),
                        status: "unconfirmed_hypothesis".into(),
                        evaluation: if ids.is_empty() || !executed {
                            "not_evaluated".into()
                        } else {
                            "replay_evidence_recorded_owner_must_confirm".into()
                        },
                        evidence: ids,
                    });
                }
            }
            WorkflowGraph {
                id: w.id.clone(),
                actor_id: w.actor_id.clone(),
                owner_tenant: w.owner_tenant.clone(),
                states: states.into_iter().collect(),
                transitions: w
                    .transitions
                    .iter()
                    .cloned()
                    .map(|mut t| {
                        t.body = Value::Null;
                        t
                    })
                    .collect(),
                state_oracle: w.state_path.clone(),
                invariants,
            }
        })
        .collect()
}

fn records(
    a: &Assessment,
    plan: &Plan,
    report: &Report,
    verification: Option<&Report>,
) -> Vec<TestRecord> {
    report
        .results
        .iter()
        .filter_map(|r| {
            let t = plan.tests.iter().find(|t| t.id == r.test_id)?;
            let i = a.identities.iter().find(|i| i.id == r.identity_id);
            let fs: Vec<&Finding> = report.findings.iter().filter(|f| f.test_id == r.test_id).collect();
            let reproduced = verification.map(|v| {
                v.results
                    .iter()
                    .find(|x| x.test_id == r.test_id)
                    .map(|x| x.status.clone())
                    .unwrap_or_else(|| "not_run".into())
            });
            let verdict = match r.status.as_str() {
                "failed" => match reproduced.as_deref() {
                    Some("failed") => Verdict::Confirmed,
                    _ => Verdict::Potential,
                },
                "passed" => Verdict::Passed,
                "skipped" => Verdict::Skipped,
                _ => Verdict::Inconclusive,
            };
            let mut limitations = Vec::new();
            if let Some(reason) = &r.reason {
                limitations.push(reason.clone());
            }
            if verdict == Verdict::Potential {
                limitations.push(match reproduced.as_deref() {
                    None => "Not yet independently reproduced".into(),
                    Some(s) => format!("Independent reproduction did not confirm (status: {s})"),
                });
            }
            if t.workflow_id.is_none() {
                limitations.push("Route-level check: verified by response status for a restricted identity, no state oracle".into());
            }
            let mut evidence: Vec<String> = [
                r.response_sha256.as_ref().map(|h| format!("response:{h}")),
                r.state_before_sha256.as_ref().map(|h| format!("state_before:{h}")),
                r.state_after_sha256.as_ref().map(|h| format!("state_after:{h}")),
            ]
            .into_iter()
            .flatten()
            .collect();
            evidence.extend(fs.iter().map(|f| format!("finding:{}", f.id)));
            Some(TestRecord {
                test_id: r.test_id.clone(),
                version: TEST_SCHEMA_VERSION.into(),
                kind: t.kind.clone(),
                method: r.method.clone(),
                route: r.url.clone(),
                workflow_id: t.workflow_id.clone(),
                transition_id: t.transition_id.clone(),
                timestamp_ms: r.timestamp_ms,
                identity_id: r.identity_id.clone(),
                role: i.map(|i| i.role.clone()).unwrap_or_default(),
                tenant: i.map(|i| i.tenant.clone()).unwrap_or_default(),
                permission_context: permission(&t.method, &t.path),
                expected_state: if t.expected_allowed {
                    "operation permitted and owner invariants hold".into()
                } else {
                    "operation denied and synthetic state unchanged".into()
                },
                actual_state: match (r.response_status, fs.is_empty()) {
                    (None, _) => r.reason.clone().unwrap_or_else(|| "not executed".into()),
                    (Some(s), true) => format!("HTTP {s}; no invariant or policy violation observed"),
                    (Some(s), false) => format!(
                        "HTTP {s}; {}",
                        fs.iter().map(|f| f.actual.as_str()).collect::<Vec<_>>().join("; ")
                    ),
                },
                evidence,
                verdict,
                confidence: fs
                    .first()
                    .map(|f| f.confidence.clone())
                    .unwrap_or_else(|| if verdict == Verdict::Passed { "observed".into() } else { "none".into() }),
                business_impact: fs.first().map(|f| f.impact.clone()).unwrap_or_default(),
                limitations,
                retest_status: reproduced.unwrap_or_else(|| "not_retested".into()),
                rules: fs.iter().map(|f| f.rule.clone()).collect(),
            })
        })
        .collect()
}

fn route_intel(a: &Assessment, plan: &Plan, auth: &AuthorizationGraph) -> Vec<RouteIntel> {
    let target = url::Url::parse(&a.scope.target_url).ok();
    let path_of = |u: &str| -> String {
        url::Url::parse(u)
            .map(|x| x.path().to_string())
            .unwrap_or_else(|_| u.to_string())
    };
    let inconsistent: BTreeSet<String> = auth
        .decisions
        .iter()
        .filter(|d| d.consistent == Some(false))
        .map(|d| d.path.clone())
        .collect();
    let mut out: Vec<RouteIntel> = plan
        .routes
        .iter()
        .map(|r| {
            let path = path_of(&r.url);
            let tests = plan
                .tests
                .iter()
                .filter(|t| t.path.split('?').next() == Some(path.as_str()) && t.method == r.method)
                .count();
            let mut c = r.classifications.clone();
            let contract = a.authorization.iter().any(|p| p.path == path)
                || a.workflows
                    .iter()
                    .any(|w| w.transitions.iter().any(|t| t.path == path));
            if a.authorization
                .iter()
                .any(|p| p.path == path && p.allowed_roles.iter().all(|x| rank(x) >= 2))
            {
                c.push("privileged_by_contract".into());
            }
            if tests == 0 {
                c.push(
                    if contract {
                        "contract_without_tests"
                    } else {
                        "incomplete_test_coverage"
                    }
                    .into(),
                );
            }
            if inconsistent.contains(&path) {
                c.push("inconsistent_authorization_policy".into());
            }
            if r.observed_status.is_none()
                && r.sources
                    .iter()
                    .all(|s| s.contains("javascript") || s.contains("source"))
            {
                c.push("unverified_reachability".into());
            }
            c.sort();
            c.dedup();
            RouteIntel {
                method: r.method.clone(),
                url: r.url.clone(),
                sources: r.sources.clone(),
                classifications: c,
                tests,
            }
        })
        .collect();
    out.retain(|r| {
        target
            .as_ref()
            .and_then(|t| {
                url::Url::parse(&r.url)
                    .ok()
                    .map(|u| u.origin() == t.origin())
            })
            .unwrap_or(false)
    });
    out
}

fn hypotheses(
    routes: &[RouteIntel],
    records: &[TestRecord],
    workflows: &[WorkflowGraph],
) -> Vec<Hypothesis> {
    let mut out = Vec::new();
    for r in routes {
        let privileged = r
            .classifications
            .iter()
            .any(|c| c.starts_with("privileged"));
        let hidden = r
            .classifications
            .iter()
            .any(|c| c == "unlinked_candidate" || c == "possibly_undocumented");
        if !(privileged || hidden) {
            continue;
        }
        let linked: Vec<String> = records
            .iter()
            .filter(|x| {
                url::Url::parse(&x.route).map(|u| u.path().to_string()).ok()
                    == url::Url::parse(&r.url).ok().map(|u| u.path().to_string())
                    && x.method == r.method
            })
            .map(|x| x.test_id.clone())
            .collect();
        let violated = records
            .iter()
            .filter(|x| linked.contains(&x.test_id))
            .find(|x| matches!(x.verdict, Verdict::Confirmed | Verdict::Potential));
        let impact = if privileged { 3 } else { 2 };
        let testability = if r.tests > 0 { 3 } else { 1 };
        let evidence = if violated.is_some() {
            3
        } else if !linked.is_empty() {
            2
        } else {
            1
        };
        out.push(Hypothesis {
            id: hash(format!("route:{}:{}", r.method, r.url))[..16].to_string(),
            origin: "deterministic".into(),
            kind: if privileged {
                "privileged_route_access"
            } else {
                "hidden_route_exposure"
            }
            .into(),
            statement: format!(
                "{} {} ({}) may be reachable by identities outside its intended audience",
                r.method,
                r.url,
                r.sources.join(", ")
            ),
            route: Some(r.url.clone()),
            identity_id: None,
            impact,
            testability,
            evidence,
            score: u16::from(impact) * u16::from(testability) * u16::from(evidence),
            status: match (violated, linked.is_empty()) {
                (Some(x), _) if x.verdict == Verdict::Confirmed => "confirmed",
                (Some(_), _) => "potential",
                (None, true) => "untested_needs_owner_authorization_contract",
                (None, false) => "refuted_by_tests",
            }
            .into(),
            linked_tests: linked,
        });
    }
    for w in workflows {
        for i in w.invariants.iter().filter(|i| i.provenance == "inferred") {
            let impact = if w.transitions.iter().any(|t| t.method != "GET") {
                3
            } else {
                2
            };
            let evidence = if i.evaluation.starts_with("contradicted") {
                3
            } else if i.evaluation == "not_evaluated" {
                1
            } else {
                2
            };
            out.push(Hypothesis {
                id: hash(&i.id)[..16].to_string(),
                origin: "deterministic".into(),
                kind: "business_rule_candidate".into(),
                statement: i.description.clone(),
                route: None,
                identity_id: None,
                impact,
                testability: 2,
                evidence,
                score: u16::from(impact) * 2 * u16::from(evidence),
                status: "awaiting_owner_confirmation".into(),
                linked_tests: i.evidence.clone(),
            });
        }
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.id.cmp(&b.id)));
    out.truncate(200);
    out
}

/// A model-proposed hypothesis. Only these fields are accepted; anything else is rejected.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelHypothesis {
    pub kind: String,
    pub statement: String,
    pub route: Option<String>,
    pub identity_id: Option<String>,
}
pub const MODEL_HYPOTHESIS_KINDS: [&str; 5] = [
    "privileged_route_access",
    "object_level_access",
    "cross_tenant_access",
    "business_rule_candidate",
    "workflow_ordering",
];

/// Validates untrusted model output. Accepted entries become unconfirmed hypotheses only.
pub fn validate_model_hypotheses(
    a: &Assessment,
    plan: &Plan,
    raw: &str,
) -> (Vec<Hypothesis>, Vec<String>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    if raw.len() > 65_536 {
        return (accepted, vec!["model output exceeds 64 KiB".into()]);
    }
    let items: Vec<Value> = match serde_json::from_str(raw) {
        Ok(Value::Array(v)) => v,
        _ => return (accepted, vec!["model output must be a JSON array".into()]),
    };
    let known_paths: BTreeSet<String> = plan
        .routes
        .iter()
        .filter_map(|r| url::Url::parse(&r.url).ok().map(|u| u.path().to_string()))
        .chain(a.authorization.iter().map(|p| p.path.clone()))
        .collect();
    for (n, item) in items.into_iter().take(50).enumerate() {
        let h: ModelHypothesis = match serde_json::from_value(item) {
            Ok(h) => h,
            Err(e) => {
                rejected.push(format!("#{n}: schema violation: {e}"));
                continue;
            }
        };
        if !MODEL_HYPOTHESIS_KINDS.contains(&h.kind.as_str()) {
            rejected.push(format!("#{n}: unsupported kind"));
            continue;
        }
        if h.statement.is_empty() || h.statement.len() > 512 {
            rejected.push(format!("#{n}: statement must be 1-512 characters"));
            continue;
        }
        if let Some(r) = &h.route {
            if !known_paths.contains(r) {
                rejected.push(format!(
                    "#{n}: route is not in the approved, discovered inventory"
                ));
                continue;
            }
        }
        if h.identity_id
            .as_ref()
            .is_some_and(|i| !a.identities.iter().any(|x| &x.id == i))
        {
            rejected.push(format!("#{n}: unknown identity"));
            continue;
        }
        accepted.push(Hypothesis {
            id: hash(format!("model:{}:{}", h.kind, h.statement))[..16].to_string(),
            origin: "local_model".into(),
            kind: h.kind,
            statement: h.statement,
            route: h.route,
            identity_id: h.identity_id,
            impact: 1,
            testability: 1,
            evidence: 1,
            score: 1,
            status: "unverified_model_suggestion".into(),
            linked_tests: Vec::new(),
        });
    }
    (accepted, rejected)
}

fn remediation(a: &Assessment, plan: &Plan, records: &[TestRecord]) -> Vec<Remediation> {
    let mut out = Vec::new();
    for r in records
        .iter()
        .filter(|r| matches!(r.verdict, Verdict::Confirmed | Verdict::Potential))
    {
        let path = url::Url::parse(&r.route)
            .map(|u| u.path().to_string())
            .unwrap_or_default();
        let inv = plan.routes.iter().find(|x| {
            url::Url::parse(&x.url).ok().map(|u| u.path().to_string()) == Some(path.clone())
                && x.method == r.method
        });
        let browser: Vec<_> = inv
            .map(|x| {
                x.sources
                    .iter()
                    .filter(|s| s.contains("browser") || s.contains("navigation"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let source: Vec<_> = inv
            .map(|x| {
                x.sources
                    .iter()
                    .filter(|s| s.contains("source") || s.contains("javascript"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let w = r
            .workflow_id
            .as_ref()
            .and_then(|id| a.workflows.iter().find(|w| &w.id == id));
        let mut trace = vec![];
        trace.push(format!(
            "Browser action: {}",
            if browser.is_empty() {
                "not observed".into()
            } else {
                browser.join(", ")
            }
        ));
        trace.push(format!("API route: {} {path}", r.method));
        trace.push(format!(
            "Handler: {}",
            if source.is_empty() {
                "no source route correlated".into()
            } else {
                source.join(", ")
            }
        ));
        trace.push(format!(
            "Authorization policy: {} for role {}",
            r.permission_context, r.role
        ));
        if let Some(w) = w {
            trace.push(format!(
                "Business service: workflow '{}' transition '{}'",
                w.id,
                r.transition_id.clone().unwrap_or_default()
            ));
            trace.push(format!("Data operation: state oracle {}", w.state_path));
        }
        for rule in &r.rules {
            let (root, change) = match (rule.as_str(), r.kind.as_str()) {
                ("backend_authorization", _) => (
                    "Handler executes without a server-side permission check for this identity".to_string(),
                    format!("Enforce '{}' server-side before any work; return 403 for role '{}' (tenant/object ownership included)", r.permission_context, r.role),
                ),
                ("unauthorized_state_change", _) => (
                    "Forbidden identity reached a state-mutating code path".into(),
                    "Check authorization before loading or mutating the resource, inside the same transaction".into(),
                ),
                ("workflow_state_transition", _) => (
                    "Transition is not guarded by a compare-and-set on the current workflow state".into(),
                    "Apply the transition with a conditional update (UPDATE ... WHERE state = expected_from) and reject otherwise".into(),
                ),
                (_, "duplicate_replay") => (
                    "Operation is not idempotent per business transaction".into(),
                    "Require an idempotency key / unique constraint per transaction and make the credit a conditional single update".into(),
                ),
                (_, k) if k.starts_with("skip") || k == "invalid_state_transition" => (
                    format!("Prerequisite for '{}' is not verified server-side", r.transition_id.clone().unwrap_or_default()),
                    "Re-validate required prior states (payment settlement, approval) from authoritative storage before executing".into(),
                ),
                _ => (
                    "Owner invariant violated after an accepted operation".into(),
                    "Assert the invariant in the business service before committing the state change".into(),
                ),
            };
            out.push(Remediation {
                finding_rule: rule.clone(),
                test_id: r.test_id.clone(),
                trace: trace.clone(),
                root_cause: root,
                suggested_change: change,
                regression_test: serde_json::json!({
                    "kind": r.kind, "identity_id": r.identity_id, "method": r.method,
                    "path": path, "workflow_id": r.workflow_id, "transition_id": r.transition_id,
                    "expect": if r.kind == "duplicate_replay" { "single effect" } else { "deny and unchanged state" },
                    "rule": rule
                }),
                requires_human_approval: true,
                evidence: Vec::new(),
                evidence_limitations: Vec::new(),
            });
        }
    }
    out
}

/// Compares a baseline with an independent retest after remediation. "fixed" requires a
/// positive pass, not a skipped or inconclusive retest.
pub fn compare_retest(baseline: &Report, retest: &Report) -> Vec<RetestOutcome> {
    baseline
        .results
        .iter()
        .filter(|r| r.status == "failed")
        .map(|r| {
            let rules = baseline
                .findings
                .iter()
                .filter(|f| f.test_id == r.test_id)
                .map(|f| f.rule.clone())
                .collect();
            let outcome = match retest
                .results
                .iter()
                .find(|x| x.test_id == r.test_id)
                .map(|x| x.status.as_str())
            {
                Some("passed") => "fixed",
                Some("failed") => "still_vulnerable",
                Some(_) => "inconclusive",
                None => "not_retested",
            };
            RetestOutcome {
                test_id: r.test_id.clone(),
                rules,
                outcome: outcome.into(),
            }
        })
        .collect()
}

pub fn analyze(
    a: &Assessment,
    plan: &Plan,
    report: Option<&Report>,
    verification: Option<&Report>,
    extra_hypotheses: Vec<Hypothesis>,
) -> Intelligence {
    let authorization = authorization_graph(a, plan, report);
    let workflows = workflow_graphs(a, plan, report);
    let records = report
        .map(|r| records(a, plan, r, verification))
        .unwrap_or_default();
    let routes = route_intel(a, plan, &authorization);
    let mut hyps = hypotheses(&routes, &records, &workflows);
    hyps.extend(extra_hypotheses);
    let mut verdicts = BTreeMap::new();
    for r in &records {
        *verdicts
            .entry(
                serde_json::to_value(r.verdict)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default(),
            )
            .or_insert(0) += 1;
    }
    let remediation = remediation(a, plan, &records);
    let mut limitations = plan.uncertainty.clone();
    limitations.push("Inferred invariants are hypotheses until the owner confirms them; they never produce confirmed findings on their own.".into());
    if verification.is_none() {
        limitations
            .push("Failed cases were not independently reproduced; they remain Potential.".into());
    }
    Intelligence {
        version: TEST_SCHEMA_VERSION.into(),
        generated_ms: now_ms(),
        routes,
        authorization,
        workflows,
        records,
        hypotheses: hyps,
        remediation,
        verdicts,
        limitations,
    }
}

/// Selects failed cases from a report for independent reproduction.
pub fn failed_cases(report: &Report) -> BTreeSet<String> {
    report
        .results
        .iter()
        .filter(|r| r.status == "failed")
        .map(|r| r.test_id.clone())
        .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntelligenceRun {
    pub report: Report,
    pub verification: Option<Report>,
    pub intelligence: Intelligence,
}

/// Observe → model → hypothesize → plan (approved) → execute → verify → report.
pub fn assess(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    on_event: &mut impl FnMut(&str, String),
) -> Result<IntelligenceRun, String> {
    let model = analyze(a, plan, None, None, Vec::new());
    on_event(
        "model",
        format!(
            "{} routes, {} authorization nodes, {} workflow graphs, {} hypotheses",
            model.routes.len(),
            model.authorization.nodes.len(),
            model.workflows.len(),
            model.hypotheses.len()
        ),
    );
    let report = execute_with_progress(
        a,
        plan,
        approval,
        session_id,
        cancelled.clone(),
        &mut |r, f, used| {
            on_event(
                "execute",
                format!(
                    "{} {} {} -> {} ({} findings, {used} requests)",
                    r.test_id,
                    r.method,
                    r.url,
                    r.status,
                    f.len()
                ),
            );
            Ok(())
        },
    )?;
    let failed = failed_cases(&report);
    let verification = if failed.is_empty() || cancelled.load(Ordering::SeqCst) {
        None
    } else {
        on_event(
            "verify",
            format!("independently reproducing {} failed cases", failed.len()),
        );
        Some(execute_selected(
            a,
            plan,
            approval,
            &format!("{session_id}-verify"),
            cancelled,
            &failed,
        )?)
    };
    let intelligence = analyze(a, plan, Some(&report), verification.as_ref(), Vec::new());
    on_event(
        "report",
        format!(
            "verdicts: {}",
            serde_json::to_string(&intelligence.verdicts).unwrap_or_default()
        ),
    );
    Ok(IntelligenceRun {
        report,
        verification,
        intelligence,
    })
}

#[cfg(test)]
mod shape_tests {
    use super::*;

    /// The desktop validates these exact keys; empty sections must serialize, not vanish.
    #[test]
    fn empty_analysis_serializes_every_section_the_dashboard_requires() {
        let a: Assessment = serde_json::from_str(include_str!(
            "../../../../fixtures/p2-commerce-lab/p23-contract.json"
        ))
        .unwrap();
        let plan = Plan {
            digest: "d".into(),
            created_ms: 0,
            routes: Vec::new(),
            workflows: a.workflows.clone(),
            tests: build_tests(&a).unwrap(),
            coverage: BTreeMap::new(),
            uncertainty: Vec::new(),
        };
        let v = serde_json::to_value(analyze(&a, &plan, None, None, Vec::new())).unwrap();
        for key in [
            "version",
            "generated_ms",
            "routes",
            "authorization",
            "workflows",
            "records",
            "hypotheses",
            "remediation",
            "verdicts",
            "limitations",
        ] {
            assert!(v.get(key).is_some(), "missing {key}");
        }
        assert_eq!(v["records"], serde_json::json!([]));
        for key in ["nodes", "edges", "decisions", "inconsistencies"] {
            assert!(
                v["authorization"][key].is_array(),
                "missing authorization.{key}"
            );
        }
        let w = &v["workflows"][0];
        assert!(w["invariants"].is_array() && w["states"].is_array());
        assert!(w["transitions"][0]["body"].is_null());
        let run = ConcurrencyResult {
            test_id: "t".into(),
            version: TEST_SCHEMA_VERSION.into(),
            workflow_id: "w".into(),
            transition_id: "x".into(),
            workers: 2,
            started_ms: 0,
            finished_ms: 0,
            rounds: Vec::new(),
            verdict: Verdict::Skipped,
            findings: Vec::new(),
            requests_used: 0,
            limitations: Vec::new(),
        };
        let r = serde_json::to_value(run).unwrap();
        assert_eq!(r["rounds"], serde_json::json!([]));
        assert_eq!(r["findings"], serde_json::json!([]));
        assert_eq!(r["verdict"], "skipped");
    }
}
