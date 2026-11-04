//! Authorization coverage: every (route, identity) cell classified from the owner
//! contract, executed and reproduced evidence, and per-identity browser observations.
//! Browser differences only ever become *proposed* policies; nothing is a finding until
//! an adopted policy has been executed and verified.
use super::intelligence::permission;
use super::planner::{expected_route_access, expected_transition_access, route_relation};
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoverageCell {
    pub identity_id: String,
    pub role: String,
    /// Owner-contract expectation ("allow"/"deny"); None when no policy covers the route.
    pub expected: Option<String>,
    pub observed_status: Option<u16>,
    pub tests: Vec<String>,
    pub verdict: Option<Verdict>,
    /// passing | failing | inconclusive | skipped | planned | observed_only | untested
    pub state: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteCoverage {
    pub method: String,
    pub path: String,
    pub permission: String,
    pub sources: Vec<String>,
    pub in_contract: bool,
    pub state: String,
    pub cells: Vec<CoverageCell>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PermissionCoverage {
    pub permission: String,
    pub routes: Vec<String>,
    pub counts: BTreeMap<String, usize>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposedPolicy {
    pub policy: RoutePolicy,
    pub basis: Vec<String>,
    pub status: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransitionCoverage {
    pub workflow_id: String,
    pub transition_id: String,
    pub checks: BTreeMap<String, String>,
    pub missing: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoverageReport {
    pub version: String,
    pub generated_ms: u64,
    pub routes: Vec<RouteCoverage>,
    pub permissions: Vec<PermissionCoverage>,
    pub proposals: Vec<ProposedPolicy>,
    pub transitions: Vec<TransitionCoverage>,
    pub totals: BTreeMap<String, usize>,
    pub review: Vec<String>,
    pub limitations: Vec<String>,
}

const STATES: [&str; 7] = [
    "failing",
    "inconclusive",
    "skipped",
    "planned",
    "untested",
    "observed_only",
    "passing",
];
/// Lower index is worse; a route is only as covered as its weakest cell.
fn severity(s: &str) -> usize {
    STATES.iter().position(|x| *x == s).unwrap_or(0)
}
fn verdict_state(v: Verdict) -> &'static str {
    match v {
        Verdict::Confirmed | Verdict::Potential => "failing",
        Verdict::Inconclusive => "inconclusive",
        Verdict::Skipped => "skipped",
        Verdict::Passed => "passing",
    }
}
fn verdict_rank(v: Verdict) -> u8 {
    match v {
        Verdict::Confirmed => 0,
        Verdict::Potential => 1,
        Verdict::Inconclusive => 2,
        Verdict::Skipped => 3,
        Verdict::Passed => 4,
    }
}
fn path_of(u: &str) -> Option<String> {
    url::Url::parse(u).ok().map(|u| u.path().to_string())
}

pub fn coverage(
    a: &Assessment,
    plan: &Plan,
    report: Option<&Report>,
    verification: Option<&Report>,
    observations: &[Value],
    concurrency: &[ConcurrencyResult],
) -> CoverageReport {
    let intel = analyze(a, plan, report, verification, Vec::new());
    let records: BTreeMap<&str, &TestRecord> = intel
        .records
        .iter()
        .map(|r| (r.test_id.as_str(), r))
        .collect();
    let target = url::Url::parse(&a.scope.target_url).ok();
    let same_origin = |u: &str| {
        url::Url::parse(u)
            .ok()
            .zip(target.as_ref())
            .is_some_and(|(u, t)| u.origin() == t.origin())
    };

    // Identities: the contract's, plus browser-only contexts (e.g. logged-out) as anonymous.
    let mut people: Vec<(String, String, Option<&Identity>)> = a
        .identities
        .iter()
        .map(|i| (i.id.clone(), i.role.clone(), Some(i)))
        .collect();
    for o in observations {
        if let Some(id) = o["auth_context_id"].as_str() {
            if !people.iter().any(|(p, _, _)| p == id) && people.len() < 32 {
                people.push((id.to_string(), "anonymous".into(), None));
            }
        }
    }

    // Route keys from contract, workflows, discovery and browser observations.
    let mut keys: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for p in &a.authorization {
        keys.entry((p.method.clone(), p.path.clone()))
            .or_default()
            .insert("owner_contract".into());
    }
    for w in &a.workflows {
        for t in &w.transitions {
            keys.entry((t.method.clone(), t.path.clone()))
                .or_default()
                .insert(format!("workflow:{}", w.id));
        }
    }
    for r in &plan.routes {
        if let Some(p) = path_of(&r.url).filter(|_| same_origin(&r.url)) {
            keys.entry((r.method.clone(), p))
                .or_default()
                .extend(r.sources.iter().cloned());
        }
    }
    let mut observed: BTreeMap<(String, String, String), u16> = BTreeMap::new();
    for o in observations {
        let (Some(u), Some(m), Some(who)) = (
            o["url"].as_str(),
            o["method"].as_str(),
            o["auth_context_id"].as_str(),
        ) else {
            continue;
        };
        let Some(p) = path_of(u).filter(|_| same_origin(u)) else {
            continue;
        };
        keys.entry((m.to_string(), p.clone()))
            .or_default()
            .insert("browser_observed".into());
        if let Some(s) = o["status"].as_u64().and_then(|s| u16::try_from(s).ok()) {
            observed.insert((m.to_string(), p, who.to_string()), s);
        }
    }

    let authz_kinds = ["authorization_matrix", "cross_route_access"];
    let mut routes = Vec::new();
    for ((method, path), sources) in keys.into_iter().take(500) {
        let policy = a
            .authorization
            .iter()
            .find(|p| p.method == method && p.path == path);
        let transition = a.workflows.iter().find_map(|w| {
            w.transitions
                .iter()
                .find(|t| t.method == method && t.path == path)
                .map(|t| (w, t))
        });
        let mut cells = Vec::new();
        for (id, role, identity) in &people {
            let expected = match (policy, transition, identity) {
                (Some(p), _, Some(i)) => Some(expected_route_access(p, i, route_relation(a, p, i))),
                (None, Some((w, t)), Some(i)) => {
                    let owner = a.identities.iter().find(|o| o.id == w.actor_id);
                    let delegates = w
                        .object
                        .as_ref()
                        .map(|o| o.delegates.as_slice())
                        .unwrap_or(&[]);
                    owner.map(|o| {
                        i.id == o.id
                            || expected_transition_access(w, t, i, Relation::of(i, o, delegates))
                    })
                }
                _ => None,
            }
            .map(|allowed| if allowed { "allow" } else { "deny" }.to_string());
            let tests: Vec<String> = plan
                .tests
                .iter()
                .filter(|t| {
                    t.method == method
                        && t.path == path
                        && &t.identity_id == id
                        && (authz_kinds.contains(&t.kind.as_str())
                            || (t.kind == "valid_transition"))
                })
                .map(|t| t.id.clone())
                .collect();
            let verdict = tests
                .iter()
                .filter_map(|t| records.get(t.as_str()).map(|r| r.verdict))
                .min_by_key(|v| verdict_rank(*v));
            let observed_status = observed
                .get(&(method.clone(), path.clone(), id.clone()))
                .copied();
            let state = match (verdict, tests.is_empty(), observed_status) {
                (Some(v), _, _) => verdict_state(v),
                (None, false, _) => "planned",
                (None, true, Some(_)) => "observed_only",
                (None, true, None) => "untested",
            };
            cells.push(CoverageCell {
                identity_id: id.clone(),
                role: role.clone(),
                expected,
                observed_status,
                tests,
                verdict,
                state: state.into(),
            });
        }
        let state = cells
            .iter()
            .map(|c| c.state.as_str())
            .min_by_key(|s| severity(s))
            .unwrap_or("untested")
            .to_string();
        routes.push(RouteCoverage {
            permission: permission(&method, &path),
            in_contract: policy.is_some() || transition.is_some(),
            sources: sources.into_iter().collect(),
            method,
            path,
            state,
            cells,
        });
    }

    let mut permissions: BTreeMap<String, PermissionCoverage> = BTreeMap::new();
    let mut totals = BTreeMap::new();
    for r in &routes {
        let p = permissions
            .entry(r.permission.clone())
            .or_insert_with(|| PermissionCoverage {
                permission: r.permission.clone(),
                routes: Vec::new(),
                counts: BTreeMap::new(),
            });
        p.routes.push(format!("{} {}", r.method, r.path));
        for c in &r.cells {
            *p.counts.entry(c.state.clone()).or_insert(0) += 1;
            *totals.entry(c.state.clone()).or_insert(0) += 1;
        }
    }

    // Observed role differences on uncontracted read-only routes become proposals.
    let mut proposals = Vec::new();
    let mut review = Vec::new();
    for r in routes
        .iter()
        .filter(|r| !r.in_contract && r.method == "GET")
    {
        let seen: Vec<&CoverageCell> = r
            .cells
            .iter()
            .filter(|c| c.observed_status.is_some())
            .collect();
        let allowed: Vec<&CoverageCell> = seen
            .iter()
            .copied()
            .filter(|c| c.observed_status.is_some_and(|s| (200..300).contains(&s)))
            .collect();
        let refused: Vec<&CoverageCell> = seen
            .iter()
            .copied()
            .filter(|c| c.observed_status.is_some_and(|s| [401, 403].contains(&s)))
            .collect();
        let basis: Vec<String> = seen
            .iter()
            .map(|c| {
                format!(
                    "{} ({}) observed HTTP {}",
                    c.identity_id,
                    c.role,
                    c.observed_status.unwrap_or_default()
                )
            })
            .collect();
        if allowed.is_empty() || refused.is_empty() {
            if !allowed.is_empty()
                && allowed.iter().any(|c| c.role == "anonymous")
                && r.path.contains("admin")
            {
                review.push(format!(
                    "{} {} answered anonymous identities with 2xx; an owner policy is needed before this can be verified",
                    r.method, r.path
                ));
            }
            continue;
        }
        let roles: BTreeSet<String> = allowed.iter().map(|c| c.role.clone()).collect();
        if let Some(c) = refused.iter().find(|c| roles.contains(&c.role)) {
            review.push(format!(
                "{} {}: role '{}' was both allowed and refused ({}); enforcement may depend on tenant or ownership",
                r.method, r.path, c.role, basis.join(", ")
            ));
            continue;
        }
        proposals.push(ProposedPolicy {
            policy: RoutePolicy {
                method: r.method.clone(),
                path: r.path.clone(),
                allowed_roles: roles.into_iter().collect(),
                tenant_isolated: false,
                read_only: true,
                owner_tenant: None,
                owner_identity: None,
                setup: None,
                delegates: Vec::new(),
            },
            basis,
            status: "requires_owner_confirmation".into(),
        });
    }

    let mut transitions = Vec::new();
    for w in &a.workflows {
        for t in &w.transitions {
            let mut checks = BTreeMap::new();
            let mut missing = Vec::new();
            let mut expected_kinds =
                vec!["valid_transition", "duplicate_replay", "cross_route_access"];
            if !t.prerequisites.is_empty() {
                expected_kinds.push("skip_prerequisites");
            }
            let mut full = Vec::new();
            if prerequisites(w, &t.id, &mut BTreeSet::new(), &mut full).is_ok() && full.len() >= 2 {
                expected_kinds.push("skip_single_prerequisite");
            }
            expected_kinds.push("invalid_state_transition");
            for kind in expected_kinds {
                let ids: Vec<&str> = plan
                    .tests
                    .iter()
                    .filter(|x| {
                        x.workflow_id.as_deref() == Some(&w.id)
                            && x.transition_id.as_deref() == Some(&t.id)
                            && x.kind == kind
                    })
                    .map(|x| x.id.as_str())
                    .collect();
                if ids.is_empty() {
                    missing.push(kind.to_string());
                    continue;
                }
                let worst = ids
                    .iter()
                    .filter_map(|id| records.get(id).map(|r| r.verdict))
                    .min_by_key(|v| verdict_rank(*v));
                checks.insert(
                    kind.to_string(),
                    worst.map_or("planned", verdict_state).to_string(),
                );
            }
            let runs: Vec<&ConcurrencyResult> = concurrency
                .iter()
                .filter(|c| c.workflow_id == w.id && c.transition_id == t.id)
                .collect();
            match runs
                .iter()
                .map(|c| c.verdict)
                .min_by_key(|v| verdict_rank(*v))
            {
                Some(v) => {
                    checks.insert("concurrency".into(), verdict_state(v).into());
                }
                None if t.method != "GET" => missing.push("concurrency".into()),
                None => {}
            }
            transitions.push(TransitionCoverage {
                workflow_id: w.id.clone(),
                transition_id: t.id.clone(),
                checks,
                missing,
            });
        }
    }

    let mut limitations = vec![
        "Cells reflect only the identities in the owner contract and observed browser contexts.".into(),
        "Proposed policies are inferred from observed responses and must be confirmed by the owner before they are tested.".into(),
    ];
    if observations.is_empty() {
        limitations.push(
            "No browser observations were supplied; observed_only cells cannot occur.".into(),
        );
    }
    if report.is_none() {
        limitations.push("The plan has not been executed; tested cells are only planned.".into());
    }
    CoverageReport {
        version: TEST_SCHEMA_VERSION.into(),
        generated_ms: now_ms(),
        routes,
        permissions: permissions.into_values().collect(),
        proposals,
        transitions,
        totals,
        review,
        limitations,
    }
}

/// Applies owner-confirmed proposals to a contract. Policies for routes already covered
/// are never overwritten. The result must be prepared and approved like any contract.
pub fn adopt_proposals(a: &Assessment, confirmed: &[RoutePolicy]) -> Assessment {
    let mut next = a.clone();
    for p in confirmed {
        if !next
            .authorization
            .iter()
            .any(|x| x.method == p.method && x.path == p.path)
        {
            next.authorization.push(p.clone());
        }
    }
    next
}
