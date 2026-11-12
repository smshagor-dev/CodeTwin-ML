use super::*;

/// Role layer: tenant and global administrators satisfy admin-only rules.
fn role_allowed(allowed: &[String], i: &Identity) -> bool {
    allowed.contains(&i.role)
        || (["tenant_admin", "global_admin"].contains(&i.role.as_str())
            && allowed.iter().any(|r| r == "admin"))
}

pub(super) fn route_relation(a: &Assessment, p: &RoutePolicy, i: &Identity) -> Option<Relation> {
    let owner = a
        .identities
        .iter()
        .find(|x| Some(&x.id) == p.owner_identity.as_ref())?;
    Some(Relation::of(i, owner, &p.delegates))
}

pub(super) fn expected_route_access(p: &RoutePolicy, i: &Identity, rel: Option<Relation>) -> bool {
    role_allowed(&p.allowed_roles, i)
        && (!p.tenant_isolated || p.owner_tenant.as_deref() == Some(&i.tenant))
        && rel.is_none_or(|r| {
            matches!(
                r,
                Relation::Owner
                    | Relation::Delegate
                    | Relation::TenantAdmin
                    | Relation::GlobalAdmin
            ) || i.role == "admin"
        })
}

/// Expected access of a non-actor identity to a workflow transition. With an object model
/// the decision is object-level (owner, delegate, administrators); without one only roles
/// and the tenant are known, which `uncertainty` reports.
pub(super) fn expected_transition_access(
    w: &Workflow,
    t: &Transition,
    i: &Identity,
    rel: Relation,
) -> bool {
    if !role_allowed(&t.allowed_roles, i) {
        return false;
    }
    // A transition without prerequisites creates the caller's own object: ownership does
    // not apply yet, only the role and tenant.
    let Some(o) = w.object.as_ref().filter(|_| !t.prerequisites.is_empty()) else {
        return i.tenant == w.owner_tenant;
    };
    match rel {
        Relation::Owner => true,
        Relation::Delegate => o.delegate_transitions.contains(&t.id),
        Relation::TenantAdmin => o.tenant_admin_access,
        Relation::GlobalAdmin => o.global_admin_access,
        _ => false,
    }
}

/// One representative identity per (relation, role) class: further identities of the same
/// class repeat the same policy question without adding evidence.
fn representatives<'a>(
    a: &'a Assessment,
    w: &Workflow,
    owner: &Identity,
) -> Vec<(&'a Identity, Relation)> {
    let delegates = w
        .object
        .as_ref()
        .map(|o| o.delegates.as_slice())
        .unwrap_or(&[]);
    let mut seen = BTreeSet::new();
    a.identities
        .iter()
        .filter(|i| i.id != w.actor_id)
        .map(|i| (i, Relation::of(i, owner, delegates)))
        .filter(|(i, r)| w.object.is_none() || seen.insert((*r, i.role.clone())))
        .collect()
}

pub(super) fn build_tests(a: &Assessment) -> Result<Vec<TestCase>, String> {
    let mut tests = Vec::new();
    for p in &a.authorization {
        // Each setup step brings its own prerequisites, in order and without repeats.
        let mut setup = Vec::new();
        if let Some(s) = &p.setup {
            let w = a
                .workflows
                .iter()
                .find(|w| w.id == s.workflow)
                .ok_or("authorization setup names an unknown workflow")?;
            for step in &s.steps {
                prerequisites(w, step, &mut BTreeSet::new(), &mut setup)?;
                if !setup.contains(step) {
                    setup.push(step.clone());
                }
            }
        }
        let modelled = p.setup.as_ref().is_some_and(|s| {
            a.workflows
                .iter()
                .any(|w| w.id == s.workflow && w.object.is_some())
        });
        for i in &a.identities {
            let relation = route_relation(a, p, i);
            tests.push(TestCase {
                id: String::new(),
                kind: "authorization_matrix".into(),
                identity_id: i.id.clone(),
                workflow_id: None,
                transition_id: None,
                method: p.method.clone(),
                path: p.path.clone(),
                expected_allowed: expected_route_access(p, i, relation),
                setup: setup.clone(),
                repeat: 1,
                // Creating the object is itself a state change, even for a read-only route.
                requires_mutation_approval: !p.read_only || p.setup.is_some(),
                setup_workflow_id: p.setup.as_ref().map(|s| s.workflow.clone()),
                relation,
                object_bound: modelled && relation.is_some(),
            });
        }
    }
    for w in &a.workflows {
        for t in &w.transitions {
            let mut setup = Vec::new();
            prerequisites(w, &t.id, &mut BTreeSet::new(), &mut setup)?;
            for (kind, steps, repeat) in [
                ("valid_transition", setup.clone(), 1),
                ("skip_prerequisites", Vec::new(), 1),
                ("duplicate_replay", setup, 2),
            ] {
                if kind == "skip_prerequisites" && t.prerequisites.is_empty() {
                    continue;
                }
                tests.push(TestCase {
                    id: String::new(),
                    kind: kind.into(),
                    identity_id: w.actor_id.clone(),
                    workflow_id: Some(w.id.clone()),
                    transition_id: Some(t.id.clone()),
                    method: t.method.clone(),
                    path: t.path.clone(),
                    expected_allowed: kind != "skip_prerequisites",
                    setup: steps,
                    repeat,
                    requires_mutation_approval: true,
                    setup_workflow_id: None,
                    relation: Some(Relation::Owner),
                    object_bound: false,
                });
            }
            // With several mandatory steps, omit each one individually (e.g. approval) while
            // performing the rest, so a single missing guard cannot hide behind the others.
            let mut full = Vec::new();
            prerequisites(w, &t.id, &mut BTreeSet::new(), &mut full)?;
            if full.len() >= 2 {
                for omitted in &full {
                    let mut steps = Vec::new();
                    for step in &full {
                        let mut needs = Vec::new();
                        prerequisites(w, step, &mut BTreeSet::new(), &mut needs)?;
                        if step != omitted && !needs.contains(omitted) {
                            steps.push(step.clone());
                        }
                    }
                    tests.push(TestCase {
                        id: String::new(),
                        kind: "skip_single_prerequisite".into(),
                        identity_id: w.actor_id.clone(),
                        workflow_id: Some(w.id.clone()),
                        transition_id: Some(t.id.clone()),
                        method: t.method.clone(),
                        path: t.path.clone(),
                        expected_allowed: false,
                        setup: steps,
                        repeat: 1,
                        requires_mutation_approval: true,
                        setup_workflow_id: None,
                        relation: Some(Relation::Owner),
                        object_bound: false,
                    });
                }
            }
            if w.state_pointer.is_some() {
                if let Some(other) = w
                    .transitions
                    .iter()
                    .find(|o| o.id != t.id && o.to != t.from)
                {
                    let mut steps = Vec::new();
                    prerequisites(w, &other.id, &mut BTreeSet::new(), &mut steps)?;
                    steps.push(other.id.clone());
                    tests.push(TestCase {
                        id: String::new(),
                        kind: "invalid_state_transition".into(),
                        identity_id: w.actor_id.clone(),
                        workflow_id: Some(w.id.clone()),
                        transition_id: Some(t.id.clone()),
                        method: t.method.clone(),
                        path: t.path.clone(),
                        expected_allowed: false,
                        setup: steps,
                        repeat: 1,
                        requires_mutation_approval: true,
                        setup_workflow_id: None,
                        relation: Some(Relation::Owner),
                        object_bound: false,
                    });
                }
            }
            let owner = a
                .identities
                .iter()
                .find(|i| i.id == w.actor_id)
                .ok_or("workflow actor missing")?;
            for (i, rel) in representatives(a, w, owner) {
                let expected = expected_transition_access(w, t, i, rel);
                // With an object model every identity meets a real, owner-prepared object in
                // the transition's source state, so a refusal is a meaningful verdict.
                let setup = if expected || w.object.is_some() {
                    let mut steps = Vec::new();
                    prerequisites(w, &t.id, &mut BTreeSet::new(), &mut steps)?;
                    steps
                } else {
                    Vec::new()
                };
                tests.push(TestCase {
                    id: String::new(),
                    kind: "cross_route_access".into(),
                    identity_id: i.id.clone(),
                    workflow_id: Some(w.id.clone()),
                    transition_id: Some(t.id.clone()),
                    method: t.method.clone(),
                    path: t.path.clone(),
                    expected_allowed: expected,
                    setup,
                    repeat: 1,
                    requires_mutation_approval: true,
                    setup_workflow_id: None,
                    relation: Some(rel),
                    object_bound: w.object.is_some(),
                });
            }
        }
    }
    if tests.len() > 1000 {
        return Err("test plan exceeds 1000 cases".into());
    }
    for (n, t) in tests.iter_mut().enumerate() {
        t.id = format!("case-{}", n + 1);
    }
    Ok(tests)
}
