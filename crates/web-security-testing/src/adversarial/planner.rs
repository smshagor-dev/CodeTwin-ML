use super::*;

pub(super) fn expected_route_access(p: &RoutePolicy, i: &Identity) -> bool {
    p.allowed_roles.contains(&i.role)
        && (!p.tenant_isolated || p.owner_tenant.as_deref() == Some(&i.tenant))
        && p.owner_identity
            .as_ref()
            .is_none_or(|o| o == &i.id || i.role == "admin")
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
        for i in &a.identities {
            tests.push(TestCase {
                id: String::new(),
                kind: "authorization_matrix".into(),
                identity_id: i.id.clone(),
                workflow_id: None,
                transition_id: None,
                method: p.method.clone(),
                path: p.path.clone(),
                expected_allowed: expected_route_access(p, i),
                setup: setup.clone(),
                repeat: 1,
                // Creating the object is itself a state change, even for a read-only route.
                requires_mutation_approval: !p.read_only || p.setup.is_some(),
                setup_workflow_id: p.setup.as_ref().map(|s| s.workflow.clone()),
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
                    });
                }
            }
            for i in &a.identities {
                if i.id != w.actor_id {
                    tests.push(TestCase {
                        id: String::new(),
                        kind: "cross_route_access".into(),
                        identity_id: i.id.clone(),
                        workflow_id: Some(w.id.clone()),
                        transition_id: Some(t.id.clone()),
                        method: t.method.clone(),
                        path: t.path.clone(),
                        expected_allowed: t.allowed_roles.contains(&i.role)
                            && i.tenant == w.owner_tenant,
                        setup: if t.allowed_roles.contains(&i.role) && i.tenant == w.owner_tenant {
                            let mut steps = Vec::new();
                            prerequisites(w, &t.id, &mut BTreeSet::new(), &mut steps)?;
                            steps
                        } else {
                            Vec::new()
                        },
                        repeat: 1,
                        requires_mutation_approval: true,
                        setup_workflow_id: None,
                    });
                }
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
