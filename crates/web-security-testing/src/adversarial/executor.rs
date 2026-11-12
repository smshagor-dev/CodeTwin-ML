use super::*;

fn render(s: &str, case_id: &str, tenant: &str) -> String {
    s.replace("{{case_id}}", case_id)
        .replace("{{tenant}}", tenant)
}
fn state(
    requester: &ScopedRequester,
    policy: &ScopePolicy,
    w: &Workflow,
    case_id: &str,
) -> Result<Value, String> {
    let u = assert_path(policy, &render(&w.state_path, case_id, &w.owner_tenant))?;
    let r = requester.get(&u).map_err(|e| e.to_string())?;
    if r.status < 200 || r.status >= 300 || r.truncated {
        return Err("synthetic state oracle unavailable or truncated".into());
    }
    serde_json::from_slice(&r.body)
        .map_err(|_| "synthetic state oracle returned invalid JSON".into())
}

pub fn execute(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
) -> Result<Report, String> {
    execute_with_progress(a, plan, approval, session_id, cancelled, &mut |_, _, _| {
        Ok(())
    })
}

pub fn execute_with_progress(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    on_result: &mut impl FnMut(&TestResult, &[Finding], usize) -> Result<(), String>,
) -> Result<Report, String> {
    run(a, plan, approval, session_id, cancelled, None, on_result)
}

/// Independent re-execution of approved plan cases under a fresh synthetic case namespace.
pub fn execute_selected(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    test_ids: &BTreeSet<String>,
) -> Result<Report, String> {
    if test_ids.is_empty() {
        return Err("no cases selected for retest".into());
    }
    if test_ids
        .iter()
        .any(|id| !plan.tests.iter().any(|t| &t.id == id))
    {
        return Err("retest selection contains a case outside the approved plan".into());
    }
    run(
        a,
        plan,
        approval,
        session_id,
        cancelled,
        Some(test_ids),
        &mut |_, _, _| Ok(()),
    )
}

fn run(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    only: Option<&BTreeSet<String>>,
    on_result: &mut impl FnMut(&TestResult, &[Finding], usize) -> Result<(), String>,
) -> Result<Report, String> {
    let policy = validate(a)?;
    let digest = hash(&serde_json::to_string(a).map_err(|e| e.to_string())?);
    if digest != plan.digest
        || approval.digest != digest
        || approval.expires_ms < now_ms()
        || approval.expires_ms > now_ms() + 900_000
    {
        return Err("expired or mismatched plan approval".into());
    }
    if session_id.is_empty()
        || session_id.len() > 96
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid session identifier".into());
    }
    if serde_json::to_value(&plan.tests).map_err(|e| e.to_string())?
        != serde_json::to_value(build_tests(a)?).map_err(|e| e.to_string())?
    {
        return Err("test plan differs from approved assessment".into());
    }
    if plan.tests.is_empty() {
        return Err("owner contract has no executable cases".into());
    }
    let budget = RequestBudget::new(policy.config().max_requests);
    let started_ms = now_ms();
    let mut results = Vec::new();
    let mut findings = Vec::new();
    for test in &plan.tests {
        if only.is_some_and(|ids| !ids.contains(&test.id)) {
            continue;
        }
        let timestamp_ms = now_ms();
        let mut result = TestResult {
            test_id: test.id.clone(),
            status: "skipped".into(),
            identity_id: test.identity_id.clone(),
            method: test.method.clone(),
            url: test.path.clone(),
            timestamp_ms,
            response_status: None,
            response_sha256: None,
            state_before_sha256: None,
            state_after_sha256: None,
            reason: None,
        };
        if approval.expires_ms < now_ms() {
            result.reason = Some("approval expired during execution".into());
            results.push(result);
            continue;
        }
        if cancelled.load(Ordering::SeqCst) {
            result.reason = Some("cancelled".into());
            results.push(result);
            continue;
        }
        let active = test.requires_mutation_approval
            || !["GET", "HEAD", "OPTIONS"].contains(&test.method.as_str());
        if active
            && (!a.scope.active_testing
                || !a.scope.allow_non_idempotent_methods
                || !a.synthetic_data_confirmed
                || !approval.state_changes_approved)
        {
            result.reason =
                Some("state-changing tests require approved scope and synthetic sandbox".into());
            results.push(result);
            continue;
        }
        let Some(identity) = a.identities.iter().find(|i| i.id == test.identity_id) else {
            return Err("plan identity missing".into());
        };
        let requester = ScopedRequester::new(
            policy.clone(),
            identity.auth.clone(),
            budget.clone(),
            cancelled.clone(),
        );
        let case_id = format!("{session_id}-{}", test.id);
        // Authorization cases with an object setup borrow the workflow's actor, state oracle
        // and invariants, but have no transition of their own.
        let workflow = test
            .workflow_id
            .as_ref()
            .or(test.setup_workflow_id.as_ref())
            .and_then(|id| a.workflows.iter().find(|w| &w.id == id));
        let actor = workflow.and_then(|w| a.identities.iter().find(|i| i.id == w.actor_id));
        let oracle = ScopedRequester::new(
            policy.clone(),
            actor.map(|i| i.auth.clone()).unwrap_or_default(),
            budget.clone(),
            cancelled.clone(),
        );
        let tenant = workflow
            .map(|w| w.owner_tenant.as_str())
            .or_else(|| {
                a.authorization
                    .iter()
                    .find(|p| p.path == test.path && p.method == test.method)
                    .and_then(|p| p.owner_tenant.as_deref())
            })
            .unwrap_or(identity.tenant.as_str());
        let path = render(&test.path, &case_id, tenant);
        let u = assert_path(&policy, &path)?;
        result.url = crate::redact_url(&u);
        let before = workflow.map(|w| state(&oracle, &policy, w, &case_id));
        if let Some(Err(e)) = &before {
            // Missing state evidence can never be read as a pass.
            result.status = "inconclusive".into();
            result.reason = Some(e.clone());
            results.push(result);
            continue;
        }
        let mut before = before.and_then(Result::ok);
        result.state_before_sha256 = before.as_ref().map(|v| hash(v.to_string()));
        if let (Some(w), Some(baseline)) = (workflow, before.as_ref()) {
            let incomplete = w.invariants.iter().any(|r| {
                r.when.evaluate(baseline).is_none() || r.must.evaluate(baseline).is_none()
            }) || w
                .state_pointer
                .as_ref()
                .is_some_and(|p| baseline.pointer(p).is_none());
            let invalid = w.invariants.iter().any(|r| {
                r.when.evaluate(baseline) == Some(true) && r.must.evaluate(baseline) == Some(false)
            });
            if incomplete || invalid {
                result.status = "inconclusive".into();
                result.reason = Some(
                    if incomplete {
                        "synthetic state oracle lacks required fields"
                    } else {
                        "synthetic baseline already violates an invariant; reset the fixture"
                    }
                    .into(),
                );
                results.push(result);
                continue;
            }
        }

        let attempt = (|| -> Result<_, String> {
            if let Some(w) = workflow {
                for step in &test.setup {
                    let t = w
                        .transitions
                        .iter()
                        .find(|t| &t.id == step)
                        .ok_or("setup transition missing")?;
                    let url = assert_path(&policy, &render(&t.path, &case_id, tenant))?;
                    let b = render(&t.body.to_string(), &case_id, tenant);
                    if approval.expires_ms < now_ms() {
                        return Err("approval expired during prerequisite setup".into());
                    }
                    // Prerequisites belong to the owning actor; only the target operation runs
                    // as the identity under test.
                    let r = oracle
                        .send(
                            Method::from_bytes(t.method.as_bytes()).map_err(|e| e.to_string())?,
                            &url,
                            Some(&b),
                            &[("Content-Type", "application/json")],
                        )
                        .map_err(|e| e.to_string())?;
                    if r.status < 200 || r.status >= 300 {
                        return Err("workflow prerequisite was rejected".into());
                    }
                }
            }
            if let Some(w) = workflow {
                before = Some(state(&oracle, &policy, w, &case_id)?);
                if before.as_ref().is_some_and(|v| {
                    w.invariants.iter().any(|r| {
                        r.when.evaluate(v) == Some(true) && r.must.evaluate(v) == Some(false)
                    })
                }) {
                    return Err("prerequisite state violates an invariant; target operation was not executed".into());
                }

                result.state_before_sha256 = before.as_ref().map(|v| hash(v.to_string()));
            }
            let body = workflow
                .and_then(|w| {
                    w.transitions
                        .iter()
                        .find(|t| Some(&t.id) == test.transition_id.as_ref())
                })
                .map(|t| render(&t.body.to_string(), &case_id, tenant));
            let mut last = None;
            for _ in 0..test.repeat {
                if approval.expires_ms < now_ms() {
                    return Err("approval expired during replay".into());
                }
                last = Some(
                    requester
                        .send(
                            Method::from_bytes(test.method.as_bytes())
                                .map_err(|e| e.to_string())?,
                            &u,
                            body.as_deref(),
                            &[("Content-Type", "application/json")],
                        )
                        .map_err(|e| e.to_string())?,
                );
            }
            last.ok_or("empty execution".into())
        })();
        match attempt {
            Err(e) => {
                result.status = "inconclusive".into();
                result.reason = Some(e);
            }
            Ok(response) => {
                result.response_status = Some(response.status);
                result.response_sha256 = Some(hash(&response.body));
                let allowed = (200..300).contains(&response.status);
                // Business-rule refusals: invalid request/state, payment or plan required
                // (402), or quota/rate exhausted (429). State readback still decides findings.
                let rule_refusal = [400, 402, 409, 422, 429].contains(&response.status);
                // A 404 hides an object only if its owner prepared it and the oracle attests
                // that it exists; otherwise it is a missing fixture, never a denial.
                let object_exists = test.object_bound
                    && !test.setup.is_empty()
                    && workflow
                        .and_then(|w| w.object.as_ref())
                        .and_then(|o| o.exists_pointer.as_deref())
                        .zip(before.as_ref())
                        .is_some_and(|(p, v)| v.pointer(p) == Some(&Value::Bool(true)));
                let denied = [401, 403].contains(&response.status)
                    || (response.status == 404 && object_exists)
                    || ([
                        "skip_prerequisites",
                        "skip_single_prerequisite",
                        "invalid_state_transition",
                    ]
                    .contains(&test.kind.as_str())
                        && rule_refusal);
                let replay_rejected = test.kind == "duplicate_replay" && rule_refusal;
                result.status = if (test.expected_allowed && (allowed || replay_rejected))
                    || (!test.expected_allowed && denied)
                {
                    "passed"
                } else {
                    "inconclusive"
                }
                .into();
                if !test.expected_allowed
                    && allowed
                    && ["authorization_matrix", "cross_route_access"].contains(&test.kind.as_str())
                {
                    result.status = "failed".into();
                    findings.push(Finding {
                        id: hash(format!("{session_id}:{}:authorization", test.id)),
                        rule: "backend_authorization".into(),
                        test_id: test.id.clone(),
                        timestamp_ms,
                        confidence: "observed".into(),
                        impact: "Unauthorized access to an owner-declared restricted route".into(),
                        expected: "backend denies this identity (401/403)".into(),
                        actual: format!("HTTP {}", response.status),
                    });
                }
                if let Some(w) = workflow {
                    match state(&oracle, &policy, w, &case_id) {
                        Err(e) => {
                            result.status = "inconclusive".into();
                            result.reason = Some(e);
                        }
                        Ok(after) => {
                            result.state_after_sha256 = Some(hash(after.to_string()));
                            if (test.kind == "cross_route_access"
                                || (test.kind == "authorization_matrix"
                                    && test.setup_workflow_id.is_some()))
                                && !test.expected_allowed
                                && before.as_ref() != Some(&after)
                            {
                                result.status = "failed".into();
                                findings.push(Finding{id:hash(format!("{session_id}:{}:unauthorized-state",test.id)),rule:"unauthorized_state_change".into(),test_id:test.id.clone(),timestamp_ms,confidence:"verified_backend_state".into(),impact:"A forbidden identity changed synthetic backend state".into(),expected:"Forbidden requests must leave backend state unchanged".into(),actual:"Independent state readback changed after the forbidden request".into()});
                            }
                            if let (Some(pointer), Some(_)) =
                                (&w.state_pointer, &test.transition_id)
                            {
                                let transition = w
                                    .transitions
                                    .iter()
                                    .find(|t| Some(&t.id) == test.transition_id.as_ref())
                                    .ok_or("transition missing")?;
                                match (
                                    before.as_ref().and_then(|v| v.pointer(pointer)),
                                    after.pointer(pointer),
                                ) {
                                    (Some(prior), Some(next)) => {
                                        let invalid = prior.as_str() != Some(&transition.from);
                                        let violated = (invalid && prior != next)
                                            || (allowed
                                                && test.expected_allowed
                                                && next.as_str() != Some(&transition.to));
                                        if violated {
                                            result.status = "failed".into();
                                            findings.push(Finding{id:hash(format!("{session_id}:{}:state-graph",test.id)),rule:"workflow_state_transition".into(),test_id:test.id.clone(),timestamp_ms,confidence:"verified_backend_state".into(),impact:"Backend accepted a transition inconsistent with the owner workflow graph".into(),expected:format!("{} -> {}",transition.from,transition.to),actual:"State readback violated the declared transition".into()});
                                        } else if test.kind == "invalid_state_transition"
                                            && invalid
                                            && prior == next
                                        {
                                            result.status = "passed".into();
                                        }
                                    }
                                    _ => {
                                        if result.status != "failed" {
                                            result.status = "inconclusive".into();
                                            result.reason=Some("state oracle does not attest the workflow state pointer".into());
                                        }
                                    }
                                }
                            }
                            for rule in &w.invariants {
                                let was_bad = before.as_ref().is_some_and(|v| {
                                    rule.when.evaluate(v) == Some(true)
                                        && rule.must.evaluate(v) == Some(false)
                                });
                                match (rule.when.evaluate(&after), rule.must.evaluate(&after)) {
                                    (Some(true), Some(false)) if !was_bad => {
                                        result.status = "failed".into();
                                        findings.push(Finding {
                                            id: hash(format!(
                                                "{session_id}:{}:{}",
                                                test.id, rule.id
                                            )),
                                            rule: rule.id.clone(),
                                            test_id: test.id.clone(),
                                            timestamp_ms,
                                            confidence: "verified_backend_state".into(),
                                            impact: rule.impact.clone(),
                                            expected: rule.description.clone(),
                                            actual: format!(
                                                "{} failed at {}",
                                                rule.must.operator, rule.must.pointer
                                            ),
                                        });
                                    }
                                    (None, _) | (_, None) if result.status != "failed" => {
                                        result.status = "inconclusive".into();
                                        result.reason =
                                            Some("state oracle lacks invariant fields".into());
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                if result.status == "inconclusive"
                    && result.reason.is_none()
                    && test.expected_allowed
                    && [401, 403].contains(&response.status)
                    && test.relation == Some(Relation::SameTenantNonOwner)
                    && !test.object_bound
                {
                    result.reason = Some("a same-tenant non-owner was refused, but the contract declares no object ownership for this workflow; declare an object model to judge ownership".into());
                }
                if result.status == "inconclusive" && result.reason.is_none() {
                    result.reason =
                        Some("HTTP result alone does not prove backend enforcement".into());
                }
            }
        }
        on_result(&result, &findings, budget.used())?;
        results.push(result);
    }
    let status = if cancelled.load(Ordering::SeqCst) {
        "cancelled"
    } else if results
        .iter()
        .any(|r| r.status == "skipped" || r.status == "inconclusive")
    {
        "partial"
    } else {
        "completed"
    };
    Ok(Report {
        session_id: session_id.into(),
        digest,
        started_ms,
        finished_ms: now_ms(),
        status: status.into(),
        results,
        findings,
        requests_used: budget.used(),
    })
}
