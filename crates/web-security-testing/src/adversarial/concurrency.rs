//! Bounded race-condition verification for isolated synthetic workflows. This is an
//! invariant checker, not a load tool: workers are capped by the owner scope (max 8),
//! rounds by `MAX_ROUNDS`, and every request draws from the shared scope budget.
use super::*;
use std::time::{Duration, Instant};

pub const MAX_ROUNDS: usize = 3;
const START_DELAY: Duration = Duration::from_millis(1500);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConcurrencySpec {
    pub workflow_id: String,
    pub transition_id: String,
    pub workers: usize,
    pub rounds: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConcurrencyRound {
    pub round: usize,
    pub case_id: String,
    pub accepted: usize,
    pub rejected: usize,
    pub errors: usize,
    pub state_before_sha256: Option<String>,
    pub state_after_sha256: Option<String>,
    pub violations: Vec<String>,
    pub status: String,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConcurrencyResult {
    pub test_id: String,
    pub version: String,
    pub workflow_id: String,
    pub transition_id: String,
    pub workers: usize,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub rounds: Vec<ConcurrencyRound>,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub requests_used: usize,
    pub limitations: Vec<String>,
}

pub fn run_concurrency(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    session_id: &str,
    spec: &ConcurrencySpec,
    cancelled: Arc<AtomicBool>,
) -> Result<ConcurrencyResult, String> {
    let policy = validate(a)?;
    let digest = hash(&serde_json::to_string(a).map_err(|e| e.to_string())?);
    if plan.digest != digest
        || approval.digest != digest
        || approval.expires_ms < now_ms()
        || approval.expires_ms > now_ms() + 900_000
    {
        return Err("expired or mismatched plan approval".into());
    }
    if !approval.state_changes_approved
        || !a.scope.active_testing
        || !a.scope.allow_non_idempotent_methods
        || !a.synthetic_data_confirmed
    {
        return Err("concurrency verification requires approved state changes in a synthetic local/staging sandbox".into());
    }
    if session_id.is_empty()
        || session_id.len() > 80
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid session identifier".into());
    }
    let ceiling = policy.config().concurrency.min(8);
    if spec.workers < 2 || spec.workers > ceiling {
        return Err(format!(
            "workers must be between 2 and the owner-approved concurrency ceiling ({ceiling})"
        ));
    }
    if spec.rounds == 0 || spec.rounds > MAX_ROUNDS {
        return Err(format!("rounds must be between 1 and {MAX_ROUNDS}"));
    }
    let w = a
        .workflows
        .iter()
        .find(|w| w.id == spec.workflow_id)
        .ok_or("unknown workflow")?;
    let t = w
        .transitions
        .iter()
        .find(|t| t.id == spec.transition_id)
        .ok_or("unknown transition")?;
    if w.invariants.is_empty() {
        return Err("concurrency verification needs at least one owner invariant".into());
    }
    let actor = a
        .identities
        .iter()
        .find(|i| i.id == w.actor_id)
        .ok_or("workflow actor missing")?;
    let mut setup = Vec::new();
    prerequisites(w, &t.id, &mut BTreeSet::new(), &mut setup)?;
    let budget = RequestBudget::new(policy.config().max_requests);
    let requester = ScopedRequester::new(
        policy.clone(),
        actor.auth.clone(),
        budget.clone(),
        cancelled.clone(),
    );
    let tenant = w.owner_tenant.as_str();
    let render = |s: &str, case: &str| s.replace("{{case_id}}", case).replace("{{tenant}}", tenant);
    let read_state = |case: &str| -> Result<Value, String> {
        let u = assert_path(&policy, &render(&w.state_path, case))?;
        let r = requester.get(&u).map_err(|e| e.to_string())?;
        if !(200..300).contains(&r.status) || r.truncated {
            return Err("synthetic state oracle unavailable or truncated".into());
        }
        serde_json::from_slice(&r.body).map_err(|_| "state oracle returned invalid JSON".into())
    };
    let violated = |v: &Value| -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for r in &w.invariants {
            match (r.when.evaluate(v), r.must.evaluate(v)) {
                (Some(true), Some(false)) => out.push(r.id.clone()),
                (None, _) | (_, None) => return Err("state oracle lacks invariant fields".into()),
                _ => {}
            }
        }
        Ok(out)
    };
    let test_id = format!("concurrency-{}-{}", w.id, t.id);
    let started_ms = now_ms();
    let mut rounds = Vec::new();
    for round in 1..=spec.rounds {
        let case_id = format!("{session_id}-cc-{round}");
        let mut rec = ConcurrencyRound {
            round,
            case_id: case_id.clone(),
            accepted: 0,
            rejected: 0,
            errors: 0,
            state_before_sha256: None,
            state_after_sha256: None,
            violations: Vec::new(),
            status: "inconclusive".into(),
            reason: None,
        };
        if cancelled.load(Ordering::SeqCst) || approval.expires_ms < now_ms() {
            rec.status = "skipped".into();
            rec.reason = Some("cancelled or approval expired".into());
            rounds.push(rec);
            continue;
        }
        let prepared = (|| -> Result<Value, String> {
            for step in &setup {
                let st = w
                    .transitions
                    .iter()
                    .find(|x| &x.id == step)
                    .ok_or("setup transition missing")?;
                let u = assert_path(&policy, &render(&st.path, &case_id))?;
                let r = requester
                    .send(
                        Method::from_bytes(st.method.as_bytes()).map_err(|e| e.to_string())?,
                        &u,
                        Some(&render(&st.body.to_string(), &case_id)),
                        &[("Content-Type", "application/json")],
                    )
                    .map_err(|e| e.to_string())?;
                if !(200..300).contains(&r.status) {
                    return Err("workflow prerequisite was rejected".into());
                }
            }
            let before = read_state(&case_id)?;
            if !violated(&before)?.is_empty() {
                return Err("baseline already violates an invariant".into());
            }
            Ok(before)
        })();
        let before = match prepared {
            Ok(v) => v,
            Err(e) => {
                rec.reason = Some(e);
                rounds.push(rec);
                continue;
            }
        };
        rec.state_before_sha256 = Some(hash(before.to_string()));
        let url = assert_path(&policy, &render(&t.path, &case_id))?;
        let body = render(&t.body.to_string(), &case_id);
        let method = Method::from_bytes(t.method.as_bytes()).map_err(|e| e.to_string())?;
        // Workers finish scope checks and client setup first, then release together.
        let start_at = Instant::now() + START_DELAY;
        let handles: Vec<_> = (0..spec.workers)
            .map(|_| {
                let (r, u, b, m) = (requester.clone(), url.clone(), body.clone(), method.clone());
                std::thread::spawn(move || {
                    r.send_at(
                        m,
                        &u,
                        Some(&b),
                        &[("Content-Type", "application/json")],
                        start_at,
                    )
                    .map(|resp| resp.status)
                })
            })
            .collect();
        for h in handles {
            match h.join() {
                Ok(Ok(s)) if (200..300).contains(&s) => rec.accepted += 1,
                Ok(Ok(_)) => rec.rejected += 1,
                _ => rec.errors += 1,
            }
        }
        match read_state(&case_id).and_then(|after| {
            rec.state_after_sha256 = Some(hash(after.to_string()));
            violated(&after)
        }) {
            Err(e) => rec.reason = Some(e),
            Ok(v) if !v.is_empty() => {
                rec.violations = v;
                rec.status = "failed".into();
            }
            Ok(_) if rec.errors == 0 => rec.status = "passed".into(),
            Ok(_) => rec.reason = Some("some concurrent requests did not complete".into()),
        }
        rounds.push(rec);
    }
    let failed = rounds.iter().filter(|r| r.status == "failed").count();
    let passed = rounds.iter().filter(|r| r.status == "passed").count();
    // A single violating round is real backend evidence but not yet shown to be repeatable.
    let verdict = if failed >= 2 {
        Verdict::Confirmed
    } else if failed == 1 {
        Verdict::Potential
    } else if passed == spec.rounds {
        Verdict::Passed
    } else if rounds.iter().all(|r| r.status == "skipped") {
        Verdict::Skipped
    } else {
        Verdict::Inconclusive
    };
    let mut findings = Vec::new();
    if matches!(verdict, Verdict::Confirmed | Verdict::Potential) {
        let rules: BTreeSet<_> = rounds.iter().flat_map(|r| r.violations.clone()).collect();
        for rule in rules {
            let inv = w.invariants.iter().find(|i| i.id == rule);
            findings.push(Finding {
                id: hash(format!("{session_id}:{test_id}:{rule}")),
                rule: rule.clone(),
                test_id: test_id.clone(),
                timestamp_ms: started_ms,
                confidence: if verdict == Verdict::Confirmed {
                    "verified_backend_state_repeated".into()
                } else {
                    "verified_backend_state_single_round".into()
                },
                impact: inv.map(|i| i.impact.clone()).unwrap_or_default(),
                expected: inv.map(|i| i.description.clone()).unwrap_or_default(),
                actual: format!(
                    "{failed}/{} bounded rounds of {} simultaneous {} requests violated the invariant",
                    spec.rounds, spec.workers, t.id
                ),
            });
        }
    }
    Ok(ConcurrencyResult {
        test_id,
        version: TEST_SCHEMA_VERSION.into(),
        workflow_id: w.id.clone(),
        transition_id: t.id.clone(),
        workers: spec.workers,
        started_ms,
        finished_ms: now_ms(),
        rounds,
        verdict,
        findings,
        requests_used: budget.used(),
        limitations: vec![
            "Race windows are timing dependent; a pass shows no violation in the bounded rounds, not absence of races.".into(),
        ],
    })
}
