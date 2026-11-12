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
    /// Response header in which the isolated target attests each request's execution
    /// window as `start_us;end_us;worker` (wall-clock microseconds). Without it a passing
    /// round cannot show that requests ran in parallel and stays inconclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_header: Option<String>,
}

/// What actually ran in parallel in one round, not just how many workers were requested.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ParallelismObservation {
    /// verified | serialized | unverified
    pub status: String,
    /// Most requests simultaneously in flight on the client side.
    pub client_max_in_flight: usize,
    /// Most attested server executions overlapping at one instant.
    pub server_max_overlap: Option<usize>,
    /// Distinct server workers that attested a window.
    pub server_workers: usize,
    pub attested_requests: usize,
    /// Client time from the synchronized release to the last response.
    pub spread_ms: u64,
    /// Attested windows longer than the client's own wait for that request (discarded).
    #[serde(default)]
    pub inconsistent_windows: usize,
}

/// Largest number of half-open intervals overlapping at one instant.
fn max_overlap(intervals: &[(u64, u64)]) -> usize {
    let mut events: Vec<(u64, i32)> = intervals
        .iter()
        .flat_map(|&(a, b)| [(a, 1), (b.max(a + 1), -1)])
        .collect();
    // Ends sort before starts at the same instant: touching windows do not overlap.
    events.sort();
    let (mut now, mut best) = (0i32, 0i32);
    for (_, d) in events {
        now += d;
        best = best.max(now);
    }
    best.max(0) as usize
}

fn parse_window(v: &str) -> Option<(u64, u64, String)> {
    let mut it = v.trim().split(';');
    let start: u64 = it.next()?.trim().parse().ok()?;
    let end: u64 = it.next()?.trim().parse().ok()?;
    let worker = it.next()?.trim();
    (end >= start
        && end - start < 600_000_000
        && !worker.is_empty()
        && worker.len() <= 64
        && it.next().is_none())
    .then(|| (start, end, worker.to_string()))
}

/// Slack for clock granularity when comparing an attested window with the client's view.
const WINDOW_SLACK_US: u64 = 25_000;

/// The server cannot have executed a request for longer than the client waited for it; an
/// attested window that claims so is not evidence (misconfigured or untruthful target).
fn consistent(window: &(u64, u64, String), client_elapsed_us: u64) -> bool {
    window.1 - window.0 <= client_elapsed_us + WINDOW_SLACK_US
}

fn observe(
    client: &[(u64, u64)],
    attested: &[(u64, u64, String)],
    inconsistent: usize,
    spread_ms: u64,
) -> ParallelismObservation {
    let windows: Vec<(u64, u64)> = attested.iter().map(|(a, b, _)| (*a, *b)).collect();
    let workers: BTreeSet<&String> = attested.iter().map(|(_, _, w)| w).collect();
    let server = (!windows.is_empty()).then(|| max_overlap(&windows));
    ParallelismObservation {
        status: match server {
            _ if inconsistent > 0 => "unverified",
            Some(n) if n >= 2 => "verified",
            Some(_) if attested.len() >= 2 => "serialized",
            _ => "unverified",
        }
        .into(),
        inconsistent_windows: inconsistent,
        client_max_in_flight: max_overlap(client),
        server_max_overlap: server,
        server_workers: workers.len(),
        attested_requests: attested.len(),
        spread_ms,
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallelism: Option<ParallelismObservation>,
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
    if spec.timing_header.as_ref().is_some_and(|h| {
        h.is_empty() || h.len() > 64 || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err("timing header must be a bounded HTTP header name".into());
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
            parallelism: None,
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
                let header = spec.timing_header.clone();
                std::thread::spawn(move || {
                    let resp = r.send_at(
                        m,
                        &u,
                        Some(&b),
                        &[("Content-Type", "application/json")],
                        start_at,
                    )?;
                    let received = Instant::now();
                    let window = header.and_then(|h| {
                        resp.headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(&h))
                            .and_then(|(_, v)| parse_window(v))
                    });
                    Ok::<_, crate::RequestError>((resp.status, received, window))
                })
            })
            .collect();
        let (mut client, mut attested, mut last) = (Vec::new(), Vec::new(), start_at);
        let mut inconsistent = 0;
        for h in handles {
            match h.join() {
                Ok(Ok((s, received, window))) => {
                    if (200..300).contains(&s) {
                        rec.accepted += 1;
                    } else {
                        rec.rejected += 1;
                    }
                    let us = received.saturating_duration_since(start_at).as_micros() as u64;
                    client.push((0, us));
                    last = last.max(received);
                    match window {
                        Some(w) if consistent(&w, us) => attested.push(w),
                        Some(_) => inconsistent += 1,
                        None => {}
                    }
                }
                _ => rec.errors += 1,
            }
        }
        let observed = observe(
            &client,
            &attested,
            inconsistent,
            last.saturating_duration_since(start_at).as_millis() as u64,
        );
        let parallel = observed.status == "verified";
        let parallel_status = observed.status.clone();
        rec.parallelism = Some(observed);
        match read_state(&case_id).and_then(|after| {
            rec.state_after_sha256 = Some(hash(after.to_string()));
            violated(&after)
        }) {
            Err(e) => rec.reason = Some(e),
            Ok(v) if !v.is_empty() => {
                rec.violations = v;
                rec.status = "failed".into();
            }
            Ok(_) if rec.errors == 0 && parallel => rec.status = "passed".into(),
            // No violation, but no evidence that the requests ran in parallel either: a
            // serialized round tests nothing about the race.
            Ok(_) if rec.errors == 0 => {
                rec.reason = Some(format!(
                    "parallel execution was not demonstrated ({parallel_status}); no violation is not a pass"
                ))
            }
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
            "A round passes only when the target attested overlapping execution windows; without them a clean round stays inconclusive.".into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_counts_simultaneous_windows_only() {
        assert_eq!(max_overlap(&[(0, 10), (5, 15), (20, 30)]), 2);
        // Back-to-back windows are serialized execution.
        assert_eq!(max_overlap(&[(0, 10), (10, 20), (20, 30)]), 1);
        assert_eq!(max_overlap(&[]), 0);
    }

    #[test]
    fn parallelism_is_verified_only_by_overlapping_attested_windows() {
        let client = [(0, 50), (0, 90), (0, 120)];
        let w = |a, b, id: &str| (a, b, id.to_string());
        let parallel = observe(
            &client,
            &[w(0, 40, "1"), w(10, 50, "2"), w(20, 60, "3")],
            0,
            120,
        );
        assert_eq!(parallel.status, "verified");
        assert_eq!(
            (parallel.server_max_overlap, parallel.server_workers),
            (Some(3), 3)
        );
        assert_eq!(parallel.client_max_in_flight, 3);
        // In flight together on the client, executed one after another on the server.
        let serial = observe(
            &client,
            &[w(0, 30, "1"), w(30, 60, "1"), w(60, 90, "1")],
            0,
            120,
        );
        assert_eq!(serial.status, "serialized");
        assert_eq!(serial.client_max_in_flight, 3);
        assert_eq!(observe(&client, &[], 0, 120).status, "unverified");
    }

    #[test]
    fn windows_longer_than_the_client_wait_are_not_evidence() {
        let w = (0, 900_000, "1".to_string());
        // A 0.9 s server execution inside a 0.1 s round trip cannot be real.
        assert!(!consistent(&w, 100_000));
        assert!(consistent(&(0, 90_000, "1".into()), 100_000));
        let client = [(0, 100_000), (0, 100_000)];
        let forged = observe(&client, &[(0, 60_000, "1".into())], 1, 100);
        assert_eq!(forged.status, "unverified");
        assert_eq!(forged.inconsistent_windows, 1);
    }

    #[test]
    fn malformed_windows_are_ignored() {
        assert_eq!(parse_window("10;20;4242"), Some((10, 20, "4242".into())));
        for bad in ["", "20;10;1", "a;b;c", "1;2", "1;2;3;4", "1;2;"] {
            assert_eq!(parse_window(bad), None, "{bad}");
        }
    }
}
