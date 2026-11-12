//! P2.3 end-to-end lab: real HTTP against an isolated loopback commerce server whose
//! vulnerabilities can be toggled per scenario. Every vulnerable run is re-executed against
//! the fixed variant so findings must disappear rather than being asserted by count.
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use web_security_testing::adversarial::*;

#[derive(Default)]
struct Flags {
    admin_open: AtomicBool,
    tenant_open: AtomicBool,
    bola_open: AtomicBool,
    unsettled_cashback: AtomicBool,
    duplicate_reward: AtomicBool,
    refund_open: AtomicBool,
    approval_skip: AtomicBool,
    order_open: AtomicBool,
    race: AtomicBool,
    oracle_down: AtomicBool,
}
impl Flags {
    fn reset(&self) {
        for f in [
            &self.admin_open,
            &self.tenant_open,
            &self.bola_open,
            &self.unsettled_cashback,
            &self.duplicate_reward,
            &self.refund_open,
            &self.approval_skip,
            &self.order_open,
            &self.race,
            &self.oracle_down,
        ] {
            f.store(false, Ordering::SeqCst);
        }
    }
}
type States = Arc<Mutex<BTreeMap<String, Value>>>;

struct Lab {
    origin: String,
    flags: Arc<Flags>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Lab {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let flags = Arc::new(Flags::default());
        let stop = Arc::new(AtomicBool::new(false));
        let states: States = Arc::default();
        let (f, s) = (flags.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (f, st) = (f.clone(), states.clone());
                        thread::spawn(move || handle(stream, &f, &st));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            origin,
            flags,
            stop,
            thread: Some(thread),
        }
    }
    fn assessment(&self) -> Assessment {
        let raw = include_str!("../../../fixtures/p2-commerce-lab/p23-contract.json")
            .replace("http://127.0.0.1:9087", &self.origin);
        serde_json::from_str(&raw).unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

fn micros() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros()
}

fn handle(mut stream: TcpStream, f: &Flags, states: &States) {
    let started = micros();
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = match stream.read(&mut buf) {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > 32768 {
            return;
        }
        if let Some(i) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let header = String::from_utf8_lossy(&bytes[..split]).to_string();
    let length = header
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|s| s.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    while bytes.len() < split + length {
        match stream.read(&mut buf) {
            Ok(n) if n > 0 => bytes.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    let mut first = header.lines().next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    if method == "POST" {
        // Realistic service time, so simultaneous requests overlap on the server.
        thread::sleep(Duration::from_millis(30));
    }
    let token = header
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.trim().to_string())
        })
        .unwrap_or_default();
    let (who, role, tenant) = match token.as_str() {
        "Bearer synthetic-user-secret" => ("regular", "user", "tenant-a"),
        "Bearer synthetic-user2-secret" => ("regular-2", "user", "tenant-a"),
        "Bearer synthetic-admin-secret" => ("admin", "admin", "tenant-a"),
        "Bearer synthetic-support-secret" => ("support", "privileged", "tenant-a"),
        "Bearer synthetic-other-secret" => ("other", "user", "tenant-b"),
        // Expired sessions are recognised but never authenticated.
        "Bearer synthetic-expired-secret" => ("expired", "expired", "tenant-a"),
        _ => ("anonymous", "anonymous", ""),
    };
    let authenticated = !["anonymous", "expired"].contains(&role);
    let body: Value = serde_json::from_slice(&bytes[split..split + length]).unwrap_or(json!({}));
    let on = |b: &AtomicBool| b.load(Ordering::SeqCst);
    let (code, content, response): (u16, &str, String) = match path.as_str() {
        "/" => (200, "text/html", "<h1>Synthetic commerce</h1><a href='/shop'>Shop</a><a href='/outside'>Out</a><script src='/app.js'></script>".into()),
        "/app.js" => (200, "application/javascript", "fetch('/api/v2/admin/audit');fetch('/cashback',{method:'POST'});fetch('/admin/orders');".into()),
        "/shop" => (200, "text/html", "Synthetic shop".into()),
        "/outside" => {
            let _ = write!(stream, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:9/unapproved\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
        "/openapi.json" => (200, "application/json", json!({"openapi":"3.0.0","info":{"title":"lab","version":"1"},"paths":{"/admin/orders":{"get":{"responses":{"200":{"description":"admin"}}}}}}).to_string()),
        "/admin/orders" | "/api/v2/admin/audit" => {
            let ok = role == "admin" || (authenticated && on(&f.admin_open));
            (if ok { 200 } else if authenticated { 403 } else { 401 }, "application/json", json!({"allowed":ok}).to_string())
        }
        "/tenant-a/orders" => {
            let ok = authenticated && (tenant == "tenant-a" || on(&f.tenant_open));
            (if ok { 200 } else if authenticated { 403 } else { 401 }, "application/json", json!({"tenant":"tenant-a"}).to_string())
        }
        "/accounts/regular/profile" => {
            let ok = authenticated && tenant == "tenant-a" && (who == "regular" || role == "admin" || on(&f.bola_open));
            (if ok { 200 } else if authenticated { 403 } else { 401 }, "application/json", json!({"owner":"regular"}).to_string())
        }
        _ => workflow(&method, &path, &body, role, tenant, authenticated, f, states),
    };
    // Test-only execution window: proves parallel processing to CodeTwin.
    let _ = write!(
        stream,
        "HTTP/1.1 {code} Result\r\nContent-Type: {content}\r\nContent-Length: {}\r\nX-Lab-Execution: {started};{};{:?}\r\nConnection: close\r\n\r\n{response}",
        response.len(),
        micros(),
        thread::current().id()
    );
}

#[allow(clippy::too_many_arguments)]
fn workflow(
    method: &str,
    path: &str,
    body: &Value,
    role: &str,
    tenant: &str,
    authenticated: bool,
    f: &Flags,
    states: &States,
) -> (u16, &'static str, String) {
    let on = |b: &AtomicBool| b.load(Ordering::SeqCst);
    let j = "application/json";
    if !authenticated {
        return (
            401,
            j,
            json!({"error":"authentication required"}).to_string(),
        );
    }
    if let Some(case) = path.strip_prefix("/state?case=") {
        if on(&f.oracle_down) {
            return (503, j, json!({"error":"oracle offline"}).to_string());
        }
        let mut all = states.lock().unwrap();
        return (200, j, fresh(&mut all, case).to_string());
    }
    let admin_route = path.starts_with("/admin/") || path == "/refund/approve";
    let role_ok = if admin_route {
        role == "admin" || on(&f.admin_open)
    } else {
        role == "user" || role == "admin"
    };
    if tenant != "tenant-a" || body["tenant"] != "tenant-a" || !role_ok {
        return (403, j, json!({"error":"forbidden"}).to_string());
    }
    if method != "POST" {
        return (405, j, "{}".into());
    }
    let case = body["transaction_id"].as_str().unwrap_or("").to_string();
    if case.is_empty() || case.len() > 120 {
        return (400, j, "{}".into());
    }
    if path == "/cashback" {
        let eligible = |s: &Value| {
            let phase_ok = s["phase"] == "settled"
                || on(&f.unsettled_cashback)
                || (on(&f.duplicate_reward) && s["phase"] == "rewarded");
            let paid_ok = s["paid"] == true || on(&f.unsettled_cashback);
            let once_ok = s["credits"] == 0 || on(&f.duplicate_reward);
            phase_ok && paid_ok && once_ok
        };
        if on(&f.race) {
            // Deliberate check-then-act: the eligibility read and the credit are not atomic.
            let ok = eligible(fresh(&mut states.lock().unwrap(), &case));
            if !ok {
                return (409, j, "{}".into());
            }
            thread::sleep(Duration::from_millis(150));
        }
        let mut all = states.lock().unwrap();
        let s = fresh(&mut all, &case);
        if !on(&f.race) && !eligible(s) {
            return (409, j, s.to_string());
        }
        s["credits"] = json!(s["credits"].as_u64().unwrap_or(0) + 1);
        s["phase"] = json!("rewarded");
        return (200, j, s.to_string());
    }
    let mut all = states.lock().unwrap();
    let s = fresh(&mut all, &case);
    let phase = s["phase"].as_str().unwrap_or("").to_string();
    let ok = match path {
        "/pay" => {
            let ok = phase == "created" || on(&f.order_open);
            if ok {
                s["paid"] = json!(true);
                s["phase"] = json!("settled");
            }
            ok
        }
        "/refund/request" => {
            let ok = phase == "settled" && s["paid"] == true;
            if ok {
                s["phase"] = json!("refund_requested");
            }
            ok
        }
        "/refund/approve" => {
            let ok = phase == "refund_requested";
            if ok {
                s["approved"] = json!(true);
                s["phase"] = json!("refund_approved");
            }
            ok
        }
        "/refund" => {
            let ok = s["refunded"] == false
                && if on(&f.refund_open) {
                    true
                } else if on(&f.approval_skip) {
                    s["paid"] == true
                        && ["settled", "refund_requested", "refund_approved"]
                            .contains(&phase.as_str())
                } else {
                    phase == "refund_approved" && s["paid"] == true && s["approved"] == true
                };
            if ok {
                s["refunded"] = json!(true);
                s["phase"] = json!("refunded");
            }
            ok
        }
        "/admin/reward" => {
            let ok = phase == "created";
            if ok {
                s["admin_count"] = json!(1);
                s["admin_role"] = json!(role);
                s["phase"] = json!("admin_rewarded");
            }
            ok
        }
        _ => return (404, j, "{}".into()),
    };
    (if ok { 200 } else { 409 }, j, s.to_string())
}
fn fresh<'a>(all: &'a mut BTreeMap<String, Value>, case: &str) -> &'a mut Value {
    all.entry(case.to_string()).or_insert(json!({
        "phase":"created","paid":false,"credits":0,"refunded":false,"approved":false,
        "admin_count":0,"admin_role":"none"
    }))
}

fn go() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}
fn approval(plan: &Plan) -> Approval {
    Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 600_000,
        state_changes_approved: true,
    }
}
fn run(lab: &Lab, a: &Assessment, plan: &Plan, session: &str) -> IntelligenceRun {
    let mut events = Vec::new();
    let run = assess(a, plan, &approval(plan), session, go(), &mut |s, m| {
        events.push(format!("{s}: {m}"))
    })
    .unwrap();
    assert!(events.iter().any(|e| e.starts_with("model:")));
    assert!(events.iter().any(|e| e.starts_with("report:")));
    let _ = lab;
    run
}
fn confirmed<'a>(r: &'a IntelligenceRun, rule: &str) -> Vec<&'a TestRecord> {
    r.intelligence
        .records
        .iter()
        .filter(|x| x.verdict == Verdict::Confirmed && x.rules.iter().any(|y| y == rule))
        .collect()
}
fn assert_clean(r: &IntelligenceRun) {
    let bad: Vec<_> = r
        .intelligence
        .records
        .iter()
        .filter(|x| !matches!(x.verdict, Verdict::Passed))
        .map(|x| {
            (
                &x.test_id,
                &x.kind,
                &x.identity_id,
                x.verdict,
                &x.rules,
                &x.actual_state,
                &x.limitations,
            )
        })
        .collect();
    assert!(r.report.findings.is_empty(), "{:#?}", r.report.findings);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Scenarios 1, 3, 5, 7, 9, 11, 15 (secure baseline) and 16 (scope).
#[test]
fn p23_secure_lab_passes_every_case_and_discovers_hidden_routes() {
    let lab = Lab::new();
    let a = lab.assessment();
    let plan = prepare(&a, go()).unwrap();
    let r = run(&lab, &a, &plan, "lab-p23-secure");
    assert_clean(&r);
    assert!(r.verification.is_none());
    // Hidden admin API referenced only from JavaScript is discovered and flagged as a
    // candidate, but no finding is produced from its name alone.
    let audit = r
        .intelligence
        .routes
        .iter()
        .find(|x| x.url.ends_with("/api/v2/admin/audit"))
        .expect("hidden admin API discovered");
    assert!(audit
        .classifications
        .contains(&"privileged_candidate".into()));
    assert!(audit
        .classifications
        .contains(&"incomplete_test_coverage".into()));
    let h = r
        .intelligence
        .hypotheses
        .iter()
        .find(|h| h.route.as_deref() == Some(audit.url.as_str()))
        .unwrap();
    assert_eq!(h.status, "untested_needs_owner_authorization_contract");
    let admin = r
        .intelligence
        .hypotheses
        .iter()
        .find(|h| {
            h.route
                .as_deref()
                .is_some_and(|u| u.ends_with("/admin/orders"))
        })
        .unwrap();
    assert_eq!(admin.status, "refuted_by_tests");
    // Scope: the off-origin redirect target never enters the inventory.
    assert!(r
        .intelligence
        .routes
        .iter()
        .all(|x| !x.url.contains("127.0.0.2")));
    assert!(plan.routes.iter().all(|x| !x.url.contains("127.0.0.2")));
    // Authorization graph and test matrix cover every synthetic identity class.
    let roles: std::collections::BTreeSet<_> = r
        .intelligence
        .authorization
        .decisions
        .iter()
        .map(|d| d.role.as_str())
        .collect();
    for role in [
        "anonymous",
        "user",
        "privileged",
        "admin",
        "cross_tenant",
        "expired_session",
    ] {
        assert!(roles.contains(role), "missing {role}");
    }
    assert!(r.intelligence.authorization.inconsistencies.is_empty());
    let cats: std::collections::BTreeSet<_> = r
        .intelligence
        .authorization
        .decisions
        .iter()
        .map(|d| d.category.as_str())
        .collect();
    for c in [
        "missing_authentication",
        "session_state",
        "cross_tenant",
        "object_level_horizontal",
        "function_level_vertical",
    ] {
        assert!(cats.contains(c), "missing category {c}: {cats:?}");
    }
    // Owner rules and inferred candidates are kept apart; inferred rules stay unconfirmed.
    let refund = r
        .intelligence
        .workflows
        .iter()
        .find(|w| w.id == "refund")
        .unwrap();
    assert!(refund
        .invariants
        .iter()
        .any(|i| i.provenance == "owner_confirmed" && i.evaluation == "held_in_executed_cases"));
    assert!(refund
        .invariants
        .iter()
        .filter(|i| i.provenance == "inferred")
        .all(|i| i.status == "unconfirmed_hypothesis"));
    assert!(plan
        .tests
        .iter()
        .any(|t| t.kind == "skip_single_prerequisite"
            && t.transition_id.as_deref() == Some("refund")));
    // Out-of-scope contract paths fail closed.
    let mut bad = a.clone();
    bad.authorization[0].path = "//evil.example/admin".into();
    assert!(prepare(&bad, go()).is_err());
}

/// Scenarios 2/3 (admin), 4/5 (tenant), plus horizontal object access.
#[test]
fn p23_authorization_defects_are_confirmed_then_cleared_by_fix() {
    let lab = Lab::new();
    let a = lab.assessment();
    let plan = prepare(&a, go()).unwrap();
    for (flag, category, label) in [
        (&lab.flags.admin_open, "function_level_vertical", "admin"),
        (&lab.flags.tenant_open, "cross_tenant", "tenant"),
        (&lab.flags.bola_open, "object_level_horizontal", "bola"),
    ] {
        lab.flags.reset();
        flag.store(true, Ordering::SeqCst);
        let r = run(&lab, &a, &plan, &format!("lab-p23-{label}-vuln"));
        let hits = confirmed(&r, "backend_authorization");
        assert!(!hits.is_empty(), "{label}: {:#?}", r.report.findings);
        let decisions: Vec<_> = r
            .intelligence
            .authorization
            .decisions
            .iter()
            .filter(|d| d.consistent == Some(false))
            .collect();
        assert!(
            decisions.iter().any(|d| d.category == category),
            "{label}: {decisions:#?}"
        );
        assert!(r.verification.is_some());
        assert!(r
            .intelligence
            .remediation
            .iter()
            .all(|x| x.requires_human_approval && !x.trace.is_empty()));
        if label == "admin" {
            // Regular users performed the admin-only state change: verified via state oracle.
            assert!(!confirmed(&r, "unauthorized_state_change").is_empty());
            let h = r
                .intelligence
                .hypotheses
                .iter()
                .find(|h| {
                    h.route
                        .as_deref()
                        .is_some_and(|u| u.ends_with("/admin/orders"))
                })
                .unwrap();
            assert_eq!(h.status, "confirmed");
        }
        lab.flags.reset();
        let fixed = run(&lab, &a, &plan, &format!("lab-p23-{label}-fixed"));
        assert_clean(&fixed);
        let retest = compare_retest(&r.report, &fixed.report);
        assert!(
            !retest.is_empty() && retest.iter().all(|x| x.outcome == "fixed"),
            "{retest:#?}"
        );
    }
}

/// Scenarios 6-13: business-logic defects, each verified via backend state and cleared by fix.
#[test]
fn p23_business_logic_defects_are_detected_and_fixed_variants_pass() {
    let lab = Lab::new();
    let a = lab.assessment();
    let plan = prepare(&a, go()).unwrap();
    for (flag, rule, label) in [
        (
            &lab.flags.unsettled_cashback,
            "payment_before_cashback",
            "unsettled",
        ),
        (&lab.flags.duplicate_reward, "reward_once", "duplicate"),
        (&lab.flags.refund_open, "refund_eligibility", "refund"),
        (
            &lab.flags.approval_skip,
            "refund_requires_approval",
            "approval",
        ),
        (
            &lab.flags.order_open,
            "workflow_state_transition",
            "ordering",
        ),
    ] {
        lab.flags.reset();
        flag.store(true, Ordering::SeqCst);
        let r = run(&lab, &a, &plan, &format!("lab-p23-{label}-vuln"));
        let hits = confirmed(&r, rule);
        assert!(!hits.is_empty(), "{label}: {:#?}", r.report.findings);
        assert!(hits.iter().all(|h| h.confidence == "verified_backend_state"
            && h.evidence.iter().any(|e| e.starts_with("state_after:"))
            && h.retest_status == "failed"));
        if label == "approval" {
            // Skipping every prerequisite is rejected (payment is checked); only omitting the
            // approval step alone exposes the defect.
            assert!(hits.iter().any(|h| h.kind == "skip_single_prerequisite"));
            assert!(hits.iter().all(|h| h.kind != "skip_prerequisites"));
        }
        assert!(!r.intelligence.remediation.is_empty());
        lab.flags.reset();
        let fixed = run(&lab, &a, &plan, &format!("lab-p23-{label}-fixed"));
        assert_clean(&fixed);
        assert!(compare_retest(&r.report, &fixed.report)
            .iter()
            .all(|x| x.outcome == "fixed"));
    }
}

/// Scenarios 14/15: bounded concurrency exposes a race that sequential replay misses.
#[test]
fn p23_bounded_concurrency_confirms_race_then_passes_after_fix() {
    let lab = Lab::new();
    let a = lab.assessment();
    let plan = prepare(&a, go()).unwrap();
    let ap = approval(&plan);
    let spec = ConcurrencySpec {
        workflow_id: "cashback".into(),
        transition_id: "cashback".into(),
        workers: 4,
        rounds: 3,
        timing_header: Some("X-Lab-Execution".into()),
    };
    lab.flags.race.store(true, Ordering::SeqCst);
    // Sequential replay alone does not reveal this defect.
    let seq = run(&lab, &a, &plan, "lab-p23-race-seq");
    assert!(confirmed(&seq, "reward_once").is_empty());
    let raced = run_concurrency(&a, &plan, &ap, "lab-p23-race", &spec, go()).unwrap();
    assert_eq!(raced.verdict, Verdict::Confirmed, "{raced:#?}");
    assert!(raced.findings.iter().any(|f| f.rule == "reward_once"));
    assert!(raced
        .rounds
        .iter()
        .all(|r| r.state_before_sha256.is_some() && r.state_after_sha256.is_some()));
    assert!(raced.requests_used <= a.scope.max_requests);
    lab.flags.reset();
    let fixed = run_concurrency(&a, &plan, &ap, "lab-p23-race-fixed", &spec, go()).unwrap();
    assert_eq!(fixed.verdict, Verdict::Passed, "{fixed:#?}");
    assert!(fixed
        .rounds
        .iter()
        .all(|r| r.accepted == 1 && r.rejected == 3));
    // Hard limits: no load generation beyond the owner ceiling, no unapproved state changes.
    let too_many = ConcurrencySpec {
        workers: 9,
        ..spec.clone()
    };
    assert!(run_concurrency(&a, &plan, &ap, "lab-p23-x", &too_many, go()).is_err());
    let rounds = ConcurrencySpec {
        rounds: 4,
        ..spec.clone()
    };
    assert!(run_concurrency(&a, &plan, &ap, "lab-p23-x", &rounds, go()).is_err());
    let read_only = Approval {
        state_changes_approved: false,
        ..ap.clone()
    };
    assert!(run_concurrency(&a, &plan, &read_only, "lab-p23-x", &spec, go()).is_err());
    let cancelled = run_concurrency(
        &a,
        &plan,
        &ap,
        "lab-p23-c",
        &spec,
        Arc::new(AtomicBool::new(true)),
    )
    .unwrap();
    assert_eq!(cancelled.verdict, Verdict::Skipped);
    assert_eq!(cancelled.requests_used, 0);
}

/// Scenarios 17/18: missing evidence is inconclusive; cancellation, redaction and audit.
#[test]
fn p23_missing_oracle_is_inconclusive_and_runs_are_redacted_cancellable_and_audited() {
    let lab = Lab::new();
    let a = lab.assessment();
    let plan = prepare(&a, go()).unwrap();
    lab.flags.oracle_down.store(true, Ordering::SeqCst);
    lab.flags.unsettled_cashback.store(true, Ordering::SeqCst);
    let r = run(&lab, &a, &plan, "lab-p23-oracle");
    let workflow: Vec<_> = r
        .intelligence
        .records
        .iter()
        .filter(|x| x.workflow_id.is_some())
        .collect();
    assert!(!workflow.is_empty());
    assert!(
        workflow.iter().all(|x| x.verdict == Verdict::Inconclusive),
        "{workflow:#?}"
    );
    assert!(r.report.findings.is_empty());
    lab.flags.reset();

    let cancel = Arc::new(AtomicBool::new(true));
    let stopped = assess(
        &a,
        &plan,
        &approval(&plan),
        "lab-p23-cancel",
        cancel,
        &mut |_, _| {},
    )
    .unwrap();
    assert_eq!(stopped.report.status, "cancelled");
    assert_eq!(stopped.report.requests_used, 0);
    assert!(stopped.verification.is_none());
    assert!(stopped
        .intelligence
        .records
        .iter()
        .all(|x| x.verdict == Verdict::Skipped));

    lab.flags.duplicate_reward.store(true, Ordering::SeqCst);
    let vuln = run(&lab, &a, &plan, "lab-p23-audit");
    let serialized = serde_json::to_string(&vuln).unwrap();
    for secret in [
        "synthetic-user-secret",
        "synthetic-admin-secret",
        "synthetic-user2-secret",
        "synthetic-expired-secret",
    ] {
        assert!(!serialized.contains(secret), "leaked {secret}");
    }
    let db = codetwin_core::Database::open_in_memory().unwrap();
    let store = codetwin_core::adversarial_store::AdversarialStore::new(&db);
    let session = codetwin_core::adversarial_store::AdversarialSession {
        id: "p2-p23-audit".into(),
        project_id: None,
        target_origin: lab.origin.clone(),
        plan_digest: plan.digest.clone(),
        status: "prepared".into(),
        created_ms: 1,
        updated_ms: 1,
        plan: serde_json::to_value(&plan).unwrap(),
        report: None,
        error: None,
    };
    store.create(&session).unwrap();
    store
        .event(&session.id, "verify", "reproduced failed cases", 2)
        .unwrap();
    store
        .save_intelligence(
            &session.id,
            &serde_json::to_value(&vuln.intelligence).unwrap(),
            vuln.verification
                .as_ref()
                .map(|v| serde_json::to_value(v).unwrap())
                .as_ref(),
            3,
        )
        .unwrap();
    let (stored, verification) = store.intelligence(&session.id).unwrap().unwrap();
    let back: Intelligence = serde_json::from_value(stored).unwrap();
    assert!(back.records.iter().any(|x| x.verdict == Verdict::Confirmed));
    assert!(verification.is_some());
    assert_eq!(store.events(&session.id, 0).unwrap().len(), 1);

    // Untrusted model output only becomes typed, scope-checked, unverified hypotheses.
    let (ok, rejected) = validate_model_hypotheses(
        &a,
        &plan,
        r#"[{"kind":"cross_tenant_access","statement":"tenant-b may read tenant-a orders","route":"/tenant-a/orders","identity_id":"other"},
            {"kind":"run_shell","statement":"rm -rf /"},
            {"kind":"privileged_route_access","statement":"probe","route":"/not-discovered"},
            {"kind":"workflow_ordering","statement":"x","execute":"curl evil"}]"#,
    );
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].status, "unverified_model_suggestion");
    assert_eq!(rejected.len(), 3);
}

/// Per-identity observations in the shape the browser engine records, gathered with the
/// same scoped transport the browser uses.
fn observe(a: &Assessment, path: &str) -> Vec<Value> {
    use web_security_testing::{RequestBudget, ScopePolicy, ScopedRequester};
    let policy = ScopePolicy::new(a.scope.clone()).unwrap();
    let url = policy.target().join(path).unwrap();
    a.identities
        .iter()
        .map(|i| {
            let r =
                ScopedRequester::new(policy.clone(), i.auth.clone(), RequestBudget::new(4), go())
                    .get(&url)
                    .unwrap();
            json!({"url": url.as_str(), "method": "GET", "status": r.status,
                   "auth_context_id": i.id, "initiator": "fetch"})
        })
        .collect()
}

/// Browser evidence → proposed policy → owner adoption → verified failing, then passing.
#[test]
fn p23_coverage_matrix_turns_observed_role_differences_into_verified_tests() {
    let lab = Lab::new();
    let a = lab.assessment();
    let plan = prepare(&a, go()).unwrap();
    let observations = observe(&a, "/api/v2/admin/audit");
    let run0 = run(&lab, &a, &plan, "lab-cov-secure");
    let cov = coverage(&a, &plan, Some(&run0.report), None, &observations, &[]);

    // Contract routes are tested and pass for every identity.
    let orders = cov
        .routes
        .iter()
        .find(|r| r.method == "GET" && r.path == "/admin/orders")
        .unwrap();
    assert!(orders.in_contract);
    assert_eq!(orders.state, "passing", "{orders:#?}");
    assert!(orders
        .cells
        .iter()
        .all(|c| c.expected.is_some() && !c.tests.is_empty()));

    // The hidden API is only observed: never reported as passing or failing.
    let audit = cov
        .routes
        .iter()
        .find(|r| r.path == "/api/v2/admin/audit")
        .unwrap();
    assert!(!audit.in_contract);
    assert!(audit
        .cells
        .iter()
        .all(|c| c.state == "observed_only" && c.expected.is_none()));
    assert_eq!(
        audit
            .cells
            .iter()
            .find(|c| c.identity_id == "regular")
            .unwrap()
            .observed_status,
        Some(403)
    );
    assert!(cov.totals.get("observed_only").copied().unwrap_or(0) >= a.identities.len());
    assert!(cov.permissions.iter().any(|p| p.permission == "audit:read"));

    // Workflow coverage names the checks that ran and what is missing (no race run yet).
    let refund = cov
        .transitions
        .iter()
        .find(|t| t.workflow_id == "refund" && t.transition_id == "refund")
        .unwrap();
    assert_eq!(
        refund
            .checks
            .get("skip_single_prerequisite")
            .map(String::as_str),
        Some("passing")
    );
    assert!(refund.missing.contains(&"concurrency".to_string()));

    // Observed differences become a proposal, never a finding.
    let proposal = cov
        .proposals
        .iter()
        .find(|p| p.policy.path == "/api/v2/admin/audit")
        .expect("observed admin-only route proposed");
    assert_eq!(proposal.policy.allowed_roles, vec!["admin".to_string()]);
    assert_eq!(proposal.status, "requires_owner_confirmation");
    assert!(run0.report.findings.is_empty());

    // Owner adopts it; the route becomes a real tested authorization contract.
    let adopted = adopt_proposals(&a, std::slice::from_ref(&proposal.policy));
    let plan2 = prepare(&adopted, go()).unwrap();
    assert!(plan2
        .tests
        .iter()
        .any(|t| t.path == "/api/v2/admin/audit" && t.kind == "authorization_matrix"));
    lab.flags.admin_open.store(true, Ordering::SeqCst);
    let vuln = run(&lab, &adopted, &plan2, "lab-cov-vuln");
    let cov_vuln = coverage(
        &adopted,
        &plan2,
        Some(&vuln.report),
        vuln.verification.as_ref(),
        &observations,
        &[],
    );
    let audit = cov_vuln
        .routes
        .iter()
        .find(|r| r.path == "/api/v2/admin/audit")
        .unwrap();
    assert_eq!(audit.state, "failing");
    let regular = audit
        .cells
        .iter()
        .find(|c| c.identity_id == "regular")
        .unwrap();
    assert_eq!(regular.verdict, Some(Verdict::Confirmed));
    assert_eq!(regular.expected.as_deref(), Some("deny"));
    lab.flags.reset();
    let fixed = run(&lab, &adopted, &plan2, "lab-cov-fixed");
    let cov_fixed = coverage(
        &adopted,
        &plan2,
        Some(&fixed.report),
        None,
        &observations,
        &[],
    );
    let audit = cov_fixed
        .routes
        .iter()
        .find(|r| r.path == "/api/v2/admin/audit")
        .unwrap();
    assert_eq!(audit.state, "passing", "{audit:#?}");

    // Unexecuted plans are only "planned"; an unavailable oracle is never "passing".
    let planned = coverage(&adopted, &plan2, None, None, &[], &[]);
    assert!(!planned.totals.contains_key("passing"));
    assert!(planned.totals.contains_key("planned"));
    lab.flags.oracle_down.store(true, Ordering::SeqCst);
    let blind = run(&lab, &adopted, &plan2, "lab-cov-blind");
    let cov_blind = coverage(&adopted, &plan2, Some(&blind.report), None, &[], &[]);
    let cashback = cov_blind
        .transitions
        .iter()
        .find(|t| t.workflow_id == "cashback" && t.transition_id == "cashback")
        .unwrap();
    assert!(
        cashback.checks.values().all(|s| s == "inconclusive"),
        "{cashback:#?}"
    );
}
