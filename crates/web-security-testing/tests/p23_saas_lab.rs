//! SaaS entitlement and quota invariants against the real Python lab (`server.py --p23`),
//! with vulnerable and fixed variants. Findings come only from backend state readback.
use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{atomic::AtomicBool, Arc},
};
use web_security_testing::adversarial::*;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
struct Lab(Child, u16);
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn lab(vulns: &str) -> Lab {
    let mut c = Command::new(if cfg!(windows) { "python" } else { "python3" });
    c.arg(root().join("fixtures/p2-commerce-lab/server.py"))
        .args(["--port", "0", "--p23"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if !vulns.is_empty() {
        c.args(["--vuln", vulns]);
    }
    let mut child = c.spawn().expect("Python lab must be available");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line
        .split("127.0.0.1:")
        .nth(1)
        .and_then(|v| v.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    Lab(child, port)
}
fn contract(port: u16) -> Assessment {
    let raw =
        std::fs::read_to_string(root().join("fixtures/p2-commerce-lab/p23-saas-contract.json"))
            .unwrap()
            .replace("http://127.0.0.1:9087", &format!("http://127.0.0.1:{port}"));
    serde_json::from_str(&raw).unwrap()
}
fn go() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}
fn assess_lab(vulns: &str, tag: &str) -> (Assessment, Plan, IntelligenceRun, Lab) {
    let l = lab(vulns);
    let a = contract(l.1);
    let plan = prepare(&a, go()).unwrap();
    let approval = Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 600_000,
        state_changes_approved: true,
    };
    let run = assess(
        &a,
        &plan,
        &approval,
        &format!("lab-saas-{tag}"),
        go(),
        &mut |_, _| {},
    )
    .unwrap();
    (a, plan, run, l)
}
fn confirmed(run: &IntelligenceRun, rule: &str) -> Vec<String> {
    run.intelligence
        .records
        .iter()
        .filter(|r| r.verdict == Verdict::Confirmed && r.rules.iter().any(|x| x == rule))
        .map(|r| r.kind.clone())
        .collect()
}

#[test]
fn saas_entitlement_and_quota_defects_are_confirmed_and_fixed_variant_passes() {
    // Secure subscription backend: every case passes, nothing is reported.
    let (_, plan, secure, _l) = assess_lab("", "secure");
    assert!(
        secure.report.findings.is_empty(),
        "{:#?}",
        secure.report.findings
    );
    let not_passed: Vec<_> = secure
        .intelligence
        .records
        .iter()
        .filter(|r| r.verdict != Verdict::Passed)
        .map(|r| {
            (
                &r.test_id,
                &r.kind,
                &r.identity_id,
                r.verdict,
                &r.actual_state,
            )
        })
        .collect();
    assert!(not_passed.is_empty(), "{not_passed:#?}");
    assert!(plan
        .tests
        .iter()
        .any(|t| t.kind == "skip_prerequisites"
            && t.transition_id.as_deref() == Some("premium-report")));

    // Premium feature without the pro plan: found by skipping the upgrade step.
    let (_, _, ent, _l) = assess_lab("entitlement_open", "entitlement");
    let kinds = confirmed(&ent, "premium_requires_pro");
    assert!(
        kinds.iter().any(|k| k == "skip_prerequisites"),
        "{:#?}",
        ent.report.findings
    );
    assert!(confirmed(&ent, "seats_within_limit").is_empty());

    // Quota bypass: replaying a seat or export beyond the plan limit.
    let (_, _, quota, _l) = assess_lab("quota_open", "quota");
    assert!(confirmed(&quota, "seats_within_limit")
        .iter()
        .any(|k| k == "duplicate_replay"));
    assert!(confirmed(&quota, "exports_within_quota")
        .iter()
        .any(|k| k == "duplicate_replay"));
    assert!(confirmed(&quota, "premium_requires_pro").is_empty());
    assert!(quota
        .intelligence
        .records
        .iter()
        .filter(|r| !r.rules.is_empty())
        .all(|r| r.confidence == "verified_backend_state"));

    // A bounded concurrency check exposes nothing extra on the fixed backend.
    let (a, plan, _, _l) = assess_lab("", "race-fixed");
    let approval = Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 600_000,
        state_changes_approved: true,
    };
    let spec = ConcurrencySpec {
        workflow_id: "subscription".into(),
        transition_id: "add-seat".into(),
        workers: 3,
        rounds: 2,
        timing_header: Some("X-Lab-Execution".into()),
    };
    let race = run_concurrency(&a, &plan, &approval, "lab-saas-race", &spec, go()).unwrap();
    assert_eq!(race.verdict, Verdict::Passed, "{race:#?}");
    assert!(race.rounds.iter().all(|r| r.accepted == 1));
}

#[test]
fn unavailable_subscription_state_is_inconclusive() {
    let (_, _, blind, _l) = assess_lab("quota_open,oracle_down", "blind");
    assert!(blind.report.findings.is_empty());
    assert!(blind
        .intelligence
        .records
        .iter()
        .filter(|r| r.workflow_id.is_some())
        .all(|r| r.verdict == Verdict::Inconclusive));
}
