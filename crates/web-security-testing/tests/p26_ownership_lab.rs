//! P2.6 object-level authorization against the real Laravel lab: owner, delegate,
//! same-tenant non-owner, other tenant, tenant and foreign administrators, anonymous and
//! expired sessions, each acting on a real owner-prepared object. The expected outcomes
//! below are written from the lab's documented defects and its policies, never derived
//! from CodeTwin's own findings. Opt-in (`--ignored`); needs the prepared P2.5 lab.
mod p25;

use p25::*;
use std::collections::{BTreeMap, BTreeSet};
use web_security_testing::adversarial::*;

/// Cases the vulnerable variant must fail: (transition or "-", path, identity).
const VULNERABLE_GROUND_TRUTH: &[(&str, &str, &str)] = &[
    // GET order: no ownership or tenant check.
    ("-", "/api/orders/{{case_id}}", "peer"),
    ("-", "/api/orders/{{case_id}}", "other"),
    ("-", "/api/orders/{{case_id}}", "foreign_admin"),
    // PATCH note: tenant checked, owner and role not.
    ("-", "/api/orders/{{case_id}}/note", "peer"),
    ("-", "/api/orders/{{case_id}}/note", "delegate"),
    ("-", "/api/orders/{{case_id}}/note", "admin"),
    // Refund approval outside the admin group, with no tenant check.
    ("-", "/api/admin/refunds/{{case_id}}/approve", "regular"),
    ("-", "/api/admin/refunds/{{case_id}}/approve", "peer"),
    ("-", "/api/admin/refunds/{{case_id}}/approve", "delegate"),
    ("-", "/api/admin/refunds/{{case_id}}/approve", "other"),
    (
        "-",
        "/api/admin/refunds/{{case_id}}/approve",
        "foreign_admin",
    ),
    // Legacy back office without a role check.
    ("-", "/api/legacy/admin/users", "regular"),
    ("-", "/api/legacy/admin/users", "peer"),
    ("-", "/api/legacy/admin/users", "other"),
    ("-", "/api/legacy/admin/users", "delegate"),
    // Express refund path skips the ownership check.
    ("express_refund", "/api/orders/{{case_id}}/refunds", "peer"),
    (
        "express_refund",
        "/api/orders/{{case_id}}/refunds",
        "delegate",
    ),
    ("express_refund", "/api/orders/{{case_id}}/refunds", "other"),
    ("express_refund", "/api/orders/{{case_id}}/refunds", "admin"),
    (
        "express_refund",
        "/api/orders/{{case_id}}/refunds",
        "foreign_admin",
    ),
];

const AUTHZ: [&str; 2] = ["authorization_matrix", "cross_route_access"];

type Key = (String, String, String);

fn key(t: &TestCase) -> Key {
    (
        t.transition_id.clone().unwrap_or_else(|| "-".into()),
        t.path.clone(),
        t.identity_id.clone(),
    )
}

struct Outcome {
    failed: BTreeSet<Key>,
    inconclusive: Vec<String>,
    /// relation -> (cases, passed)
    by_relation: BTreeMap<String, (usize, usize)>,
    ledger: CoverageLedger,
    elapsed_ms: u128,
}

fn assess(variant: Variant, tag: &str) -> (Plan, Report, Outcome) {
    let lab = Lab::start(tag, variant);
    let a = ownership_contract_for(&lab.origin());
    let started = std::time::Instant::now();
    let (plan, report) = run(&a, &format!("p26-{tag}"));
    let elapsed_ms = started.elapsed().as_millis();
    let traces = codetwin_core::security_trace::SecurityTraceService::new(&lab.db)
        .traces(
            &lab.project,
            None,
            codetwin_core::security_trace::TraceOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
    let ledger = coverage_ledger(&a, &plan, Some(&report), &traces.traces, &[], None);
    let mut out = Outcome {
        failed: BTreeSet::new(),
        inconclusive: Vec::new(),
        by_relation: BTreeMap::new(),
        ledger,
        elapsed_ms,
    };
    for r in &report.results {
        let t = plan.tests.iter().find(|t| t.id == r.test_id).unwrap();
        if !AUTHZ.contains(&t.kind.as_str()) {
            continue;
        }
        let rel = t.relation.map(|r| r.as_str()).unwrap_or("none").to_string();
        let e = out.by_relation.entry(rel).or_default();
        e.0 += 1;
        match r.status.as_str() {
            "failed" => {
                out.failed.insert(key(t));
            }
            "passed" => e.1 += 1,
            _ => out.inconclusive.push(format!(
                "{} {} {} {:?} {:?}",
                t.identity_id, t.method, t.path, r.response_status, r.reason
            )),
        }
    }
    (plan, report, out)
}

#[test]
#[ignore = "needs the prepared P2.5 Laravel lab (node scripts/p25-lab/prepare.mjs)"]
fn object_level_authorization_matches_ground_truth_on_vulnerable_and_fixed_labs() {
    let truth: BTreeSet<Key> = VULNERABLE_GROUND_TRUTH
        .iter()
        .map(|(t, p, i)| (t.to_string(), p.to_string(), i.to_string()))
        .collect();

    let (plan, report, vulnerable) = assess(Variant::Vulnerable, "own-vuln");
    // Every relation is judged on a real object: none is left inconclusive.
    assert!(
        vulnerable.inconclusive.is_empty(),
        "inconclusive authorization cases: {:#?}",
        vulnerable.inconclusive
    );
    let tp = vulnerable.failed.intersection(&truth).count();
    let fp: Vec<_> = vulnerable.failed.difference(&truth).collect();
    let fn_: Vec<_> = truth.difference(&vulnerable.failed).collect();
    assert!(fp.is_empty(), "false positives: {fp:#?}");
    assert!(fn_.is_empty(), "false negatives: {fn_:#?}");

    // Every relation class is planned and decided, not merely listed.
    let relations: BTreeSet<_> = plan.tests.iter().filter_map(|t| t.relation).collect();
    for r in [
        Relation::Owner,
        Relation::Delegate,
        Relation::SameTenantNonOwner,
        Relation::OtherTenant,
        Relation::TenantAdmin,
        Relation::Anonymous,
        Relation::ExpiredSession,
    ] {
        assert!(relations.contains(&r), "no case for {r:?}");
    }
    // The delegate's permitted read is allowed and verified.
    let delegate_read = plan
        .tests
        .iter()
        .find(|t| {
            t.kind == "authorization_matrix"
                && t.method == "GET"
                && t.path == "/api/orders/{{case_id}}"
                && t.identity_id == "delegate"
        })
        .unwrap();
    assert!(delegate_read.expected_allowed && delegate_read.object_bound);
    let r = report
        .results
        .iter()
        .find(|r| r.test_id == delegate_read.id)
        .unwrap();
    assert_eq!(r.status, "passed");
    // The express-refund finding is backed by an independent state readback.
    assert!(report.findings.iter().any(|f| {
        f.rule == "unauthorized_state_change"
            && plan
                .tests
                .iter()
                .any(|t| t.id == f.test_id && t.transition_id.as_deref() == Some("express_refund"))
    }));

    let (_, _, fixed) = assess(Variant::Fixed, "own-fixed");
    assert!(
        fixed.inconclusive.is_empty(),
        "inconclusive authorization cases on the fixed lab: {:#?}",
        fixed.inconclusive
    );
    assert!(
        fixed.failed.is_empty(),
        "fixed lab still fails: {:#?}",
        fixed.failed
    );

    // The ledger shows, per route, which identity in which relation to which object was
    // tested, and classifies every untested route instead of counting it.
    for o in [&vulnerable, &fixed] {
        let l = &o.ledger;
        for r in &l.routes {
            assert!(
                (r.state == "tested") == r.gap_class.is_none(),
                "{} {}: {} without a matching gap class",
                r.method,
                r.path,
                r.state
            );
        }
        let m = &l.metrics["object_authorization_coverage"];
        assert!(m.total > 0 && m.covered == m.total, "{m:?}");
        assert!(
            l.relations.iter().all(|r| r.definitive == r.cases),
            "{:?}",
            l.relations
        );
        let note = l
            .routes
            .iter()
            .find(|r| r.method == "PATCH" && r.path.ends_with("/note"))
            .unwrap();
        assert!(note.authorization.iter().any(|c| c.relation.as_deref()
            == Some("same_tenant_non_owner")
            && c.resource.as_deref() == Some("order")
            && c.owner.as_deref() == Some("regular")
            && c.object_prepared
            && c.expected == "deny"));
        // A state oracle is evidence, not an untested target.
        assert!(l
            .routes
            .iter()
            .filter(|r| r.path.starts_with("/api/lab/state"))
            .all(|r| r.gap_class.as_deref() == Some("test_instrumentation")));
    }
    let l = &vulnerable.ledger;
    let untested: Vec<String> = l
        .routes
        .iter()
        .filter(|r| r.state != "tested")
        .map(|r| {
            format!(
                "{} {} [{}]",
                r.method,
                r.path,
                r.gap_class.clone().unwrap_or_default()
            )
        })
        .collect();

    let total: usize = vulnerable.by_relation.values().map(|v| v.0).sum();
    println!(
        "P26_OWNERSHIP_METRICS {}",
        serde_json::json!({
            "ground_truth": truth.len(),
            "true_positives": tp,
            "false_positives": fp.len(),
            "false_negatives": fn_.len(),
            "precision": tp as f64 / vulnerable.failed.len().max(1) as f64,
            "recall": tp as f64 / truth.len() as f64,
            "authorization_cases": total,
            "vulnerable_by_relation": vulnerable.by_relation,
            "fixed_by_relation": fixed.by_relation,
            "requests_vulnerable": report.requests_used,
            "assessment_ms_vulnerable": vulnerable.elapsed_ms,
            "assessment_ms_fixed": fixed.elapsed_ms,
            "ledger_metrics": l.metrics,
            "untested_routes": untested,
        })
    );
}

fn path_verdicts(
    lab: &Lab,
    method: &str,
    url: &str,
) -> Vec<codetwin_core::security_trace::paths::PathVerdict> {
    let t = codetwin_core::security_trace::SecurityTraceService::new(&lab.db)
        .trace_request(
            &lab.project,
            method,
            url,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap()
        .unwrap_or_else(|| panic!("{method} {url} is not traced"));
    t.path_verdicts
}

/// Path-sensitive verdicts on the real Laravel source, vulnerable and fixed.
#[test]
#[ignore = "needs the prepared P2.5 Laravel lab (node scripts/p25-lab/prepare.mjs)"]
fn path_sensitive_verdicts_on_the_laravel_lab() {
    let vulnerable = Lab::start("paths-vuln", Variant::Vulnerable);
    let fixed = Lab::start("paths-fixed", Variant::Fixed);
    let find = |vs: &[codetwin_core::security_trace::paths::PathVerdict], req: &str, sink: &str| {
        vs.iter()
            .find(|v| v.requirement == req && v.sink.contains(sink))
            .unwrap_or_else(|| panic!("no {req} verdict for {sink}: {vs:#?}"))
            .clone()
    };

    // Alternative execution path: the express branch skips Gate::authorize.
    let refund = path_verdicts(&vulnerable, "POST", "/api/orders/x/refunds");
    let v = refund
        .iter()
        .find(|v| {
            v.requirement == "authorization"
                && v.status == "potentially_unprotected"
                && v.sink.starts_with("INSERT")
        })
        .unwrap_or_else(|| panic!("{refund:#?}"));
    assert!(
        v.unguarded_paths >= 1 && v.unguarded_paths < v.paths,
        "{v:#?}"
    );
    assert_eq!(v.input_hints, ["express"]);
    assert_eq!(v.decided_in.as_deref(), Some("RefundController.store"));
    let fixed_refund = path_verdicts(&fixed, "POST", "/api/orders/x/refunds");
    assert!(
        fixed_refund
            .iter()
            .filter(|v| v.requirement == "authorization")
            .all(|v| v.status == "statically_protected"),
        "{fixed_refund:#?}"
    );

    // A log-only `if (paid)` is not a state guard; the fixed transactional guard is.
    let cashback = path_verdicts(&vulnerable, "POST", "/api/orders/x/cashback");
    let state = cashback
        .iter()
        .find(|v| v.requirement == "business_state")
        .unwrap_or_else(|| panic!("{cashback:#?}"));
    assert_eq!(state.status, "potentially_unprotected", "{state:#?}");
    assert!(
        state.non_controlling.iter().any(|t| t.contains("paid")),
        "{state:#?}"
    );
    // Ownership is checked inside the service, so authorization is protected even there.
    assert!(cashback
        .iter()
        .filter(|v| v.requirement == "authorization")
        .all(|v| v.status == "statically_protected"));
    let fixed_cashback = path_verdicts(&fixed, "POST", "/api/orders/x/cashback");
    assert!(
        fixed_cashback
            .iter()
            .filter(|v| v.requirement == "business_state")
            .all(|v| v.status == "statically_protected"),
        "{fixed_cashback:#?}"
    );

    // Tenant membership alone does not protect the note write; the policy does.
    let note = find(
        &path_verdicts(&vulnerable, "PATCH", "/api/orders/x/note"),
        "authorization",
        "UPDATE",
    );
    assert_eq!(note.status, "potentially_unprotected");
    assert!(
        note.dominating_guards.contains(&"tenant_check".to_string()),
        "{note:#?}"
    );
    let fixed_note = path_verdicts(&fixed, "PATCH", "/api/orders/x/note");
    assert!(
        fixed_note
            .iter()
            .all(|v| v.status == "statically_protected"),
        "{fixed_note:#?}"
    );

    // Load-then-authorize reads are protected; the unchecked read is not.
    let show = path_verdicts(&vulnerable, "GET", "/api/orders/x");
    assert!(
        show.iter().any(|v| v.status == "potentially_unprotected"),
        "{show:#?}"
    );
    let fixed_show = path_verdicts(&fixed, "GET", "/api/orders/x");
    assert!(
        fixed_show
            .iter()
            .all(|v| v.status == "statically_protected"),
        "{fixed_show:#?}"
    );

    // Every verdict is one of the four static classes; none claims runtime confirmation.
    for v in refund.iter().chain(&cashback).chain(&show) {
        assert!([
            "statically_protected",
            "potentially_unprotected",
            "ambiguous",
            "unsupported"
        ]
        .contains(&v.status.as_str()));
    }
}

/// Reproducible timings on the real lab source (`--nocapture` prints one JSON line).
#[test]
#[ignore = "needs the prepared P2.5 Laravel lab (node scripts/p25-lab/prepare.mjs)"]
fn p26_performance_measurements() {
    use codetwin_core::security_trace::{SecurityTraceService, TraceOptions};
    use codetwin_core::{Database, ProjectIndexService};
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    let lab = Lab::start_with_workers("perf", Variant::Vulnerable, 1);
    let ms = |t: Instant| t.elapsed().as_secs_f64() * 1000.0;
    let no = AtomicBool::new(false);

    let db = Database::open_in_memory().unwrap();
    let t = Instant::now();
    let project = ProjectIndexService::new(&db)
        .index_project(&lab.root)
        .unwrap()
        .project_id;
    let index_initial = ms(t);
    let t = Instant::now();
    SecurityTraceService::new(&db)
        .refresh(&project, &no)
        .unwrap();
    let refresh_initial = ms(t);
    let traces = |label: &str| {
        let t = Instant::now();
        let all = SecurityTraceService::new(&db)
            .traces(&project, None, TraceOptions::default(), &no)
            .unwrap();
        let verdicts: usize = all.traces.iter().map(|x| x.path_verdicts.len()).sum();
        (label.to_string(), ms(t), all.traces.len(), verdicts)
    };
    let cold = traces("cold");
    let warm = traces("warm");

    // Incremental: one controller changes.
    let file = lab.root.join("app/Http/Controllers/RefundController.php");
    let mut src = std::fs::read_to_string(&file).unwrap();
    src.push_str("\n// p26 incremental benchmark\n");
    std::fs::write(&file, src).unwrap();
    let t = Instant::now();
    ProjectIndexService::new(&db)
        .index_project(&lab.root)
        .unwrap();
    let index_incremental = ms(t);
    let t = Instant::now();
    SecurityTraceService::new(&db)
        .refresh(&project, &no)
        .unwrap();
    let refresh_incremental = ms(t);
    let after = traces("after_change");

    let a = ownership_contract_for(&lab.origin());
    let t = Instant::now();
    let plan = prepare(&a, go()).unwrap();
    let plan_ms = ms(t);

    println!(
        "P26_PERF {}",
        serde_json::json!({
            "index_initial_ms": index_initial,
            "trace_refresh_initial_ms": refresh_initial,
            "index_incremental_one_file_ms": index_incremental,
            "trace_refresh_incremental_ms": refresh_incremental,
            "route_traces_with_path_verdicts_cold_ms": cold.1,
            "route_traces_with_path_verdicts_warm_ms": warm.1,
            "route_traces_after_one_file_change_ms": after.1,
            "routes": cold.2,
            "path_verdicts": cold.3,
            "plan_prepare_ms": plan_ms,
            "planned_cases": plan.tests.len(),
        })
    );
}
