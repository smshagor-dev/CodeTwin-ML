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
}

fn assess(variant: Variant, tag: &str) -> (Plan, Report, Outcome) {
    let lab = Lab::start(tag, variant);
    let a = ownership_contract_for(&lab.origin());
    let (plan, report) = run(&a, &format!("p26-{tag}"));
    let mut out = Outcome {
        failed: BTreeSet::new(),
        inconclusive: Vec::new(),
        by_relation: BTreeMap::new(),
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
        })
    );
}
