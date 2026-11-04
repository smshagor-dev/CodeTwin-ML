//! P2.6 concurrency verification on the real Laravel lab. Several single-process PHP
//! workers behind the harness balancer give genuinely parallel request processing on
//! Windows and Linux; each response attests its execution window, so a round passes only
//! when overlapping execution was observed. Opt-in (`--ignored`).
mod p25;

use p25::*;
use web_security_testing::adversarial::*;

const HEADER: &str = "X-Lab-Execution";

fn race(lab: &Lab, transition: &str, header: Option<&str>, tag: &str) -> ConcurrencyResult {
    let a = lab.contract();
    let plan = prepare(&a, go()).unwrap();
    let workflow = if transition == "call_v1" {
        "quota"
    } else {
        "commerce"
    };
    let spec = ConcurrencySpec {
        workflow_id: workflow.into(),
        transition_id: transition.into(),
        workers: 4,
        rounds: 2,
        timing_header: header.map(str::to_string),
    };
    let r = run_concurrency(
        &a,
        &plan,
        &approval(&plan),
        &format!("p26-{tag}-{}", lab.port),
        &spec,
        go(),
    )
    .unwrap();
    assert!(r.requests_used <= a.scope.max_requests);
    r
}

fn parallelism(r: &ConcurrencyResult) -> Vec<String> {
    r.rounds
        .iter()
        .map(|x| {
            x.parallelism
                .as_ref()
                .map(|p| p.status.clone())
                .unwrap_or_default()
        })
        .collect()
}

#[test]
#[ignore = "needs the prepared P2.5 Laravel lab (node scripts/p25-lab/prepare.mjs)"]
fn parallel_execution_is_verified_and_serialization_is_never_a_pass() {
    // Genuine parallelism: four worker processes.
    let fixed = Lab::start_with_workers("cc-fixed", Variant::Fixed, 4);
    for transition in ["cashback", "call_v1"] {
        let r = race(
            &fixed,
            transition,
            Some(HEADER),
            &transition.replace('_', "-"),
        );
        let summary = format!("fixed {transition}: {:#?}", r.rounds);
        assert_eq!(r.verdict, Verdict::Passed, "{summary}");
        assert!(r.findings.is_empty(), "{summary}");
        for round in &r.rounds {
            let p = round.parallelism.as_ref().unwrap();
            assert_eq!(p.status, "verified", "{summary}");
            assert!(p.server_max_overlap.unwrap() >= 2, "{summary}");
            assert!(p.server_workers >= 2, "{summary}");
            assert_eq!(p.attested_requests, 4, "{summary}");
            // Exactly one of the simultaneous claims wins.
            assert_eq!(round.accepted, 1, "{summary}");
        }
        println!(
            "P26_CONCURRENCY fixed {transition} {}",
            serde_json::to_string(&r.rounds.iter().map(|x| &x.parallelism).collect::<Vec<_>>())
                .unwrap()
        );
    }
    // Without an attested window, a clean round proves nothing about the race.
    let blind = race(&fixed, "cashback", None, "blind");
    assert_eq!(blind.verdict, Verdict::Inconclusive, "{:#?}", blind.rounds);
    assert!(parallelism(&blind).iter().all(|s| s == "unverified"));
    drop(fixed);

    let vulnerable = Lab::start_with_workers("cc-vuln", Variant::Vulnerable, 4);
    let r = race(&vulnerable, "cashback", Some(HEADER), "vuln");
    assert_eq!(r.verdict, Verdict::Confirmed, "{:#?}", r.rounds);
    assert!(r.findings.iter().any(|f| f.rule == "reward_once"));
    assert!(parallelism(&r).iter().all(|s| s == "verified"));
    drop(vulnerable);

    // One worker serializes every request: the fixed lab cannot pass, while the
    // vulnerable lab's duplicate credits are still real, classified violations.
    let serial = Lab::start_with_workers("cc-serial", Variant::Fixed, 1);
    let r = race(&serial, "cashback", Some(HEADER), "serial");
    assert_ne!(r.verdict, Verdict::Passed, "{:#?}", r.rounds);
    assert_eq!(r.verdict, Verdict::Inconclusive);
    assert!(
        parallelism(&r).iter().all(|s| s == "serialized"),
        "{:#?}",
        r.rounds
    );
    assert!(r.rounds.iter().all(|x| x
        .reason
        .as_deref()
        .is_some_and(|m| m.contains("not demonstrated"))));
    drop(serial);
    let serial_vuln = Lab::start_with_workers("cc-serial-vuln", Variant::Vulnerable, 1);
    let r = race(&serial_vuln, "cashback", Some(HEADER), "serial-vuln");
    assert_eq!(r.verdict, Verdict::Confirmed, "{:#?}", r.rounds);
    assert!(parallelism(&r).iter().all(|s| s == "serialized"));
}
