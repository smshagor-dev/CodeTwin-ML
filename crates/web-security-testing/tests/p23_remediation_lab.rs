//! Verified remediation against a real, code-defective lab app. A patch counts as fixed only
//! when the exact failing P2.3 cases pass on retest; a plausible but wrong patch must not.
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{atomic::AtomicBool, Arc},
    time::Duration,
};
use web_security_testing::adversarial::*;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/p2-commerce-lab/remediation-lab")
}
fn python() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

/// An isolated copy of the lab project plus its running server.
struct Project {
    root: PathBuf,
    server: Child,
    port: u16,
}
impl Project {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "codetwin-remediation-{}-{tag}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        for f in ["logic.py", "server.py", "test_logic.py"] {
            std::fs::copy(fixture().join(f), root.join(f)).unwrap();
        }
        let mut server = Command::new(python())
            .args(["-B", "server.py", "--port", "0"])
            .current_dir(&root)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("Python is required for the remediation lab");
        let mut line = String::new();
        BufReader::new(server.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port = line
            .split("127.0.0.1:")
            .nth(1)
            .and_then(|s| s.trim().parse().ok())
            .expect("lab port");
        Self { root, server, port }
    }
    fn assessment(&self) -> Assessment {
        let raw = std::fs::read_to_string(fixture().join("contract.json"))
            .unwrap()
            .replace(
                "http://127.0.0.1:9088",
                &format!("http://127.0.0.1:{}", self.port),
            );
        serde_json::from_str(&raw).unwrap()
    }
    fn tests(&self) -> ProjectTestRun {
        run_project_tests(
            &self.root,
            &[
                python().into(),
                "-B".into(),
                "-m".into(),
                "unittest".into(),
                "-q".into(),
            ],
            Duration::from_secs(120),
        )
        .unwrap()
    }
}
impl Drop for Project {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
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
const DEFECT: &str =
    "    # Deliberate defect: cashback is credited without checking settlement or prior credit.\n";
fn edit(replace: &str) -> Vec<FileEdit> {
    vec![FileEdit {
        path: "logic.py".into(),
        find: DEFECT.into(),
        replace: replace.into(),
    }]
}
const GOOD: &str = "    if not state[\"paid\"] or state[\"phase\"] != \"settled\" or state[\"credits\"] > 0:\n        return 409\n";
// Plausible but incomplete: blocks duplicates, still credits unpaid orders.
const BAD: &str = "    if state[\"credits\"] > 0:\n        return 409\n";

fn baseline(p: &Project) -> (Assessment, Plan, Report) {
    let a = p.assessment();
    let plan = prepare(&a, go()).unwrap();
    let report = execute(
        &a,
        &plan,
        &approval(&plan),
        &format!("lab-rem-{}", p.port),
        go(),
    )
    .unwrap();
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule == "payment_before_cashback"));
    assert!(report.findings.iter().any(|f| f.rule == "reward_once"));
    (a, plan, report)
}
fn rules(report: &Report) -> Vec<String> {
    let mut r: Vec<String> = report.findings.iter().map(|f| f.rule.clone()).collect();
    r.sort();
    r.dedup();
    r
}
fn approve(p: &PatchProposal) -> PatchApproval {
    PatchApproval {
        patch_id: p.id.clone(),
        preview_sha256: p.preview_sha256.clone(),
        approved_by: "synthetic-owner".into(),
        approved_ms: now_ms(),
    }
}
fn sha(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
fn approved_correct_patch_is_verified_fixed_and_incomplete_patch_is_not() {
    // Correct patch: retest proves both invariants hold and the project's tests pass.
    let p = Project::new("good");
    let (a, plan, report) = baseline(&p);
    let failing: Vec<String> = failed_cases(&report).into_iter().collect();
    let proposal = preview_patch(&p.root, failing.clone(), rules(&report), edit(GOOD)).unwrap();
    assert!(proposal.files[0].diff.contains("+        return 409"));
    assert_ne!(
        proposal.files[0].before_sha256,
        proposal.files[0].after_sha256
    );
    // Previewing writes nothing.
    assert!(std::fs::read_to_string(p.root.join("logic.py"))
        .unwrap()
        .contains("Deliberate defect"));
    let ok = approve(&proposal);
    apply_patch(&p.root, &proposal, &ok).unwrap();
    let tests = p.tests();
    assert!(tests.passed, "{}", tests.output_tail);
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(tests),
        "lab-rem-good-verify",
        go(),
    )
    .unwrap();
    assert_eq!(outcome.verdict, "fixed", "{:#?}", outcome.cases);
    assert!(outcome.accepted);
    assert!(outcome.cases.iter().all(|c| c.outcome == "fixed"));
    assert_eq!(outcome.approved_by, "synthetic-owner");
    assert!(outcome.retest.findings.is_empty());

    // Incomplete patch: duplicates blocked, unpaid cashback still credited -> not fixed.
    let q = Project::new("bad");
    let (a, plan, report) = baseline(&q);
    let failing: Vec<String> = failed_cases(&report).into_iter().collect();
    let original = sha(&q.root.join("logic.py"));
    let proposal = preview_patch(&q.root, failing, rules(&report), edit(BAD)).unwrap();
    let ok = approve(&proposal);
    let applied = apply_patch(&q.root, &proposal, &ok).unwrap();
    let tests = q.tests();
    assert!(tests.passed, "{}", tests.output_tail);
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(tests),
        "lab-rem-bad-verify",
        go(),
    )
    .unwrap();
    assert_eq!(outcome.verdict, "not_fixed", "{:#?}", outcome.cases);
    assert!(!outcome.accepted);
    assert!(outcome
        .retest
        .findings
        .iter()
        .any(|f| f.rule == "payment_before_cashback"));
    // Rollback restores the exact original bytes.
    revert_patch(&applied).unwrap();
    assert_eq!(sha(&q.root.join("logic.py")), original);
}

#[test]
fn patch_application_fails_closed() {
    let p = Project::new("guards");
    let (a, plan, report) = baseline(&p);
    let failing: Vec<String> = failed_cases(&report).into_iter().collect();
    let proposal = preview_patch(&p.root, failing.clone(), rules(&report), edit(GOOD)).unwrap();
    let original = sha(&p.root.join("logic.py"));

    // Approval must name a person and quote this exact preview.
    let mut wrong = approve(&proposal);
    wrong.preview_sha256 = "0".repeat(64);
    assert!(apply_patch(&p.root, &proposal, &wrong).is_err());
    let mut anonymous = approve(&proposal);
    anonymous.approved_by = "  ".into();
    assert!(apply_patch(&p.root, &proposal, &anonymous).is_err());

    // Files changed after the preview: refuse to apply.
    std::fs::write(
        p.root.join("logic.py"),
        format!(
            "{}\n# drift\n",
            String::from_utf8(original.clone()).unwrap()
        ),
    )
    .unwrap();
    assert!(apply_patch(&p.root, &proposal, &approve(&proposal))
        .unwrap_err()
        .contains("changed since the preview"));
    std::fs::write(p.root.join("logic.py"), &original).unwrap();

    // Paths stay inside the project; ambiguous or missing search text is rejected.
    for path in [
        "../server.py",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "missing.py",
    ] {
        let e = vec![FileEdit {
            path: path.into(),
            find: "x".into(),
            replace: "y".into(),
        }];
        assert!(
            preview_patch(&p.root, failing.clone(), vec![], e).is_err(),
            "{path}"
        );
    }
    let absent = vec![FileEdit {
        path: "logic.py".into(),
        find: "not present".into(),
        replace: "y".into(),
    }];
    assert!(preview_patch(&p.root, failing.clone(), vec![], absent).is_err());
    let repeated = vec![FileEdit {
        path: "logic.py".into(),
        find: "state".into(),
        replace: "s".into(),
    }];
    assert!(preview_patch(&p.root, failing.clone(), vec![], repeated).is_err());

    // A patch may not claim cases that did not fail.
    let passing = plan
        .tests
        .iter()
        .find(|t| !failing.contains(&t.id))
        .unwrap()
        .id
        .clone();
    let stray = preview_patch(&p.root, vec![passing], vec![], edit(GOOD)).unwrap();
    assert!(verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &stray,
        &approve(&stray),
        None,
        "lab-rem-stray",
        go(),
    )
    .is_err());

    // A fix that breaks the project's own tests is never accepted, even if the retest passes.
    let breaking = vec![
        FileEdit { path: "logic.py".into(), find: DEFECT.into(), replace: GOOD.into() },
        FileEdit {
            path: "logic.py".into(),
            find: "    if state[\"phase\"] != \"created\":\n        return 409\n    state.update(paid=True".into(),
            replace: "    if state[\"phase\"] != \"created\":\n        return 200\n    state.update(paid=True".into(),
        },
    ];
    let proposal = preview_patch(&p.root, failing, rules(&report), breaking).unwrap();
    let ok = approve(&proposal);
    apply_patch(&p.root, &proposal, &ok).unwrap();
    let tests = p.tests();
    assert!(!tests.passed);
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(tests),
        "lab-rem-breaks",
        go(),
    )
    .unwrap();
    assert!(!outcome.accepted, "{outcome:#?}");
    assert!(outcome
        .reasons
        .iter()
        .any(|r| r.contains("project tests failed")));
}
