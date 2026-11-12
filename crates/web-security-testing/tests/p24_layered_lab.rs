//! P2.4 end to end against a running layered lab: runtime findings are traced through
//! route -> controller -> service -> repository -> SQL to a source root-cause candidate, a
//! reviewed multi-file patch is applied by digest, the project's tests run and the exact
//! failing cases are re-executed. Only that evidence decides the verdict.
use codetwin_core::security_trace::{RootCause, SecurityTraceService, TraceOptions};
use codetwin_core::{Database, ProjectIndexService};
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{atomic::AtomicBool, Arc},
    time::Duration,
};
use web_security_testing::adversarial::*;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/p24-trace-lab/layered-lab")
}
fn python() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_name() == "__pycache__" {
            continue;
        }
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}

/// An isolated, indexed copy of the lab plus its running server.
struct Lab {
    root: PathBuf,
    server: Child,
    port: u16,
    db: Database,
    project: String,
}
impl Lab {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "codetwin-p24-{}-{tag}-{}",
            std::process::id(),
            now_ms()
        ));
        copy_dir(&fixture(), &root);
        let mut server = Command::new(python())
            .args(["-B", "server.py", "--port", "0"])
            .current_dir(&root)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("Python is required for the P2.4 lab");
        let mut line = String::new();
        BufReader::new(server.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port = line
            .split("127.0.0.1:")
            .nth(1)
            .and_then(|s| s.trim().parse().ok())
            .expect("lab port");
        let db = Database::open_in_memory().unwrap();
        let project = ProjectIndexService::new(&db)
            .index_project(&root)
            .unwrap()
            .project_id;
        SecurityTraceService::new(&db)
            .refresh(&project, &AtomicBool::new(false))
            .unwrap();
        Self {
            root,
            server,
            port,
            db,
            project,
        }
    }
    fn assessment_with(&self, replace: &[(&str, &str)]) -> Assessment {
        let mut raw = std::fs::read_to_string(fixture().join("contract.json"))
            .unwrap()
            .replace(
                "http://127.0.0.1:9089",
                &format!("http://127.0.0.1:{}", self.port),
            );
        for (a, b) in replace {
            raw = raw.replace(a, b);
        }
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
    fn reindex(&self) {
        ProjectIndexService::new(&self.db)
            .index_project(&self.root)
            .unwrap();
        SecurityTraceService::new(&self.db)
            .refresh(&self.project, &AtomicBool::new(false))
            .unwrap();
    }
}
impl Drop for Lab {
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
fn approve(p: &PatchProposal) -> PatchApproval {
    PatchApproval {
        patch_id: p.id.clone(),
        preview_sha256: p.preview_sha256.clone(),
        approved_by: "synthetic-owner".into(),
        approved_ms: now_ms(),
    }
}
fn edit(path: &str, find: &str, replace: &str) -> FileEdit {
    FileEdit {
        path: path.into(),
        find: find.into(),
        replace: replace.into(),
    }
}
fn baseline(lab: &Lab, tag: &str) -> (Assessment, Plan, Report) {
    let a = lab.assessment_with(&[]);
    let plan = prepare(&a, go()).unwrap();
    let report = execute(
        &a,
        &plan,
        &approval(&plan),
        &format!("p24-{tag}-{}", lab.port),
        go(),
    )
    .unwrap();
    (a, plan, report)
}
/// Failing case ids and rules of one route.
fn failing_on(plan: &Plan, report: &Report, path: &str) -> (Vec<String>, Vec<String>) {
    let ids: Vec<String> = failed_cases(report)
        .into_iter()
        .filter(|id| plan.tests.iter().any(|t| &t.id == id && t.path == path))
        .collect();
    let mut rules: Vec<String> = report
        .findings
        .iter()
        .filter(|f| ids.contains(&f.test_id))
        .map(|f| f.rule.clone())
        .collect();
    rules.sort();
    rules.dedup();
    (ids, rules)
}

const SERVICE: &str = "services/cashback_service.py";
const CONTROLLER: &str = "controllers/cashback_controller.py";
const TESTS: &str = "tests/test_cashback.py";
const DEFECT: &str = "        # Deliberate defect: credits without a settled payment and without a prior-credit guard.\n";

fn service_guard(condition: &str) -> Vec<FileEdit> {
    vec![
        edit(SERVICE, "class CashbackService:", "class ClaimRejected(Exception):\n    pass\n\n\nclass CashbackService:"),
        edit(SERVICE, DEFECT, &format!("        if {condition}:\n            raise ClaimRejected(\"cashback needs one settled, unrewarded payment\")\n")),
        edit(CONTROLLER, "from services.cashback_service import CashbackService", "from services.cashback_service import CashbackService, ClaimRejected"),
        edit(
            CONTROLLER,
            "        return self.service.process_claim(ctx[\"tenant\"], ctx[\"case\"])",
            "        try:\n            return self.service.process_claim(ctx[\"tenant\"], ctx[\"case\"])\n        except ClaimRejected as rejected:\n            return 409, {\"error\": str(rejected)}",
        ),
    ]
}
fn regression_test(case: &str) -> FileEdit {
    edit(
        TESTS,
        "    def test_payment_cannot_repeat(self):",
        &format!("    def test_unpaid_claim_is_rejected(self):\n        self.assertEqual(cashback_controller.claim(ctx(\"{case}\"))[0], 409)\n        self.assertEqual(cashback_controller.state(ctx(\"{case}\"))[1][\"credits\"], 0)\n\n    def test_payment_cannot_repeat(self):"),
    )
}
const GOOD: &str =
    "self.payments.get_status(case_id) != \"settled\" or self.wallets.credits(case_id) > 0";
const DUPLICATE_ONLY: &str = "self.wallets.credits(case_id) > 0";

fn cause<'i>(inv: &'i Investigation, kind: &str) -> &'i RootCause {
    inv.root_causes
        .iter()
        .find(|c| c.hypothesis.as_ref().is_some_and(|h| h.kind == kind))
        .unwrap_or_else(|| panic!("no {kind} root cause: {:#?}", inv.root_causes))
}

#[test]
fn runtime_findings_trace_to_source_and_a_reviewed_multi_file_fix_is_verified() {
    let lab = Lab::new("fix");
    let (a, plan, report) = baseline(&lab, "fix");
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        rules.contains(&"payment_before_cashback") && rules.contains(&"reward_once"),
        "{rules:?}"
    );

    // Runtime -> source: each confirmed finding is explained by a traced, missing guard.
    let inv = investigate(
        &lab.db,
        Some(&lab.project),
        &plan,
        Some(&report),
        &AtomicBool::new(false),
    )
    .unwrap();
    let cashback = cause(&inv, "financial_mutation_without_state_guard");
    assert_eq!(cashback.runtime_status, "confirmed");
    assert_eq!(cashback.status, "candidate_root_cause");
    let h = cashback.hypothesis.as_ref().unwrap();
    assert_eq!(h.status, "potential");
    assert_eq!(h.decision_point, "services/cashback_service.py:20");
    assert_eq!(
        h.call_path,
        [
            "claim_cashback",
            "CashbackController.claim",
            "CashbackService.process_claim",
            "WalletRepository.credit_reward"
        ]
    );
    let admin = cause(&inv, "privileged_route_without_authorization");
    assert_eq!(
        admin.route.as_deref(),
        Some("POST /admin/refunds/{refund_id}/approve")
    );
    let row = inv
        .authorization
        .iter()
        .find(|r| r.path == "/admin/refunds/{refund_id}/approve")
        .unwrap();
    assert_eq!(row.status, "Confirmed", "{row:#?}");
    // Synthetic credentials never reach the investigation or report evidence.
    let serialized = serde_json::to_string(&(&inv, &report)).unwrap();
    assert!(
        !serialized.contains("synthetic-user-secret")
            && !serialized.contains("synthetic-admin-secret")
    );

    // The plan comes from the index: trusted root, files to review, the project's own tests.
    let trace = inv
        .traces
        .iter()
        .find(|t| t.route.path_template == "/cashback")
        .unwrap();
    let rp = SecurityTraceService::new(&lab.db)
        .remediation_plan(&lab.project, cashback, trace)
        .unwrap();
    assert_eq!(
        PathBuf::from(&rp.project_root),
        lab.root.canonicalize().unwrap()
    );
    let roles: Vec<(&str, &str)> = rp
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.role.as_str()))
        .collect();
    assert_eq!(
        roles,
        [
            (SERVICE, "decision_point"),
            ("repositories/wallet_repository.py", "sink"),
            ("app.py", "entry")
        ]
    );
    assert!(rp
        .files
        .iter()
        .all(|f| f.sha256.as_ref().is_some_and(|h| h.len() == 64)));
    assert_eq!(rp.regression_tests[0].path, TESTS);
    assert_eq!(
        rp.suggested_test_commands[0],
        [python(), "-B", "-m", "unittest", "-q"]
    );

    // Multi-file patch: service guard, controller mapping and a new regression test.
    let (ids, rules) = failing_on(&plan, &report, "/cashback");
    assert!(!ids.is_empty());
    let mut edits = service_guard(GOOD);
    edits.push(regression_test("test-unpaid"));
    let root = PathBuf::from(&rp.project_root);
    let proposal = preview_patch(&root, ids, rules, edits).unwrap();
    assert_eq!(proposal.files.len(), 3);
    let ok = approve(&proposal);
    let applied = apply_patch(&root, &proposal, &ok).unwrap();
    let written: Vec<&str> = applied.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(written, [CONTROLLER, SERVICE, TESTS]);
    assert!(applied
        .files
        .iter()
        .all(|f| f.before_sha256 != f.after_sha256));
    let tests = lab.tests();
    assert!(tests.passed, "{}", tests.output_tail);
    assert!(
        tests.output_tail.contains("Ran 3 tests"),
        "{}",
        tests.output_tail
    );
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(tests),
        "p24-fix-verify",
        go(),
    )
    .unwrap();
    assert_eq!(outcome.verdict, "fixed", "{:#?}", outcome.cases);
    assert!(outcome.accepted);
    assert!(outcome.retest.findings.is_empty());

    // Independent static evidence: after re-indexing, the traced guard gap is gone.
    lab.reindex();
    let after = SecurityTraceService::new(&lab.db)
        .traces(
            &lab.project,
            Some(("POST", "/cashback")),
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
    let kinds: Vec<&str> = after.traces[0]
        .hypotheses
        .iter()
        .map(|h| h.kind.as_str())
        .collect();
    assert!(
        !kinds.contains(&"financial_mutation_without_state_guard"),
        "{kinds:?}"
    );
    assert!(after.traces[0]
        .checks
        .iter()
        .any(|c| c.kind == "state_check" && c.function == "CashbackService.process_claim"));
}

#[test]
fn incomplete_and_test_breaking_patches_are_not_accepted_and_roll_back() {
    let lab = Lab::new("reject");
    let (a, plan, report) = baseline(&lab, "reject");
    let (ids, rules) = failing_on(&plan, &report, "/cashback");
    let originals: Vec<Vec<u8>> = [SERVICE, CONTROLLER, TESTS]
        .iter()
        .map(|p| std::fs::read(lab.root.join(p)).unwrap())
        .collect();

    // Blocks duplicates but still credits unpaid orders: not fixed.
    let mut edits = service_guard(DUPLICATE_ONLY);
    edits.push(regression_test("test-dup"));
    let proposal = preview_patch(&lab.root, ids.clone(), rules.clone(), edits).unwrap();
    let ok = approve(&proposal);
    let applied = apply_patch(&lab.root, &proposal, &ok).unwrap();
    let tests = lab.tests();
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(tests),
        "p24-dup-verify",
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
    // Static re-trace agrees that the state guard is still missing.
    lab.reindex();
    let t = SecurityTraceService::new(&lab.db)
        .traces(
            &lab.project,
            Some(("POST", "/cashback")),
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
    assert!(t.traces[0]
        .hypotheses
        .iter()
        .any(|h| h.kind == "financial_mutation_without_state_guard"));
    revert_patch(&applied).unwrap();
    for (p, original) in [SERVICE, CONTROLLER, TESTS].iter().zip(&originals) {
        assert_eq!(
            &std::fs::read(lab.root.join(p)).unwrap(),
            original,
            "{p} restored"
        );
    }

    // Correct guard, but the patch also breaks payment status codes: tests fail, not accepted.
    let mut edits = service_guard(GOOD);
    edits.push(edit(
        CONTROLLER,
        "        return self.service.settle_payment(ctx[\"tenant\"], ctx[\"case\"])",
        "        status, body = self.service.settle_payment(ctx[\"tenant\"], ctx[\"case\"])\n        return (202 if status == 200 else status), body",
    ));
    let proposal = preview_patch(&lab.root, ids, rules, edits).unwrap();
    let ok = approve(&proposal);
    apply_patch(&lab.root, &proposal, &ok).unwrap();
    let tests = lab.tests();
    assert!(!tests.passed);
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(tests),
        "p24-break-verify",
        go(),
    )
    .unwrap();
    assert!(!outcome.accepted, "{outcome:#?}");
    assert!(outcome
        .reasons
        .iter()
        .any(|r| r.contains("project tests failed")));
}

#[test]
fn corrected_admin_policy_passes_and_missing_state_oracle_is_inconclusive() {
    let lab = Lab::new("admin");
    let (a, plan, report) = baseline(&lab, "admin");
    let admin_path = "/admin/refunds/{{case_id}}/approve";
    let (ids, rules) = failing_on(&plan, &report, admin_path);
    assert!(
        !ids.is_empty(),
        "the regular user's approval must fail the policy: {:#?}",
        report.findings
    );
    let proposal = preview_patch(
        &lab.root,
        ids,
        rules,
        vec![edit(
            "controllers/admin_controller.py",
            "        # Deliberate defect: the caller's role is never checked before a privileged write.\n",
            "        if ctx[\"role\"] != \"admin\":\n            return 403, {\"error\": \"admin role required\"}\n",
        )],
    )
    .unwrap();
    let ok = approve(&proposal);
    apply_patch(&lab.root, &proposal, &ok).unwrap();
    let outcome = verify_remediation(
        &a,
        &plan,
        &approval(&plan),
        &report,
        &proposal,
        &ok,
        Some(lab.tests()),
        "p24-admin-verify",
        go(),
    )
    .unwrap();
    assert_eq!(outcome.verdict, "fixed", "{:#?}", outcome.cases);
    assert!(outcome.accepted);
    lab.reindex();
    let t = SecurityTraceService::new(&lab.db)
        .traces(
            &lab.project,
            Some(("POST", "/admin/refunds/r1/approve")),
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
    assert!(t.traces[0]
        .hypotheses
        .iter()
        .all(|h| h.kind != "privileged_route_without_authorization"));

    // Scenario H: without the synthetic state oracle no workflow case may pass.
    let blind =
        lab.assessment_with(&[("/state?case={{case_id}}", "/missing-state?case={{case_id}}")]);
    let blind_plan = prepare(&blind, go()).unwrap();
    let blind_report = execute(
        &blind,
        &blind_plan,
        &approval(&blind_plan),
        &format!("p24-blind-{}", lab.port),
        go(),
    )
    .unwrap();
    let workflow: Vec<&TestResult> = blind_report
        .results
        .iter()
        .filter(|r| {
            blind_plan
                .tests
                .iter()
                .any(|t| t.id == r.test_id && t.workflow_id.is_some())
        })
        .collect();
    assert!(!workflow.is_empty());
    assert!(
        workflow.iter().all(|r| r.status == "inconclusive"),
        "{workflow:#?}"
    );
    assert!(blind_report
        .findings
        .iter()
        .all(|f| !["payment_before_cashback", "reward_once"].contains(&f.rule.as_str())));
}
