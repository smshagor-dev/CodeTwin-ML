//! P2.5 end to end against the real Laravel lab (`fixtures/p25-laravel-lab`): real HTTP
//! against `php -S`, real SQLite state, Laravel routing, middleware, policies, container
//! bindings and Eloquent. Runtime findings are traced through the Laravel source, joined to
//! the lab's runtime trace, and a reviewed multi-file fix is verified by retest plus the
//! project's own PHPUnit suite. Opt-in for local cargo users (`node scripts/p25-lab/prepare.mjs`
//! needs PHP 8.2+, Composer and Node); executed by the P2.5 framework-lab CI matrix.
mod p25;
use codetwin_core::security_trace::{
    parse_runtime_records, RootCause, SecurityTraceService, TraceOptions,
};
use p25::*;
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use web_security_testing::adversarial::*;

const SECRETS: [&str; 5] = [
    "synthetic-user-secret",
    "synthetic-peer-secret",
    "synthetic-other-secret",
    "synthetic-admin-secret",
    "synthetic-expired-secret",
];
const CASHBACK: &str = "/api/orders/{{case_id}}/cashback";

/// The lab's ground truth: every deliberate defect, as (rule, case kind, identity, path).
fn expected_vulnerable() -> BTreeSet<(String, String, String, String)> {
    let auth = |rule: &str, who: &str, path: &str| {
        (
            rule.to_string(),
            "authorization_matrix".to_string(),
            who.to_string(),
            path.to_string(),
        )
    };
    let flow = |rule: &str, kind: &str, path: &str| {
        (
            rule.to_string(),
            kind.to_string(),
            "regular".to_string(),
            path.to_string(),
        )
    };
    let approve = "/api/admin/refunds/{{case_id}}/approve";
    let note = "/api/orders/{{case_id}}/note";
    let exports = "/api/workspaces/{{case_id}}/exports";
    let mut s = BTreeSet::new();
    for who in ["regular", "peer", "other"] {
        s.insert(auth("backend_authorization", who, approve));
        s.insert(auth("unauthorized_state_change", who, approve));
        s.insert(auth(
            "backend_authorization",
            who,
            "/api/legacy/admin/users",
        ));
    }
    for who in ["peer", "other"] {
        s.insert(auth(
            "backend_authorization",
            who,
            "/api/orders/{{case_id}}",
        ));
    }
    for who in ["peer", "admin"] {
        s.insert(auth("backend_authorization", who, note));
        s.insert(auth("unauthorized_state_change", who, note));
    }
    for kind in ["skip_single_prerequisite", "invalid_state_transition"] {
        s.insert(flow("payment_before_cashback", kind, CASHBACK));
        s.insert(flow("workflow_state_transition", kind, CASHBACK));
        s.insert(flow("export_requires_entitlement", kind, exports));
        s.insert(flow("workflow_state_transition", kind, exports));
    }
    s.insert(flow("reward_once", "duplicate_replay", CASHBACK));
    s.insert(flow(
        "quota_respected",
        "duplicate_replay",
        "/api/v1/workspaces/{{case_id}}/usage",
    ));
    s
}

fn cause<'i>(inv: &'i Investigation, kind: &str, route: &str) -> &'i RootCause {
    inv.root_causes
        .iter()
        .find(|c| {
            c.hypothesis.as_ref().is_some_and(|h| h.kind == kind)
                && c.route.as_deref() == Some(route)
        })
        .unwrap_or_else(|| panic!("no {kind} root cause on {route}: {:#?}", inv.root_causes))
}

#[test]
#[ignore = "requires the prepared P2.5 Laravel/Next.js lab"]
fn vulnerable_laravel_lab_findings_trace_to_source_and_runtime() {
    let lab = Lab::start("vuln", Variant::Vulnerable);
    let a = lab.contract();
    let (plan, report) = run(&a, &format!("p25-vuln-{}", lab.port));
    let found: BTreeSet<_> = finding_keys(&plan, &report).into_iter().collect();
    assert_eq!(
        found,
        expected_vulnerable(),
        "detected defects differ from the lab ground truth"
    );
    // Correctly enforced controls stay green: expired sessions, the admin-only revenue report,
    // the v2 quota, refund prerequisites and payment state.
    for path in [
        "/api/admin/reports/revenue",
        "/api/v2/workspaces/{{case_id}}/usage",
        "/api/orders/{{case_id}}/pay",
        "/api/orders/{{case_id}}/refunds",
    ] {
        assert!(
            report.findings.iter().all(|f| plan
                .tests
                .iter()
                .find(|t| t.id == f.test_id)
                .unwrap()
                .path
                != path),
            "{path}"
        );
    }
    assert!(report
        .results
        .iter()
        .filter(|r| r.identity_id == "expired")
        .all(|r| r.status != "failed"));

    // Runtime -> Laravel source: each finding class has a traced, decision-point root cause.
    let inv = investigate(
        &lab.db,
        Some(&lab.project),
        &plan,
        Some(&report),
        &AtomicBool::new(false),
    )
    .unwrap();
    let cashback = cause(
        &inv,
        "financial_mutation_without_state_guard",
        "POST /api/orders/{reference}/cashback",
    );
    assert_eq!(cashback.runtime_status, "confirmed");
    let h = cashback.hypothesis.as_ref().unwrap();
    assert_eq!(h.status, "potential");
    assert_eq!(h.decision_point, "app/Services/CashbackService.php:33");
    assert_eq!(
        h.call_path,
        [
            "CashbackController.store",
            "CashbackService.claim",
            "EloquentWalletLedger.credit"
        ]
    );
    // The unrelated `if ($order->status === 'paid') { Log::info(...) }` is not credited as a guard.
    assert!(
        h.evidence
            .iter()
            .any(|e| e.starts_with("app/Services/CashbackService.php:28")
                && e.contains("does not control")),
        "{:?}",
        h.evidence
    );
    cause(
        &inv,
        "duplicate_processing_unguarded",
        "POST /api/orders/{reference}/cashback",
    );
    cause(
        &inv,
        "privileged_route_without_authorization",
        "POST /api/admin/refunds/{reference}/approve",
    );
    cause(
        &inv,
        "privileged_route_without_authorization",
        "GET /api/legacy/admin/users",
    );
    let note = cause(
        &inv,
        "ownership_check_missing",
        "PATCH /api/orders/{reference}/note",
    );
    // The authorization decision is missing at the actual updateNote mutation,
    // not at the preceding input-validation statement.
    assert_eq!(
        note.hypothesis.as_ref().unwrap().decision_point,
        "app/Http/Controllers/OrderController.php:52"
    );
    cause(
        &inv,
        "tenant_predicate_missing",
        "GET /api/orders/{reference}",
    );

    // Container binding, return types and framework configuration resolve the real app.
    let trace = |m: &str, p: &str| {
        inv.traces
            .iter()
            .find(|t| t.route.method == m && t.route.path_template == p)
            .unwrap_or_else(|| panic!("{m} {p} not traced"))
    };
    let ct = trace("POST", "/api/orders/{reference}/cashback");
    let credit = ct
        .edges
        .iter()
        .find(|e| e.callee_label == "EloquentWalletLedger.credit")
        .unwrap();
    assert_eq!(credit.status, "resolved");
    assert!(
        credit
            .resolution
            .contains("container_bind@app/Providers/AppServiceProvider.php"),
        "{}",
        credit.resolution
    );
    let mw: Vec<(&str, &str)> = ct
        .middleware
        .iter()
        .map(|m| (m.label.as_str(), m.scope.as_str()))
        .collect();
    assert_eq!(
        mw,
        [
            ("RecordRuntimeTrace", "global"),
            ("RecordExecutionWindow", "global"),
            ("AuthenticateFromToken", "group"),
            ("auth.token", "route")
        ]
    );
    assert_eq!(
        ct.middleware[3].resolved.as_deref(),
        Some("RequireAuthentication")
    );
    let pay = SecurityTraceService::new(&lab.db)
        .trace_request(
            &lab.project,
            "POST",
            "/api/orders/x/pay",
            &AtomicBool::new(false),
        )
        .unwrap()
        .unwrap();
    let charge = pay
        .edges
        .iter()
        .find(|e| e.callee_label == "SandboxGateway.charge")
        .unwrap();
    assert!(
        charge
            .resolution
            .starts_with("return_type_of_GatewayManager.for")
            && charge.resolution.contains("container_singleton"),
        "{}",
        charge.resolution
    );
    let policy = pay
        .edges
        .iter()
        .find(|e| e.callee_label == "OrderPolicy.pay")
        .unwrap();
    assert_eq!(
        policy.status, "candidate",
        "policy auto-discovery is a convention, not proof"
    );
    let lab_state = SecurityTraceService::new(&lab.db)
        .trace_request(
            &lab.project,
            "GET",
            "/api/lab/state/orders/x",
            &AtomicBool::new(false),
        )
        .unwrap()
        .unwrap();
    assert!(lab_state
        .edges
        .iter()
        .any(|e| e.status == "unresolved" && e.resolution == "dynamic_method_name"));

    // Hybrid evidence: the lab's runtime trace confirms which static relationships executed.
    let raw = lab.runtime_trace();
    for s in SECRETS {
        assert!(
            !raw.contains(s),
            "runtime trace must not record credentials"
        );
    }
    let (records, diagnostics) = parse_runtime_records(&raw);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let rt = SecurityTraceService::new(&lab.db)
        .correlate_runtime(&lab.project, &records, &AtomicBool::new(false))
        .unwrap();
    let rc = rt
        .routes
        .iter()
        .find(|r| r.method == "POST" && r.path_template == "/api/orders/{reference}/cashback")
        .unwrap();
    assert!(rc.requests > 0 && rc.handler_confirmed == Some(true));
    let observed = rc
        .edges
        .iter()
        .find(|e| e.callee == "EloquentWalletLedger.credit")
        .unwrap();
    assert_eq!(
        (
            observed.caller.as_str(),
            observed.call_site.as_str(),
            observed.status.as_str()
        ),
        (
            "CashbackService.claim",
            "app/Services/CashbackService.php:33",
            "static_and_runtime"
        )
    );
    let insert = rc
        .operations
        .iter()
        .find(|o| o.operation == "INSERT" && o.table == "wallet_entries")
        .unwrap();
    assert_eq!(
        insert.static_location.as_deref(),
        Some("app/Repositories/EloquentWalletLedger.php:15")
    );
    assert!(rc
        .edge_evidence
        .iter()
        .any(|e| e.class == "runtime_observed"));
    assert!(
        rc.middleware_not_in_source_trace
            .iter()
            .all(|m| m.contains("SubstituteBindings")),
        "{:?}",
        rc.middleware_not_in_source_trace
    );
    assert_eq!(
        rc.source_hashes
            .get("app/Services/CashbackService.php")
            .map(String::len),
        Some(64)
    );
    // Source-only relationships never become runtime evidence.
    let ls = rt
        .routes
        .iter()
        .find(|r| r.path_template == "/api/lab/state/orders/{reference}");
    assert!(ls.is_none_or(|r| r
        .edge_evidence
        .iter()
        .all(|e| e.class != "runtime_observed" || e.callee != "<dynamic>")));

    // Coverage ledger: tested means executed with definitive evidence, never "discovered".
    let all = SecurityTraceService::new(&lab.db)
        .traces(
            &lab.project,
            None,
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
    let ledger = coverage_ledger(&a, &plan, Some(&report), &all.traces, &[], Some(&rt));
    let route = |m: &str, p: &str| {
        ledger
            .routes
            .iter()
            .find(|r| r.method == m && r.path == p)
            .unwrap_or_else(|| panic!("{m} {p} missing from ledger"))
    };
    let cb = route("POST", "/api/orders/{reference}/cashback");
    assert_eq!(cb.state, "tested");
    assert!(cb
        .confirmed
        .contains(&"payment_before_cashback".to_string()));
    assert!(cb
        .potential
        .contains(&"financial_mutation_without_state_guard".to_string()));
    assert!(cb.sources.contains(&"runtime_observed".to_string()) && cb.runtime_requests > 0);
    let revenue = route("GET", "/api/admin/reports/revenue");
    assert_eq!(revenue.state, "tested");
    for role in ["admin", "anonymous", "expired_session", "user"] {
        assert!(revenue.roles_tested.contains(&role.to_string()), "{role}");
    }
    assert!(revenue.confirmed.is_empty());
    let me = route("GET", "/api/me");
    assert_eq!(me.state, "discovered_only");
    assert!(me.reason.as_deref().unwrap().contains("no owner contract"));
    assert_eq!(route("POST", "/api/login").state, "out_of_scope");
    for r in ledger.routes.iter().filter(|r| r.state == "tested") {
        assert!(
            r.cases.get("passed").copied().unwrap_or(0)
                + r.cases.get("failed").copied().unwrap_or(0)
                > 0
        );
    }
    let m = &ledger.metrics;
    assert!(
        m["route_coverage"].covered > 0 && m["route_coverage"].covered < m["route_coverage"].total
    );
    assert_eq!(
        m["invariant_coverage"].covered,
        m["invariant_coverage"].total
    );
    assert_eq!(m["workflow_coverage"].covered, m["workflow_coverage"].total);
    assert!(m["authorization_coverage"].covered <= m["authorization_coverage"].total);
    assert!(m["runtime_function_coverage"].covered > 0);
    assert!(ledger
        .not_measured
        .iter()
        .any(|n| n.contains("line and branch")));
    assert!(ledger.gaps.iter().any(|g| g.starts_with("GET /api/me")));
    eprintln!(
        "P25_LEDGER_METRICS {}",
        serde_json::to_string(&ledger.metrics).unwrap()
    );

    let serialized = serde_json::to_string(&(&inv, &report, &rt)).unwrap();
    for s in SECRETS {
        assert!(!serialized.contains(s), "{s} leaked into evidence");
    }
}

#[test]
#[ignore = "requires the prepared P2.5 Laravel/Next.js lab"]
fn fixed_laravel_lab_passes_and_source_gaps_close() {
    let lab = Lab::start("fixed", Variant::Fixed);
    let (plan, report) = run(&lab.contract(), &format!("p25-fixed-{}", lab.port));
    assert!(
        report.findings.is_empty(),
        "{:#?}",
        finding_keys(&plan, &report)
    );
    // Every authorization case with an object setup has definite evidence.
    for r in &report.results {
        let t = plan.tests.iter().find(|t| t.id == r.test_id).unwrap();
        if t.setup_workflow_id.is_some() {
            assert_eq!(
                r.status, "passed",
                "{} {} {}: {:?}",
                t.identity_id, t.method, t.path, r.reason
            );
        }
    }
    let t = SecurityTraceService::new(&lab.db)
        .traces(
            &lab.project,
            None,
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
    let kinds = |m: &str, p: &str| -> Vec<String> {
        t.traces
            .iter()
            .find(|x| x.route.method == m && x.route.path_template == p)
            .unwrap()
            .hypotheses
            .iter()
            .map(|h| h.kind.clone())
            .collect()
    };
    assert!(
        kinds("POST", "/api/orders/{reference}/cashback").is_empty(),
        "{:?}",
        kinds("POST", "/api/orders/{reference}/cashback")
    );
    assert!(kinds("PATCH", "/api/orders/{reference}/note").is_empty());
    assert!(kinds("GET", "/api/orders/{reference}").is_empty());
    for p in [
        "/api/admin/refunds/{reference}/approve",
        "/api/legacy/admin/users",
    ] {
        let m = if p.contains("approve") { "POST" } else { "GET" };
        assert!(
            !kinds(m, p).contains(&"privileged_route_without_authorization".to_string()),
            "{p}"
        );
    }
}

fn narrowed(a: &Assessment, workflows: &[&str]) -> Assessment {
    let mut a = a.clone();
    a.authorization.clear();
    a.workflows.retain(|w| workflows.contains(&w.id.as_str()));
    a
}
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
fn edit(path: &str, find: &str, replace: &str) -> FileEdit {
    FileEdit {
        path: path.into(),
        find: find.into(),
        replace: replace.into(),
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

const SERVICE: &str = "app/Services/CashbackService.php";
const POLICY: &str = "app/Policies/OrderPolicy.php";
const TESTS: &str = "tests/Feature/CashbackTest.php";
const DEFECT: &str = "        // Deliberate defect: credits without a settled payment and without a prior-credit guard.\n";
const CLAIM_BODY: &str = "        $order = $this->orders->findByReference($reference);
        if ($order->user_id !== $user->id) {
            throw new AuthorizationException('only the buyer can claim cashback');
        }
        if ($order->status === 'paid') {
            Log::info('cashback claimed for a paid order', ['order' => $order->id]);
        }
        // Deliberate defect: credits without a settled payment and without a prior-credit guard.

        return $this->ledger->credit($user, $order, 'cashback', config('lab.cashback_cents'));
";

/// Service logic, policy and regression test: the reviewed multi-file fix.
fn complete_fix() -> Vec<FileEdit> {
    vec![
        edit(SERVICE, "use App\\Contracts\\WalletLedger;\n", "use App\\Contracts\\WalletLedger;\nuse App\\Exceptions\\BusinessRuleViolation;\n"),
        edit(SERVICE, "use Illuminate\\Support\\Facades\\Log;\n", "use Illuminate\\Support\\Facades\\DB;\nuse Illuminate\\Support\\Facades\\Gate;\n"),
        edit(SERVICE, CLAIM_BODY, "        // One write transaction serializes concurrent claims for the same order.
        return DB::transaction(function () use ($user, $reference) {
            $order = $this->orders->findByReference($reference);
            Gate::forUser($user)->authorize('claimCashback', $order);
            if ($order->status !== 'paid' || ! $this->payments->settledFor($order)) {
                throw new BusinessRuleViolation('cashback requires a settled payment');
            }
            if ($this->ledger->creditsFor($order, 'cashback') > 0) {
                throw new BusinessRuleViolation('cashback was already credited for this order');
            }

            return $this->ledger->credit($user, $order, 'cashback', config('lab.cashback_cents'));
        });
"),
        edit(POLICY, "    public function pay(User $user, Order $order): bool", "    public function claimCashback(User $user, Order $order): bool\n    {\n        return $order->user_id === $user->id;\n    }\n\n    public function pay(User $user, Order $order): bool"),
        edit(TESTS, "    public function test_only_the_buyer_can_claim(): void", "    public function test_unsettled_or_repeated_claims_are_rejected(): void
    {
        $this->paidOrder('c-3', 'sandbox-pending');
        $this->as('synthetic-user-secret')->postJson('/api/orders/c-3/cashback')->assertStatus(409);
        $this->paidOrder('c-4');
        $this->as('synthetic-user-secret')->postJson('/api/orders/c-4/cashback')->assertOk();
        $this->as('synthetic-user-secret')->postJson('/api/orders/c-4/cashback')->assertStatus(409);
    }

    public function test_only_the_buyer_can_claim(): void"),
    ]
}

#[test]
#[ignore = "requires the prepared P2.5 Laravel/Next.js lab"]
fn reviewed_laravel_fix_is_verified_and_incomplete_or_breaking_fixes_are_rejected() {
    let lab = Lab::start("fix", Variant::Vulnerable);
    let a = narrowed(&lab.contract(), &["commerce"]);
    let (plan, report) = run(&a, &format!("p25-fix-{}", lab.port));
    let (ids, rules) = failing_on(&plan, &report, CASHBACK);
    assert_eq!(
        rules,
        [
            "payment_before_cashback",
            "reward_once",
            "workflow_state_transition"
        ]
    );
    let inv = investigate(
        &lab.db,
        Some(&lab.project),
        &plan,
        Some(&report),
        &AtomicBool::new(false),
    )
    .unwrap();
    let c = cause(
        &inv,
        "financial_mutation_without_state_guard",
        "POST /api/orders/{reference}/cashback",
    );
    let trace = inv
        .traces
        .iter()
        .find(|t| t.route.path_template == "/api/orders/{reference}/cashback")
        .unwrap();
    let rp = SecurityTraceService::new(&lab.db)
        .remediation_plan(&lab.project, c, trace)
        .unwrap();
    let root = PathBuf::from(&rp.project_root);
    assert_eq!(root, lab.root.canonicalize().unwrap());
    assert!(
        rp.files
            .iter()
            .any(|f| f.path == SERVICE && f.role == "decision_point"),
        "{:#?}",
        rp.files
    );
    assert!(rp
        .files
        .iter()
        .all(|f| f.sha256.as_ref().is_some_and(|h| h.len() == 64)));
    // The suggestion runs PHPUnit through PHP with no shell; the owner submits it explicitly.
    assert_eq!(rp.suggested_test_commands[0], ["php", "vendor/bin/phpunit"]);
    let mut command = rp.suggested_test_commands[0].clone();
    command[0] = php();
    let tests = || run_project_tests(&root, &command, std::time::Duration::from_secs(300)).unwrap();
    let originals: Vec<Vec<u8>> = [SERVICE, POLICY, TESTS]
        .iter()
        .map(|p| std::fs::read(root.join(p)).unwrap())
        .collect();
    let verify = |proposal: &PatchProposal, ok: &PatchApproval, t: ProjectTestRun, tag: &str| {
        verify_remediation(
            &a,
            &plan,
            &approval(&plan),
            &report,
            proposal,
            ok,
            Some(t),
            &format!("p25-{tag}-{}", lab.port),
            go(),
        )
        .unwrap()
    };

    // 1. Blocks duplicates but still credits unsettled orders: the retest keeps it unresolved.
    let dup_only = vec![edit(SERVICE, DEFECT, "        if ($this->ledger->creditsFor($order, 'cashback') > 0) {\n            throw new \\App\\Exceptions\\BusinessRuleViolation('cashback was already credited');\n        }\n")];
    let proposal = preview_patch(&root, ids.clone(), rules.clone(), dup_only).unwrap();
    let ok = approve(&proposal);
    let applied = apply_patch(&root, &proposal, &ok).unwrap();
    let run1 = tests();
    assert!(run1.passed, "{}", run1.output_tail);
    let outcome = verify(&proposal, &ok, run1, "dup");
    assert_eq!(outcome.verdict, "not_fixed", "{:#?}", outcome.cases);
    assert!(!outcome.accepted);
    assert!(outcome
        .retest
        .findings
        .iter()
        .any(|f| f.rule == "payment_before_cashback"));
    assert!(outcome
        .retest
        .findings
        .iter()
        .all(|f| f.rule != "reward_once"));
    revert_patch(&applied).unwrap();

    // 2. Correct guards, but the patch also changes the payment response: the project's own
    //    tests fail, so it is never accepted, even though the retest passes.
    let mut breaking = complete_fix();
    breaking.push(edit("app/Http/Controllers/PaymentController.php", "        return response()->json(['payment' => ['status' => $payment->status, 'provider_ref' => $payment->provider_ref]]);", "        return response()->json(['payment' => ['status' => $payment->status, 'provider_ref' => $payment->provider_ref]], 202);"));
    let proposal = preview_patch(&root, ids.clone(), rules.clone(), breaking).unwrap();
    assert_eq!(proposal.files.len(), 4);
    let ok = approve(&proposal);
    let applied = apply_patch(&root, &proposal, &ok).unwrap();
    let run2 = tests();
    assert!(
        !run2.passed,
        "the breaking patch must fail the project's own tests"
    );
    let outcome = verify(&proposal, &ok, run2, "break");
    assert!(!outcome.accepted, "{outcome:#?}");
    assert!(outcome
        .reasons
        .iter()
        .any(|r| r.contains("project tests failed")));
    revert_patch(&applied).unwrap();
    for (p, original) in [SERVICE, POLICY, TESTS].iter().zip(&originals) {
        assert_eq!(
            &std::fs::read(root.join(p)).unwrap(),
            original,
            "{p} restored after rollback"
        );
    }

    // 3. The reviewed multi-file fix: service, policy and regression test, bound by digest.
    let proposal = preview_patch(&root, ids, rules, complete_fix()).unwrap();
    let ok = approve(&proposal);
    // A stale or altered approval never writes anything.
    let mut forged = ok.clone();
    forged.preview_sha256 = "0".repeat(64);
    assert!(apply_patch(&root, &proposal, &forged).is_err());
    let mut anonymous = ok.clone();
    anonymous.approved_by = " ".into();
    assert!(apply_patch(&root, &proposal, &anonymous).is_err());
    assert_eq!(std::fs::read(root.join(SERVICE)).unwrap(), originals[0]);
    let applied = apply_patch(&root, &proposal, &ok).unwrap();
    let written: Vec<&str> = applied.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(written, [POLICY, SERVICE, TESTS]);
    let run3 = tests();
    assert!(
        run3.passed && run3.output_tail.contains("OK (11 tests"),
        "{}",
        run3.output_tail
    );
    let outcome = verify(&proposal, &ok, run3, "good");
    assert_eq!(outcome.verdict, "fixed", "{:#?}", outcome.cases);
    assert!(outcome.accepted && outcome.retest.findings.is_empty());

    // Independent static evidence: the re-indexed trace no longer reports the gap, and the
    // credit now sits behind controlling state and idempotency guards.
    lab.reindex();
    let after = SecurityTraceService::new(&lab.db)
        .trace_request(
            &lab.project,
            "POST",
            "/api/orders/x/cashback",
            &AtomicBool::new(false),
        )
        .unwrap()
        .unwrap();
    let kinds: Vec<&str> = after.hypotheses.iter().map(|h| h.kind.as_str()).collect();
    assert!(
        !kinds.contains(&"financial_mutation_without_state_guard")
            && !kinds.contains(&"duplicate_processing_unguarded"),
        "{kinds:?}"
    );
    assert!(after
        .checks
        .iter()
        .any(|c| c.kind == "state_check" && c.control == "early_exit"));
    assert!(after
        .edges
        .iter()
        .any(|e| e.callee_label == "OrderPolicy.claimCashback"));
}

#[test]
#[ignore = "requires the prepared P2.5 Laravel/Next.js lab"]
fn bounded_concurrency_breaks_vulnerable_idempotency_but_not_the_fixed_lab() {
    for (variant, expect) in [
        (Variant::Vulnerable, Verdict::Confirmed),
        (Variant::Fixed, Verdict::Passed),
    ] {
        let lab = Lab::start("race", variant);
        let a = narrowed(&lab.contract(), &["commerce", "quota"]);
        let plan = prepare(&a, go()).unwrap();
        for (workflow, transition, rule) in [
            ("commerce", "cashback", "reward_once"),
            ("quota", "call_v1", "quota_respected"),
        ] {
            let spec = ConcurrencySpec {
                workflow_id: workflow.into(),
                transition_id: transition.into(),
                workers: 4,
                rounds: 2,
                timing_header: Some("X-Lab-Execution".into()),
            };
            let r = run_concurrency(
                &a,
                &plan,
                &approval(&plan),
                &format!("p25-race-{}-{}", transition.replace('_', "-"), lab.port),
                &spec,
                go(),
            )
            .unwrap();
            let summary = format!("{variant:?} {transition}: {:#?}", r.rounds);
            if variant == Variant::Vulnerable {
                assert_eq!(r.verdict, expect, "{summary}");
                assert!(r.findings.iter().any(|f| f.rule == rule), "{summary}");
            } else {
                assert_eq!(r.verdict, expect, "{summary}");
                assert!(r.findings.is_empty(), "{summary}");
                assert!(
                    r.rounds
                        .iter()
                        .all(|x| x.accepted == 1 && x.rejected == spec.workers - 1),
                    "{summary}"
                );
            }
            assert!(r.requests_used <= a.scope.max_requests);
        }
    }
}

#[test]
#[ignore = "requires the prepared P2.5 Laravel/Next.js lab"]
fn missing_state_oracle_is_inconclusive_and_an_interrupted_scan_recovers() {
    let lab = Lab::start("oracle", Variant::Vulnerable);
    let base = narrowed(&lab.contract(), &["commerce"]);

    // Without the synthetic state oracle nothing can pass and nothing is reported as fixed.
    let mut blind = base.clone();
    blind.workflows[0].state_path = "/api/lab/state/missing/{{case_id}}".into();
    let (plan, report) = run(&blind, &format!("p25-blind-{}", lab.port));
    assert!(!report.results.is_empty());
    assert!(
        report.results.iter().all(|r| r.status == "inconclusive"),
        "{:#?}",
        report.results
    );
    assert!(report.findings.is_empty());
    assert_eq!(report.status, "partial");
    drop(plan);

    // Interrupted mid-run: remaining cases are skipped as cancelled, and an independent rerun
    // of exactly those cases completes them.
    let plan = prepare(&base, go()).unwrap();
    let cancel = go();
    let stop = cancel.clone();
    let mut seen = 0;
    let partial = execute_with_progress(
        &base,
        &plan,
        &approval(&plan),
        &format!("p25-cut-{}", lab.port),
        cancel,
        &mut |_, _, _| {
            seen += 1;
            if seen == 5 {
                stop.store(true, Ordering::SeqCst);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(partial.status, "cancelled");
    let remaining: BTreeSet<String> = partial
        .results
        .iter()
        .filter(|r| r.status == "skipped" && r.reason.as_deref() == Some("cancelled"))
        .map(|r| r.test_id.clone())
        .collect();
    assert_eq!(remaining.len(), plan.tests.len() - 5);
    let resumed = execute_selected(
        &base,
        &plan,
        &approval(&plan),
        &format!("p25-resume-{}", lab.port),
        go(),
        &remaining,
    )
    .unwrap();
    assert_eq!(resumed.results.len(), remaining.len());
    assert!(resumed.results.iter().all(|r| r.status != "skipped"));
    let rules: BTreeSet<&str> = partial
        .findings
        .iter()
        .chain(&resumed.findings)
        .map(|f| f.rule.as_str())
        .collect();
    assert!(
        rules.contains("payment_before_cashback") && rules.contains("reward_once"),
        "{rules:?}"
    );
}
