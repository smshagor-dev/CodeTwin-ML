use super::*;
use crate::ProjectIndexService;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/p24-trace-lab")
        .join(name)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

struct Indexed {
    _dir: tempfile::TempDir,
    root: PathBuf,
    db: Database,
    project: String,
}

fn index(name: &str) -> Indexed {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(name);
    copy_dir(&fixture(name), &root);
    index_root(dir, root)
}

fn index_root(dir: tempfile::TempDir, root: PathBuf) -> Indexed {
    let db = Database::open_in_memory().unwrap();
    let project = ProjectIndexService::new(&db)
        .index_project(&root)
        .unwrap()
        .project_id;
    let run = SecurityTraceService::new(&db)
        .refresh(&project, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(run.status, "completed", "{run:#?}");
    Indexed {
        _dir: dir,
        root,
        db,
        project,
    }
}

fn traces(p: &Indexed) -> ProjectTraces {
    SecurityTraceService::new(&p.db)
        .traces(
            &p.project,
            None,
            TraceOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap()
}

fn route<'t>(t: &'t ProjectTraces, method: &str, path: &str) -> &'t RouteTrace {
    t.traces
        .iter()
        .find(|r| r.route.method == method && r.route.path_template == path)
        .unwrap_or_else(|| {
            panic!(
                "no trace for {method} {path}: {:#?}",
                t.traces
                    .iter()
                    .map(|r| (&r.route.method, &r.route.path_template))
                    .collect::<Vec<_>>()
            )
        })
}

fn labels(t: &RouteTrace) -> Vec<&str> {
    t.nodes.iter().map(|n| n.label.as_str()).collect()
}

fn kinds(t: &RouteTrace) -> Vec<&str> {
    t.hypotheses.iter().map(|h| h.kind.as_str()).collect()
}

#[test]
fn laravel_cashback_traces_controller_service_interface_and_repository_to_wallet_update() {
    let p = index("laravel");
    let all = traces(&p);
    let t = route(&all, "POST", "/api/cashback/claim");
    assert_eq!(
        labels(t),
        [
            "CashbackController.claim",
            "CashbackService.processClaim",
            "CashbackService.rewardFor",
            "PaymentRepository.getPaymentStatus",
            "WalletRepository.creditReward",
        ],
        "{t:#?}"
    );
    let layers: Vec<&str> = t.nodes.iter().map(|n| n.layer.as_str()).collect();
    assert_eq!(
        layers,
        [
            "controller",
            "service",
            "service",
            "repository",
            "repository"
        ]
    );
    // Controller -> service is resolved through the promoted constructor property.
    let e = t
        .edges
        .iter()
        .find(|e| e.callee_label == "CashbackService.processClaim")
        .unwrap();
    assert_eq!(
        (e.status.as_str(), e.path.as_str(), e.line),
        (
            "resolved",
            "app/Http/Controllers/CashbackController.php",
            17
        )
    );
    assert!(
        e.resolution.starts_with("typed_field_promoted"),
        "{}",
        e.resolution
    );
    // The interface call reaches its only implementation, labelled as a candidate.
    let pay = t
        .edges
        .iter()
        .find(|e| e.callee_label == "PaymentRepository.getPaymentStatus")
        .unwrap();
    assert_eq!(pay.status, "candidate");
    assert!(pay
        .resolution
        .contains("single_implementation_of_PaymentGateway"));
    assert!(
        t.nodes
            .iter()
            .find(|n| n.label == "PaymentRepository.getPaymentStatus")
            .unwrap()
            .via_candidate
    );
    assert!(
        !t.nodes
            .iter()
            .find(|n| n.label == "WalletRepository.creditReward")
            .unwrap()
            .via_candidate
    );

    let wallet = t
        .data_operations
        .iter()
        .find(|o| o.table.as_deref() == Some("wallets"))
        .unwrap();
    assert_eq!(wallet.operation, "UPDATE");
    assert_eq!(wallet.location, "app/Repositories/WalletRepository.php:11");
    assert_eq!(wallet.status, "candidate");
    assert!(wallet.financial);
    assert_eq!(
        wallet.schema_location.as_deref(),
        Some("database/migrations/2026_01_01_000000_create_commerce_tables.php:11")
    );
    let payments = t
        .data_operations
        .iter()
        .find(|o| o.table.as_deref() == Some("payments"))
        .unwrap_or_else(|| panic!("{:#?}", t.data_operations));
    assert_eq!(payments.operation, "SELECT");
    assert!(
        payments.confidence < wallet.confidence,
        "candidate edges lower confidence"
    );
    assert!(t
        .middleware
        .iter()
        .any(|m| m.label == "auth:sanctum" && m.kind == "authentication"));

    // The status is looked up but never compared: missing state guard + duplicate guard.
    let h = t
        .hypotheses
        .iter()
        .find(|h| h.kind == "financial_mutation_without_state_guard")
        .unwrap();
    assert_eq!(h.status, "potential");
    assert_eq!(h.decision_function, "CashbackService.processClaim");
    assert_eq!(h.decision_point, "app/Services/CashbackService.php:21");
    assert!(h
        .sink
        .as_deref()
        .unwrap()
        .starts_with("app/Repositories/WalletRepository.php:11"));
    assert!(kinds(t).contains(&"duplicate_processing_unguarded"));
    assert!(t
        .limitations
        .iter()
        .any(|l| l.contains("candidate implementation")));
}

#[test]
fn laravel_admin_tenant_quota_and_dynamic_dispatch() {
    let p = index("laravel");
    let all = traces(&p);

    // Scenario B: hidden admin route delegates to a service; no role check anywhere.
    let admin = route(&all, "POST", "/internal/admin/refunds/{refund}/approve");
    assert_eq!(
        labels(admin),
        [
            "RefundAdminController.approve",
            "RefundService.approve",
            "RefundRepository.markApproved"
        ]
    );
    let h = admin
        .hypotheses
        .iter()
        .find(|h| h.kind == "privileged_route_without_authorization")
        .unwrap();
    assert_eq!(h.decision_function, "RefundAdminController.approve");
    assert!(admin
        .data_operations
        .iter()
        .any(|o| o.table.as_deref() == Some("refunds") && o.operation == "UPDATE"));

    // Scenario C: write keyed only by id on a tenant-scoped table (Eloquent model).
    let orders = route(&all, "PUT", "/api/orders/{order}");
    let op = orders
        .data_operations
        .iter()
        .find(|o| o.table.as_deref() == Some("orders"))
        .unwrap_or_else(|| {
            panic!(
                "no orders operation: nodes {:?}, ops {:?}, edges {:?}, limitations {:?}",
                labels(orders),
                orders
                    .data_operations
                    .iter()
                    .map(|o| (&o.label, &o.location))
                    .collect::<Vec<_>>(),
                orders
                    .edges
                    .iter()
                    .map(|e| (&e.callee_label, &e.status, &e.resolution))
                    .collect::<Vec<_>>(),
                orders.limitations
            )
        });
    assert_eq!(
        (op.operation.as_str(), op.table_basis.as_str()),
        ("UPDATE", "model_convention:Order")
    );
    let h = orders
        .hypotheses
        .iter()
        .find(|h| h.kind == "tenant_predicate_missing")
        .unwrap();
    assert_eq!(h.severity, "high");
    assert_eq!(h.decision_function, "OrderService.rename");

    // Scenario D: the entitlement check delegated to a separate service is found before the insert.
    let exports = route(&all, "POST", "/api/exports");
    assert!(labels(exports).contains(&"EntitlementService.assertCanExport"));
    let check = exports
        .checks
        .iter()
        .find(|c| c.kind == "entitlement_check")
        .unwrap();
    let insert = exports
        .data_operations
        .iter()
        .find(|o| o.operation == "INSERT")
        .unwrap();
    assert_eq!(check.function, "EntitlementService.assertCanExport");
    assert!(check.seq < insert.seq);
    assert!(exports.hypotheses.is_empty(), "{:#?}", exports.hypotheses);

    // Scenario G: the runtime-selected handler stays unresolved; no payments update is invented.
    let hook = route(&all, "POST", "/api/webhooks/{provider}");
    let unresolved = hook
        .edges
        .iter()
        .find(|e| e.status == "unresolved" && e.callee_label == "process")
        .unwrap();
    assert_eq!(
        unresolved.candidates,
        [
            "PaypalWebhookHandler.process",
            "StripeWebhookHandler.process"
        ]
    );
    assert!(unresolved.callee.is_none());
    assert!(
        hook.data_operations
            .iter()
            .all(|o| o.table.as_deref() != Some("payments")),
        "{:#?}",
        hook.data_operations
    );
    assert!(hook
        .limitations
        .iter()
        .any(|l| l.contains("could not be resolved")));
    assert!(!labels(hook).iter().any(|l| l.contains("WebhookHandler")));

    // Authorization intelligence: proposals carry their basis; status is evidence-derived.
    let matrix = authorization_matrix(&all.traces, &[]);
    let row = matrix
        .iter()
        .find(|r| r.path == "/internal/admin/refunds/{refund}/approve")
        .unwrap();
    assert_eq!(row.status, "Potential");
    let admin_req = row
        .requirements
        .iter()
        .find(|r| r.requirement == "role:admin")
        .unwrap();
    assert!(admin_req.enforcement.is_empty());
    assert_eq!(admin_req.status, "proposed");
    let export_row = matrix.iter().find(|r| r.path == "/api/exports").unwrap();
    assert_eq!(export_row.status, "Unsupported");
    assert!(export_row
        .requirements
        .iter()
        .any(|r| r.requirement == "entitlement" && !r.enforcement.is_empty()));
    let runtime = vec![RouteRuntime {
        method: "POST".into(),
        path: "/api/exports".into(),
        results: vec!["passed".into(); 3],
        findings: vec![],
    }];
    let matrix = authorization_matrix(&all.traces, &runtime);
    assert_eq!(
        matrix
            .iter()
            .find(|r| r.path == "/api/exports")
            .unwrap()
            .status,
        "Passed"
    );
}

#[test]
fn layered_python_lab_traces_imported_instances_down_to_sql() {
    let p = index("layered-lab");
    let all = traces(&p);
    let t = route(&all, "POST", "/cashback");
    assert_eq!(
        labels(t),
        [
            "claim_cashback",
            "CashbackController.claim",
            "CashbackService.process_claim",
            "WalletRepository.open_wallet",
            "connection",
            "WalletRepository.credit_reward",
            "CashbackService.snapshot",
            "PaymentRepository.get_status",
            "WalletRepository.credits",
        ],
        "{t:#?}"
    );
    let first = &t.edges[0];
    assert_eq!(
        (first.status.as_str(), first.resolution.as_str()),
        ("resolved", "imported_instance:same_file")
    );
    let credit = t
        .data_operations
        .iter()
        .find(|o| o.function == "WalletRepository.credit_reward")
        .unwrap();
    assert_eq!(
        (credit.operation.as_str(), credit.table.as_deref()),
        ("UPDATE", Some("wallets"))
    );
    assert_eq!(credit.schema_location.as_deref(), Some("schema.sql:6"));
    assert!(credit.financial);
    let h = t
        .hypotheses
        .iter()
        .find(|h| h.kind == "financial_mutation_without_state_guard")
        .unwrap();
    assert_eq!(h.decision_function, "CashbackService.process_claim");
    assert_eq!(h.decision_point, "services/cashback_service.py:20");
    // /pay checks the existing status before recording the settlement.
    let pay = route(&all, "POST", "/pay");
    assert!(
        !kinds(pay).contains(&"financial_mutation_without_state_guard"),
        "{:#?}",
        pay.hypotheses
    );
    let admin = route(&all, "POST", "/admin/refunds/{refund_id}/approve");
    assert!(kinds(admin).contains(&"privileged_route_without_authorization"));

    // Runtime findings map to the matching source hypotheses.
    let findings = vec![
        RuntimeFinding {
            id: "f1".into(),
            rule: "payment_before_cashback".into(),
            test_kind: "skip_prerequisites".into(),
            method: "POST".into(),
            path: "/cashback".into(),
            impact: "Synthetic wallet credited without settled payment".into(),
        },
        RuntimeFinding {
            id: "f2".into(),
            rule: "reward_once".into(),
            test_kind: "duplicate_replay".into(),
            method: "POST".into(),
            path: "/cashback".into(),
            impact: "Duplicate synthetic cashback credit".into(),
        },
        RuntimeFinding {
            id: "f3".into(),
            rule: "authorization_matrix".into(),
            test_kind: "authorization_matrix".into(),
            method: "POST".into(),
            path: "/admin/refunds/{{case_id}}/approve".into(),
            impact: "regular user approved a refund".into(),
        },
        RuntimeFinding {
            id: "f4".into(),
            rule: "x".into(),
            test_kind: "valid_transition".into(),
            method: "POST".into(),
            path: "/nowhere".into(),
            impact: "".into(),
        },
    ];
    let causes = root_causes(&all.traces, &findings);
    assert_eq!(causes[0].status, "candidate_root_cause");
    assert_eq!(
        causes[0].hypothesis.as_ref().unwrap().kind,
        "financial_mutation_without_state_guard"
    );
    assert!(causes[0]
        .explanation
        .contains("services/cashback_service.py:20"));
    assert_eq!(
        causes[1].hypothesis.as_ref().unwrap().kind,
        "duplicate_processing_unguarded"
    );
    assert_eq!(
        causes[2].hypothesis.as_ref().unwrap().kind,
        "privileged_route_without_authorization"
    );
    assert_eq!(causes[3].status, "route_not_traced");
    assert!(causes.iter().all(|c| c.runtime_status == "confirmed"));
}

#[test]
fn refresh_is_incremental_and_a_fix_changes_the_trace() {
    let p = index("layered-lab");
    let svc = SecurityTraceService::new(&p.db);
    let again = svc.refresh(&p.project, &AtomicBool::new(false)).unwrap();
    assert_eq!(again.stats["files_parsed"], 0);
    assert!(again.stats["files_reused"].as_u64().unwrap() >= 10);

    let path = p.root.join("services/cashback_service.py");
    // Checkouts may use CRLF (Windows runners); edit on normalized text.
    let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n").replace(
        "        # Deliberate defect: credits without a settled payment and without a prior-credit guard.\n",
        "        if self.payments.get_status(case_id) != \"settled\" or self.wallets.credits(case_id) > 0:\n            return 409, self.snapshot(case_id)\n",
    );
    std::fs::write(&path, text).unwrap();
    // Before re-indexing, the changed file is reported rather than traced from stale facts.
    let stale = traces(&p);
    let cashback = route(&stale, "POST", "/cashback");
    assert!(
        cashback
            .limitations
            .iter()
            .any(|l| l.contains("services/cashback_service.py") && l.contains("changed")),
        "{:#?}",
        cashback.limitations
    );

    ProjectIndexService::new(&p.db)
        .index_project(&p.root)
        .unwrap();
    let run = svc.refresh(&p.project, &AtomicBool::new(false)).unwrap();
    assert_eq!(run.stats["files_parsed"], 1, "{run:#?}");
    let fixed = traces(&p);
    let t = route(&fixed, "POST", "/cashback");
    assert!(
        !kinds(t).contains(&"financial_mutation_without_state_guard"),
        "{:#?}",
        t.hypotheses
    );
    assert!(!kinds(t).contains(&"duplicate_processing_unguarded"));
    assert_eq!(svc.latest_run(&p.project).unwrap().unwrap().id, run.id);
}

#[test]
fn cancellation_and_budgets_are_reported() {
    let p = index("layered-lab");
    let svc = SecurityTraceService::new(&p.db);
    let cancelled = svc
        .traces(
            &p.project,
            None,
            TraceOptions::default(),
            &AtomicBool::new(true),
        )
        .unwrap();
    assert!(cancelled.traces.is_empty());
    assert!(cancelled
        .limitations
        .iter()
        .any(|l| l.contains("cancelled")));
    let shallow = svc
        .traces(
            &p.project,
            Some(("POST", "/cashback")),
            TraceOptions {
                max_depth: 1,
                max_nodes: 200,
            },
            &AtomicBool::new(false),
        )
        .unwrap();
    let t = &shallow.traces[0];
    assert!(t.truncated);
    assert_eq!(labels(t), ["claim_cashback", "CashbackController.claim"]);
    assert!(t.limitations.iter().any(|l| l.contains("Depth limit")));
    // A run that never finished is recovered as interrupted on the next refresh.
    p.db.connection()
        .execute("INSERT INTO security_trace_runs (id, project_id, status, started_ms) VALUES ('stuck', ?1, 'running', 1)", [&p.project])
        .unwrap();
    svc.refresh(&p.project, &AtomicBool::new(false)).unwrap();
    let status: String =
        p.db.connection()
            .query_row(
                "SELECT status FROM security_trace_runs WHERE id='stuck'",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(status, "interrupted");
    let cancelled_run = svc.refresh(&p.project, &AtomicBool::new(true)).unwrap();
    assert_eq!(cancelled_run.status, "cancelled");
}

#[test]
fn typescript_go_and_rust_cross_file_edges() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("poly");
    let write = |rel: &str, text: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    write("src/server.ts", "import { OrderService } from './services/orderService';\nconst app = express();\nconst orders = new OrderService();\napp.post('/api/orders/:id/cancel', async (req, res) => {\n  await orders.cancel(req.params.id);\n  res.json({ ok: true });\n});\n");
    write("src/services/orderService.ts", "import { OrderRepository } from '../repositories/orderRepository';\nexport class OrderService {\n  constructor(private readonly repo: OrderRepository = new OrderRepository()) {}\n  async cancel(id: string) {\n    return this.repo.markCancelled(id);\n  }\n}\n");
    write("src/repositories/orderRepository.ts", "export class OrderRepository {\n  async markCancelled(id: string) {\n    return db.query(\"UPDATE orders SET status = 'cancelled' WHERE id = $1\", [id]);\n  }\n}\n");
    write("go.mod", "module example.com/shop\n");
    write("internal/wallet/repo.go", "package wallet\n\ntype Repo struct{}\n\nfunc (r *Repo) Credit(id string) {\n\tdb.Exec(\"UPDATE wallets SET balance = balance + 1 WHERE id = ?\", id)\n}\n");
    write("internal/wallet/service.go", "package wallet\n\ntype Service struct {\n\trepo *Repo\n}\n\nfunc (s *Service) Reward(id string) {\n\ts.repo.Credit(id)\n}\n");
    write("src/lib.rs", "pub struct Ledger;\nimpl Ledger {\n    pub fn post(&self) { sqlx::query(\"INSERT INTO ledger (id) VALUES (1)\"); }\n}\npub struct Payouts { ledger: Ledger }\nimpl Payouts {\n    pub fn run(&self) { self.ledger.post(); }\n}\n");
    let p = index_root(dir, root);
    let (graph, _) = SecurityTraceService::new(&p.db).graph(&p.project).unwrap();
    let edge = |from: &str, to: &str| {
        graph
            .edges
            .values()
            .flatten()
            .find(|e| graph.nodes[&e.caller].label == from && e.callee_label == to)
            .unwrap_or_else(|| {
                panic!(
                    "missing {from} -> {to}: {:#?}",
                    graph
                        .edges
                        .values()
                        .flatten()
                        .map(|e| (&graph.nodes[&e.caller].label, &e.callee_label, &e.status))
                        .collect::<Vec<_>>()
                )
            })
            .clone()
    };
    assert_eq!(
        edge("OrderService.cancel", "OrderRepository.markCancelled").status,
        "resolved"
    );
    assert_eq!(edge("Service.Reward", "Repo.Credit").status, "resolved");
    assert_eq!(edge("Payouts.run", "Ledger.post").status, "resolved");
    let all = traces(&p);
    let t = route(&all, "POST", "/api/orders/:id/cancel");
    assert!(
        labels(t).contains(&"OrderRepository.markCancelled"),
        "{t:#?}"
    );
    assert!(t
        .data_operations
        .iter()
        .any(|o| o.table.as_deref() == Some("orders") && o.operation == "UPDATE"));
    assert!(
        kinds(t).contains(&"ownership_check_missing"),
        "{:#?}",
        t.hypotheses
    );
}

#[test]
fn remediation_audit_trail_is_append_only_and_ordered() {
    let db = Database::open_in_memory().unwrap();
    let store = crate::adversarial_store::AdversarialStore::new(&db);
    let digest = "c".repeat(64);
    store
        .audit(
            "p2-1",
            "patch-1",
            &digest,
            "approved",
            Some("owner"),
            None,
            Some("approved digest"),
            1,
        )
        .unwrap();
    store
        .audit(
            "p2-1",
            "patch-1",
            &digest,
            "file_written",
            Some("owner"),
            Some(("a.py", &"a".repeat(64), &"b".repeat(64))),
            None,
            2,
        )
        .unwrap();
    store
        .audit(
            "p2-1",
            "patch-1",
            &digest,
            "verdict",
            Some("owner"),
            None,
            Some("fixed (accepted: true)"),
            3,
        )
        .unwrap();
    assert!(
        store
            .audit("p2-1", "patch-1", &digest, "tampered", None, None, None, 4)
            .is_err(),
        "unknown events are rejected"
    );
    let trail = store.audit_trail("p2-1", "patch-1").unwrap();
    let events: Vec<&str> = trail.iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(events, ["approved", "file_written", "verdict"]);
    assert_eq!(trail[1]["file_path"], "a.py");
    assert!(store.audit_trail("p2-1", "other").unwrap().is_empty());
}

/// Representative multi-file benchmark: 80 routes, each routed through a controller,
/// service and repository in separate files (240 files). Prints timings; asserts that a
/// no-change refresh re-parses nothing and a one-file change re-parses one file.
#[test]
fn benchmark_layered_project_is_incremental() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("bench");
    let mut routes = String::from("from router import Router\n");
    for i in 0..80 {
        routes.push_str(&format!("from controllers.c{i} import controller{i}\n"));
    }
    routes.push_str("app = Router()\n");
    for i in 0..80 {
        routes.push_str(&format!(
            "\n\n@app.post(\"/r{i}\")\ndef route{i}(ctx):\n    return controller{i}.handle(ctx)\n"
        ));
        let write = |rel: String, text: String| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        write(format!("controllers/c{i}.py"), format!("from services.s{i} import Service{i}\n\n\nclass Controller{i}:\n    def __init__(self, service: Service{i}):\n        self.service = service\n\n    def handle(self, ctx):\n        return self.service.run(ctx[\"case\"])\n\n\ncontroller{i} = Controller{i}(Service{i}(None))\n"));
        write(format!("services/s{i}.py"), format!("from repositories.r{i} import Repo{i}\n\n\nclass Service{i}:\n    def __init__(self, repo: Repo{i}):\n        self.repo = repo\n\n    def run(self, case):\n        return self.repo.save(case)\n"));
        write(format!("repositories/r{i}.py"), format!("class Repo{i}:\n    def save(self, case):\n        return db.execute(\"UPDATE items{i} SET n = n + 1 WHERE id = ?\", (case,))\n"));
    }
    std::fs::write(root.join("app.py"), routes).unwrap();
    std::fs::write(
        root.join("router.py"),
        "class Router:\n    def post(self, path):\n        return lambda f: f\n",
    )
    .unwrap();
    let clock = std::time::Instant::now();
    let p = index_root(dir, root);
    let first = clock.elapsed();
    let svc = SecurityTraceService::new(&p.db);
    let clock = std::time::Instant::now();
    let again = svc.refresh(&p.project, &AtomicBool::new(false)).unwrap();
    let noop = clock.elapsed();
    assert_eq!(again.stats["files_parsed"], 0);
    let clock = std::time::Instant::now();
    let all = traces(&p);
    let tracing = clock.elapsed();
    assert_eq!(all.traces.len(), 80);
    assert!(
        all.traces
            .iter()
            .all(|t| t.nodes.len() == 4 && t.data_operations.len() == 1),
        "every route reaches its repository"
    );
    std::fs::write(p.root.join("services/s7.py"), "from repositories.r7 import Repo7\n\n\nclass Service7:\n    def __init__(self, repo: Repo7):\n        self.repo = repo\n\n    def run(self, case):\n        if case is None:\n            return None\n        return self.repo.save(case)\n").unwrap();
    ProjectIndexService::new(&p.db)
        .index_project(&p.root)
        .unwrap();
    let clock = std::time::Instant::now();
    let changed = svc.refresh(&p.project, &AtomicBool::new(false)).unwrap();
    let incremental = clock.elapsed();
    assert_eq!(changed.stats["files_parsed"], 1);
    println!(
        "p24 benchmark (243 files): index+refresh {first:?}, no-change refresh {noop:?}, trace 80 routes {tracing:?}, one-file refresh {incremental:?}"
    );
}

#[test]
fn runtime_traces_are_read_only_from_inside_the_project() {
    let p = index("layered-lab");
    let svc = SecurityTraceService::new(&p.db);
    let line = r#"{"version":1,"method":"POST","path":"/cashback","route_uri":"/cashback","action":null,"status":200,"started_ms":1}"#;
    std::fs::create_dir_all(p.root.join("traces")).unwrap();
    std::fs::write(
        p.root.join("traces/run.jsonl"),
        format!(
            "{line}
not json
"
        ),
    )
    .unwrap();
    let (records, diagnostics) = svc
        .read_runtime_trace(&p.project, "traces/run.jsonl")
        .unwrap();
    assert_eq!((records.len(), diagnostics.len()), (1, 1));
    let outside = p.root.parent().unwrap().join("outside.jsonl");
    std::fs::write(&outside, line).unwrap();
    for bad in [
        "../outside.jsonl",
        "traces/../../outside.jsonl",
        outside.to_str().unwrap(),
        "app.py",
        "",
    ] {
        assert!(svc.read_runtime_trace(&p.project, bad).is_err(), "{bad}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, p.root.join("traces/link.jsonl")).unwrap();
        assert!(svc
            .read_runtime_trace(&p.project, "traces/link.jsonl")
            .is_err());
    }
}
