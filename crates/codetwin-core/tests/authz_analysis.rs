//! Authorization findings produced by the real `ProjectIndexService` scan (Stage 5.7).

use codetwin_core::{authz_analysis, Database, ProjectIndexService};
use std::fs;

fn authz_store_count(db: &Database, project_id: &str) -> i64 {
    db.connection()
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE project_id=?1 AND analyzer_key='authz'",
            [project_id],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn real_scan_flags_missing_authorization_and_respects_guards_with_rescan() {
    let dir = tempfile::tempdir().unwrap();
    // An unguarded refund handler (vulnerable) and a guarded admin handler (secure).
    fs::write(
        dir.path().join("app.py"),
        "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/refund')\ndef do_refund():\n    order = request.args.get('order')\n    process_refund(order)\n\n@app.route('/admin/grant')\n@admin_required\ndef grant():\n    make_admin(request.args.get('uid'))\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let a_findings =
        authz_analysis::list_findings(db.connection(), &a.project_id, &a.run_id).unwrap();
    let missing: Vec<_> = a_findings
        .iter()
        .filter(|f| f.finding_class == "missing_authorization")
        .collect();
    assert_eq!(
        missing.len(),
        1,
        "only the unguarded refund handler is missing authorization"
    );
    assert_eq!(missing[0].function_name.as_deref(), Some("do_refund"));
    assert_eq!(missing[0].sensitive_operation, "refund");
    assert_eq!(missing[0].cwe.as_deref(), Some("CWE-862"));
    assert_eq!(
        missing[0].confidence_rung, 3,
        "potential, never auto-confirmed"
    );
    // The @admin_required decorator demonstrably wraps grant() → not flagged.
    assert!(
        !a_findings
            .iter()
            .any(|f| f.function_name.as_deref() == Some("grant")
                && f.finding_class == "missing_authorization"),
        "a guard decorator on the handler is applied enforcement"
    );

    // The finding surfaces in the shared findings store.
    assert_eq!(authz_store_count(&db, &a.project_id), 1);
    let run = authz_analysis::load_run(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .expect("authz execution record");
    assert_eq!(run.state, "completed");

    // Rescan B: add a guard to the refund handler — the missing finding is gone.
    fs::write(
        dir.path().join("app.py"),
        "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/refund')\n@login_required\ndef do_refund():\n    order = request.args.get('order')\n    process_refund(order)\n\n@app.route('/admin/grant')\n@admin_required\ndef grant():\n    make_admin(request.args.get('uid'))\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let b_missing = authz_analysis::list_findings(db.connection(), &b.project_id, &b.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.finding_class == "missing_authorization")
        .count();
    assert_eq!(
        b_missing, 0,
        "the now-guarded handler is no longer flagged in run B"
    );

    // Historical run A is immutable.
    let a_again = authz_analysis::list_findings(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.finding_class == "missing_authorization")
        .count();
    assert_eq!(a_again, 1, "run A's authorization history is unchanged");
}

#[test]
fn real_scan_flags_idor_but_not_the_ownership_checked_handler() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("views.py"),
        "from flask import request\n\ndef get_invoice():\n    iid = request.args.get('id')\n    invoice = Invoice.objects.get(iid)\n    return invoice\n\ndef get_owned_invoice():\n    iid = request.args.get('id')\n    invoice = Invoice.objects.get(iid)\n    if invoice.owner_id != current_user.id:\n        abort(403)\n    return invoice\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let findings =
        authz_analysis::list_findings(db.connection(), &run.project_id, &run.run_id).unwrap();
    let idor: Vec<_> = findings
        .iter()
        .filter(|f| f.finding_class == "idor")
        .collect();
    assert_eq!(
        idor.len(),
        1,
        "only the handler without an ownership check is an IDOR"
    );
    assert_eq!(idor[0].function_name.as_deref(), Some("get_invoice"));
    assert_eq!(idor[0].cwe.as_deref(), Some("CWE-639"));
}

#[test]
fn real_scan_respects_aspnet_authorize_attribute() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("AdminController.cs"),
        "public class AdminController {\n  [HttpPost]\n  public void MakeAdmin(int id) {\n    grantAdmin(id);\n  }\n  [HttpPost]\n  [Authorize(Roles = \"Admin\")]\n  public void GrantRole(int id) {\n    setRole(id);\n  }\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let findings =
        authz_analysis::list_findings(db.connection(), &run.project_id, &run.run_id).unwrap();
    let missing: Vec<_> = findings
        .iter()
        .filter(|f| f.finding_class == "missing_authorization")
        .collect();
    assert_eq!(
        missing.len(),
        1,
        "only the un-[Authorize]d action is flagged"
    );
    assert_eq!(missing[0].function_name.as_deref(), Some("MakeAdmin"));
    assert!(
        !findings
            .iter()
            .any(|f| f.function_name.as_deref() == Some("GrantRole")
                && f.finding_class == "missing_authorization"),
        "[Authorize] on GrantRole is applied enforcement"
    );
}

#[test]
fn project_without_sensitive_handlers_records_a_clean_authz_run() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("app.py"),
        "def list_products():\n    return products.all()\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let rec = authz_analysis::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("authz record");
    assert_eq!(rec.state, "completed");
    assert_eq!(
        rec.findings_found, 0,
        "no sensitive handler ⇒ no authorization finding"
    );
    assert_eq!(authz_store_count(&db, &run.project_id), 0);
}

/// Count authz findings of a given class for a run.
fn class_count(db: &Database, project: &str, run: &str, class: &str) -> usize {
    authz_analysis::list_findings(db.connection(), project, run)
        .unwrap()
        .into_iter()
        .filter(|f| f.finding_class == class)
        .count()
}

#[test]
fn real_scan_rails_before_action_with_inheritance_only_filter_and_rescans() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("application_controller.rb");
    let payments = dir.path().join("payments_controller.rb");

    // Run A: ApplicationController authenticates everyone; PaymentsController
    // authorizes only :refund with require_admin. :payout inherits authentication
    // but no operation-level authorization → authentication_only.
    fs::write(
        &base,
        "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
    )
    .unwrap();
    fs::write(
        &payments,
        "class PaymentsController < ApplicationController\n  before_action :require_admin, only: [:refund]\n\n  def refund\n    process_refund(params[:id])\n  end\n\n  def payout\n    issue_payout(params[:id])\n  end\nend\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();
    let a_findings =
        authz_analysis::list_findings(db.connection(), &a.project_id, &a.run_id).unwrap();

    // refund is authorized by require_admin (only: [:refund]) → not flagged.
    assert!(
        a_findings
            .iter()
            .all(|f| f.function_name.as_deref() != Some("refund")),
        "require_admin (only: [:refund]) authorizes refund: {a_findings:?}"
    );
    // payout is only authenticated (inherited), not authorized → authentication_only.
    let payout: Vec<_> = a_findings
        .iter()
        .filter(|f| f.function_name.as_deref() == Some("payout"))
        .collect();
    assert_eq!(
        payout.len(),
        1,
        "payout surfaces exactly one finding: {a_findings:?}"
    );
    assert_eq!(payout[0].finding_class, "authentication_only");
    assert_eq!(payout[0].sensitive_operation, "payment");
    assert_eq!(
        payout[0].confidence_rung, 3,
        "potential, never auto-confirmed"
    );
    assert_eq!(
        class_count(&db, &a.project_id, &a.run_id, "missing_authorization"),
        0
    );
    // The finding reaches the shared findings store.
    assert_eq!(authz_store_count(&db, &a.project_id), 1);

    // Run B: authorize all payment actions with a class-wide require_admin. Now
    // both actions are authorized → no findings.
    fs::write(
        &payments,
        "class PaymentsController < ApplicationController\n  before_action :require_admin\n\n  def refund\n    process_refund(params[:id])\n  end\n\n  def payout\n    issue_payout(params[:id])\n  end\nend\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let b_findings =
        authz_analysis::list_findings(db.connection(), &b.project_id, &b.run_id).unwrap();
    assert!(
        b_findings.is_empty(),
        "class-wide require_admin authorizes both actions: {b_findings:?}"
    );

    // Run C: strip all authorization (base + controller) → both actions become
    // missing_authorization.
    fs::write(
        &base,
        "class ApplicationController < ActionController::Base\nend\n",
    )
    .unwrap();
    fs::write(
        &payments,
        "class PaymentsController < ApplicationController\n  def refund\n    process_refund(params[:id])\n  end\n\n  def payout\n    issue_payout(params[:id])\n  end\nend\n",
    )
    .unwrap();
    let c = service.index_project(dir.path()).unwrap();
    assert_eq!(
        class_count(&db, &c.project_id, &c.run_id, "missing_authorization"),
        2,
        "both sensitive actions are now unguarded in run C"
    );

    // Historical runs A and B are immutable.
    assert_eq!(
        class_count(&db, &a.project_id, &a.run_id, "authentication_only"),
        1,
        "run A unchanged"
    );
    assert!(
        authz_analysis::list_findings(db.connection(), &b.project_id, &b.run_id)
            .unwrap()
            .is_empty(),
        "run B unchanged"
    );
}
