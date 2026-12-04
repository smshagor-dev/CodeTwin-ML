use std::{
    fs,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use sha2::{Digest, Sha256};

use crate::data_dir::DataDirExt;
use codetwin_core::{
    Database, QaArtifactRecord, QaDiscoveryRunRecord, QaDiscoveryRunSummary, QaDiscoveryService,
    QaExecutionAvailability, QaExecutionPlanRecord, QaExecutionRunRecord, QaExecutionService,
    QaFrameworkSummary,
};
use qa_execution::{SandboxPolicy, TestExecutionRequest, TrustedToolchain};
use tauri::Manager;

static QA_DISCOVERY_RUNNING: AtomicBool = AtomicBool::new(false);
static QA_EXECUTION_RUNNING: AtomicBool = AtomicBool::new(false);
static QA_EXECUTION_CANCELLED: AtomicBool = AtomicBool::new(false);
static REPAIR_SEQUENCE_RUNNING: AtomicBool = AtomicBool::new(false);
static REPAIR_SEQUENCE_CANCELLED: AtomicBool = AtomicBool::new(false);

fn hash_trusted_toolchain(value: &str) -> Result<String, String> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err("QA toolchain executable must be an absolute path".to_string());
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect QA toolchain executable: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("QA toolchain executable must be a regular non-symlink file".to_string());
    }
    let canonical = path
        .canonicalize()
        .map_err(|error| format!("cannot canonicalize QA toolchain executable: {error}"))?;
    let mut file = fs::File::open(&canonical)
        .map_err(|error| format!("cannot open QA toolchain executable: {error}"))?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("cannot hash QA toolchain executable: {error}"))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn open_database(app: &tauri::AppHandle) -> Result<Database, String> {
    let app_data_dir = app
        .path()
        .codetwin_data_dir()
        .map_err(|error| error.to_string())?;
    std::fs::create_dir_all(&app_data_dir).map_err(|error| error.to_string())?;
    Database::open(app_data_dir.join("codetwin.sqlite3")).map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn run_qa_discovery(
    project_id: String,
    app: tauri::AppHandle,
) -> Result<QaDiscoveryRunSummary, String> {
    if QA_DISCOVERY_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("QA test discovery is already running".to_string());
    }
    let task = tauri::async_runtime::spawn_blocking(move || {
        let database = open_database(&app)?;
        QaDiscoveryService::new(&database)
            .discover_project(&project_id)
            .map_err(|error| error.to_string())
    })
    .await;
    QA_DISCOVERY_RUNNING.store(false, Ordering::SeqCst);
    task.map_err(|error| error.to_string())?
}

#[tauri::command]
pub fn list_qa_artifacts(
    project_id: String,
    active_only: bool,
    framework: Option<String>,
    limit: usize,
    app: tauri::AppHandle,
) -> Result<Vec<QaArtifactRecord>, String> {
    let database = open_database(&app)?;
    QaDiscoveryService::new(&database)
        .list_artifacts(&project_id, active_only, framework.as_deref(), limit)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn list_qa_frameworks(
    project_id: String,
    app: tauri::AppHandle,
) -> Result<Vec<QaFrameworkSummary>, String> {
    let database = open_database(&app)?;
    QaDiscoveryService::new(&database)
        .list_frameworks(&project_id)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn qa_discovery_history(
    project_id: String,
    limit: usize,
    app: tauri::AppHandle,
) -> Result<Vec<QaDiscoveryRunRecord>, String> {
    let database = open_database(&app)?;
    QaDiscoveryService::new(&database)
        .history(&project_id, limit)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn qa_toolchain_sha256(path: String) -> Result<String, String> {
    hash_trusted_toolchain(&path)
}

#[tauri::command]
pub fn qa_execution_availability(app: tauri::AppHandle) -> Result<QaExecutionAvailability, String> {
    let database = open_database(&app)?;
    Ok(QaExecutionService::new(&database).availability())
}

#[tauri::command]
pub fn create_qa_execution_plan(
    project_id: String,
    request: TestExecutionRequest,
    mut toolchain: TrustedToolchain,
    policy: SandboxPolicy,
    app: tauri::AppHandle,
) -> Result<QaExecutionPlanRecord, String> {
    if toolchain.sha256.as_deref().is_none_or(str::is_empty) {
        toolchain.sha256 = Some(hash_trusted_toolchain(&toolchain.executable_path)?);
    }
    let database = open_database(&app)?;
    QaExecutionService::new(&database)
        .create_plan(&project_id, request, toolchain, policy)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn approve_qa_execution_plan(
    plan_id: String,
    app: tauri::AppHandle,
) -> Result<QaExecutionPlanRecord, String> {
    let database = open_database(&app)?;
    QaExecutionService::new(&database)
        .approve_plan(&plan_id)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn list_qa_execution_plans(
    project_id: String,
    limit: usize,
    app: tauri::AppHandle,
) -> Result<Vec<QaExecutionPlanRecord>, String> {
    let database = open_database(&app)?;
    QaExecutionService::new(&database)
        .list_plans(&project_id, limit)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn list_qa_execution_runs(
    project_id: String,
    limit: usize,
    app: tauri::AppHandle,
) -> Result<Vec<QaExecutionRunRecord>, String> {
    let database = open_database(&app)?;
    QaExecutionService::new(&database)
        .list_runs(&project_id, limit)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn run_qa_execution_plan(
    plan_id: String,
    app: tauri::AppHandle,
) -> Result<QaExecutionRunRecord, String> {
    if QA_EXECUTION_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("QA execution is already running".to_string());
    }
    QA_EXECUTION_CANCELLED.store(false, Ordering::SeqCst);

    let task = tauri::async_runtime::spawn_blocking(move || {
        let database = open_database(&app)?;
        QaExecutionService::new(&database)
            .execute_plan(&plan_id, &QA_EXECUTION_CANCELLED)
            .map_err(|error| error.to_string())
    })
    .await;

    QA_EXECUTION_RUNNING.store(false, Ordering::SeqCst);
    QA_EXECUTION_CANCELLED.store(false, Ordering::SeqCst);
    task.map_err(|error| error.to_string())?
}

#[tauri::command]
pub fn cancel_qa_execution() -> bool {
    if !QA_EXECUTION_RUNNING.load(Ordering::SeqCst) {
        return false;
    }
    QA_EXECUTION_CANCELLED.store(true, Ordering::SeqCst);
    true
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RepairQaValidation {
    application_id: String,
    qa_plan_id: String,
    qa_run_id: Option<String>,
    manifest_sha256: String,
    outcome: String,
    rollback_status: String,
    detail: String,
    created_at: String,
    finished_at: Option<String>,
}

fn read_repair_validations(
    database: &Database,
    repair_id: &str,
) -> Result<Vec<RepairQaValidation>, String> {
    let mut stmt = database.connection().prepare(
        "SELECT v.application_id,v.qa_plan_id,v.qa_run_id,v.manifest_sha256,v.outcome,v.rollback_status,v.detail,v.created_at,v.finished_at
         FROM repair_qa_validations v JOIN repair_application_runs a ON a.id=v.application_id
         WHERE a.repair_id=?1 ORDER BY v.created_at DESC LIMIT 100",
    ).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([repair_id], |row| {
            Ok(RepairQaValidation {
                application_id: row.get(0)?,
                qa_plan_id: row.get(1)?,
                qa_run_id: row.get(2)?,
                manifest_sha256: row.get(3)?,
                outcome: row.get(4)?,
                rollback_status: row.get(5)?,
                detail: row.get(6)?,
                created_at: row.get(7)?,
                finished_at: row.get(8)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_repair_qa_validations(
    repair_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<RepairQaValidation>, String> {
    crate::with_database(&state, |db| read_repair_validations(db, &repair_id))
}

struct RepairQaGuard;
impl Drop for RepairQaGuard {
    fn drop(&mut self) {
        QA_EXECUTION_CANCELLED.store(false, Ordering::SeqCst);
        QA_EXECUTION_RUNNING.store(false, Ordering::SeqCst);
        crate::repair_commands::REPAIR_APPLICATION_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Prove that the approved QA manifest includes the exact applied patch bytes.
/// The QA execution service independently enforces this manifest in its sandbox.
fn capture_repair_manifest(
    root: &Path,
    targets: &[qa_execution::ExecutionInputSnapshot],
    items: &[codetwin_core::RepairApplicationItemRecord],
) -> Result<String, String> {
    let workspace =
        qa_execution::prepare_dependency_complete_workspace(root, std::env::temp_dir(), targets)
            .map_err(|e| e.to_string())?;
    let manifest = workspace.project_manifest_sha256.clone();
    let matches_patch = !items.is_empty()
        && items.iter().all(|item| {
            workspace.files.iter().any(|file| {
                file.relative_path.replace('\\', "/") == item.relative_path.replace('\\', "/")
                    && file.sha256 == item.proposed_content_hash
            })
        });
    qa_execution::cleanup_detached_workspace(&workspace).map_err(|e| e.to_string())?;
    if !matches_patch {
        return Err("Project mirror does not contain every exact applied repair file.".into());
    }
    manifest.ok_or_else(|| "Project manifest missing.".into())
}

fn check_repair_manifest(
    root: &Path,
    plan: &QaExecutionPlanRecord,
    items: &[codetwin_core::RepairApplicationItemRecord],
    expected_manifest: &str,
) -> Result<(), String> {
    let targets = qa_execution::snapshot_execution_inputs(root, &plan.request.targets)
        .map_err(|e| e.to_string())?;
    if capture_repair_manifest(root, &targets, items)? != expected_manifest {
        return Err(
            "The approved QA manifest is stale. Create a fresh QA plan after application.".into(),
        );
    }
    Ok(())
}

/// Cargo projects require both build and lint on the exact manifest used by
/// the sandbox tests. Non-Cargo projects do not acquire a Cargo requirement.
fn required_repair_actions(
    root_has_cargo: bool,
    paths: &[String],
) -> Result<Vec<CargoAction>, String> {
    use CargoAction::*;
    let has = |ext: &str| {
        paths.iter().any(|path| {
            Path::new(path)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(ext))
        })
    };
    if has("jsx") {
        return Err(
            "JSX validation is not supported; no complete repair verification claim is available."
                .into(),
        );
    }
    if has("rs") && !root_has_cargo {
        return Err("Rust repairs require a root Cargo manifest.".into());
    }
    let mut actions = Vec::new();
    if root_has_cargo {
        actions.extend([Build, Lint]);
    }
    if has("py") {
        actions.extend([PythonSyntax, PythonLint]);
    }
    if has("go") {
        actions.extend([GoBuild, GoVet]);
    }
    if ["js", "mjs", "cjs"].iter().any(|ext| has(ext)) {
        actions.extend([JavaScriptSyntax, JavaScriptLint]);
    }
    if ["ts", "tsx", "mts", "cts"].iter().any(|ext| has(ext)) {
        actions.extend([TypeScriptSyntax, TypeScriptTypecheck]);
    }
    if has("php") {
        actions.push(PhpLint);
    }
    Ok(actions)
}

fn required_actions_for_application(
    db: &Database,
    application_id: &str,
    root: &Path,
) -> Result<Vec<CargoAction>, String> {
    let mut stmt = db.connection().prepare("SELECT relative_path FROM repair_application_items WHERE run_id=?1 ORDER BY relative_path").map_err(|e| e.to_string())?;
    let paths = stmt
        .query_map([application_id], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if paths.is_empty() {
        return Err("Missing application item evidence.".into());
    }
    required_repair_actions(
        root.join("Cargo.toml")
            .try_exists()
            .map_err(|e| e.to_string())?,
        &paths,
    )
}

fn require_cargo_checks(
    db: &Database,
    application_id: &str,
    root: &Path,
    manifest: &str,
) -> Result<(), String> {
    for action in required_actions_for_application(db, application_id, root)? {
        let passed: bool = db.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM repair_all_validation_receipts WHERE application_id=?1 AND manifest_sha256=?2 AND action=?3 AND status='passed')",
            rusqlite::params![application_id, manifest, action.as_str()], |row| row.get(0),
        ).map_err(|e| e.to_string())?;
        if !passed {
            return Err(format!(
                "Repair requires passing {} on the same project manifest.",
                action.as_str()
            ));
        }
    }
    Ok(())
}

/// Prevent a prior passing QA receipt from verifying a changed live project.
pub(crate) fn check_ai_repair_current_manifest(
    db: &Database,
    repair_id: &str,
) -> Result<(), String> {
    let ai_repair: bool = db
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM ai_repair_lineage WHERE repair_id=?1)",
            [repair_id],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if !ai_repair {
        return Ok(());
    }
    let (application_id, qa_plan_id, manifest, root): (String, String, String, String) = db
        .connection()
        .query_row(
            "SELECT a.id,v.qa_plan_id,v.manifest_sha256,p.root_path
             FROM repair_application_runs a
             JOIN repair_qa_validations v ON v.application_id=a.id
             JOIN projects p ON p.id=a.project_id
             WHERE a.repair_id=?1 AND a.status='applied' AND v.outcome='passed'
             ORDER BY a.created_at DESC LIMIT 1",
            [repair_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(|_| {
            "AI repair verification requires a passing sandbox result for the applied patch."
                .to_string()
        })?;
    let plan = QaExecutionService::new(db)
        .get_plan(&qa_plan_id)
        .map_err(|e| e.to_string())?
        .ok_or("Approved QA plan missing.")?;
    let items = codetwin_core::RepairApplicationService::new(db)
        .application_items(&application_id, 501)
        .map_err(|e| e.to_string())?;
    if items.is_empty() || items.iter().any(|item| item.state != "applied") {
        return Err("Applied patch evidence is incomplete.".into());
    }
    check_repair_manifest(Path::new(&root), &plan, &items, &manifest)?;
    require_cargo_checks(db, &application_id, Path::new(&root), &manifest)
}

#[tauri::command]
pub(crate) async fn validate_applied_repair(
    application_id: String,
    qa_plan_id: String,
    consent: bool,
    rollback_on_nonpass: bool,
    state: tauri::State<'_, crate::AppState>,
) -> Result<RepairQaValidation, String> {
    if !consent {
        return Err(
            "Explicit permission to execute the approved sandbox test plan is required.".into(),
        );
    }
    if QA_EXECUTION_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("Another QA execution is running.".into());
    }
    if crate::repair_commands::REPAIR_APPLICATION_RUNNING.swap(true, Ordering::SeqCst) {
        QA_EXECUTION_RUNNING.store(false, Ordering::SeqCst);
        return Err("Another repair application or rollback is running.".into());
    }
    QA_EXECUTION_CANCELLED.store(
        REPAIR_SEQUENCE_RUNNING.load(Ordering::SeqCst)
            && REPAIR_SEQUENCE_CANCELLED.load(Ordering::SeqCst),
        Ordering::SeqCst,
    );
    let guard = RepairQaGuard;
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let db = Database::open(&database_path).map_err(|e| e.to_string())?;
        let apps = codetwin_core::RepairApplicationService::new(&db);
        let repairs = codetwin_core::VerifiedRepairService::new(&db);
        let application = apps.get_run(&application_id).map_err(|e| e.to_string())?
            .ok_or("Unknown repair application.")?;
        let repair = repairs.get_plan(&application.repair_id).map_err(|e| e.to_string())?
            .ok_or("Unknown repair plan.")?;
        if application.status != "applied" || repair.status != "applied"
            || application.project_id != repair.project_id
            || application.changes_total == 0 || application.changes_total != application.changes_applied
        {
            return Err("Only a complete, currently applied repair can be tested.".into());
        }
        if codetwin_core::SecurityFixService::new(&db).attempt_for_repair(&repair.id)
            .map_err(|e| e.to_string())?.is_some()
        {
            return Err("Use the existing Guided Security Fix & Verify workflow for security-fix plans.".into());
        }
        refuse_pending_rollback(&db, &application_id)?;
        let items = apps.application_items(&application_id, 501).map_err(|e| e.to_string())?;
        if items.len() != application.changes_total || items.iter().any(|item| item.state != "applied") {
            return Err("Incomplete application evidence.".into());
        }
        let qa = QaExecutionService::new(&db);
        if !qa.availability().execution_enabled {
            return Err("Strict sandbox execution is unavailable; no host-command fallback is permitted.".into());
        }
        let plan = qa.get_plan(&qa_plan_id).map_err(|e| e.to_string())?.ok_or("Unknown QA plan.")?;
        if plan.project_id != repair.project_id || plan.status != qa_execution::ExecutionPlanStatus::Approved
            || plan.superseded_at.is_some() || !plan.blocking_reasons.is_empty()
            || !plan.toolchain.trusted_by_user || plan.command.uses_shell
            || plan.capabilities != qa_execution::SandboxCapabilities::fully_enforced()
        {
            return Err("An active, user-approved strict QA plan for the same project is required.".into());
        }
        let manifest = plan.approved_project_manifest.as_ref().ok_or("QA manifest is missing.")?.sha256.clone();
        let external = plan.approved_external_read_surface.as_ref().ok_or("QA toolchain provenance is missing.")?.sha256.clone();
        let root: String = db.connection().query_row("SELECT root_path FROM projects WHERE id=?1", [&repair.project_id], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        check_repair_manifest(Path::new(&root), &plan, &items, &manifest)?;
        require_cargo_checks(&db, &application_id, Path::new(&root), &manifest)?;
        if QA_EXECUTION_CANCELLED.load(Ordering::SeqCst) {
            return Err("Validation cancelled before execution.".into());
        }
        // Persist the link before launching any project tests. Unique constraints
        // prohibit reusing an application/QA approval as another attempt's evidence.
        db.connection().execute(
            "INSERT INTO repair_qa_validations(application_id,qa_plan_id,manifest_sha256,outcome,rollback_authorized,rollback_status)
             VALUES(?1,?2,?3,'running',?4,?5)",
            rusqlite::params![application_id, qa_plan_id, manifest, if rollback_on_nonpass {1} else {0},
                if rollback_on_nonpass {"pending"} else {"not_requested"}],
        ).map_err(|e| format!("Cannot begin a fresh repair validation: {e}"))?;
        let (qa_run_id, outcome, mut detail) = match qa.execute_plan(&qa_plan_id, &QA_EXECUTION_CANCELLED) {
            Ok(run) => {
                let bound = run.project_id == repair.project_id && run.plan_id == qa_plan_id
                    && run.project_manifest_sha256 == manifest && run.external_read_surface_sha256 == external;
                if bound && run.status == qa_execution::ExecutionRunStatus::Completed
                    && run.parser_completed && run.tests_passed == Some(true) && run.exit_code == Some(0) {
                    match check_repair_manifest(Path::new(&root), &plan, &items, &manifest) {
                        Ok(()) => (Some(run.id), "passed", "Approved sandbox tests passed for the exact applied manifest. This is not a full security or functional correctness proof.".to_string()),
                        Err(e) => (Some(run.id), "inconclusive", format!("Sandbox passed but current project provenance could not be revalidated: {e}")),
                    }
                } else if bound && run.parser_completed && run.tests_passed == Some(false) {
                    (Some(run.id), "failed", "Approved sandbox tests reported a failure.".to_string())
                } else {
                    (Some(run.id), "inconclusive", format!("No trusted passing verdict: {}", run.status.as_str()))
                }
            }
            Err(e) => (None, "inconclusive", format!("Sandbox execution did not produce a verdict: {e}")),
        };
        let mut rollback_status = if outcome == "passed" { "not_needed" }
            else if rollback_on_nonpass { "pending" } else { "not_requested" };
        db.connection().execute(
            "UPDATE repair_qa_validations SET qa_run_id=?2,outcome=?3,rollback_status=?4,detail=?5,finished_at=CURRENT_TIMESTAMP WHERE application_id=?1 AND outcome='running'",
            rusqlite::params![application_id, qa_run_id, outcome, rollback_status, detail],
        ).map_err(|e| e.to_string())?;
        if outcome != "passed" && rollback_on_nonpass {
            let backup_root = database_path.parent().ok_or("Database parent missing.")?.join("repair-backups");
            match apps.rollback_application(&application_id, &backup_root) {
                Ok(rolled) if rolled.status == "rolled_back" => {
                    rollback_status = "rolled_back";
                    if let Err(e) = codetwin_core::GuidedSecurityStore::new(&db).sync_repair_application_state(&repair.id) {
                        detail.push_str(&format!(" Backup restored; guided lifecycle synchronization needs review: {e}"));
                    } else {
                        detail.push_str(" Original bytes restored using verified backups.");
                    }
                }
                Ok(rolled) => {
                    rollback_status = "rollback_failed";
                    detail.push_str(&format!(" Automatic rollback did not complete: {}. Review manually.", rolled.status));
                }
                Err(e) => {
                    rollback_status = "rollback_failed";
                    detail.push_str(&format!(" Automatic rollback refused or failed: {e}. Manual review required."));
                }
            }
            db.connection().execute(
                "UPDATE repair_qa_validations SET rollback_status=?2,detail=?3 WHERE application_id=?1",
                rusqlite::params![application_id, rollback_status, detail],
            ).map_err(|e| e.to_string())?;
        }
        read_repair_validations(&db, &repair.id)?.into_iter().find(|row| row.application_id == application_id)
            .ok_or_else(|| "Validation receipt could not be read.".to_string())
    }).await.map_err(|e| e.to_string())?
}

// Build and lint receipts are independent from test verdicts.
use qa_execution::build_lint::{CargoAction, CargoValidationOutcome, CargoValidationPlan};

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RepairCargoReceipt {
    application_id: String,
    action: String,
    plan: CargoValidationPlan,
    manifest_sha256: String,
    status: String,
    result: Option<CargoValidationOutcome>,
    detail: String,
    rollback_status: Option<String>,
    rollback_detail: Option<String>,
}

fn cargo_receipts(db: &Database, repair_id: &str) -> Result<Vec<RepairCargoReceipt>, String> {
    let mut stmt = db.connection().prepare(
        "SELECT c.application_id,c.action,c.plan_json,c.manifest_sha256,c.status,c.result_json,c.detail,c.rollback_status,c.rollback_detail
         FROM repair_all_validation_receipts c JOIN repair_application_runs a ON a.id=c.application_id
         WHERE a.repair_id=?1 ORDER BY c.created_at DESC,c.action LIMIT 100",
    ).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([repair_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    rows.map(|row| {
        let (
            application_id,
            action,
            plan,
            manifest_sha256,
            status,
            result,
            detail,
            rollback_status,
            rollback_detail,
        ) = row.map_err(|e| e.to_string())?;
        Ok(RepairCargoReceipt {
            application_id,
            action,
            manifest_sha256,
            status,
            detail,
            rollback_status,
            rollback_detail,
            plan: serde_json::from_str(&plan).map_err(|e| e.to_string())?,
            result: result
                .map(|s| serde_json::from_str(&s))
                .transpose()
                .map_err(|e| e.to_string())?,
        })
    })
    .collect()
}

#[tauri::command]
pub(crate) fn list_repair_cargo_validations(
    repair_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<RepairCargoReceipt>, String> {
    crate::with_database(&state, |db| cargo_receipts(db, &repair_id))
}

fn refuse_pending_rollback(db: &Database, application_id: &str) -> Result<(), String> {
    let blocked: bool = db.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM repair_rollback_intents WHERE application_id=?1 AND status IN ('pending','conflict'))",
        [application_id], |r| r.get(0),
    ).map_err(|e| e.to_string())?;
    if blocked {
        return Err(
            "An interrupted or conflicting rollback requires recovery before validation.".into(),
        );
    }
    Ok(())
}

fn cargo_application(
    db: &Database,
    application_id: &str,
) -> Result<
    (
        codetwin_core::RepairApplicationRunRecord,
        String,
        Vec<codetwin_core::RepairApplicationItemRecord>,
    ),
    String,
> {
    let apps = codetwin_core::RepairApplicationService::new(db);
    let application = apps
        .get_run(application_id)
        .map_err(|e| e.to_string())?
        .ok_or("Unknown application.")?;
    let plan = codetwin_core::VerifiedRepairService::new(db)
        .get_plan(&application.repair_id)
        .map_err(|e| e.to_string())?
        .ok_or("Unknown repair.")?;
    if application.status != "applied"
        || plan.status != "applied"
        || application.project_id != plan.project_id
        || application.changes_total == 0
        || application.changes_total != application.changes_applied
    {
        return Err("Only a complete currently applied repair can be validated.".into());
    }
    if codetwin_core::SecurityFixService::new(db)
        .attempt_for_repair(&plan.id)
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("Use Guided Security Fix for security-linked repair plans.".into());
    }
    refuse_pending_rollback(db, application_id)?;
    let items = apps
        .application_items(application_id, 501)
        .map_err(|e| e.to_string())?;
    if items.len() != application.changes_total || items.iter().any(|item| item.state != "applied")
    {
        return Err("Incomplete application evidence.".into());
    }
    let root: String = db
        .connection()
        .query_row(
            "SELECT root_path FROM projects WHERE id=?1",
            [&plan.project_id],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    Ok((application, root, items))
}

// Only static table names selected by the typed action; no SQL identifiers
// originate in model output or user-provided strings.
fn validation_tables(action: CargoAction) -> (&'static str, &'static str) {
    if action.is_cargo() {
        ("repair_cargo_validations", "repair_cargo_rollbacks")
    } else if action.is_web() {
        ("repair_web_validations", "repair_web_rollbacks")
    } else {
        ("repair_language_validations", "repair_language_rollbacks")
    }
}

fn action_targets(
    action: CargoAction,
    root: &Path,
    items: &[codetwin_core::RepairApplicationItemRecord],
) -> Result<Vec<String>, String> {
    if action.is_cargo() {
        return Ok(vec!["Cargo.toml".into(), "Cargo.lock".into()]);
    }
    let mut targets: Vec<String> = items
        .iter()
        .filter(|item| action.matches_source(&item.relative_path))
        .map(|item| item.relative_path.replace('\\', "/"))
        .collect();
    if targets.is_empty() {
        return Err("No applied file matches this validation language.".into());
    }
    if action.extension() == Some("go") {
        // Root-module build/vet does not cover nested modules. Refuse rather
        // than certifying an unrelated parent module.
        for target in &targets {
            let mut parent = Path::new(target).parent();
            while let Some(dir) = parent {
                if dir.as_os_str().is_empty() {
                    break;
                }
                if root
                    .join(dir)
                    .join("go.mod")
                    .try_exists()
                    .map_err(|e| e.to_string())?
                {
                    return Err(
                        "Nested Go module is outside the root-module validation scope.".into(),
                    );
                }
                parent = dir.parent();
            }
        }
        targets.push("go.mod".into());
    }
    if action == CargoAction::TypeScriptTypecheck {
        targets.push("tsconfig.json".into());
    }
    targets.sort();
    targets.dedup();
    Ok(targets)
}

fn acquire_cargo_guard() -> Result<RepairQaGuard, String> {
    if QA_EXECUTION_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("Another QA execution is running.".into());
    }
    if crate::repair_commands::REPAIR_APPLICATION_RUNNING.swap(true, Ordering::SeqCst) {
        QA_EXECUTION_RUNNING.store(false, Ordering::SeqCst);
        return Err("Another repair application or rollback is running.".into());
    }
    QA_EXECUTION_CANCELLED.store(
        REPAIR_SEQUENCE_RUNNING.load(Ordering::SeqCst)
            && REPAIR_SEQUENCE_CANCELLED.load(Ordering::SeqCst),
        Ordering::SeqCst,
    );
    Ok(RepairQaGuard)
}

#[tauri::command]
pub(crate) async fn prepare_repair_cargo_validation(
    application_id: String,
    action: CargoAction,
    mut toolchain: TrustedToolchain,
    consent: bool,
    state: tauri::State<'_, crate::AppState>,
) -> Result<RepairCargoReceipt, String> {
    if !consent || !toolchain.trusted_by_user {
        return Err(
            "Explicit trust of the validation executable and declared runtime roots is required."
                .into(),
        );
    }
    let guard = acquire_cargo_guard()?;
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let db = Database::open(database_path).map_err(|e| e.to_string())?;
        let (application, root, items) = cargo_application(&db, &application_id)?;
        let root = Path::new(&root);
        let hash = hash_trusted_toolchain(&toolchain.executable_path)?;
        if toolchain.sha256.as_ref().is_some_and(|expected| expected != &hash) {
            return Err("Trusted validation executable hash mismatch.".into());
        }
        toolchain.sha256 = Some(hash);
        let backend = qa_execution::current_backend_info();
        let policy = SandboxPolicy { timeout_ms: 300_000, cpu_time_seconds: 240, ..SandboxPolicy::default() };
        let action_targets = action_targets(action, root, &items)?;
        let mut plan = qa_execution::build_lint::plan_repair_action(action, action_targets, toolchain, policy, backend.capabilities)
            .map_err(|e| e.to_string())?;
        if !backend.execution_available || plan.sandbox.status != qa_execution::ExecutionPlanStatus::Planned {
            return Err("Strict sandbox unavailable; no host command fallback.".into());
        }
        let targets = qa_execution::snapshot_execution_inputs(root, &plan.sandbox.request.targets)
            .map_err(|e| e.to_string())?;
        let manifest = capture_repair_manifest(root, &targets, &items)?;
        let external = qa_execution::capture_external_read_surface(&plan.sandbox.toolchain.declared_external_read_roots, root)
            .map_err(|e| e.to_string())?;
        plan.sandbox.approved_project_manifest_sha256 = Some(manifest.clone());
        plan.sandbox.approved_external_read_surface = Some(external);
        let json = serde_json::to_string(&plan).map_err(|e| e.to_string())?;
        let (validation_table, _) = validation_tables(action);
        db.connection().execute(
            &format!("INSERT INTO {validation_table}(application_id,action,plan_json,manifest_sha256,status)
             VALUES(?1,?2,?3,?4,'planned')"),
            rusqlite::params![application_id, action.as_str(), json, manifest],
        ).map_err(|e| format!("Cannot prepare a new language stage: {e}"))?;
        cargo_receipts(&db, &application.repair_id)?.into_iter().find(|r| r.application_id == application_id && r.action == action.as_str())
            .ok_or_else(|| "Prepared stage receipt unavailable.".into())
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub(crate) async fn run_repair_cargo_validation(
    application_id: String,
    action: CargoAction,
    reviewed_manifest: String,
    consent: bool,
    rollback_on_nonpass: bool,
    state: tauri::State<'_, crate::AppState>,
) -> Result<RepairCargoReceipt, String> {
    if !consent {
        return Err("Explicit approval of the immutable validation plan is required.".into());
    }
    let guard = acquire_cargo_guard()?;
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let db = Database::open(&database_path).map_err(|e| e.to_string())?;
        let (application, root, items) = cargo_application(&db, &application_id)?;
        let root = Path::new(&root);
        let receipt = cargo_receipts(&db, &application.repair_id)?.into_iter().find(|r| r.application_id == application_id && r.action == action.as_str())
            .ok_or("Prepare and review the language validation plan first.")?;
        if receipt.status != "planned" || receipt.manifest_sha256 != reviewed_manifest || receipt.plan.action != action {
            return Err("Cargo plan is no longer eligible or manifest review differs.".into());
        }
        let mut plan = receipt.plan;
        if plan.sandbox.request.targets != action_targets(action, root, &items)? {
            return Err("The reviewed command does not cover the exact applied language targets.".into());
        }
        if plan.sandbox.approved_project_manifest_sha256.as_deref() != Some(reviewed_manifest.as_str()) {
            return Err("Stored manifest binding is inconsistent.".into());
        }
        let targets = qa_execution::snapshot_execution_inputs(root, &plan.sandbox.request.targets)
            .map_err(|e| e.to_string())?;
        if capture_repair_manifest(root, &targets, &items)? != reviewed_manifest {
            return Err("Source changed since Cargo plan review.".into());
        }
        let (validation_table, rollback_table) = validation_tables(action);
        let tx = db.connection().unchecked_transaction().map_err(|e| e.to_string())?;
        let changed = tx.execute(
            &format!("UPDATE {validation_table} SET status='running',approved_at=CURRENT_TIMESTAMP
             WHERE application_id=?1 AND action=?2 AND status='planned' AND manifest_sha256=?3"),
            rusqlite::params![application_id, action.as_str(), reviewed_manifest],
        ).map_err(|e| e.to_string())?;
        if changed != 1 {
            return Err("Cargo stage approval was already consumed.".into());
        }
        tx.execute(
            &format!("INSERT INTO {rollback_table}(application_id,action,authorized,status) VALUES(?1,?2,?3,?4)"),
            rusqlite::params![application_id, action.as_str(), if rollback_on_nonpass {1} else {0},
                if rollback_on_nonpass {"pending"} else {"not_requested"}],
        ).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        plan.sandbox.status = qa_execution::ExecutionPlanStatus::Approved;
        let (status, result, detail) = match qa_execution::build_lint::execute_cargo_action(&plan, root, &targets, &QA_EXECUTION_CANCELLED) {
            Ok(outcome) => {
                let (status, detail) = match outcome.command_passed {
                    Some(true) => match capture_repair_manifest(root, &targets, &items) {
                        Ok(current) if current == reviewed_manifest => ("passed", "Allowlisted sandbox command completed with exit code zero; no test verdict is implied.".to_string()),
                        _ => ("inconclusive", "Command completed but live project manifest no longer matches.".to_string()),
                    },
                    Some(false) => ("failed", "Sandbox command returned a nonzero exit code. Inspect diagnostics; dependency or toolchain failures are also possible.".to_string()),
                    None => ("inconclusive", "Sandbox command did not complete with a trusted exit verdict.".to_string()),
                };
                (status, Some(serde_json::to_string(&outcome).map_err(|e| e.to_string())?), detail)
            }
            Err(e) => ("inconclusive", None, format!("Sandbox execution unavailable or failed: {e}")),
        };
        db.connection().execute(
            &format!("UPDATE {validation_table} SET status=?3,result_json=?4,detail=?5,finished_at=CURRENT_TIMESTAMP
             WHERE application_id=?1 AND action=?2 AND status='running'"),
            rusqlite::params![application_id, action.as_str(), status, result, detail],
        ).map_err(|e| e.to_string())?;
        if rollback_on_nonpass {
            let (rollback_status, rollback_detail) = if status == "passed" {
                ("not_needed", "Passing command; no rollback needed.".to_string())
            } else {
                let backup_root = database_path.parent().ok_or("Database parent missing.")?.join("repair-backups");
                match codetwin_core::RepairApplicationService::new(&db).rollback_application(&application_id, &backup_root) {
                    Ok(run) if run.status == "rolled_back" => {
                        let sync = codetwin_core::GuidedSecurityStore::new(&db).sync_repair_application_state(&application.repair_id);
                        ("rolled_back", match sync {
                            Ok(_) => "Verified original bytes restored.".to_string(),
                            Err(e) => format!("Original bytes restored; guided lifecycle synchronization needs review: {e}"),
                        })
                    }
                    Ok(run) => ("rollback_failed", format!("Rollback did not complete: {}. Manual review required.", run.status)),
                    Err(e) => ("rollback_failed", format!("Rollback refused or failed: {e}. Manual review required.")),
                }
            };
            db.connection().execute(
                &format!("UPDATE {rollback_table} SET status=?3,detail=?4 WHERE application_id=?1 AND action=?2 AND status='pending'"),
                rusqlite::params![application_id, action.as_str(), rollback_status, rollback_detail],
            ).map_err(|e| e.to_string())?;
        }
        cargo_receipts(&db, &application.repair_id)?.into_iter().find(|r| r.application_id == application_id && r.action == action.as_str())
            .ok_or_else(|| "Cargo validation receipt unavailable.".into())
    }).await.map_err(|e| e.to_string())?
}

// A reviewed sequence coordinates only already prepared, immutable command
// receipts. Every stage still enters its original strict execution boundary.
// The sequence does not grant source mutation or model inference permission.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RepairSequenceStage {
    action: String,
    status: String,
    command: qa_execution::ExecutionCommand,
    toolchain_sha256: String,
    external_sha256: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RepairSequencePreview {
    application_id: String,
    qa_plan_id: String,
    manifest_sha256: String,
    stages: Vec<RepairSequenceStage>,
    test_command: qa_execution::ExecutionCommand,
    test_toolchain_sha256: String,
    test_external_sha256: String,
    digest: String,
}

fn sequence_preview(
    db: &Database,
    application_id: &str,
    qa_plan_id: &str,
) -> Result<RepairSequencePreview, String> {
    let (application, root, items) = cargo_application(db, application_id)?;
    let root = Path::new(&root);
    let qa = QaExecutionService::new(db);
    if !qa.availability().execution_enabled {
        return Err("Strict sandbox unavailable; sequence cannot execute.".into());
    }
    let plan = qa
        .get_plan(qa_plan_id)
        .map_err(|e| e.to_string())?
        .ok_or("Unknown QA plan.")?;
    if plan.project_id != application.project_id
        || plan.status != qa_execution::ExecutionPlanStatus::Approved
        || plan.superseded_at.is_some()
        || !plan.blocking_reasons.is_empty()
        || !plan.toolchain.trusted_by_user
        || plan.command.uses_shell
        || plan.capabilities != qa_execution::SandboxCapabilities::fully_enforced()
    {
        return Err("Select an active, strict, user-approved QA plan for this application.".into());
    }
    if read_repair_validations(db, &application.repair_id)?
        .iter()
        .any(|v| v.application_id == application_id)
    {
        return Err("This application already has a test receipt. Review existing evidence; never replay it.".into());
    }
    let manifest = plan
        .approved_project_manifest
        .as_ref()
        .ok_or("QA manifest missing.")?
        .sha256
        .clone();
    let test_external_sha256 = plan
        .approved_external_read_surface
        .as_ref()
        .ok_or("QA runtime provenance missing.")?
        .sha256
        .clone();
    let test_toolchain_sha256 = plan
        .toolchain
        .sha256
        .clone()
        .ok_or("QA toolchain hash missing.")?;
    check_repair_manifest(root, &plan, &items, &manifest)?;
    let required = required_actions_for_application(db, application_id, root)?;
    let receipts = cargo_receipts(db, &application.repair_id)?;
    let mut stages = Vec::new();
    let mut exact_plans = Vec::new();
    for action in required {
        let receipt = receipts
            .iter()
            .find(|r| r.application_id == application_id && r.action == action.as_str())
            .ok_or_else(|| format!("Prepare {} before reviewing the sequence.", action.as_str()))?;
        if receipt.plan.action != action
            || receipt.manifest_sha256 != manifest
            || receipt
                .plan
                .sandbox
                .approved_project_manifest_sha256
                .as_deref()
                != Some(manifest.as_str())
            || receipt.plan.sandbox.request.targets != action_targets(action, root, &items)?
            || !matches!(receipt.status.as_str(), "planned" | "passed")
        {
            return Err(format!(
                "{} is stale, incomplete or not eligible for execution.",
                action.as_str()
            ));
        }
        if receipt.status == "passed"
            && !receipt.result.as_ref().is_some_and(|result| {
                result.action == action
                    && result.command_passed == Some(true)
                    && result.exit_code == Some(0)
            })
        {
            return Err(format!(
                "{} has no passing command evidence.",
                action.as_str()
            ));
        }
        if receipt.plan.sandbox.command.uses_shell
            || !receipt.plan.sandbox.toolchain.trusted_by_user
            || receipt.plan.sandbox.capabilities
                != qa_execution::SandboxCapabilities::fully_enforced()
        {
            return Err("Sequence includes an untrusted or non-strict command.".into());
        }
        stages.push(RepairSequenceStage {
            action: action.as_str().into(),
            status: receipt.status.clone(),
            command: receipt.plan.sandbox.command.clone(),
            toolchain_sha256: receipt
                .plan
                .sandbox
                .toolchain
                .sha256
                .clone()
                .ok_or("Stage toolchain hash missing.")?,
            external_sha256: receipt
                .plan
                .sandbox
                .approved_external_read_surface
                .as_ref()
                .ok_or("Stage runtime provenance missing.")?
                .sha256
                .clone(),
        });
        exact_plans.push((&receipt.plan, &receipt.status));
    }
    let digest_payload =
        serde_json::to_vec(&(application_id, qa_plan_id, &manifest, &exact_plans, &plan))
            .map_err(|e| e.to_string())?;
    Ok(RepairSequencePreview {
        application_id: application_id.into(),
        qa_plan_id: qa_plan_id.into(),
        manifest_sha256: manifest,
        stages,
        test_command: plan.command,
        test_toolchain_sha256,
        test_external_sha256,
        digest: format!("{:x}", Sha256::digest(digest_payload)),
    })
}

#[tauri::command]
pub(crate) async fn preview_repair_sequence(
    application_id: String,
    qa_plan_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<RepairSequencePreview, String> {
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let db = Database::open(database_path).map_err(|e| e.to_string())?;
        sequence_preview(&db, &application_id, &qa_plan_id)
    })
    .await
    .map_err(|e| e.to_string())?
}

struct SequenceGuard;
impl Drop for SequenceGuard {
    fn drop(&mut self) {
        REPAIR_SEQUENCE_CANCELLED.store(false, Ordering::SeqCst);
        REPAIR_SEQUENCE_RUNNING.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RepairSequenceResult {
    outcome: String,
    stopped_stage: String,
    detail: String,
}

#[tauri::command]
pub(crate) fn cancel_repair_sequence() -> bool {
    if !REPAIR_SEQUENCE_RUNNING.load(Ordering::SeqCst) {
        return false;
    }
    REPAIR_SEQUENCE_CANCELLED.store(true, Ordering::SeqCst);
    cancel_qa_execution();
    true
}

#[tauri::command]
pub(crate) async fn run_reviewed_repair_sequence(
    application_id: String,
    qa_plan_id: String,
    reviewed_digest: String,
    consent: bool,
    rollback_on_nonpass: bool,
    state: tauri::State<'_, crate::AppState>,
) -> Result<RepairSequenceResult, String> {
    if !consent {
        return Err("Explicit approval of the reviewed validation sequence is required.".into());
    }
    if REPAIR_SEQUENCE_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("Another repair sequence is running.".into());
    }
    let _guard = SequenceGuard;
    REPAIR_SEQUENCE_CANCELLED.store(false, Ordering::SeqCst);
    let preview =
        preview_repair_sequence(application_id.clone(), qa_plan_id.clone(), state.clone()).await?;
    if preview.digest != reviewed_digest {
        return Err("Validation sequence changed after review. Load and review it again.".into());
    }
    let database_path = state.database_path.clone();
    let preview_json = serde_json::to_string(&preview).map_err(|e| e.to_string())?;
    let total = preview.stages.len() + 1;
    let (app_id, test_id, digest) = (
        application_id.clone(),
        qa_plan_id.clone(),
        reviewed_digest.clone(),
    );
    let journal_id = sequence_write(database_path.clone(), move |db| {
        codetwin_core::repair_sequence_journal::RepairSequenceJournal(db).start(
            &app_id,
            &test_id,
            &digest,
            &preview_json,
            rollback_on_nonpass,
            total,
        )
    })
    .await?;
    let mut completed = 0usize;
    let mut current = "approved".to_owned();
    let outcome: Result<RepairSequenceResult, String> = async {
        for stage in preview.stages {
            current = stage.action.clone();
            sequence_progress(
                database_path.clone(),
                journal_id,
                completed,
                current.clone(),
            )
            .await?;
            if REPAIR_SEQUENCE_CANCELLED.load(Ordering::SeqCst) {
                return Ok(RepairSequenceResult {
                    outcome: "cancelled".into(),
                    stopped_stage: current.clone(),
                    detail: "Cancelled before the next stage. Review existing receipts.".into(),
                });
            }
            if stage.status != "passed" {
                let action: CargoAction =
                    serde_json::from_value(serde_json::Value::String(stage.action.clone()))
                        .map_err(|e| e.to_string())?;
                let receipt = run_repair_cargo_validation(
                    application_id.clone(),
                    action,
                    preview.manifest_sha256.clone(),
                    true,
                    rollback_on_nonpass,
                    state.clone(),
                )
                .await?;
                if receipt.status != "passed" {
                    return Ok(RepairSequenceResult {
                        outcome: receipt.status,
                        stopped_stage: current.clone(),
                        detail: format!(
                            "{} Rollback: {}",
                            receipt.detail,
                            receipt.rollback_status.as_deref().unwrap_or("not recorded")
                        ),
                    });
                }
            }
            completed += 1;
            sequence_progress(
                database_path.clone(),
                journal_id,
                completed,
                current.clone(),
            )
            .await?;
        }
        current = "test".into();
        sequence_progress(
            database_path.clone(),
            journal_id,
            completed,
            current.clone(),
        )
        .await?;
        if REPAIR_SEQUENCE_CANCELLED.load(Ordering::SeqCst) {
            return Ok(RepairSequenceResult {
                outcome: "cancelled".into(),
                stopped_stage: current.clone(),
                detail: "Cancelled before tests. No final verification claim.".into(),
            });
        }
        let result =
            validate_applied_repair(application_id, qa_plan_id, true, rollback_on_nonpass, state)
                .await?;
        if result.outcome == "passed" {
            completed += 1;
            sequence_progress(
                database_path.clone(),
                journal_id,
                completed,
                current.clone(),
            )
            .await?;
        }
        Ok(RepairSequenceResult {
            outcome: result.outcome,
            stopped_stage: current.clone(),
            detail: result.detail,
        })
    }
    .await;
    let (status, stage, detail) = match &outcome {
        Ok(result) => (
            result.outcome.clone(),
            result.stopped_stage.clone(),
            result.detail.clone(),
        ),
        Err(error) => ("blocked".into(), current, error.clone()),
    };
    sequence_write(database_path, move |db| {
        codetwin_core::repair_sequence_journal::RepairSequenceJournal(db)
            .finish(journal_id, &status, &stage, &detail)
    })
    .await?;
    outcome
}

async fn sequence_write<T: Send + 'static>(
    database_path: std::path::PathBuf,
    action: impl FnOnce(&Database) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let db = Database::open(database_path).map_err(|e| e.to_string())?;
        action(&db)
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn sequence_progress(
    database_path: std::path::PathBuf,
    id: i64,
    completed: usize,
    stage: String,
) -> Result<(), String> {
    sequence_write(database_path, move |db| {
        codetwin_core::repair_sequence_journal::RepairSequenceJournal(db)
            .progress(id, completed, &stage)
    })
    .await
}

#[tauri::command]
pub(crate) fn list_repair_sequence_history(
    application_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<codetwin_core::repair_sequence_journal::RepairSequenceJournalRecord>, String> {
    crate::with_database(&state, |db| {
        codetwin_core::repair_sequence_journal::RepairSequenceJournal(db).list(&application_id)
    })
}

#[cfg(test)]
mod repair_sequence_tests {
    use super::*;
    #[test]
    fn required_actions_are_ordered_and_deduplicated() {
        let paths = [
            "src/lib.rs",
            "src/a.PY",
            "src/b.py",
            "src/main.go",
            "src/a.mjs",
            "src/b.cjs",
            "src/a.tsx",
            "src/b.mts",
            "src/a.php",
        ]
        .map(str::to_owned);
        let actions = required_repair_actions(true, &paths).unwrap();
        assert_eq!(
            actions,
            [
                CargoAction::Build,
                CargoAction::Lint,
                CargoAction::PythonSyntax,
                CargoAction::PythonLint,
                CargoAction::GoBuild,
                CargoAction::GoVet,
                CargoAction::JavaScriptSyntax,
                CargoAction::JavaScriptLint,
                CargoAction::TypeScriptSyntax,
                CargoAction::TypeScriptTypecheck,
                CargoAction::PhpLint
            ]
        );
    }
    #[test]
    fn unsupported_jsx_and_missing_rust_manifest_block_sequence() {
        assert!(required_repair_actions(false, &["a.jsx".into()]).is_err());
        assert!(required_repair_actions(false, &["a.rs".into()]).is_err());
        assert!(required_repair_actions(false, &["README.md".into()])
            .unwrap()
            .is_empty());
    }
}
