use std::{
    fs,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use sha2::{Digest, Sha256};

use codetwin_core::{
    Database, QaArtifactRecord, QaDiscoveryRunRecord, QaDiscoveryRunSummary, QaDiscoveryService,
    QaExecutionAvailability, QaExecutionPlanRecord, QaExecutionRunRecord, QaExecutionService,
    QaFrameworkSummary,
};
use qa_execution::{SandboxPolicy, TestExecutionRequest, TrustedToolchain};
use tauri::Manager;
use crate::data_dir::DataDirExt;

static QA_DISCOVERY_RUNNING: AtomicBool = AtomicBool::new(false);
static QA_EXECUTION_RUNNING: AtomicBool = AtomicBool::new(false);
static QA_EXECUTION_CANCELLED: AtomicBool = AtomicBool::new(false);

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

fn read_repair_validations(database: &Database, repair_id: &str) -> Result<Vec<RepairQaValidation>, String> {
    let mut stmt = database.connection().prepare(
        "SELECT v.application_id,v.qa_plan_id,v.qa_run_id,v.manifest_sha256,v.outcome,v.rollback_status,v.detail,v.created_at,v.finished_at
         FROM repair_qa_validations v JOIN repair_application_runs a ON a.id=v.application_id
         WHERE a.repair_id=?1 ORDER BY v.created_at DESC LIMIT 100",
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([repair_id], |row| Ok(RepairQaValidation {
        application_id: row.get(0)?, qa_plan_id: row.get(1)?, qa_run_id: row.get(2)?,
        manifest_sha256: row.get(3)?, outcome: row.get(4)?, rollback_status: row.get(5)?,
        detail: row.get(6)?, created_at: row.get(7)?, finished_at: row.get(8)?,
    })).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_repair_qa_validations(repair_id: String, state: tauri::State<'_, crate::AppState>) -> Result<Vec<RepairQaValidation>, String> {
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
fn check_repair_manifest(
    root: &Path,
    plan: &QaExecutionPlanRecord,
    items: &[codetwin_core::RepairApplicationItemRecord],
    expected_manifest: &str,
) -> Result<(), String> {
    let targets = qa_execution::snapshot_execution_inputs(root, &plan.request.targets)
        .map_err(|e| e.to_string())?;
    let workspace = qa_execution::prepare_dependency_complete_workspace(root, std::env::temp_dir(), &targets)
        .map_err(|e| e.to_string())?;
    let check = workspace.project_manifest_sha256.as_deref() == Some(expected_manifest)
        && items.iter().all(|item| workspace.files.iter().any(|file| {
            file.relative_path.replace('\\', "/") == item.relative_path.replace('\\', "/")
                && file.sha256 == item.proposed_content_hash
        }));
    qa_execution::cleanup_detached_workspace(&workspace).map_err(|e| e.to_string())?;
    if !check {
        return Err("The approved QA manifest is stale or does not contain every applied repair file. Create a fresh QA plan after application.".into());
    }
    Ok(())
}

/// Prevent a prior passing QA receipt from verifying a changed live project.
pub(crate) fn check_ai_repair_current_manifest(db: &Database, repair_id: &str) -> Result<(), String> {
    let ai_repair: bool = db.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM ai_repair_lineage WHERE repair_id=?1)",
        [repair_id], |row| row.get(0),
    ).map_err(|e| e.to_string())?;
    if !ai_repair {
        return Ok(());
    }
    let (application_id, qa_plan_id, manifest, root): (String, String, String, String) =
        db.connection().query_row(
            "SELECT a.id,v.qa_plan_id,v.manifest_sha256,p.root_path
             FROM repair_application_runs a
             JOIN repair_qa_validations v ON v.application_id=a.id
             JOIN projects p ON p.id=a.project_id
             WHERE a.repair_id=?1 AND a.status='applied' AND v.outcome='passed'
             ORDER BY a.created_at DESC LIMIT 1",
            [repair_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).map_err(|_| "AI repair verification requires a passing sandbox result for the applied patch.".to_string())?;
    let plan = QaExecutionService::new(db).get_plan(&qa_plan_id)
        .map_err(|e| e.to_string())?.ok_or("Approved QA plan missing.")?;
    let items = codetwin_core::RepairApplicationService::new(db)
        .application_items(&application_id, 501).map_err(|e| e.to_string())?;
    if items.is_empty() || items.iter().any(|item| item.state != "applied") {
        return Err("Applied patch evidence is incomplete.".into());
    }
    check_repair_manifest(Path::new(&root), &plan, &items, &manifest)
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
        return Err("Explicit permission to execute the approved sandbox test plan is required.".into());
    }
    if QA_EXECUTION_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("Another QA execution is running.".into());
    }
    if crate::repair_commands::REPAIR_APPLICATION_RUNNING.swap(true, Ordering::SeqCst) {
        QA_EXECUTION_RUNNING.store(false, Ordering::SeqCst);
        return Err("Another repair application or rollback is running.".into());
    }
    QA_EXECUTION_CANCELLED.store(false, Ordering::SeqCst);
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
