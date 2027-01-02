// Release builds are a GUI app: do not allocate a console window on Windows.
// (Debug builds keep the console so dev logs/stdout remain visible.)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod adversarial_commands;
mod agent_runtime;
mod ai_repair_commands;
mod autonomous_commands;
mod benchmark_commands;
mod data_dir;
mod database_commands;
mod go_security_commands;
mod guided_security_commands;
mod intelligence_commands;
mod malware_commands;
mod ml_commands;
mod native_agent_commands;
mod native_agent_reasoning_commands;
mod native_orchestration_commands;
mod network_assessment_commands;
mod organization_commands;
mod performance_commands;
mod platform_commands;
mod privacy_consent;
mod qa_commands;
mod repair_commands;
mod research_report_commands;
mod runtime_commands;
mod scan_authorization_commands;
mod security_campaign_commands;
mod security_fix_commands;
mod semantic_memory_commands;
mod soc_commands;
mod supply_chain_commands;
mod web_discovery_commands;
mod web_policy_commands;
mod web_security_commands;
mod web_workbench_commands;
mod workflow_commands;
mod workspace_commands;

use data_dir::DataDirExt;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use ai_repair_commands::{generate_ai_repair_draft, retry_failed_ai_repair};
use benchmark_commands::{
    dataset_benchmark_status, export_dataset_benchmark, list_dataset_benchmarks,
    run_dataset_benchmark,
};
use codetwin_core::{
    CodeQualityService, CodeSecurityService, Database, FindingEvidenceRecord, GraphNeighborhood,
    GraphSummary, ImpactAnalysisService, ImpactReport, ImportReferenceRecord, IndexRunRecord,
    IndexSummary, LanguageServerConfig, LanguageServerConfigService, LanguageServerKind,
    ProjectIndexService, ProjectQueryService, QualityFindingRecord, QualityRuleRecord,
    QualityRunRecord, QualityRunSummary, ReferenceRefreshSummary, RepairApplicationService,
    SecurityFindingRecord, SecurityRuleRecord, SecurityRunRecord, SecurityRunSummary,
    SemanticEnrichmentRequest, SemanticEnrichmentService, SemanticImportResolutionRecord,
    SemanticQueryService, SemanticReferenceRecord, SemanticRelationDirection,
    SemanticRelationRecord, SemanticResolutionSummary, SemanticRunRecord, SemanticRunSummary,
    SemanticSymbolResolver, SemanticSymbolStateRecord, SourceFileRecord, SymbolRecord,
    SymbolReferenceObservationRecord, SymbolReferenceService, SymbolSearchQuery, WorkspaceService,
};
use database_commands::{
    database_history, list_database_artifacts, list_database_evidence, list_database_findings,
    list_database_rules, run_database_analysis,
};
use go_security_commands::{
    approve_automated_security_flow, enqueue_approved_security_flow, get_automated_flow_followup,
    get_automated_security_flow, go_security_dispatch_preview, go_security_engine_readiness,
    list_approved_flow_queue, list_go_dispatch_audit, prepare_automated_security_flow,
    refine_go_security_task_plan, remove_queued_security_flow, run_approved_security_flow_queue,
    run_automated_security_flow, run_native_go_review, suggest_automated_flow_followup,
    suggest_go_security_task_plan,
};
use guided_security_commands::{
    approve_guided_security_plan, compare_guided_security_scans, correlate_guided_security_sources,
    get_guided_security_session, guided_security_risk_graph, guided_security_scorecard,
    list_guided_security_activity, list_guided_security_plan_items,
    list_guided_security_retest_candidates, list_guided_security_retests,
    list_guided_security_sessions, prepare_guided_security_fix, prepare_guided_security_test,
    retest_guided_security_finding,
};
use ml_commands::{
    link_ml_finding, list_ml_finding_links, ml_inference_history, ml_inference_plan, ml_models,
    ml_sidecar_capabilities, ml_sidecar_health, ml_sidecar_identity, run_ml_file_generation,
    run_ml_file_inference,
};
use native_agent_commands::{
    approve_native_agent_review, assemble_native_review_attestation, audit_native_evidence_history,
    cancel_native_agent_review, check_native_signer_policy_rotation, clear_native_agent_memory,
    create_native_agent_review, create_native_task_review, list_native_action_receipts,
    list_native_agent_handoffs, list_native_agent_memory, list_native_agent_reviews,
    native_agent_report, native_agent_review, prepare_native_review_attestation,
    prepare_native_signer_policy_request, run_native_agent_review, verify_native_agent_run,
    verify_native_review_attestation, verify_native_review_with_signed_signer_policy,
    verify_native_review_with_signer_policy,
};
use native_agent_reasoning_commands::{
    interpret_native_agent_review, native_agent_insight, native_model_readiness,
    suggest_native_agent_roles, suggest_native_task_plan,
};
use native_orchestration_commands::{
    clear_native_knowledge, index_native_neural_memory, inspect_authorized_dns,
    inspect_authorized_network_services, list_authorized_network_inspections,
    native_delegation_graph, native_isolated_scan_readiness, native_knowledge_graph,
    native_neural_readiness, native_task_schedule, native_worker_audit,
    probe_native_neural_provider, reason_native_knowledge_graph, run_native_isolated_scan,
    search_native_knowledge, search_native_neural_memory, verify_worker_cleanup,
    worker_cleanup_hold_count,
};
use network_assessment_commands::{
    approve_network_assessment, cancel_network_assessment, get_network_assessment,
    list_network_assessments, network_assessment_evidence_report, prepare_network_assessment,
    run_network_assessment,
};
use project_discovery::ProjectProfile;
use qa_commands::{
    approve_qa_execution_plan, cancel_qa_execution, create_qa_execution_plan, list_qa_artifacts,
    list_qa_execution_plans, list_qa_execution_runs, list_qa_frameworks,
    list_repair_qa_validations, qa_discovery_history, qa_execution_availability,
    qa_toolchain_sha256, run_qa_discovery, run_qa_execution_plan, validate_applied_repair,
};
use repair_commands::{
    add_repair_file_replacement, apply_repair_plan, approve_repair_plan,
    approve_reviewed_repair_plan, create_repair_plan, list_repair_application_items,
    list_repair_candidate_findings, list_repair_changes, list_repair_plans,
    list_repair_verification_items, read_repair_source, reject_repair_plan,
    repair_application_history, repair_verification_history, rollback_repair_application,
    verify_repair_plan,
};
use runtime_commands::{
    list_runtime_artifacts, list_runtime_evidence, list_runtime_findings, list_runtime_rules,
    run_runtime_analysis, runtime_history,
};
use security_campaign_commands::{
    analyze_security_remediation_campaign, approve_security_remediation_campaign_plan,
    assess_security_remediation_campaign_rollback,
    begin_security_remediation_campaign_completion_verification,
    cancel_security_remediation_campaign, complete_security_remediation_campaign,
    create_security_remediation_campaign,
    finalize_security_remediation_campaign_completion_verification,
    get_security_remediation_campaign, list_security_remediation_campaign_events,
    list_security_remediation_campaign_findings, list_security_remediation_campaign_relationships,
    list_security_remediation_campaigns, pause_security_remediation_campaign,
    resume_security_remediation_campaign, rollback_security_remediation_campaign_fix,
    security_remediation_campaign_before_after, security_remediation_campaign_debt,
    security_remediation_campaign_regression_tracking, security_remediation_campaign_summary,
    skip_security_remediation_campaign_finding, start_security_remediation_campaign,
    sync_security_remediation_campaign,
};
use security_fix_commands::{
    analyze_security_fix_overlap, apply_security_fix, approve_security_fix,
    evaluate_security_fix_eligibility, generate_security_fix_patch, get_security_fix_attempt,
    list_security_fix_attempts, list_security_fix_events, list_security_fix_validation,
    prepare_security_fix, propose_security_fix_replacement, review_security_fix,
    rollback_security_fix, run_security_fix_validation,
};
use supply_chain_commands::{
    dependency_audit_history, export_dependency_sbom, list_dependency_findings,
    list_dependency_inventory, list_secret_findings, list_secret_history_findings,
    run_dependency_audit, run_secret_history_scan, run_secret_scan, secret_history_runs,
    secret_scan_history,
};
use tauri::{Emitter, Manager};
use web_security_commands::{
    cancel_web_security_scan, export_full_web_security_jsonl, export_web_security_report,
    generate_web_security_report, get_web_security_coverage, get_web_security_scan,
    list_source_routes, list_web_security_endpoints, list_web_security_evidence,
    list_web_security_findings, list_web_security_scans, list_web_source_endpoint_links,
    start_web_security_scan, update_web_security_finding_status,
};
use workflow_commands::{
    assessment_stream_page, assessment_summary, cancel_workflow_run, clear_cloud_provider_token,
    cloud_provider_diagnostics, cloud_provider_status, cloud_request_log,
    create_workflow_investigation, decide_workflow_approval, export_assessment_report,
    grant_project_cloud_consent, list_workflow_runs, memory_approve, memory_clear, memory_delete,
    memory_list, memory_run_graph, memory_search, override_workflow_task, pause_workflow_run,
    pending_workflow_approvals, preview_cloud_question, project_cloud_consent, resume_workflow_run,
    review_assessment_finding, revoke_project_cloud_consent, save_cloud_provider_settings,
    send_cloud_question, set_cloud_provider_token, start_workflow_run, workflow_capability_matrix,
    workflow_events, workflow_report, workflow_roles, workflow_run_detail,
};
use workspace_commands::{
    add_website, check_website, get_app_preferences, list_projects, list_websites, recent_activity,
    remove_project, remove_website, save_app_preferences, search_workspace, system_status,
    workspace_summary,
};

struct AppState {
    database: Mutex<Database>,
    database_path: PathBuf,
    assessment_running: Arc<AtomicBool>,
    index_cancelled: Arc<AtomicBool>,
    index_running: Arc<AtomicBool>,
    semantic_cancelled: Arc<AtomicBool>,
    semantic_running: Arc<AtomicBool>,
    quality_running: Arc<AtomicBool>,
    security_running: Arc<AtomicBool>,
    ml_running: Arc<AtomicBool>,
    web_security_cancellations: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

// Reserve existing analyzer flags for the complete assessment; Drop also releases on panic.
struct AssessmentReservations(Vec<Arc<AtomicBool>>);
impl Drop for AssessmentReservations {
    fn drop(&mut self) {
        for flag in &self.0 {
            flag.store(false, Ordering::SeqCst);
        }
    }
}
impl AssessmentReservations {
    fn acquire(flags: &[&Arc<AtomicBool>]) -> Result<Self, String> {
        let mut reservations = Self(Vec::new());
        for flag in flags {
            if flag
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return Err("Indexing, semantic enrichment or analysis is already running; retry after it finishes".into());
            }
            reservations.0.push(Arc::clone(flag));
        }
        Ok(reservations)
    }
}
fn reserve_assessment(state: &AppState) -> Result<AssessmentReservations, String> {
    AssessmentReservations::acquire(&[
        &state.assessment_running,
        &state.index_running,
        &state.semantic_running,
        &state.quality_running,
        &state.security_running,
    ])
}
#[tauri::command]
async fn create_assessment_plan(
    request: codetwin_core::assessment_jobs::AssessmentPlanRequest,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::assessment_jobs::AssessmentJob, String> {
    let reservations = reserve_assessment(&state)?;
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _reservations = reservations;
        let database = Database::open(path).map_err(|e| e.to_string())?;
        codetwin_core::assessment_jobs::AssessmentJobs::new(&database).create_plan(request)
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
fn list_assessment_jobs(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<codetwin_core::assessment_jobs::AssessmentJob>, String> {
    with_database(&state, |database| {
        codetwin_core::assessment_jobs::AssessmentJobs::new(database).list(&project_id)
    })
}
#[tauri::command]
fn cancel_assessment_job(id: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    with_database(&state, |database| {
        codetwin_core::assessment_jobs::AssessmentJobs::new(database).cancel(&id)
    })
}
#[tauri::command]
async fn run_assessment_job(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::assessment_jobs::AssessmentJob, String> {
    let reservations = reserve_assessment(&state)?;
    let path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _reservations = reservations;
        let database = Database::open(path).map_err(|e| e.to_string())?;
        codetwin_core::assessment_jobs::AssessmentJobs::new(&database).execute(&id)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The persisted, immutable coverage snapshot for one assessment job (its seven
/// run-scoped metrics plus the identities they were computed from), or `None`
/// when the job has no snapshot. Read from the store, never recomputed, so a
/// historical assessment shows exactly its own coverage.
#[tauri::command]
fn assessment_coverage_snapshot(
    job_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<codetwin_core::coverage_snapshot::StoredCoverageSnapshot>, String> {
    with_database(&state, |database| {
        codetwin_core::coverage_snapshot::load_for_assessment(database.connection(), &job_id)
            .map_err(|e| e.to_string())
    })
}

fn with_database<T>(
    state: &tauri::State<'_, AppState>,
    operation: impl FnOnce(&Database) -> Result<T, String>,
) -> Result<T, String> {
    let database = state
        .database
        .lock()
        .map_err(|_| "database state lock is poisoned".to_string())?;
    operation(&database)
}

fn git_project_root(
    state: &tauri::State<'_, AppState>,
    project_id: &str,
) -> Result<String, String> {
    with_database(state, |database| {
        codetwin_core::WorkspaceService::new(database)
            .get_project(project_id)
            .map_err(|error| error.to_string())?
            .map(|project| project.root_path)
            .ok_or_else(|| "Project not found".to_string())
    })
}

#[tauri::command]
async fn git_review_status(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::GitReviewStatus, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::review_git_status(root).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn git_create_reviewed_branch(
    project_id: String,
    branch: String,
    expected_head: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::GitBranchReceipt, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::create_reviewed_git_branch(root, &branch, &expected_head)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn git_prepare_selected_commit(
    project_id: String,
    request: codetwin_core::GitCommitRequest,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::GitCommitPreview, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::prepare_selected_commit(root, &request).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn git_apply_selected_commit(
    project_id: String,
    request: codetwin_core::GitCommitRequest,
    expected_digest: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::GitCommitReceipt, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::apply_selected_commit(root, &request, &expected_digest)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn git_publish_commit(
    project_id: String,
    target: codetwin_core::git_publication::GitPublishTarget,
    token: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::git_publication::GitPublishReceipt, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::git_publication::publish_commit(root, &target, &token)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn git_open_draft_pr(
    project_id: String,
    target: codetwin_core::git_publication::GitPublishTarget,
    base: String,
    title: String,
    body: String,
    token: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::git_publication::open_draft_pr(root, &target, &base, &title, &body, &token)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn git_review_file(
    project_id: String,
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::GitFileReview, String> {
    let root = git_project_root(&state, &project_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        codetwin_core::review_git_file(root, &path).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
fn recent_security_tool_runs(
    project_id: Option<String>,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<codetwin_core::CatalogRunSummary>, String> {
    with_database(&state, |database| {
        codetwin_core::ToolCatalogService::new(database).recent_runs(project_id.as_deref(), limit)
    })
}

#[tauri::command]
fn list_security_tools(
    project_id: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<codetwin_core::CatalogTool>, String> {
    with_database(&state, |database| {
        codetwin_core::ToolCatalogService::new(database).list(project_id.as_deref())
    })
}

#[tauri::command]
async fn discover_project(path: String) -> Result<ProjectProfile, String> {
    // A large source tree must never block Tauri's UI event loop during import.
    tauri::async_runtime::spawn_blocking(move || {
        project_discovery::discover_project(path).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn index_project(
    path: String,
    full_rebuild: Option<bool>,
    exclude_dirs: Option<Vec<String>>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<IndexSummary, String> {
    if state.index_running.swap(true, Ordering::SeqCst) {
        return Err("project indexing is already running".to_string());
    }
    state.index_cancelled.store(false, Ordering::SeqCst);
    let cancelled = Arc::clone(&state.index_cancelled);
    let running = Arc::clone(&state.index_running);
    let database_path = state.database_path.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        // Run indexing (hashing + tree-sitter parsing) at the mode-selected
        // thread priority so a large scan never starves the UI thread.
        performance_commands::apply_worker_thread_priority(
            codetwin_core::cpu_scheduler::global().mode(),
        );
        let database = Database::open(database_path).map_err(|error| error.to_string())?;
        // Resolve the folders to skip: an explicit selection from the import popup
        // wins and is remembered on the project; otherwise reuse what was
        // remembered for this project (re-index / full rebuild don't re-prompt).
        let explicit = exclude_dirs.is_some();
        let effective = match exclude_dirs {
            Some(dirs) => dirs,
            None => {
                codetwin_core::persistent_index::project_excluded_dirs_by_root(&database, &path)
            }
        };
        codetwin_core::persistent_index::set_excluded_dirs(effective.clone());
        let service = ProjectIndexService::new(&database);
        let report = |progress: codetwin_core::persistent_index::IndexProgress| {
            // Index events only describe work actually performed, never a timer.
            let _ = app.emit("project-index://progress", progress);
        };
        let result = if full_rebuild.unwrap_or(false) {
            service.rebuild_project_with_progress(path, cancelled.as_ref(), &report)
        } else {
            service.index_project_with_progress(path, cancelled.as_ref(), &report)
        };
        let result = result.map_err(|error| error.to_string());
        // Remember an explicit selection for next time, keyed by project id.
        if explicit {
            if let Ok(summary) = &result {
                let _ = codetwin_core::persistent_index::set_project_excluded_dirs(
                    &database,
                    &summary.project_id,
                    &effective,
                );
            }
        }
        result
    })
    .await;
    running.store(false, Ordering::SeqCst);
    result.map_err(|error| error.to_string())?
}

/// Plan every file from the last completed source inventory. No 2k/20k
/// project-wide scope limit; each native worker receives bounded chunks.
#[tauri::command]
fn plan_deep_scan(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::deep_scan_queue::ScanQueueStatus, String> {
    let _reservation = reserve_assessment(&state)?;
    with_database(&state, |database| {
        codetwin_core::deep_scan_queue::ScanQueue::new(database).plan(&project_id)
    })
}

/// Immutable persisted counters are read through a separate SQLite connection
/// while a background worker is processing, never an in-memory timer.
#[tauri::command]
fn deep_scan_status(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<codetwin_core::deep_scan_queue::ScanQueueStatus>, String> {
    with_database(&state, |database| {
        codetwin_core::deep_scan_queue::ScanQueue::new(database).latest(&project_id)
    })
}

#[tauri::command]
fn deep_scan_events(
    id: String,
    after_seq: i64,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<codetwin_core::deep_scan_queue::DeepScanEvent>, String> {
    with_database(&state, |database| {
        codetwin_core::deep_scan_queue::ScanQueue::new(database).events(&id, after_seq)
    })
}

#[tauri::command]
async fn run_deep_scan(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::deep_scan_queue::ScanQueueStatus, String> {
    let reservation = reserve_assessment(&state)?;
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _reservation = reservation;
        // Deep scan (SAST / secret / quality workers) runs at the mode-selected
        // thread priority; chunk-to-chunk backpressure is handled inside the
        // queue via the scheduler. Coverage is unaffected.
        performance_commands::apply_worker_thread_priority(
            codetwin_core::cpu_scheduler::global().mode(),
        );
        let database = Database::open(database_path).map_err(|e| e.to_string())?;
        codetwin_core::deep_scan_queue::ScanQueue::new(&database).run_until_stopped(&id)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn pause_deep_scan(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::deep_scan_queue::ScanQueueStatus, String> {
    with_database(&state, |database| {
        codetwin_core::deep_scan_queue::ScanQueue::new(database).pause(&id)
    })
}

#[tauri::command]
fn cancel_deep_scan(
    id: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::deep_scan_queue::ScanQueueStatus, String> {
    with_database(&state, |database| {
        codetwin_core::deep_scan_queue::ScanQueue::new(database).cancel(&id)
    })
}

#[tauri::command]
fn project_index_checkpoint(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<codetwin_core::persistent_index::IndexCheckpoint>, String> {
    with_database(&state, |database| {
        ProjectIndexService::new(database)
            .checkpoint(&project_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn cancel_project_index(state: tauri::State<'_, AppState>) -> bool {
    let running = state.index_running.load(Ordering::SeqCst)
        && !state.assessment_running.load(Ordering::SeqCst);
    if running {
        state.index_cancelled.store(true, Ordering::SeqCst);
    }
    running
}

/// The newest source-index run for a project (active while a scan is in flight,
/// or the last one), so the UI can discover the run to poll for live progress.
#[tauri::command]
fn latest_scan_run(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<codetwin_core::scan_progress::LatestScanRun>, String> {
    with_database(&state, |database| {
        codetwin_core::scan_progress::latest_run(database.connection(), &project_id)
            .map_err(|e| e.to_string())
    })
}

/// A page of live scan progress events for a run, with `seq > after_seq`
/// (cursor). Scoped by project AND run, so one scan's progress never leaks into
/// another's and a run from another project cannot be read.
#[tauri::command]
fn scan_progress_page(
    project_id: String,
    run_id: String,
    after_seq: i64,
    limit: Option<i64>,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::scan_progress::ScanProgressPage, String> {
    with_database(&state, |database| {
        codetwin_core::scan_progress::page(
            database.connection(),
            &project_id,
            &run_id,
            after_seq,
            limit.unwrap_or(500),
        )
        .map_err(|e| e.to_string())
    })
}

/// Build the security relationship graph (FFI / REST / gRPC / IPC / taint /
/// authorization) for a project at a chosen run (default: latest). Read-only and
/// bounded by `max_edges`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn security_graph(
    project_id: String,
    run_id: Option<String>,
    categories: Option<Vec<String>>,
    resolution_states: Option<Vec<String>>,
    min_rung: Option<i64>,
    search: Option<String>,
    include_sanitized: Option<bool>,
    max_edges: Option<usize>,
    max_findings: Option<usize>,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::security_graph::SecurityGraph, String> {
    with_database(&state, |database| {
        let query = codetwin_core::security_graph::GraphQuery {
            run_id,
            categories,
            resolution_states,
            min_rung,
            search,
            include_sanitized: include_sanitized.unwrap_or(false),
            max_edges: max_edges.unwrap_or(0),
            max_findings: max_findings.unwrap_or(0),
        };
        codetwin_core::security_graph::build_graph(database.connection(), &project_id, &query)
            .map_err(|e| e.to_string())
    })
}

/// Runs that carry security-graph data, newest first, for snapshot selection.
#[tauri::command]
fn security_graph_runs(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<codetwin_core::security_graph::GraphRun>, String> {
    with_database(&state, |database| {
        codetwin_core::security_graph::list_graph_runs(database.connection(), &project_id)
            .map_err(|e| e.to_string())
    })
}

#[tauri::command]
fn list_project_files(
    project_id: String,
    search: Option<String>,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SourceFileRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .list_files(&project_id, search.as_deref(), limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn get_file(
    file_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<SourceFileRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .get_file(&file_id)
            .map_err(|error| error.to_string())
    })
}

/// One source file's text, read fresh from disk for the annotated code viewer.
#[derive(serde::Serialize)]
struct SourceFileContent {
    relative_path: String,
    text: String,
    line_count: usize,
    byte_size: u64,
    truncated: bool,
}

/// Read one project file's source for the line-by-line annotated viewer.
/// Traversal-safe (the canonicalized target must stay inside the canonicalized
/// project root) and size-bounded so a huge file cannot stall the UI. Read-only.
#[tauri::command]
fn read_source_file(
    project_id: String,
    relative_path: String,
    state: tauri::State<'_, AppState>,
) -> Result<SourceFileContent, String> {
    const MAX_VIEW_BYTES: u64 = 4 * 1024 * 1024;
    with_database(&state, |database| {
        let root: String = database
            .connection()
            .query_row(
                "SELECT root_path FROM projects WHERE id = ?1",
                [&project_id],
                |row| row.get(0),
            )
            .map_err(|error| format!("unknown project: {error}"))?;
        let root = std::path::Path::new(&root)
            .canonicalize()
            .map_err(|error| format!("project root unavailable: {error}"))?;
        let resolved = root
            .join(&relative_path)
            .canonicalize()
            .map_err(|error| format!("file unavailable: {error}"))?;
        if !resolved.starts_with(&root) {
            return Err("path escapes the project root".into());
        }
        let byte_size = std::fs::metadata(&resolved)
            .map_err(|error| error.to_string())?
            .len();
        let truncated = byte_size > MAX_VIEW_BYTES;
        let mut bytes = std::fs::read(&resolved).map_err(|error| error.to_string())?;
        bytes.truncate(byte_size.min(MAX_VIEW_BYTES) as usize);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let line_count = text.lines().count();
        Ok(SourceFileContent {
            relative_path,
            text,
            line_count,
            byte_size,
            truncated,
        })
    })
}

/// A security finding anchored to a line range of one file, for the viewer.
#[derive(serde::Serialize)]
struct FileFinding {
    line_start: i64,
    line_end: i64,
    severity: String,
    category: String,
    title: String,
    description: String,
    cwe: Option<String>,
    status: String,
}

/// Line-anchored findings for ONE file, joined via `finding_evidence.uri` (the
/// file's relative path). This covers findings whose `file_id` is null (lexical /
/// taint / crypto leads anchor by evidence path, not file id). Read-only.
#[tauri::command]
fn list_file_findings(
    project_id: String,
    relative_path: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<FileFinding>, String> {
    with_database(&state, |database| {
        let connection = database.connection();
        let mut statement = connection
            .prepare(
                "SELECT ev.line_start, ev.line_end, fi.severity, fi.category, fi.title, \
                        fi.description, fi.cwe, fi.status \
                 FROM findings fi \
                 JOIN finding_evidence ev ON ev.finding_id = fi.id \
                 WHERE fi.project_id = ?1 AND ev.uri = ?2 \
                   AND ev.line_start IS NOT NULL AND ev.line_start > 0 \
                 ORDER BY ev.line_start, ev.line_end",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([project_id.as_str(), relative_path.as_str()], |row| {
                let line_start: i64 = row.get::<_, Option<i64>>(0)?.unwrap_or(0);
                Ok(FileFinding {
                    line_start,
                    line_end: row.get::<_, Option<i64>>(1)?.unwrap_or(line_start),
                    severity: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    category: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    title: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    description: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    cwe: row.get::<_, Option<String>>(6)?,
                    status: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                })
            })
            .map_err(|error| error.to_string())?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row.map_err(|error| error.to_string())?);
        }
        Ok(findings)
    })
}

/// A file that has at least one line-anchored finding, for the viewer's picker.
#[derive(serde::Serialize)]
struct FlaggedFile {
    relative_path: String,
    findings: i64,
    top_severity: String,
}

/// Files with line-anchored findings (via `finding_evidence.uri`), ranked by
/// worst severity then count — the entry points for the annotated viewer. These
/// include non-code files (docs/config) that carry lexical findings but are not
/// in the parser-indexed file list. Read-only.
#[tauri::command]
fn list_flagged_files(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<FlaggedFile>, String> {
    with_database(&state, |database| {
        let connection = database.connection();
        let mut statement = connection
            .prepare(
                "SELECT ev.uri, COUNT(*) AS n, \
                        MIN(CASE fi.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 \
                            WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END) AS sev \
                 FROM findings fi \
                 JOIN finding_evidence ev ON ev.finding_id = fi.id \
                 WHERE fi.project_id = ?1 AND ev.uri IS NOT NULL AND ev.line_start > 0 \
                 GROUP BY ev.uri ORDER BY sev ASC, n DESC LIMIT 500",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([project_id.as_str()], |row| {
                let severity = match row.get::<_, Option<i64>>(2)?.unwrap_or(4) {
                    0 => "critical",
                    1 => "high",
                    2 => "medium",
                    3 => "low",
                    _ => "info",
                };
                Ok(FlaggedFile {
                    relative_path: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    findings: row.get::<_, Option<i64>>(1)?.unwrap_or(0),
                    top_severity: severity.to_string(),
                })
            })
            .map_err(|error| error.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|error| error.to_string())?);
        }
        Ok(out)
    })
}

#[tauri::command]
fn list_file_symbols(
    file_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SymbolRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .list_file_symbols(&file_id, limit)
            .map_err(|error| error.to_string())
    })
}

/// Fixed-size keyset pages, with no ceiling on total indexed project files.
#[tauri::command]
fn list_indexed_file_page(
    project_id: String,
    search: Option<String>,
    cursor: Option<codetwin_core::query_service::FilePageCursor>,
    page_size: usize,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::query_service::FilePage, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .list_files_page(&project_id, search.as_deref(), cursor.as_ref(), page_size)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn search_symbols(
    project_id: String,
    search: SymbolSearchQuery,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SymbolRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .search_symbols(&project_id, &search)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn get_symbol(
    symbol_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<SymbolRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .get_symbol(&symbol_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn get_graph_summary(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<GraphSummary, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .graph_summary(&project_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn get_graph_neighborhood(
    node_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Option<GraphNeighborhood>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .graph_neighborhood(&node_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_dependencies(
    file_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<ImportReferenceRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .dependencies(&file_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_dependents(
    file_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<ImportReferenceRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .dependents(&file_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn analyze_file_impact(
    file_id: String,
    max_depth: usize,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Option<ImpactReport>, String> {
    with_database(&state, |database| {
        ImpactAnalysisService::new(database)
            .analyze_file(&file_id, max_depth, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn refresh_symbol_references(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<ReferenceRefreshSummary>, String> {
    with_database(&state, |database| {
        SymbolReferenceService::new(database)
            .refresh_project(&project_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_file_reference_observations(
    file_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SymbolReferenceObservationRecord>, String> {
    with_database(&state, |database| {
        SymbolReferenceService::new(database)
            .list_file_observations(&file_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn resolve_symbol_references(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<SemanticResolutionSummary>, String> {
    with_database(&state, |database| {
        SemanticSymbolResolver::new(database)
            .resolve_project(&project_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_file_semantic_resolutions(
    file_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SemanticReferenceRecord>, String> {
    with_database(&state, |database| {
        SemanticSymbolResolver::new(database)
            .list_file_resolutions(&file_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn index_history(
    project_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<IndexRunRecord>, String> {
    with_database(&state, |database| {
        ProjectQueryService::new(database)
            .index_history(&project_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_language_server_configs(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<LanguageServerConfig>, String> {
    with_database(&state, |database| {
        LanguageServerConfigService::new(database)
            .list()
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn set_language_server_config(
    config: LanguageServerConfig,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    with_database(&state, |database| {
        LanguageServerConfigService::new(database)
            .set(&config)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn remove_language_server_config(
    kind: LanguageServerKind,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    with_database(&state, |database| {
        LanguageServerConfigService::new(database)
            .remove(kind)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
async fn enrich_project_semantics(
    project_id: String,
    request: SemanticEnrichmentRequest,
    state: tauri::State<'_, AppState>,
) -> Result<SemanticRunSummary, String> {
    if state.semantic_running.swap(true, Ordering::SeqCst) {
        return Err("semantic enrichment is already running".to_string());
    }
    state.semantic_cancelled.store(false, Ordering::SeqCst);

    let database_path = state.database_path.clone();
    let cancelled = Arc::clone(&state.semantic_cancelled);
    let running = Arc::clone(&state.semantic_running);
    let task = tauri::async_runtime::spawn_blocking(move || {
        let database = Database::open(database_path).map_err(|error| error.to_string())?;
        SemanticEnrichmentService::new(&database)
            .enrich_project_with_cancel(&project_id, &request, cancelled.as_ref())
            .map_err(|error| error.to_string())
    })
    .await;
    running.store(false, Ordering::SeqCst);
    task.map_err(|error| error.to_string())?
}

#[tauri::command]
fn cancel_semantic_enrichment(state: tauri::State<'_, AppState>) -> bool {
    let running = state.semantic_running.load(Ordering::SeqCst)
        && !state.assessment_running.load(Ordering::SeqCst);
    if running {
        state.semantic_cancelled.store(true, Ordering::SeqCst);
    }
    running
}

#[tauri::command]
fn list_symbol_semantic_relations(
    symbol_id: String,
    direction: SemanticRelationDirection,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SemanticRelationRecord>, String> {
    with_database(&state, |database| {
        SemanticQueryService::new(database)
            .relations_for_symbol(&symbol_id, direction, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn get_symbol_semantic_state(
    symbol_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Option<SemanticSymbolStateRecord>, String> {
    with_database(&state, |database| {
        SemanticQueryService::new(database)
            .symbol_state(&symbol_id)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_file_semantic_imports(
    file_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SemanticImportResolutionRecord>, String> {
    with_database(&state, |database| {
        SemanticQueryService::new(database)
            .semantic_imports(&file_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn semantic_history(
    project_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SemanticRunRecord>, String> {
    with_database(&state, |database| {
        SemanticQueryService::new(database)
            .history(&project_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
async fn run_code_quality(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<QualityRunSummary, String> {
    if state.quality_running.swap(true, Ordering::SeqCst) {
        return Err("code quality analysis is already running".to_string());
    }
    let database_path = state.database_path.clone();
    let running = Arc::clone(&state.quality_running);
    let task = tauri::async_runtime::spawn_blocking(move || {
        let database = Database::open(database_path).map_err(|error| error.to_string())?;
        CodeQualityService::new(&database)
            .analyze_project(&project_id)
            .map_err(|error| error.to_string())
    })
    .await;
    running.store(false, Ordering::SeqCst);
    task.map_err(|error| error.to_string())?
}

#[tauri::command]
fn list_quality_findings(
    project_id: String,
    status: Option<String>,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<QualityFindingRecord>, String> {
    with_database(&state, |database| {
        CodeQualityService::new(database)
            .list_findings(&project_id, status.as_deref(), limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_finding_evidence(
    finding_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<FindingEvidenceRecord>, String> {
    with_database(&state, |database| {
        CodeQualityService::new(database)
            .finding_evidence(&finding_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn quality_history(
    project_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<QualityRunRecord>, String> {
    with_database(&state, |database| {
        CodeQualityService::new(database)
            .history(&project_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_quality_rules(state: tauri::State<'_, AppState>) -> Result<Vec<QualityRuleRecord>, String> {
    with_database(&state, |database| {
        Ok(CodeQualityService::new(database).rules())
    })
}

#[tauri::command]
async fn run_security_analysis(
    project_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<SecurityRunSummary, String> {
    if state.security_running.swap(true, Ordering::SeqCst) {
        return Err("security analysis is already running".to_string());
    }
    let database_path = state.database_path.clone();
    let running = Arc::clone(&state.security_running);
    let task = tauri::async_runtime::spawn_blocking(move || {
        let database = Database::open(database_path).map_err(|error| error.to_string())?;
        CodeSecurityService::new(&database)
            .analyze_project(&project_id)
            .map_err(|error| error.to_string())
    })
    .await;
    running.store(false, Ordering::SeqCst);
    task.map_err(|error| error.to_string())?
}

#[tauri::command]
fn list_security_findings(
    project_id: String,
    status: Option<String>,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SecurityFindingRecord>, String> {
    with_database(&state, |database| {
        CodeSecurityService::new(database)
            .list_findings(&project_id, status.as_deref(), limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn review_security_finding(
    project_id: String,
    finding_id: String,
    expected_run_id: String,
    expected_content_hash: Option<String>,
    verdict: String,
    note: String,
    state: tauri::State<'_, AppState>,
) -> Result<codetwin_core::SecurityFindingReview, String> {
    with_database(&state, |database| {
        codetwin_core::SecurityReviewService::new(database)
            .review(
                &project_id,
                &finding_id,
                &expected_run_id,
                expected_content_hash.as_deref(),
                &verdict,
                &note,
            )
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_security_finding_reviews(
    project_id: String,
    finding_id: Option<String>,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<codetwin_core::SecurityFindingReview>, String> {
    with_database(&state, |database| {
        codetwin_core::SecurityReviewService::new(database)
            .list(&project_id, finding_id.as_deref(), limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_security_evidence(
    finding_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<FindingEvidenceRecord>, String> {
    with_database(&state, |database| {
        CodeSecurityService::new(database)
            .finding_evidence(&finding_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn security_history(
    project_id: String,
    limit: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SecurityRunRecord>, String> {
    with_database(&state, |database| {
        CodeSecurityService::new(database)
            .history(&project_id, limit)
            .map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn list_security_rules(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<SecurityRuleRecord>, String> {
    with_database(&state, |database| {
        Ok(CodeSecurityService::new(database).rules())
    })
}

fn release_smoke_request() -> Result<Option<(PathBuf, PathBuf)>, String> {
    let mut args = std::env::args_os().skip(1);
    let Some(mode) = args.next() else {
        return Ok(None);
    };
    if mode != "--release-smoke" {
        return Ok(None);
    }
    let fixture = args
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| "--release-smoke requires a fixture repository path".to_string())?;
    let database = args
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| "--release-smoke requires a SQLite database path".to_string())?;
    if args.next().is_some() {
        return Err("--release-smoke accepts exactly two positional arguments".to_string());
    }
    Ok(Some((fixture, database)))
}

fn run_release_smoke(
    fixture: &std::path::Path,
    database_path: &std::path::Path,
) -> Result<(), String> {
    let fixture = std::fs::canonicalize(fixture)
        .map_err(|error| format!("release smoke fixture could not be opened: {error}"))?;
    let fixture_metadata = std::fs::symlink_metadata(&fixture)
        .map_err(|error| format!("release smoke fixture metadata failed: {error}"))?;
    if fixture_metadata.file_type().is_symlink() || !fixture_metadata.is_dir() {
        return Err("release smoke fixture must be a real directory".to_string());
    }

    let parent = database_path
        .parent()
        .ok_or_else(|| "release smoke database path has no parent directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("release smoke database directory failed: {error}"))?;
    if database_path.exists() {
        std::fs::remove_file(database_path)
            .map_err(|error| format!("release smoke database cleanup failed: {error}"))?;
    }

    let database =
        Database::open(database_path).map_err(|error| format!("SQLite startup failed: {error}"))?;
    let index = ProjectIndexService::new(&database)
        .index_project(&fixture)
        .map_err(|error| format!("fixture indexing failed: {error}"))?;
    let files = ProjectQueryService::new(&database)
        .list_files(&index.project_id, None, 500)
        .map_err(|error| format!("indexed file query failed: {error}"))?;
    if files.is_empty() {
        return Err("release smoke indexed zero fixture files".to_string());
    }
    let graph = ProjectQueryService::new(&database)
        .graph_summary(&index.project_id)
        .map_err(|error| format!("dashboard graph query failed: {error}"))?;
    let workspace = WorkspaceService::new(&database)
        .summary()
        .map_err(|error| format!("dashboard workspace summary failed: {error}"))?;
    if workspace.project_count == 0 {
        return Err("dashboard workspace summary did not expose the indexed project".to_string());
    }

    println!(
        "{}",
        serde_json::json!({
            "status": "ok",
            "project_id": index.project_id,
            "files": files.len(),
            "graph_nodes": graph.node_count,
            "graph_edges": graph.edge_count,
            "workspace_projects": workspace.project_count,
            "database": database_path.display().to_string(),
        })
    );
    Ok(())
}

/// Detected PC hardware for the Setup Agent model picker. Windows: `nvidia-smi`
/// for accurate NVIDIA VRAM plus CIM for RAM/CPU/GPU/os. Returns raw JSON so the
/// UI can rank models by what the machine can run. Read-only; no console window.
#[tauri::command]
fn detect_agent_hardware() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let script = concat!(
            "$ErrorActionPreference='SilentlyContinue';",
            "$gpu=Get-CimInstance Win32_VideoController|ForEach-Object{[pscustomobject]@{name=$_.Name;vram_mb=[int]([math]::Round(($_.AdapterRAM)/1MB))}};",
            "$nv=@();try{$raw=& nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits 2>$null;foreach($l in $raw){if($l){$p=$l -split ',';$nv+=[pscustomobject]@{name=$p[0].Trim();vram_mb=[int]($p[1].Trim())}}}}catch{};",
            "$cs=Get-CimInstance Win32_ComputerSystem;$cpu=Get-CimInstance Win32_Processor|Select-Object -First 1;",
            "[pscustomobject]@{gpus=@($gpu);nvidia=@($nv);total_ram_mb=[int]([math]::Round($cs.TotalPhysicalMemory/1MB));cpu=$cpu.Name;logical_cores=[int]$cpu.NumberOfLogicalProcessors;os=(Get-CimInstance Win32_OperatingSystem).Caption}|ConvertTo-Json -Depth 4 -Compress"
        );
        let mut command = std::process::Command::new("powershell");
        command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let output = command.output().map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if text.is_empty() {
            return Err("hardware probe returned no data".into());
        }
        Ok(text)
    }
    #[cfg(not(windows))]
    {
        Ok(
            r#"{"gpus":[],"nvidia":[],"total_ram_mb":0,"cpu":"","logical_cores":0,"os":""}"#
                .to_string(),
        )
    }
}

/// Start downloading one model file (e.g. a GGUF) from Hugging Face into the local
/// models dir. Fire-and-forget: it streams to `<file>.part`, then renames to the
/// final name on success; progress is read back via `agent_models_status`. The
/// model then runs locally (offline). `repo`/`file` are strictly validated.
#[tauri::command]
fn download_agent_model(
    repo: String,
    file: String,
    app: tauri::AppHandle,
) -> Result<String, String> {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() < 200
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    };
    if !ok(&repo) || !ok(&file) || file.contains('/') {
        return Err("invalid model repo or file name".into());
    }
    let models_dir = app
        .path()
        .codetwin_data_dir()
        .map_err(|e| e.to_string())?
        .join("models");
    std::fs::create_dir_all(&models_dir).map_err(|e| e.to_string())?;
    let dest = models_dir.join(&file);
    let part = models_dir.join(format!("{file}.part"));
    let url = format!("https://huggingface.co/{repo}/resolve/main/{file}?download=true");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let pidfile = models_dir.join(format!("{file}.pid"));
        let ps = format!(
            "$ErrorActionPreference='Stop'; $PID | Out-File -Encoding ascii -NoNewline '{pid}'; try {{ & curl.exe -L --fail --silent --show-error -o '{part}' '{url}'; if($LASTEXITCODE -eq 0){{ Move-Item -Force '{part}' '{dest}' }} }} finally {{ Remove-Item -Force -ErrorAction SilentlyContinue '{pid}' }}",
            pid = pidfile.display(),
            part = part.display(),
            url = url,
            dest = dest.display()
        );
        let mut command = std::process::Command::new("powershell");
        command.args(["-NoProfile", "-NonInteractive", "-Command", &ps]);
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        command
            .spawn()
            .map_err(|e| format!("could not start download: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        let sh = format!(
            "curl -L --fail -s -o '{part}' '{url}' && mv -f '{part}' '{dest}'",
            part = part.display(),
            url = url,
            dest = dest.display()
        );
        std::process::Command::new("sh")
            .arg("-c")
            .arg(&sh)
            .spawn()
            .map_err(|e| format!("could not start download: {e}"))?;
    }
    Ok(dest.to_string_lossy().to_string())
}

/// Downloaded/partial model files with sizes (JSON) for the Setup Agent UI.
#[tauri::command]
fn agent_models_status(app: tauri::AppHandle) -> Result<String, String> {
    let models_dir = app
        .path()
        .codetwin_data_dir()
        .map_err(|e| e.to_string())?
        .join("models");
    let mut rows: Vec<serde_json::Value> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&models_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".pid") {
                continue;
            }
            // Read the size via an open handle: Windows caches the dir-entry size
            // while another process (curl) is appending, so entry.metadata() reads
            // stale and the UI can't compute a download speed.
            let size = std::fs::File::open(entry.path())
                .and_then(|f| f.metadata())
                .map(|m| m.len())
                .or_else(|_| entry.metadata().map(|m| m.len()))
                .unwrap_or(0);
            let downloading = name.ends_with(".part");
            rows.push(serde_json::json!({
                "file": name.trim_end_matches(".part"),
                "bytes": size,
                "downloading": downloading,
            }));
        }
    }
    serde_json::to_string(&rows).map_err(|e| e.to_string())
}

/// Cancel an in-progress model download: kill the downloader process tree (via
/// the recorded PID) and remove the partial file. A completed model is untouched.
#[tauri::command]
fn cancel_agent_download(file: String, app: tauri::AppHandle) -> Result<(), String> {
    let ok = !file.is_empty()
        && file.len() < 200
        && !file.contains("..")
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !ok {
        return Err("invalid file name".into());
    }
    let models_dir = app
        .path()
        .codetwin_data_dir()
        .map_err(|e| e.to_string())?
        .join("models");
    let pidfile = models_dir.join(format!("{file}.pid"));
    #[cfg(windows)]
    if let Ok(pid) = std::fs::read_to_string(&pidfile) {
        if let Ok(pid) = pid.trim().parse::<u32>() {
            use std::os::windows::process::CommandExt;
            let mut kill = std::process::Command::new("taskkill");
            kill.args(["/F", "/T", "/PID", &pid.to_string()]);
            kill.creation_flags(0x0800_0000);
            kill.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let _ = kill.status();
        }
    }
    let _ = std::fs::remove_file(models_dir.join(format!("{file}.part")));
    let _ = std::fs::remove_file(&pidfile);
    Ok(())
}

/// Validate a curated dataset download URL: https only, bounded length, and no
/// characters that could break out of the single-quoted shell argument.
fn valid_dataset_url(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() < 2048
        && !url.contains('\'')
        && !url.contains('`')
        && !url.contains('$')
        && !url.contains(char::is_whitespace)
}

fn valid_dataset_file(file: &str) -> bool {
    !file.is_empty()
        && file.len() < 200
        && !file.contains("..")
        && !file.contains('/')
        && !file.contains('\\')
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn agent_datasets_dir(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    let dir = app
        .path()
        .codetwin_data_dir()
        .map_err(|e| e.to_string())?
        .join("agent-datasets");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// Start downloading one cybersecurity dataset file from a curated https URL into
/// the local `agent-datasets` dir. Mirrors `download_agent_model`: streams to
/// `<file>.part`, renames on success, progress via `agent_datasets_status`. The
/// downloaded data stays on this machine for the agent to use offline.
#[tauri::command]
fn download_agent_dataset(
    url: String,
    file: String,
    app: tauri::AppHandle,
) -> Result<String, String> {
    if !valid_dataset_url(&url) || !valid_dataset_file(&file) {
        return Err("invalid dataset url or file name".into());
    }
    let dir = agent_datasets_dir(&app)?;
    let dest = dir.join(&file);
    let part = dir.join(format!("{file}.part"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let pidfile = dir.join(format!("{file}.pid"));
        // Download to <file>.part, rename on success, and if it is a .zip, extract
        // it beside itself so the text inside (e.g. the CWE XML) is agent-readable.
        let ps = format!(
            "$ErrorActionPreference='Stop'; $PID | Out-File -Encoding ascii -NoNewline '{pid}'; try {{ & curl.exe -L --fail --silent --show-error -o '{part}' '{url}'; if($LASTEXITCODE -eq 0){{ Move-Item -Force '{part}' '{dest}'; if('{dest}' -like '*.zip'){{ try {{ Expand-Archive -Force -LiteralPath '{dest}' -DestinationPath '{dir}' }} catch {{}} }} }} }} finally {{ Remove-Item -Force -ErrorAction SilentlyContinue '{pid}' }}",
            pid = pidfile.display(),
            part = part.display(),
            url = url,
            dest = dest.display(),
            dir = dir.display()
        );
        let mut command = std::process::Command::new("powershell");
        command.args(["-NoProfile", "-NonInteractive", "-Command", &ps]);
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        command
            .spawn()
            .map_err(|e| format!("could not start download: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        let sh = format!(
            "curl -L --fail -s -o '{part}' '{url}' && mv -f '{part}' '{dest}'",
            part = part.display(),
            url = url,
            dest = dest.display()
        );
        std::process::Command::new("sh")
            .arg("-c")
            .arg(&sh)
            .spawn()
            .map_err(|e| format!("could not start download: {e}"))?;
    }
    Ok(dest.to_string_lossy().to_string())
}

/// Downloaded/partial dataset files with sizes (JSON) for the Setup Agent UI.
#[tauri::command]
fn agent_datasets_status(app: tauri::AppHandle) -> Result<String, String> {
    let dir = agent_datasets_dir(&app)?;
    let mut rows: Vec<serde_json::Value> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".pid") {
                continue;
            }
            let size = std::fs::File::open(entry.path())
                .and_then(|f| f.metadata())
                .map(|m| m.len())
                .or_else(|_| entry.metadata().map(|m| m.len()))
                .unwrap_or(0);
            let downloading = name.ends_with(".part");
            rows.push(serde_json::json!({
                "file": name.trim_end_matches(".part"),
                "bytes": size,
                "downloading": downloading,
            }));
        }
    }
    serde_json::to_string(&rows).map_err(|e| e.to_string())
}

/// Cancel an in-progress dataset download and remove the partial file.
#[tauri::command]
fn cancel_agent_dataset_download(file: String, app: tauri::AppHandle) -> Result<(), String> {
    if !valid_dataset_file(&file) {
        return Err("invalid file name".into());
    }
    let dir = agent_datasets_dir(&app)?;
    let pidfile = dir.join(format!("{file}.pid"));
    #[cfg(windows)]
    if let Ok(pid) = std::fs::read_to_string(&pidfile) {
        if let Ok(pid) = pid.trim().parse::<u32>() {
            use std::os::windows::process::CommandExt;
            let mut kill = std::process::Command::new("taskkill");
            kill.args(["/F", "/T", "/PID", &pid.to_string()]);
            kill.creation_flags(0x0800_0000);
            kill.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let _ = kill.status();
        }
    }
    let _ = std::fs::remove_file(dir.join(format!("{file}.part")));
    let _ = std::fs::remove_file(&pidfile);
    Ok(())
}

fn main() {
    match release_smoke_request() {
        Ok(Some((fixture, database_path))) => {
            if let Err(error) = run_release_smoke(&fixture, &database_path) {
                eprintln!("CodeTwin ML release smoke failed: {error}");
                std::process::exit(1);
            }
            return;
        }
        Ok(None) => {}
        Err(error) => {
            eprintln!("CodeTwin ML release smoke arguments are invalid: {error}");
            std::process::exit(2);
        }
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let app_data_dir = app.path().codetwin_data_dir()?;
            std::fs::create_dir_all(&app_data_dir)?;
            let database_path = app_data_dir.join("codetwin.sqlite3");
            // Self-heal instead of crashing when an existing database cannot be
            // migrated to the current schema (e.g. a divergent lineage left by
            // an earlier build). The unusable file is quarantined and a fresh
            // one takes its place; a brand-new database that fails is a real
            // error and still aborts startup.
            let (database, quarantined) = Database::open_or_quarantine(&database_path)?;
            if let Some(quarantined) = &quarantined {
                eprintln!(
                    "codetwin: existing database could not be migrated and was quarantined to {}; a fresh database was created.",
                    quarantined.display()
                );
            }
            // Reconcile every durable database-backed store left mid-run by a
            // previous process in one audited place. `recover_all` is the single
            // authority for which stores are recovered at startup, so a newly
            // added store cannot silently miss recovery (see
            // codetwin_core::startup_recovery). Recoveries needing non-database
            // inputs stay explicit below.
            codetwin_core::startup_recovery::recover_all(
                &database,
                web_security_testing::adversarial::now_ms(),
            )
            .map_err(std::io::Error::other)?;
            // Durable passive scan chunks keep completed per-file receipts.
            // An interrupted worker becomes paused; it is never auto-certified.
            codetwin_core::deep_scan_queue::ScanQueue::new(&database)
                .recover_interrupted()
                .map_err(std::io::Error::other)?;
            // Previously leased HTTP GETs remain queued; restart never replays
            // them without a new, explicit operator authorization.
            codetwin_core::web_discovery_queue::WebDiscoveryQueue::new(&database)
                .recover_interrupted()
                .map_err(std::io::Error::other)?;
            let repair_backup_root = app_data_dir.join("repair-backups");
            RepairApplicationService::new(&database)
                .recover_interrupted_applications(&repair_backup_root)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            // Filesystem recovery may complete an already-authorized rollback.
            // Reconcile those validation receipts now, rather than a restart later.
            codetwin_core::startup_recovery::reconcile_repair_qa(&database)
                .map_err(std::io::Error::other)?;
            // Reconcile interrupted workflow runs: stale leases are released,
            // uncertain side effects blocked and running runs paused.
            workflow_commands::recover_workflows(&database_path).map_err(std::io::Error::other)?;
            // Cross-language / FFI analysis records left `running`/`pending` by
            // an interrupted process are transitioned to `failed` so they never
            // masquerade as completed analyses.
            codetwin_core::cross_language::recover_interrupted(database.connection())
                .map_err(std::io::Error::other)?;
            // Service-boundary (REST/gRPC/IPC) analysis records left running by an
            // interrupted process are likewise transitioned to failed.
            codetwin_core::service_boundary::recover_interrupted(database.connection())
                .map_err(std::io::Error::other)?;
            codetwin_core::security_flow::recover_interrupted(database.connection())
                .map_err(std::io::Error::other)?;
            codetwin_core::authz_analysis::recover_interrupted(database.connection())
                .map_err(std::io::Error::other)?;
            // Endpoint security: built-in rules, monitor tasks, stale agents and
            // responses interrupted mid-execution.
            soc_commands::bootstrap(database.connection()).map_err(std::io::Error::other)?;
            // Load the persisted CPU performance mode into the process-global
            // scheduler and start the background CPU monitor (which accounts the
            // desktop process AND its managed inference child). New installs (and
            // upgrades predating this feature) default to Balanced.
            performance_commands::init(app.handle().clone(), &database);
            app.manage(AppState {
                database: Mutex::new(database),
                database_path,
                assessment_running: Arc::new(AtomicBool::new(false)),
                index_cancelled: Arc::new(AtomicBool::new(false)),
                index_running: Arc::new(AtomicBool::new(false)),
                semantic_cancelled: Arc::new(AtomicBool::new(false)),
                semantic_running: Arc::new(AtomicBool::new(false)),
                quality_running: Arc::new(AtomicBool::new(false)),
                security_running: Arc::new(AtomicBool::new(false)),
                ml_running: Arc::new(AtomicBool::new(false)),
                web_security_cancellations: Arc::new(Mutex::new(HashMap::new())),
            });
            // Bring the on-device agent up automatically when a model is already
            // downloaded, so it is connected and ready without a manual Connect.
            // Runs on a background thread; a missing model or runtime is a no-op.
            agent_runtime::auto_connect_on_startup(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            autonomous_commands::p22_start,
            autonomous_commands::p22_sessions,
            autonomous_commands::p22_session,
            autonomous_commands::p22_events,
            autonomous_commands::p22_approve,
            autonomous_commands::p22_cancel,
            autonomous_commands::p22_save_report,
            adversarial_commands::p2_prepare,
            adversarial_commands::p2_run,
            adversarial_commands::p2_sessions,
            adversarial_commands::p2_session,
            adversarial_commands::p2_cancel,
            adversarial_commands::p23_verify,
            adversarial_commands::p23_intelligence,
            adversarial_commands::p23_events,
            adversarial_commands::p23_concurrency,
            adversarial_commands::p23_model_hypotheses,
            adversarial_commands::p23_coverage,
            adversarial_commands::p27_access_plan,
            adversarial_commands::p27_access_run,
            adversarial_commands::p27_access_runs,
            adversarial_commands::p23_browser_sessions,
            adversarial_commands::p23_patch_preview,
            adversarial_commands::p23_patch_apply_verify,
            adversarial_commands::p23_remediations,
            adversarial_commands::p24_remediation_audit,
            adversarial_commands::p24_trace_refresh,
            adversarial_commands::p24_trace_cancel,
            adversarial_commands::p24_traces,
            adversarial_commands::p24_investigate,
            adversarial_commands::p25_assurance,
            adversarial_commands::p24_remediation_plan,
            prepare_network_assessment,
            approve_network_assessment,
            run_network_assessment,
            cancel_network_assessment,
            list_network_assessments,
            get_network_assessment,
            network_assessment_evidence_report,
            create_assessment_plan,
            list_assessment_jobs,
            cancel_assessment_job,
            run_assessment_job,
            assessment_coverage_snapshot,
            create_native_agent_review,
            create_native_task_review,
            go_security_engine_readiness,
            go_security_dispatch_preview,
            prepare_automated_security_flow,
            get_automated_security_flow,
            get_automated_flow_followup,
            suggest_automated_flow_followup,
            approve_automated_security_flow,
            run_automated_security_flow,
            list_approved_flow_queue,
            enqueue_approved_security_flow,
            remove_queued_security_flow,
            run_approved_security_flow_queue,
            list_go_dispatch_audit,
            refine_go_security_task_plan,
            run_native_go_review,
            suggest_go_security_task_plan,
            native_task_schedule,
            native_worker_audit,
            native_neural_readiness,
            inspect_authorized_network_services,
            list_authorized_network_inspections,
            inspect_authorized_dns,
            probe_native_neural_provider,
            index_native_neural_memory,
            search_native_neural_memory,
            reason_native_knowledge_graph,
            list_native_agent_reviews,
            native_agent_review,
            approve_native_agent_review,
            run_native_agent_review,
            cancel_native_agent_review,
            native_delegation_graph,
            search_native_knowledge,
            native_knowledge_graph,
            clear_native_knowledge,
            native_isolated_scan_readiness,
            run_native_isolated_scan,
            worker_cleanup_hold_count,
            verify_worker_cleanup,
            native_agent_report,
            list_native_agent_memory,
            clear_native_agent_memory,
            list_native_action_receipts,
            list_native_agent_handoffs,
            verify_native_agent_run,
            audit_native_evidence_history,
            prepare_native_review_attestation,
            assemble_native_review_attestation,
            verify_native_review_attestation,
            verify_native_review_with_signer_policy,
            prepare_native_signer_policy_request,
            verify_native_review_with_signed_signer_policy,
            check_native_signer_policy_rotation,
            native_model_readiness,
            native_agent_insight,
            interpret_native_agent_review,
            suggest_native_agent_roles,
            suggest_native_task_plan,
            list_security_tools,
            recent_security_tool_runs,
            git_review_status,
            git_review_file,
            git_create_reviewed_branch,
            git_prepare_selected_commit,
            git_apply_selected_commit,
            git_publish_commit,
            git_open_draft_pr,
            discover_project,
            index_project,
            cancel_project_index,
            latest_scan_run,
            scan_progress_page,
            security_graph,
            security_graph_runs,
            project_index_checkpoint,
            plan_deep_scan,
            deep_scan_status,
            deep_scan_events,
            run_deep_scan,
            pause_deep_scan,
            cancel_deep_scan,
            list_project_files,
            list_indexed_file_page,
            get_file,
            read_source_file,
            list_file_findings,
            list_flagged_files,
            detect_agent_hardware,
            download_agent_model,
            agent_models_status,
            cancel_agent_download,
            download_agent_dataset,
            agent_datasets_status,
            cancel_agent_dataset_download,
            agent_runtime::agent_runtime_status,
            agent_runtime::ensure_agent_runtime,
            agent_runtime::agent_connect,
            agent_runtime::agent_disconnect,
            agent_runtime::agent_probe,
            agent_runtime::agent_review_file,
            agent_runtime::agent_chat,
            list_file_symbols,
            search_symbols,
            get_symbol,
            get_graph_summary,
            get_graph_neighborhood,
            list_dependencies,
            list_dependents,
            analyze_file_impact,
            refresh_symbol_references,
            list_file_reference_observations,
            resolve_symbol_references,
            list_file_semantic_resolutions,
            index_history,
            list_language_server_configs,
            set_language_server_config,
            remove_language_server_config,
            enrich_project_semantics,
            cancel_semantic_enrichment,
            list_symbol_semantic_relations,
            get_symbol_semantic_state,
            list_file_semantic_imports,
            semantic_history,
            run_code_quality,
            list_quality_findings,
            list_finding_evidence,
            quality_history,
            list_quality_rules,
            run_security_analysis,
            list_security_findings,
            review_security_finding,
            list_security_finding_reviews,
            list_security_evidence,
            security_history,
            list_security_rules,
            run_secret_scan,
            run_secret_history_scan,
            list_secret_history_findings,
            secret_history_runs,
            export_dependency_sbom,
            dataset_benchmark_status,
            run_dataset_benchmark,
            list_dataset_benchmarks,
            export_dataset_benchmark,
            list_secret_findings,
            secret_scan_history,
            run_dependency_audit,
            list_dependency_findings,
            list_dependency_inventory,
            dependency_audit_history,
            run_database_analysis,
            list_database_artifacts,
            list_database_findings,
            list_database_evidence,
            database_history,
            list_database_rules,
            run_runtime_analysis,
            list_runtime_artifacts,
            list_runtime_findings,
            list_runtime_evidence,
            runtime_history,
            list_runtime_rules,
            run_qa_discovery,
            list_qa_artifacts,
            list_qa_frameworks,
            qa_discovery_history,
            qa_execution_availability,
            qa_toolchain_sha256,
            create_qa_execution_plan,
            approve_qa_execution_plan,
            list_qa_execution_plans,
            list_qa_execution_runs,
            run_qa_execution_plan,
            list_repair_qa_validations,
            validate_applied_repair,
            qa_commands::list_repair_cargo_validations,
            qa_commands::prepare_repair_cargo_validation,
            qa_commands::run_repair_cargo_validation,
            qa_commands::preview_repair_sequence,
            qa_commands::run_reviewed_repair_sequence,
            qa_commands::cancel_repair_sequence,
            qa_commands::list_repair_sequence_history,
            cancel_qa_execution,
            ml_sidecar_identity,
            ml_sidecar_health,
            ml_sidecar_capabilities,
            ml_models,
            ml_inference_plan,
            run_ml_file_inference,
            run_ml_file_generation,
            ml_inference_history,
            link_ml_finding,
            list_ml_finding_links,
            create_repair_plan,
            generate_ai_repair_draft,
            ai_repair_commands::discover_ai_repair_context,
            retry_failed_ai_repair,
            approve_reviewed_repair_plan,
            add_repair_file_replacement,
            approve_repair_plan,
            reject_repair_plan,
            verify_repair_plan,
            list_repair_plans,
            list_repair_changes,
            repair_verification_history,
            list_repair_verification_items,
            read_repair_source,
            list_repair_candidate_findings,
            apply_repair_plan,
            rollback_repair_application,
            repair_application_history,
            list_repair_application_items,
            list_projects,
            remove_project,
            list_websites,
            add_website,
            check_website,
            remove_website,
            workspace_summary,
            recent_activity,
            search_workspace,
            get_app_preferences,
            save_app_preferences,
            privacy_consent::get_privacy_consent,
            privacy_consent::accept_privacy_consent,
            system_status,
            prepare_guided_security_test,
            approve_guided_security_plan,
            get_guided_security_session,
            list_guided_security_sessions,
            list_guided_security_plan_items,
            list_guided_security_activity,
            correlate_guided_security_sources,
            guided_security_scorecard,
            guided_security_risk_graph,
            compare_guided_security_scans,
            prepare_guided_security_fix,
            retest_guided_security_finding,
            list_guided_security_retest_candidates,
            list_guided_security_retests,
            create_security_remediation_campaign,
            analyze_security_remediation_campaign,
            approve_security_remediation_campaign_plan,
            assess_security_remediation_campaign_rollback,
            rollback_security_remediation_campaign_fix,
            start_security_remediation_campaign,
            pause_security_remediation_campaign,
            resume_security_remediation_campaign,
            cancel_security_remediation_campaign,
            sync_security_remediation_campaign,
            begin_security_remediation_campaign_completion_verification,
            finalize_security_remediation_campaign_completion_verification,
            complete_security_remediation_campaign,
            skip_security_remediation_campaign_finding,
            get_security_remediation_campaign,
            list_security_remediation_campaigns,
            list_security_remediation_campaign_findings,
            list_security_remediation_campaign_relationships,
            list_security_remediation_campaign_events,
            security_remediation_campaign_summary,
            security_remediation_campaign_before_after,
            security_remediation_campaign_regression_tracking,
            security_remediation_campaign_debt,
            evaluate_security_fix_eligibility,
            prepare_security_fix,
            generate_security_fix_patch,
            propose_security_fix_replacement,
            review_security_fix,
            approve_security_fix,
            get_security_fix_attempt,
            list_security_fix_attempts,
            list_security_fix_validation,
            list_security_fix_events,
            analyze_security_fix_overlap,
            apply_security_fix,
            rollback_security_fix,
            run_security_fix_validation,
            start_web_security_scan,
            web_discovery_commands::start_resumable_web_discovery,
            web_discovery_commands::get_resumable_web_discovery,
            web_discovery_commands::list_resumable_web_inventory,
            web_discovery_commands::pause_resumable_web_discovery,
            web_discovery_commands::resume_resumable_web_discovery,
            web_discovery_commands::cancel_resumable_web_discovery,
            get_web_security_coverage,
            cancel_web_security_scan,
            get_web_security_scan,
            list_web_security_scans,
            list_web_security_endpoints,
            list_source_routes,
            list_web_source_endpoint_links,
            list_web_security_findings,
            list_web_security_evidence,
            update_web_security_finding_status,
            generate_web_security_report,
            export_web_security_report,
            export_full_web_security_jsonl,
            workflow_roles,
            assessment_stream_page,
            assessment_summary,
            export_assessment_report,
            review_assessment_finding,
            workflow_capability_matrix,
            create_workflow_investigation,
            list_workflow_runs,
            workflow_run_detail,
            workflow_events,
            pending_workflow_approvals,
            decide_workflow_approval,
            start_workflow_run,
            cancel_workflow_run,
            pause_workflow_run,
            resume_workflow_run,
            override_workflow_task,
            workflow_report,
            memory_search,
            memory_list,
            memory_approve,
            memory_delete,
            memory_clear,
            memory_run_graph,
            cloud_provider_status,
            save_cloud_provider_settings,
            set_cloud_provider_token,
            clear_cloud_provider_token,
            cloud_provider_diagnostics,
            project_cloud_consent,
            grant_project_cloud_consent,
            revoke_project_cloud_consent,
            cloud_request_log,
            preview_cloud_question,
            send_cloud_question,
            platform_commands::local_model_status,
            platform_commands::save_local_model_settings,
            platform_commands::search_provider_status,
            platform_commands::save_search_provider_settings,
            platform_commands::set_search_provider_key,
            platform_commands::clear_search_provider_key,
            platform_commands::llm_usage_analytics,
            platform_commands::workflow_metrics,
            platform_commands::export_platform_diagnostics,
            platform_commands::workflow_report_pdf,
            platform_commands::prune_workflow_history,
            platform_commands::project_access,
            platform_commands::set_project_access_policy,
            platform_commands::register_principal,
            platform_commands::grant_project_role,
            platform_commands::revoke_project_role,
            platform_commands::create_project_invitation,
            platform_commands::accept_project_invitation,
            platform_commands::revoke_project_invitation,
            platform_commands::list_comments,
            platform_commands::add_comment,
            platform_commands::edit_comment,
            platform_commands::delete_comment,
            platform_commands::audit_log,
            platform_commands::automation_api_status,
            platform_commands::start_automation_api,
            platform_commands::stop_automation_api,
            platform_commands::create_api_token,
            platform_commands::list_api_tokens,
            platform_commands::revoke_api_token,
            intelligence_commands::security_correlation_report,
            intelligence_commands::security_correlation_snapshot,
            intelligence_commands::verify_security_snapshot,
            intelligence_commands::list_security_suppressions,
            intelligence_commands::create_security_suppression,
            intelligence_commands::revoke_security_suppression,
            intelligence_commands::memory_item_history,
            intelligence_commands::knowledge_conflicts,
            intelligence_commands::resolve_knowledge_conflict,
            intelligence_commands::knowledge_graph_as_of,
            intelligence_commands::embed_project_memory,
            intelligence_commands::compare_workflow_runs,
            intelligence_commands::diagnose_workflow_stall,
            malware_commands::analyze_malware_sample,
            malware_commands::list_malware_analyses,
            malware_commands::get_malware_analysis,
            organization_commands::get_organization,
            organization_commands::save_organization,
            scan_authorization_commands::create_scan_authorization,
            scan_authorization_commands::verify_scan_authorization,
            scan_authorization_commands::revoke_scan_authorization,
            scan_authorization_commands::save_verification_file,
            scan_authorization_commands::list_scan_authorizations,
            scan_authorization_commands::is_host_authorized,
            web_workbench_commands::prepare_web_workbench_request,
            web_workbench_commands::execute_web_workbench_request,
            web_workbench_commands::cancel_web_workbench_request,
            web_workbench_commands::discard_web_workbench_request,
            web_workbench_commands::list_web_workbench_history,
            web_workbench_commands::clear_web_workbench_history,
            soc_commands::soc_overview,
            soc_commands::soc_capabilities,
            soc_commands::soc_enroll_local,
            soc_commands::soc_assets,
            soc_commands::soc_asset_history,
            soc_commands::soc_set_asset_criticality,
            soc_commands::soc_revoke_asset,
            soc_commands::soc_events,
            soc_commands::soc_import_events,
            soc_commands::soc_rules,
            soc_commands::soc_save_rule,
            soc_commands::soc_set_rule_enabled,
            soc_commands::soc_test_rule,
            soc_commands::soc_add_ioc,
            soc_commands::soc_remove_ioc,
            soc_commands::soc_alerts,
            soc_commands::soc_alert,
            soc_commands::soc_ack_alert,
            soc_commands::soc_false_positive,
            soc_commands::soc_incidents,
            soc_commands::soc_incident,
            soc_commands::soc_set_incident_status,
            soc_commands::soc_incident_note,
            soc_commands::soc_assign_incident,
            soc_commands::soc_export_incident,
            soc_commands::soc_save_incident_report,
            soc_commands::soc_investigate,
            soc_commands::soc_prioritize,
            soc_commands::soc_fim_paths,
            soc_commands::soc_fim_add,
            soc_commands::soc_fim_remove,
            soc_commands::soc_fim_set_enabled,
            soc_commands::soc_fim_baseline,
            soc_commands::soc_inventory,
            soc_commands::soc_posture,
            soc_commands::soc_vulnerabilities,
            soc_commands::soc_import_advisories,
            soc_commands::soc_set_vulnerability_status,
            soc_commands::soc_responses,
            soc_commands::soc_propose_response,
            soc_commands::soc_approve_response,
            soc_commands::soc_reject_response,
            soc_commands::soc_cancel_response,
            soc_commands::soc_execute_response,
            soc_commands::soc_rollback_response,
            soc_commands::soc_notifications,
            soc_commands::soc_ack_notification,
            soc_commands::soc_configure_task,
            soc_commands::soc_run_task,
            soc_commands::soc_settings,
            soc_commands::soc_set_setting,
            soc_commands::soc_apply_retention,
            soc_commands::soc_desktop_monitor_start,
            soc_commands::soc_desktop_monitor_stop,
            soc_commands::soc_analyst_model_status,
            soc_commands::soc_channels,
            soc_commands::soc_add_channel,
            soc_commands::soc_update_channel,
            soc_commands::soc_remove_channel,
            soc_commands::soc_test_channel,
            soc_commands::soc_feed_states,
            soc_commands::soc_refresh_feed,
            soc_commands::soc_realtime_status,
            soc_commands::soc_service_status,
            soc_commands::soc_fleet_devices,
            soc_commands::soc_fleet_token,
            soc_commands::soc_fleet_revoke,
            semantic_memory_commands::local_embedding_model_status,
            semantic_memory_commands::download_local_embedding_model,
            semantic_memory_commands::start_memory_indexing,
            semantic_memory_commands::cancel_memory_indexing,
            semantic_memory_commands::memory_index_status,
            semantic_memory_commands::memory_index_jobs,
            semantic_memory_commands::semantic_memory_search,
            semantic_memory_commands::memory_settings,
            semantic_memory_commands::save_memory_settings,
            semantic_memory_commands::apply_memory_retention,
            semantic_memory_commands::secure_delete_memory,
            semantic_memory_commands::memory_deletions,
            semantic_memory_commands::memory_episodes,
            semantic_memory_commands::semantic_memory_conflicts,
            research_report_commands::research_fetch_source,
            research_report_commands::research_ingest_document,
            research_report_commands::research_cite,
            research_report_commands::research_verify_citation,
            research_report_commands::research_citation_list,
            research_report_commands::research_check_link,
            research_report_commands::research_contradictions,
            research_report_commands::research_export_citations,
            research_report_commands::research_generate_report,
            research_report_commands::create_signed_workflow_report,
            research_report_commands::signed_workflow_reports,
            research_report_commands::workflow_report_signing_request,
            research_report_commands::attach_workflow_report_signature,
            research_report_commands::verify_signed_workflow_report,
            research_report_commands::export_signed_workflow_report,
            research_report_commands::verify_workflow_report_bundle,
            research_report_commands::report_signers,
            research_report_commands::trust_report_signer,
            research_report_commands::revoke_report_signer,
            performance_commands::performance_status,
            performance_commands::performance_mode_get,
            performance_commands::performance_mode_set,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CodeTwin ML");
}

#[cfg(test)]
mod assessment_reservation_tests {
    use super::*;
    #[test]
    fn failed_reservation_releases_only_flags_it_owns() {
        let free = Arc::new(AtomicBool::new(false));
        let occupied = Arc::new(AtomicBool::new(true));
        assert!(AssessmentReservations::acquire(&[&free, &occupied]).is_err());
        assert!(!free.load(Ordering::SeqCst));
        assert!(occupied.load(Ordering::SeqCst));
    }
    #[test]
    fn worker_unwind_releases_reservations() {
        let flag = Arc::new(AtomicBool::new(false));
        let result = std::panic::catch_unwind(|| {
            let _guard = AssessmentReservations::acquire(&[&flag]).unwrap();
            assert!(flag.load(Ordering::SeqCst));
            panic!("fixture worker failure");
        });
        assert!(result.is_err());
        assert!(!flag.load(Ordering::SeqCst));
    }
}
