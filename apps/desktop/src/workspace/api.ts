import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

/** Adaptive CPU performance mode. */
export type PerformanceMode = "eco" | "balanced" | "maximum";

/** Live state of the adaptive CPU scheduler, mirrored from the backend. */
export interface PerformanceStatus {
  mode: PerformanceMode;
  mode_label: string;
  target_percent: number;
  logical_cores: number;
  worker_limit: number;
  inference_threads: number;
  inference_threads_running: number;
  process_cpu_percent: number;
  throttling: boolean;
  cpu_monitoring_supported: boolean;
}

import type {
  AppPreferences,
  GuidedActivityRecord,
  GuidedFixPreparation,
  GuidedPlanItemRecord,
  GuidedRetestRecord,
  GuidedRiskGraph,
  GuidedScanComparison,
  GuidedSecurityPrepareRequest,
  GuidedSecurityScorecard,
  GuidedSecuritySessionRecord,
  GuidedSourceCandidate,
  FixEligibilityAssessment,
  IndexSummary,
  MultiFindingOverlap,
  PatchReview,
  RepairSourceSnapshot,
  LanguageServerConfig,
  LanguageServerKind,
  ProjectOverview,
  ProjectProfile,
  QaArtifactRecord,
  QaDiscoveryRunRecord,
  QaFrameworkSummary,
  SecurityFindingRecord,
  SecurityRemediationBeforeAfterItem,
  SecurityRemediationCampaignCreate,
  SecurityRemediationCampaignEventRecord,
  SecurityRemediationCampaignFindingRecord,
  SecurityRemediationCampaignRecord,
  SecurityRemediationCampaignSummary,
  SecurityRemediationDebtView,
  SecurityRemediationRegressionTracking,
  SecurityRemediationRelationshipRecord,
  SecurityRemediationRollbackAssessment,
  SecurityFixApplicationResult,
  SecurityFixAttemptRecord,
  SecurityFixEventRecord,
  SecurityFixPreparation,
  SecurityFixValidationRecord,
  SecurityFixValidationRun,
  SecurityRunRecord,
  SourceFileRecord,
  SourceRouteRecord,
  SymbolRecord,
  SystemStatusEntry,
  WebsiteRecord,
  WorkspaceActivity,
  WorkspaceSearchResult,
  WorkspaceSummary,
  WebEndpointRecord,
  WebEvidenceRecord,
  WebFindingFilter,
  WebFindingRecord,
  WebScanRecord,
  WebScanStartRequest,
  WebSourceEndpointLinkRecord,
} from "./types";

export type ImportStage = "selecting" | "discovering" | "indexing" | "security" | "testing";

export const workspaceApi = {
  prepareNetworkAssessment(request: import("./security/NetworkAssessmentPanel").NetworkAssessmentRequest) {
    return invoke<import("./security/NetworkAssessmentPanel").NetworkAssessmentRun>(
      "prepare_network_assessment", { request });
  },
  approveNetworkAssessment(id: string) {
    return invoke<import("./security/NetworkAssessmentPanel").NetworkAssessmentRun>(
      "approve_network_assessment", { id });
  },
  runNetworkAssessment(id: string) {
    return invoke<import("./security/NetworkAssessmentPanel").NetworkAssessmentRun>(
      "run_network_assessment", { id });
  },
  cancelNetworkAssessment(id: string) {
    return invoke<import("./security/NetworkAssessmentPanel").NetworkAssessmentRun>(
      "cancel_network_assessment", { id });
  },
  listNetworkAssessments(limit = 30) {
    return invoke<import("./security/NetworkAssessmentPanel").NetworkAssessmentRun[]>(
      "list_network_assessments", { limit });
  },
  getNetworkAssessment(id: string) {
    return invoke<import("./security/NetworkAssessmentPanel").NetworkAssessmentRun>(
      "get_network_assessment", { id });
  },
  networkAssessmentEvidenceReport(id: string) {
    return invoke<string>("network_assessment_evidence_report", { id });
  },
  listGoDispatchAudit(id: string) {
    return invoke<{ id: number; position: number; role: string; verdict: string;
      ready: string[]; reason: string; created_at: string }[]>("list_go_dispatch_audit", { id });
  },
  prepareAutomatedSecurityFlow(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AutomatedSecurityFlow>(
      "prepare_automated_security_flow", { id });
  },
  getAutomatedSecurityFlow(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AutomatedSecurityFlow | null>(
      "get_automated_security_flow", { id });
  },
  approveAutomatedSecurityFlow(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AutomatedSecurityFlow>(
      "approve_automated_security_flow", { id });
  },
  getAutomatedFlowFollowup(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AdaptiveFlowFollowup | null>(
      "get_automated_flow_followup", { id });
  },
  suggestAutomatedFlowFollowup(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AdaptiveFlowFollowup | null>(
      "suggest_automated_flow_followup", { id });
  },
  listApprovedFlowQueue() {
    return invoke<import("./pages/NativeAgentsPage").ApprovedFlowQueueItem[]>(
      "list_approved_flow_queue");
  },
  enqueueApprovedSecurityFlow(id: string) {
    return invoke<import("./pages/NativeAgentsPage").ApprovedFlowQueueItem>(
      "enqueue_approved_security_flow", { id });
  },
  removeQueuedSecurityFlow(id: string) {
    return invoke<import("./pages/NativeAgentsPage").ApprovedFlowQueueItem[]>(
      "remove_queued_security_flow", { id });
  },
  runApprovedSecurityFlowQueue() {
    return invoke<import("./pages/NativeAgentsPage").ApprovedFlowQueueItem[]>(
      "run_approved_security_flow_queue");
  },
  runAutomatedSecurityFlow(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AutomatedSecurityFlow>(
      "run_automated_security_flow", { id });
  },
  runNativeGoReview(id: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("run_native_go_review", { id });
  },
  goSecurityDispatchPreview(id: string) {
    return invoke<{ ready: string[]; waiting: string[]; running: string[]; terminal: boolean; reason: string }>(
      "go_security_dispatch_preview", { id });
  },
  goSecurityReadiness() {
    return invoke<{ configured: boolean; detail: string }>("go_security_engine_readiness");
  },
  refineGoSecurityTaskPlan(projectId: string, current: import("./pages/NativeAgentsPage").NativeTaskProposal,
    operations: { op: "add" | "remove" | "modify"; role: string; objective?: string }[]) {
    return invoke<import("./pages/NativeAgentsPage").NativeTaskProposal>(
      "refine_go_security_task_plan", { projectId, current, operations });
  },
  suggestGoSecurityTaskPlan(projectId: string, objective: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeTaskProposal>(
      "suggest_go_security_task_plan", { projectId, objective });
  },
  suggestNativeTaskPlan(projectId: string, objective: string, consent: boolean) {
    return invoke<import("./pages/NativeAgentsPage").NativeTaskProposal>("suggest_native_task_plan", {
      projectId, objective, consent,
    });
  },
  createNativeTaskReview(projectId: string, objective: string, maxFiles: number, budgetSeconds: number,
    proposal: import("./pages/NativeAgentsPage").NativeTaskProposal) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("create_native_task_review", {
      projectId, objective, maxFiles, budgetSeconds, proposal,
    });
  },
  nativeTaskSchedule(id: string) {
    return invoke<{ batches: string[][]; max_parallel: number }>("native_task_schedule", { id });
  },
  createNativeAgentReview(projectId: string, objective: string, maxFiles: number, budgetSeconds: number, roles: string[]) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("create_native_agent_review", { projectId, objective, maxFiles, budgetSeconds, roles });
  },
  listNativeAgentReviews(projectId: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun[]>("list_native_agent_reviews", { projectId });
  },
  listNativeActionReceipts(id: string) {
    return invoke<{ position: number; role: string; status: string;
      result_sha256: string | null; started_at: string; finished_at: string | null }[]>(
      "list_native_action_receipts", { id });
  },
  getNativeAgentReview(id: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("native_agent_review", { id });
  },
  approveNativeAgentReview(id: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("approve_native_agent_review", { id });
  },
  runNativeAgentReview(id: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("run_native_agent_review", { id });
  },
  cancelNativeAgentReview(id: string) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentRun>("cancel_native_agent_review", { id });
  },
  nativeDelegationGraph(id: string) {
    return invoke<import("./pages/NativeAgentsPage").DelegationGraph>("native_delegation_graph", { id });
  },
  searchNativeKnowledge(projectId: string, query: string, limit = 12) {
    return invoke<import("./pages/NativeAgentsPage").KnowledgeNode[]>("search_native_knowledge", {
      projectId, query, limit,
    });
  },
  nativeKnowledgeGraph(projectId: string, id: string) {
    return invoke<import("./pages/NativeAgentsPage").KnowledgeGraph>("native_knowledge_graph", { projectId, id });
  },
  clearNativeKnowledge(projectId: string) {
    return invoke<number>("clear_native_knowledge", { projectId });
  },
  nativeIsolatedScanReadiness() {
    return invoke<{ configured: boolean; detail: string }>("native_isolated_scan_readiness");
  },
  runNativeIsolatedScan(id: string, authorized: boolean) {
    return invoke<import("./pages/NativeAgentsPage").IsolatedScanReceipt>("run_native_isolated_scan", { id, authorized });
  },
  nativeWorkerAudit(id: string) {
    return invoke<import("./pages/NativeAgentsPage").WorkerAuditRecord[]>("native_worker_audit", { id });
  },
  workerCleanupHoldCount() {
    return invoke<number>("worker_cleanup_hold_count");
  },
  verifyWorkerCleanup(confirmed: boolean) {
    return invoke<number>("verify_worker_cleanup", { confirmed });
  },
  inspectAuthorizedDns(scope: {
    authorized: boolean;
    hostname: string;
    allowed_hostnames: string[];
    allowed_addresses: string[];
  }) {
    return invoke<{ hostname: string; addresses: string[]; note: string }>("inspect_authorized_dns", { scope });
  },
  networkInspectionHistory() {
    return invoke<{
      id: number;
      target_ip: string;
      scope_sha256: string;
      status: string;
      ports_requested: number;
      ports_tested: number;
      result_sha256: string | null;
      failure_code: string | null;
      started_at: string;
      finished_at: string | null;
      inspection: { target: string; observations: { port: number; state: string; elapsed_ms: number }[]; tested_ports: number; note: string } | null;
    }[]>("list_authorized_network_inspections");
  },
  inspectAuthorizedNetworkServices(scope: {
    authorized: boolean;
    target: string;
    allowed_addresses: string[];
    ports: number[];
    timeout_ms: number;
  }) {
    return invoke<{
      target: string;
      observations: { port: number; state: string; elapsed_ms: number }[];
      tested_ports: number;
      note: string;
    }>("inspect_authorized_network_services", { scope });
  },
  nativeNeuralReadiness() {
    return invoke<{ configured: boolean; detail: string }>("native_neural_readiness");
  },
  probeNativeNeuralProvider() {
    return invoke<{ model: string; dimensions: number; latency_ms: number; normalized: boolean }>("probe_native_neural_provider");
  },
  indexNativeNeuralMemory(id: string, consent: boolean) {
    return invoke<number>("index_native_neural_memory", { id, consent });
  },
  searchNativeNeuralMemory(projectId: string, query: string, limit: number, consent: boolean) {
    return invoke<import("./pages/NativeAgentsPage").NeuralMatch[]>("search_native_neural_memory", {
      projectId, query, limit, consent,
    });
  },
  reasonNativeKnowledgeGraph(projectId: string, id: string, position: number) {
    return invoke<import("./pages/NativeAgentsPage").GraphInference>("reason_native_knowledge_graph", {
      projectId, id, position,
    });
  },
  nativeAgentHandoffs(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AgentHandoff[]>("list_native_agent_handoffs", { id });
  },
  verifyNativeAgentRun(id: string) {
    return invoke<import("./pages/NativeAgentsPage").AgentVerification>("verify_native_agent_run", { id });
  },
  auditNativeEvidenceHistory(projectId: string, limit = 100, beforeRowid: string | null = null) {
    return invoke<import("./pages/NativeAgentsPage").HistoricalEvidenceAudit>(
      "audit_native_evidence_history", { projectId, limit, beforeRowid },
    );
  },
  prepareNativeReviewAttestation(id: string) {
    return invoke<import("./pages/NativeAgentsPage").PreparedReviewEvidence>(
      "prepare_native_review_attestation", { id },
    );
  },
  assembleNativeReviewAttestation(id: string, signatureHex: string, trustedPublicKeyHex: string) {
    return invoke<import("./pages/NativeAgentsPage").SignedReviewEvidence>(
      "assemble_native_review_attestation", { id, signatureHex, trustedPublicKeyHex },
    );
  },
  verifyNativeReviewAttestation(bundleJson: string, trustedPublicKeyHex: string) {
    return invoke<string>("verify_native_review_attestation", { bundleJson, trustedPublicKeyHex });
  },
  verifyNativeReviewWithSignerPolicy(bundleJson: string, trustedPolicyJson: string) {
    return invoke<[string, number]>("verify_native_review_with_signer_policy", {
      bundleJson, trustedPolicyJson,
    });
  },
  prepareNativeSignerPolicyRequest(policyJson: string) {
    return invoke<{ policy: unknown; payload_hex: string; payload_sha256_hex: string }>(
      "prepare_native_signer_policy_request", { policyJson },
    );
  },
  verifyNativeReviewWithSignedSignerPolicy(
    bundleJson: string,
    signedPolicyJson: string,
    trustedAuthorityPublicKeyHex: string,
    minimumRevision: string,
    independentlyPinnedPolicySha256Hex: string,
  ) {
    return invoke<[string, number]>("verify_native_review_with_signed_signer_policy", {
      bundleJson, signedPolicyJson, trustedAuthorityPublicKeyHex, minimumRevision,
      independentlyPinnedPolicySha256Hex,
    });
  },
  checkNativeSignerPolicyRotation(
    previousSignedPolicyJson: string,
    replacementSignedPolicyJson: string,
    trustedAuthorityPublicKeyHex: string,
    currentMinimumRevision: string,
    independentlyPinnedPreviousSha256Hex: string,
    independentlyPinnedReplacementSha256Hex: string,
  ) {
    return invoke<number>("check_native_signer_policy_rotation", {
      previousSignedPolicyJson, replacementSignedPolicyJson,
      trustedAuthorityPublicKeyHex, currentMinimumRevision,
      independentlyPinnedPreviousSha256Hex, independentlyPinnedReplacementSha256Hex,
    });
  },
  nativeAgentReport(id: string) {
    return invoke<string>("native_agent_report", { id });
  },
  listNativeAgentMemory(projectId: string, query = "", limit = 50) {
    return invoke<import("./pages/NativeAgentsPage").NativeAgentMemory[]>("list_native_agent_memory", { projectId, query, limit });
  },
  clearNativeAgentMemory(projectId: string) {
    return invoke<number>("clear_native_agent_memory", { projectId });
  },
  nativeModelReadiness() {
    return invoke<{ configured: boolean; detail: string }>("native_model_readiness");
  },
  nativeAgentInsight(id: string) {
    return invoke<{ run_id: string; content: string; created_at: string } | null>("native_agent_insight", { id });
  },
  suggestNativeAgentRoles(projectId: string, objective: string, consent: boolean) {
    return invoke<{ roles: string[]; rationale: string }>("suggest_native_agent_roles", {
      projectId, objective, consent,
    });
  },
  interpretNativeAgentReview(id: string, consent: boolean) {
    return invoke<{ run_id: string; content: string; created_at: string }>("interpret_native_agent_review", { id, consent });
  },
  planDeepScan(projectId: string) {
    return invoke<import("./types").DeepScanStatus>("plan_deep_scan", { projectId });
  },
  deepScanStatus(projectId: string) {
    return invoke<import("./types").DeepScanStatus | null>("deep_scan_status", { projectId });
  },
  deepScanEvents(id: string, afterSeq = 0) {
    return invoke<import("./types").DeepScanEvent[]>("deep_scan_events", { id, afterSeq });
  },
  runDeepScan(id: string) {
    return invoke<import("./types").DeepScanStatus>("run_deep_scan", { id });
  },
  pauseDeepScan(id: string) {
    return invoke<import("./types").DeepScanStatus>("pause_deep_scan", { id });
  },
  cancelDeepScan(id: string) {
    return invoke<import("./types").DeepScanStatus>("cancel_deep_scan", { id });
  },
  assessmentJobs(projectId: string) {
    return invoke<import("./types").AssessmentJob[]>("list_assessment_jobs", { projectId });
  },
  createAssessmentPlan(projectId: string, tools: string[], maxFiles: number, budgetSeconds: number) {
    return invoke<import("./types").AssessmentJob>("create_assessment_plan", { request: { project_id: projectId, tools, max_files: maxFiles, budget_seconds: budgetSeconds } });
  },
  runAssessment(id: string) {
    return invoke<import("./types").AssessmentJob>("run_assessment_job", { id });
  },
  cancelAssessment(id: string) {
    return invoke<void>("cancel_assessment_job", { id });
  },
  securityTools(projectId: string | null) {
    return invoke<import("./types").CatalogTool[]>("list_security_tools", { projectId });
  },
  securityToolRuns(projectId: string | null, limit = 20) {
    return invoke<import("./types").CatalogRunSummary[]>("recent_security_tool_runs", { projectId, limit });
  },
  gitPrepareCommit(projectId: string, request: import("./types").GitCommitRequest) {
    return invoke<import("./types").GitCommitPreview>("git_prepare_selected_commit", { projectId, request });
  },
  gitApplyCommit(projectId: string, request: import("./types").GitCommitRequest, expectedDigest: string) {
    return invoke<import("./types").GitCommitReceipt>("git_apply_selected_commit", { projectId, request, expectedDigest });
  },
  gitPublishCommit(projectId: string, target: import("./types").GitPublishTarget, token: string) {
    return invoke<import("./types").GitPublishReceipt>("git_publish_commit", { projectId, target, token });
  },
  gitOpenDraftPr(projectId: string, target: import("./types").GitPublishTarget, base: string, title: string, body: string, token: string) {
    return invoke<string>("git_open_draft_pr", { projectId, target, base, title, body, token });
  },
  gitCreateBranch(projectId: string, branch: string, expectedHead: string) {
    return invoke<{ branch: string; head: string }>("git_create_reviewed_branch", { projectId, branch, expectedHead });
  },
  gitStatus(projectId: string) {
    return invoke<import("./types").GitReviewStatus>("git_review_status", { projectId });
  },
  gitFile(projectId: string, path: string) {
    return invoke<import("./types").GitFileReview>("git_review_file", { projectId, path });
  },
  listProjects(search: string | null = null, limit = 250) {
    return invoke<ProjectOverview[]>("list_projects", { search, limit });
  },
  removeProject(projectId: string) {
    return invoke<boolean>("remove_project", { projectId });
  },
  listWebsites(search: string | null = null, limit = 250) {
    return invoke<WebsiteRecord[]>("list_websites", { search, limit });
  },
  addWebsite(url: string, displayName: string, projectId: string | null) {
    return invoke<WebsiteRecord>("add_website", {
      input: {
        url,
        display_name: displayName.trim() || null,
        project_id: projectId,
      },
    });
  },
  checkWebsite(websiteId: string) {
    return invoke<WebsiteRecord>("check_website", { websiteId });
  },
  removeWebsite(websiteId: string) {
    return invoke<boolean>("remove_website", { websiteId });
  },
  summary() {
    return invoke<WorkspaceSummary>("workspace_summary");
  },
  recentActivity(limit = 20) {
    return invoke<WorkspaceActivity[]>("recent_activity", { limit });
  },
  systemStatus() {
    return invoke<SystemStatusEntry[]>("system_status");
  },
  search(query: string, limit = 24) {
    return invoke<WorkspaceSearchResult[]>("search_workspace", { query, limit });
  },
  preferences() {
    return invoke<AppPreferences>("get_app_preferences");
  },
  savePreferences(preferences: AppPreferences) {
    return invoke<AppPreferences>("save_app_preferences", { preferences });
  },
  discoverProject(path: string) {
    return invoke<ProjectProfile>("discover_project", { path });
  },
  // `excludeDirs` omitted (undefined) => reuse the project's remembered skip-list
  // (re-index / rebuild). An array (even empty) is an explicit selection from the
  // import popup and is remembered on the project.
  indexProject(path: string, fullRebuild = false, excludeDirs?: string[]) {
    return invoke<IndexSummary>(
      "index_project",
      excludeDirs === undefined ? { path, fullRebuild } : { path, fullRebuild, excludeDirs },
    );
  },
  cancelIndex() {
    return invoke<boolean>("cancel_project_index");
  },
  indexCheckpoint(projectId: string) {
    return invoke<import("./types").IndexCheckpoint | null>("project_index_checkpoint", { projectId });
  },
  indexHistory(projectId: string, limit = 20) {
    return invoke<import("./types").IndexRunRecord[]>("index_history", { projectId, limit });
  },
  listIndexedFilePage(
    projectId: string,
    search: string | null = null,
    cursor: import("./types").FilePageCursor | null = null,
    pageSize = 250,
  ) {
    return invoke<import("./types").FilePage>("list_indexed_file_page", { projectId, search, cursor, pageSize });
  },
  listFiles(projectId: string, search: string | null = null, limit = 500) {
    return invoke<SourceFileRecord[]>("list_project_files", { projectId, search, limit });
  },
  listFileSymbols(fileId: string, limit = 500) {
    return invoke<SymbolRecord[]>("list_file_symbols", { fileId, limit });
  },
  searchSymbols(projectId: string, query: string, kind: string | null = null, limit = 500) {
    return invoke<SymbolRecord[]>("search_symbols", {
      projectId,
      search: {
        query,
        mode: "substring",
        kind,
        language: null,
        file: null,
        qualified_only: false,
        limit,
      },
    });
  },
  runSecurity(projectId: string) {
    return invoke("run_security_analysis", { projectId });
  },
  securityReviews(projectId: string, findingId: string | null = null, limit = 500) {
    return invoke<import("./types").SecurityFindingReview[]>("list_security_finding_reviews", { projectId, findingId, limit });
  },
  reviewSecurityFinding(projectId: string, findingId: string, expectedRunId: string, expectedContentHash: string | null, verdict: import("./types").SecurityFindingReview["verdict"], note: string) {
    return invoke<import("./types").SecurityFindingReview>("review_security_finding", { projectId, findingId, expectedRunId, expectedContentHash, verdict, note });
  },
  securityFindings(projectId: string, status: string | null = null, limit = 500) {
    return invoke<SecurityFindingRecord[]>("list_security_findings", { projectId, status, limit });
  },
  readSourceFile(projectId: string, relativePath: string) {
    return invoke<{ relative_path: string; text: string; line_count: number; byte_size: number; truncated: boolean }>(
      "read_source_file",
      { projectId, relativePath },
    );
  },
  listFileFindings(projectId: string, relativePath: string) {
    return invoke<{ line_start: number; line_end: number; severity: string; category: string; title: string; description: string; cwe: string | null; status: string }[]>(
      "list_file_findings",
      { projectId, relativePath },
    );
  },
  detectAgentHardware() {
    return invoke<string>("detect_agent_hardware");
  },
  downloadAgentModel(repo: string, file: string) {
    return invoke<string>("download_agent_model", { repo, file });
  },
  cancelAgentDownload(file: string) {
    return invoke<void>("cancel_agent_download", { file });
  },
  agentModelsStatus() {
    return invoke<string>("agent_models_status");
  },
  downloadAgentDataset(url: string, file: string) {
    return invoke<string>("download_agent_dataset", { url, file });
  },
  cancelAgentDatasetDownload(file: string) {
    return invoke<void>("cancel_agent_dataset_download", { file });
  },
  agentDatasetsStatus() {
    return invoke<string>("agent_datasets_status");
  },
  agentRuntimeStatus() {
    return invoke<{ runtime_present: boolean; connected: boolean; port: number; model: string | null }>(
      "agent_runtime_status",
    );
  },
  ensureAgentRuntime() {
    return invoke<string>("ensure_agent_runtime");
  },
  agentConnect(file: string) {
    return invoke<{ runtime_present: boolean; connected: boolean; port: number; model: string | null }>(
      "agent_connect",
      { file },
    );
  },
  agentDisconnect() {
    return invoke<void>("agent_disconnect");
  },
  agentProbe(prompt: string) {
    return invoke<string>("agent_probe", { prompt });
  },
  agentReviewFile(projectId: string, relativePath: string) {
    return invoke<{ findings: { line: number; severity: string; cwe: string; title: string; fix: string }[]; line_count: number }>(
      "agent_review_file",
      { projectId, relativePath },
    );
  },
  agentChat(projectId: string, messages: { role: "user" | "assistant"; content: string }[], context?: string) {
    return invoke<string>("agent_chat", { projectId, messages, context: context ?? null });
  },
  // Adaptive CPU scheduler: live state and mode switching.
  performanceStatus() {
    return invoke<PerformanceStatus>("performance_status");
  },
  performanceModeGet() {
    return invoke<PerformanceStatus>("performance_mode_get");
  },
  performanceModeSet(mode: PerformanceMode) {
    return invoke<PerformanceStatus>("performance_mode_set", { mode });
  },
  flaggedFiles(projectId: string) {
    return invoke<{ relative_path: string; findings: number; top_severity: string }[]>(
      "list_flagged_files",
      { projectId },
    );
  },
  securityHistory(projectId: string, limit = 50) {
    return invoke<SecurityRunRecord[]>("security_history", { projectId, limit });
  },
  runSecretScan(projectId: string) {
    return invoke<import("./types").SecretScanSummary>("run_secret_scan", { projectId });
  },
  secretFindings(projectId: string, status: string | null, limit = 500) {
    return invoke<import("./types").SecretFindingRecord[]>("list_secret_findings", { projectId, status, limit });
  },
  secretScanHistory(projectId: string, limit = 20) {
    return invoke<import("./types").SecretScanRunRecord[]>("secret_scan_history", { projectId, limit });
  },
  runSecretHistoryScan(projectId: string, maxCommits: number) {
    return invoke<import("./types").SecretHistorySummary>("run_secret_history_scan", { projectId, maxCommits });
  },
  secretHistoryFindings(projectId: string, status: string | null, limit = 500) {
    return invoke<import("./types").SecretHistoryFindingRecord[]>("list_secret_history_findings", { projectId, status, limit });
  },
  secretHistoryRuns(projectId: string, limit = 20) {
    return invoke<import("./types").SecretHistoryRunRecord[]>("secret_history_runs", { projectId, limit });
  },
  runDependencyAudit(
    projectId: string,
    mode: import("./types").AdvisoryMode,
    offlineDirectory: string | null,
    networkConsent: boolean,
  ) {
    return invoke<import("./types").DependencyAuditSummary>("run_dependency_audit", {
      projectId,
      mode,
      offlineDirectory,
      networkConsent,
    });
  },
  dependencyFindings(projectId: string, status: string | null, limit = 1000) {
    return invoke<import("./types").DependencyFindingRecord[]>("list_dependency_findings", { projectId, status, limit });
  },
  dependencyInventory(projectId: string, limit = 5000) {
    return invoke<import("./types").DependencyRecord[]>("list_dependency_inventory", { projectId, limit });
  },
  dependencyAuditHistory(projectId: string, limit = 20) {
    return invoke<import("./types").DependencyAuditRunRecord[]>("dependency_audit_history", { projectId, limit });
  },
  datasetBenchmarkStatus(datasetsRoot: string | null) {
    return invoke<import("./types").DatasetBenchmarkStatus>("dataset_benchmark_status", { datasetsRoot });
  },
  runDatasetBenchmark(datasetsRoot: string | null, datasetIds: string[], split: string, maxSamples: number) {
    return invoke<import("./types").BenchmarkRunSummary>("run_dataset_benchmark", {
      datasetsRoot,
      datasetIds,
      split,
      maxSamples,
    });
  },
  datasetBenchmarks() {
    return invoke<import("./types").BenchmarkRunSummary[]>("list_dataset_benchmarks");
  },
  exportDatasetBenchmark(runId: string, format: import("./types").BenchmarkReportFormat, path: string) {
    return invoke<string>("export_dataset_benchmark", { runId, format, path });
  },
  async pickDatasetDirectory(): Promise<string | null> {
    const selected = await open({ directory: true, multiple: false, title: "Choose the installed OpenMindAI Dataset directory" });
    return typeof selected === "string" ? selected : null;
  },
  exportDependencySbom(projectId: string, path: string) {
    return invoke<{ path: string; components: number; vulnerabilities: number }>("export_dependency_sbom", { projectId, path });
  },
  async chooseSbomPath(): Promise<string | null> {
    const selected = await save({
      title: "Export CycloneDX SBOM",
      defaultPath: "codetwin-sbom.cdx.json",
      filters: [{ name: "CycloneDX JSON", extensions: ["json"] }],
    });
    return typeof selected === "string" ? selected : null;
  },
  async pickAdvisoryDirectory(): Promise<string | null> {
    const selected = await open({ directory: true, multiple: false, title: "Choose an extracted OSV advisory directory" });
    return typeof selected === "string" ? selected : null;
  },
  runQaDiscovery(projectId: string) {
    return invoke("run_qa_discovery", { projectId });
  },
  qaArtifacts(projectId: string, limit = 500) {
    return invoke<QaArtifactRecord[]>("list_qa_artifacts", {
      projectId,
      activeOnly: false,
      framework: null,
      limit,
    });
  },
  qaFrameworks(projectId: string) {
    return invoke<QaFrameworkSummary[]>("list_qa_frameworks", { projectId });
  },
  qaHistory(projectId: string, limit = 50) {
    return invoke<QaDiscoveryRunRecord[]>("qa_discovery_history", { projectId, limit });
  },
  qaExecutionAvailability() {
    return invoke<import("./types").QaExecutionAvailability>("qa_execution_availability");
  },
  createQaExecutionPlan(
    projectId: string,
    request: import("./types").QaTestExecutionRequest,
    toolchain: import("./types").QaTrustedToolchain,
    policy: import("./types").QaSandboxPolicy,
  ) {
    return invoke<import("./types").QaExecutionPlanRecord>("create_qa_execution_plan", {
      projectId,
      request,
      toolchain,
      policy,
    });
  },
  approveQaExecutionPlan(planId: string) {
    return invoke<import("./types").QaExecutionPlanRecord>("approve_qa_execution_plan", { planId });
  },
  qaExecutionPlans(projectId: string, limit = 50) {
    return invoke<import("./types").QaExecutionPlanRecord[]>("list_qa_execution_plans", {
      projectId,
      limit,
    });
  },
  qaExecutionRuns(projectId: string, limit = 50) {
    return invoke<import("./types").QaExecutionRunRecord[]>("list_qa_execution_runs", {
      projectId,
      limit,
    });
  },
  runQaExecutionPlan(planId: string) {
    return invoke<import("./types").QaExecutionRunRecord>("run_qa_execution_plan", { planId });
  },
  qaToolchainSha256(path: string) {
    return invoke<string>("qa_toolchain_sha256", { path });
  },
  cancelQaExecution() {
    return invoke<boolean>("cancel_qa_execution");
  },
  prepareGuidedSecurityTest(request: GuidedSecurityPrepareRequest) {
    return invoke<GuidedSecuritySessionRecord>("prepare_guided_security_test", { request });
  },
  approveGuidedSecurityPlan(sessionId: string) {
    return invoke<GuidedSecuritySessionRecord>("approve_guided_security_plan", { sessionId });
  },
  getGuidedSecuritySession(sessionId: string) {
    return invoke<GuidedSecuritySessionRecord | null>("get_guided_security_session", { sessionId });
  },
  listGuidedSecuritySessions(projectId: string | null = null, limit = 100) {
    return invoke<GuidedSecuritySessionRecord[]>("list_guided_security_sessions", { projectId, limit });
  },
  listGuidedSecurityPlanItems(sessionId: string, limit = 1000) {
    return invoke<GuidedPlanItemRecord[]>("list_guided_security_plan_items", { sessionId, limit });
  },
  listGuidedSecurityActivity(sessionId: string, limit = 500) {
    return invoke<GuidedActivityRecord[]>("list_guided_security_activity", { sessionId, limit });
  },
  correlateGuidedSecuritySources(findingId: string, limit = 5) {
    return invoke<GuidedSourceCandidate[]>("correlate_guided_security_sources", { findingId, limit });
  },
  guidedSecurityScorecard(sessionId: string) {
    return invoke<GuidedSecurityScorecard>("guided_security_scorecard", { sessionId });
  },
  guidedSecurityRiskGraph(sessionId: string) {
    return invoke<GuidedRiskGraph>("guided_security_risk_graph", { sessionId });
  },
  compareGuidedSecurityScans(sessionId: string | null, previousScanId: string, currentScanId: string) {
    return invoke<GuidedScanComparison>("compare_guided_security_scans", {
      sessionId,
      previousScanId,
      currentScanId,
    });
  },
  prepareGuidedSecurityFix(findingId: string) {
    return invoke<GuidedFixPreparation>("prepare_guided_security_fix", { findingId });
  },
  retestGuidedSecurityFinding(findingId: string, primaryAuth: import("./types").WebAuthContext, secondaryAuth: import("./types").WebAuthContext | null) {
    return invoke<GuidedRetestRecord>("retest_guided_security_finding", {
      request: {
        finding_id: findingId,
        primary_auth: primaryAuth,
        secondary_auth: secondaryAuth,
      },
    });
  },
  listGuidedSecurityRetestCandidates(sessionId: string, limit = 500) {
    return invoke<string[]>("list_guided_security_retest_candidates", { sessionId, limit });
  },
  listGuidedSecurityRetests(findingId: string, limit = 50) {
    return invoke<GuidedRetestRecord[]>("list_guided_security_retests", { findingId, limit });
  },
  createSecurityRemediationCampaign(input: SecurityRemediationCampaignCreate) {
    return invoke<SecurityRemediationCampaignRecord>("create_security_remediation_campaign", { input });
  },
  analyzeSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("analyze_security_remediation_campaign", { campaignId });
  },
  approveSecurityRemediationCampaignPlan(campaignId: string, expectedPlanHash: string) {
    return invoke<SecurityRemediationCampaignRecord>("approve_security_remediation_campaign_plan", {
      campaignId,
      expectedPlanHash,
    });
  },
  startSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("start_security_remediation_campaign", { campaignId });
  },
  pauseSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("pause_security_remediation_campaign", { campaignId });
  },
  resumeSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("resume_security_remediation_campaign", { campaignId });
  },
  cancelSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("cancel_security_remediation_campaign", { campaignId });
  },
  syncSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("sync_security_remediation_campaign", { campaignId });
  },
  beginSecurityRemediationCampaignCompletionVerification(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>(
      "begin_security_remediation_campaign_completion_verification",
      { campaignId },
    );
  },
  finalizeSecurityRemediationCampaignCompletionVerification(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>(
      "finalize_security_remediation_campaign_completion_verification",
      { campaignId },
    );
  },
  completeSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord>("complete_security_remediation_campaign", { campaignId });
  },
  skipSecurityRemediationCampaignFinding(campaignId: string, findingId: string, reason: string) {
    return invoke<SecurityRemediationCampaignFindingRecord>("skip_security_remediation_campaign_finding", {
      campaignId,
      findingId,
      reason,
    });
  },
  getSecurityRemediationCampaign(campaignId: string) {
    return invoke<SecurityRemediationCampaignRecord | null>("get_security_remediation_campaign", { campaignId });
  },
  listSecurityRemediationCampaigns(projectId: string | null = null, limit = 100) {
    return invoke<SecurityRemediationCampaignRecord[]>("list_security_remediation_campaigns", {
      projectId,
      limit,
    });
  },
  listSecurityRemediationCampaignFindings(campaignId: string) {
    return invoke<SecurityRemediationCampaignFindingRecord[]>("list_security_remediation_campaign_findings", {
      campaignId,
    });
  },
  listSecurityRemediationCampaignRelationships(campaignId: string) {
    return invoke<SecurityRemediationRelationshipRecord[]>("list_security_remediation_campaign_relationships", {
      campaignId,
    });
  },
  listSecurityRemediationCampaignEvents(campaignId: string, limit = 500) {
    return invoke<SecurityRemediationCampaignEventRecord[]>("list_security_remediation_campaign_events", {
      campaignId,
      limit,
    });
  },
  securityRemediationCampaignSummary(campaignId: string) {
    return invoke<SecurityRemediationCampaignSummary>("security_remediation_campaign_summary", { campaignId });
  },
  securityRemediationCampaignBeforeAfter(campaignId: string) {
    return invoke<SecurityRemediationBeforeAfterItem[]>("security_remediation_campaign_before_after", {
      campaignId,
    });
  },
  securityRemediationCampaignRegressionTracking(campaignId: string) {
    return invoke<SecurityRemediationRegressionTracking[]>("security_remediation_campaign_regression_tracking", {
      campaignId,
    });
  },
  assessSecurityRemediationCampaignRollback(campaignId: string, findingId: string) {
    return invoke<SecurityRemediationRollbackAssessment>("assess_security_remediation_campaign_rollback", {
      campaignId,
      findingId,
    });
  },
  rollbackSecurityRemediationCampaignFix(
    campaignId: string,
    findingId: string,
    expectedAttemptId: string,
  ) {
    return invoke<SecurityFixApplicationResult>("rollback_security_remediation_campaign_fix", {
      campaignId,
      findingId,
      expectedAttemptId,
    });
  },

  securityRemediationCampaignDebt(campaignId: string) {
    return invoke<SecurityRemediationDebtView>("security_remediation_campaign_debt", { campaignId });
  },
  evaluateSecurityFixEligibility(findingId: string) {
    return invoke<FixEligibilityAssessment>("evaluate_security_fix_eligibility", { findingId });
  },
  prepareSecurityFix(findingId: string, allowAdditionalAttempt = false) {
    return invoke<SecurityFixPreparation>("prepare_security_fix", {
      findingId,
      allowAdditionalAttempt,
    });
  },
  generateSecurityFixPatch(attemptId: string) {
    return invoke<PatchReview>("generate_security_fix_patch", { attemptId });
  },
  proposeSecurityFixReplacement(attemptId: string, fileId: string, proposedContent: string) {
    return invoke<PatchReview>("propose_security_fix_replacement", {
      attemptId,
      fileId,
      proposedContent,
    });
  },
  reviewSecurityFix(attemptId: string) {
    return invoke<PatchReview>("review_security_fix", { attemptId });
  },
  approveSecurityFix(attemptId: string, expectedPatchHash: string, acceptCaution: boolean) {
    return invoke<SecurityFixAttemptRecord>("approve_security_fix", {
      attemptId,
      expectedPatchHash,
      acceptCaution,
    });
  },
  getSecurityFixAttempt(attemptId: string) {
    return invoke<SecurityFixAttemptRecord | null>("get_security_fix_attempt", { attemptId });
  },
  listSecurityFixAttempts(findingId: string, limit = 20) {
    return invoke<SecurityFixAttemptRecord[]>("list_security_fix_attempts", { findingId, limit });
  },
  listSecurityFixValidation(attemptId: string, limit = 200) {
    return invoke<SecurityFixValidationRecord[]>("list_security_fix_validation", { attemptId, limit });
  },
  listSecurityFixEvents(attemptId: string, limit = 200) {
    return invoke<SecurityFixEventRecord[]>("list_security_fix_events", { attemptId, limit });
  },
  analyzeSecurityFixOverlap(findingIds: string[]) {
    return invoke<MultiFindingOverlap>("analyze_security_fix_overlap", { findingIds });
  },
  applySecurityFix(attemptId: string) {
    return invoke<SecurityFixApplicationResult>("apply_security_fix", { attemptId });
  },
  rollbackSecurityFix(attemptId: string) {
    return invoke<SecurityFixApplicationResult>("rollback_security_fix", { attemptId });
  },
  runSecurityFixValidation(attemptId: string) {
    return invoke<SecurityFixValidationRun>("run_security_fix_validation", { attemptId });
  },
  readRepairSource(fileId: string) {
    return invoke<RepairSourceSnapshot>("read_repair_source", { fileId });
  },
  languageServers() {
    return invoke<LanguageServerConfig[]>("list_language_server_configs");
  },
  saveLanguageServer(config: LanguageServerConfig) {
    return invoke("set_language_server_config", { config });
  },
  removeLanguageServer(kind: LanguageServerKind) {
    return invoke<boolean>("remove_language_server_config", { kind });
  },
  startWebSecurityScan(request: WebScanStartRequest) {
    return invoke<WebScanRecord>("start_web_security_scan", { request });
  },
  startResumableWebDiscovery(request: WebScanStartRequest) {
    return invoke<WebScanRecord>("start_resumable_web_discovery", { request });
  },
  getResumableWebDiscovery(scanId: string) {
    return invoke<import("./types").WebDiscoveryStatus | null>("get_resumable_web_discovery", { scanId });
  },
  listResumableWebInventory(scanId: string, cursor: string | null, limit = 100) {
    return invoke<import("./types").WebInventoryPage>("list_resumable_web_inventory", { scanId, cursor, limit });
  },
  pauseResumableWebDiscovery(scanId: string) {
    return invoke<import("./types").WebDiscoveryStatus>("pause_resumable_web_discovery", { scanId });
  },
  resumeResumableWebDiscovery(scanId: string, reauthorized: boolean) {
    return invoke<import("./types").WebDiscoveryStatus>("resume_resumable_web_discovery", { scanId, reauthorized });
  },
  cancelResumableWebDiscovery(scanId: string) {
    return invoke<import("./types").WebDiscoveryStatus>("cancel_resumable_web_discovery", { scanId });
  },
  cancelWebSecurityScan(scanId: string) {
    return invoke<boolean>("cancel_web_security_scan", { scanId });
  },
  getWebSecurityScan(scanId: string) {
    return invoke<WebScanRecord | null>("get_web_security_scan", { scanId });
  },
  getWebSecurityCoverage(scanId: string) {
    return invoke<import("./types").WebScanCoverageRecord | null>("get_web_security_coverage", { scanId });
  },
  listWebSecurityScans(websiteId: string | null = null, projectId: string | null = null, limit = 100) {
    return invoke<WebScanRecord[]>("list_web_security_scans", { websiteId, projectId, limit });
  },
  listWebSecurityEndpoints(scanId: string, limit = 500) {
    return invoke<WebEndpointRecord[]>("list_web_security_endpoints", { scanId, limit });
  },
  listSourceRoutes(projectId: string, limit = 500) {
    return invoke<SourceRouteRecord[]>("list_source_routes", { projectId, limit });
  },
  listWebSourceEndpointLinks(scanId: string, limit = 500) {
    return invoke<WebSourceEndpointLinkRecord[]>("list_web_source_endpoint_links", { scanId, limit });
  },
  listWebSecurityFindings(scanId: string, filter: WebFindingFilter, limit = 500) {
    return invoke<WebFindingRecord[]>("list_web_security_findings", { scanId, filter, limit });
  },
  listWebSecurityEvidence(findingId: string, limit = 50) {
    return invoke<WebEvidenceRecord[]>("list_web_security_evidence", { findingId, limit });
  },
  updateWebSecurityFindingStatus(findingId: string, status: string) {
    return invoke<boolean>("update_web_security_finding_status", { findingId, status });
  },
  generateWebSecurityReport(scanId: string, format: "markdown" | "json") {
    return invoke<string>("generate_web_security_report", { scanId, format });
  },
  exportWebSecurityReport(scanId: string, format: "markdown" | "json", path: string) {
    return invoke<string>("export_web_security_report", { scanId, format, path });
  },
  exportFullWebSecurityJsonl(scanId: string, path: string) {
    return invoke<string>("export_full_web_security_jsonl", { scanId, path });
  },
};

export function validateWebsiteUrl(value: string): string | null {
  const raw = value.trim();
  if (!raw) return "Enter a website URL.";
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return "Enter a valid absolute URL, including https:// or http://.";
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return "Only http:// and https:// URLs are supported.";
  }
  if (!parsed.hostname) return "The URL must contain a host.";
  if (parsed.username || parsed.password) return "URLs containing credentials are not accepted.";
  return null;
}

export async function chooseProjectFolder(): Promise<string | null> {
  const selected = await open({
    directory: true,
    multiple: false,
    title: "Add CodeTwin Project Folder",
  });
  return typeof selected === "string" ? selected : null;
}

export async function importProjectPath(
  path: string,
  preferences: AppPreferences,
  onStage?: (stage: ImportStage) => void,
  excludeDirs: string[] = [],
): Promise<{ profile: ProjectProfile; index: IndexSummary; postImportErrors: string[] }> {
  const normalizedPath = path.trim();
  if (!normalizedPath) throw new Error("Choose a project folder first.");

  onStage?.("discovering");
  const profile = await workspaceApi.discoverProject(normalizedPath);
  onStage?.("indexing");
  const index = await workspaceApi.indexProject(normalizedPath, false, excludeDirs);

  const postImportErrors: string[] = [];
  // Static security analysis is no longer run on import; the on-device AI agent
  // review (Account → Setup Agent, or Workspace "Scan now") is the review path.
  if (preferences.auto_discover_tests_on_import) {
    onStage?.("testing");
    try {
      await workspaceApi.runQaDiscovery(index.project_id);
    } catch (error) {
      postImportErrors.push("QA discovery: " + String(error));
    }
  }
  return { profile, index, postImportErrors };
}


export async function chooseWebSecurityReportPath(
  format: "markdown" | "json" | "jsonl",
): Promise<string | null> {
  const extension = format === "json" ? "json" : format === "jsonl" ? "jsonl" : "md";
  const selected = await save({
    title: "Export CodeTwin Security Report",
    defaultPath: "codetwin-security-report." + extension,
    filters: [{
      name: format === "json" ? "JSON report" : format === "jsonl" ? "Full JSON Lines report" : "Markdown report",
      extensions: [extension],
    }],
  });
  return typeof selected === "string" ? selected : null;
}

export async function chooseBenchmarkReportPath(
  format: import("./types").BenchmarkReportFormat,
): Promise<string | null> {
  const extension = format === "markdown" ? "md" : format;
  const names = { html: "HTML report", markdown: "Markdown report", json: "JSON report" } as const;
  const selected = await save({
    title: "Save CodeTwin Benchmark Report",
    defaultPath: "codetwin-benchmark-report." + extension,
    filters: [{ name: names[format], extensions: [extension] }],
  });
  return typeof selected === "string" ? selected : null;
}
