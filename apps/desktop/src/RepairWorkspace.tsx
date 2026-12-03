import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

import { useWorkspace } from "./workspace/WorkspaceContext";
import { CargoRepairChecks } from "./CargoRepairChecks";
import { RepairValidationSequence, RepairSequenceHistory } from "./RepairValidationSequence";

type AnalysisStatus = "queued" | "running" | "completed" | "failed" | "cancelled" | "interrupted";
type PlanFilter = "all" | "draft" | "approved" | "applied" | "verified" | "rejected" | "superseded";

type IndexSummary = {
  project_id: string;
  status: AnalysisStatus;
};

type SourceFileRecord = {
  id: string;
  project_id: string;
  relative_path: string;
  language: string | null;
  content_hash: string;
  byte_size: number;
  parse_state: string | null;
  is_active: boolean;
};

type RepairContextCandidate = {
  file_id: string; relative_path: string; language: string | null;
  content_hash: string; byte_size: number; score: number; reasons: string[];
};
type RepairSourceSnapshot = {
  file_id: string;
  project_id: string;
  relative_path: string;
  language: string | null;
  content_hash: string;
  byte_size: number;
  content: string;
};

type RepairFindingRecord = {
  id: string;
  project_id: string;
  analyzer_key: string | null;
  category: string;
  severity: string;
  title: string;
  status: string;
  file_id: string | null;
  source_start_line: number | null;
  source_end_line: number | null;
  last_seen: string;
};

type RepairPlanRecord = {
  id: string;
  project_id: string;
  finding_id: string | null;
  title: string;
  rationale: string;
  status: string;
  created_at: string;
  updated_at: string;
  approved_at: string | null;
  verified_at: string | null;
};

type RepairChangeRecord = {
  id: string;
  repair_id: string;
  file_id: string | null;
  relative_path: string;
  base_content_hash: string;
  proposed_content_hash: string;
  proposed_content: string;
  proposed_byte_size: number;
  created_at: string;
};

type RepairVerificationRunRecord = {
  id: string;
  repair_id: string;
  project_id: string;
  status: string;
  finding_status: string | null;
  matched_changes: number;
  mismatched_changes: number;
  missing_changes: number;
  created_at: string;
};

type RepairVerificationItemRecord = {
  run_id: string;
  change_id: string;
  state: string;
  expected_hash: string;
  observed_hash: string | null;
};

type RepairApplicationRunRecord = {
  id: string;
  repair_id: string;
  project_id: string;
  status: string;
  changes_total: number;
  changes_applied: number;
  rollback_performed: boolean;
  backup_dir_name: string;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
};

const MAX_PROPOSED_BYTES = 1_048_576;

function buildPatchPreview(before: string, after: string, maxOutputLines = 320): string {
  const beforeLines = before.split("\n");
  const afterLines = after.split("\n");
  const output: string[] = [];
  const max = Math.max(beforeLines.length, afterLines.length);

  for (let index = 0; index < max && output.length < maxOutputLines; index += 1) {
    const previous = beforeLines[index];
    const next = afterLines[index];
    if (previous === next) {
      if (output.length && output[output.length - 1] !== " … unchanged lines omitted …") {
        output.push(" … unchanged lines omitted …");
      }
      continue;
    }
    if (previous !== undefined) output.push("- " + previous);
    if (next !== undefined && output.length < maxOutputLines) output.push("+ " + next);
  }

  if (output.length >= maxOutputLines) {
    output.push("… patch preview truncated; full proposed file remains visible above …");
  }
  return output.join("\n");
}

type RepairQaValidation = {
  application_id: string; qa_plan_id: string; qa_run_id: string | null;
  manifest_sha256: string; outcome: string; rollback_status: string; detail: string;
  created_at: string; finished_at: string | null;
};
type RepairQaPlan = {
  id: string; status: string; superseded_at: string | null; blocking_reasons: string[];
  command: { program: string; args: string[]; uses_shell: boolean };
  approved_project_manifest: { sha256: string } | null;
};

export function RepairWorkspace() {
  const { projects, activeProjectId } = useWorkspace();
  const linkedProject = projects.find((item) => item.id === activeProjectId);
  const linkedProjectPath = linkedProject?.root_path;
  const [path, setPath] = useState("");
  const [projectId, setProjectId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [files, setFiles] = useState<SourceFileRecord[]>([]);
  const [findings, setFindings] = useState<RepairFindingRecord[]>([]);
  const [plans, setPlans] = useState<RepairPlanRecord[]>([]);
  const [planFilter, setPlanFilter] = useState<PlanFilter>("all");

  const [selectedPlan, setSelectedPlan] = useState<RepairPlanRecord | null>(null);
  const [changes, setChanges] = useState<RepairChangeRecord[]>([]);
  const [verificationHistory, setVerificationHistory] = useState<RepairVerificationRunRecord[]>([]);
  const [selectedVerification, setSelectedVerification] = useState<RepairVerificationRunRecord | null>(null);
  const [verificationItems, setVerificationItems] = useState<RepairVerificationItemRecord[]>([]);

  const [applicationHistory, setApplicationHistory] = useState<RepairApplicationRunRecord[]>([]);

  const [title, setTitle] = useState("");
  const [rationale, setRationale] = useState("");
  const [findingId, setFindingId] = useState("");
  const [fileId, setFileId] = useState("");
  const [source, setSource] = useState<RepairSourceSnapshot | null>(null);
  const [proposedContent, setProposedContent] = useState("");
  const [aiFiles, setAiFiles] = useState<string[]>([]);
  const [editWindows, setEditWindows] = useState<Record<string, { start_line: number; end_line: number }>>({});
  const [contextCandidates, setContextCandidates] = useState<RepairContextCandidate[]>([]);
  const [referenceFiles, setReferenceFiles] = useState<string[]>([]);
  const [aiObjective, setAiObjective] = useState("");
  const [aiConsent, setAiConsent] = useState(false);
  const [reviewed, setReviewed] = useState(false);
  const [reviewSources, setReviewSources] = useState<Record<string, RepairSourceSnapshot>>({});
  const [qaPlans, setQaPlans] = useState<RepairQaPlan[]>([]);
  const [qaPlanId, setQaPlanId] = useState("");
  const [qaEvidence, setQaEvidence] = useState<RepairQaValidation[]>([]);
  const [qaConsent, setQaConsent] = useState(false);
  const [rollbackConsent, setRollbackConsent] = useState(false);
  useEffect(() => { setQaPlans([]); setQaPlanId(""); setQaConsent(false); setRollbackConsent(false); }, [selectedPlan?.id]);

  useEffect(() => {
    setAiFiles([]);
    setEditWindows({});
    setReferenceFiles([]);
    setContextCandidates([]);
    setAiConsent(false);
  }, [projectId]);
  useEffect(() => { setReviewed(false); setReviewSources({}); }, [changes, selectedPlan?.id]);
  const allChangesReviewed = changes.length > 0 && changes.every(c => reviewSources[c.id]?.content_hash === c.base_content_hash && reviewSources[c.id]?.project_id === selectedPlan?.project_id);

  useEffect(() => {
    const params = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
    const requestedProject = params.get("project");
    if (!requestedProject || requestedProject !== activeProjectId) return;
    if (!linkedProjectPath) return;
    const project = { id: requestedProject, root_path: linkedProjectPath };
    let cancelled = false;
    setBusy(true);
    setPath(project.root_path);
    Promise.all([
      invoke<SourceFileRecord[]>("list_project_files", { projectId: project.id, search: null, limit: 500 }),
      invoke<RepairFindingRecord[]>("list_repair_candidate_findings", { projectId: project.id, status: "open", limit: 200 }),
      invoke<RepairPlanRecord[]>("list_repair_plans", { projectId: project.id, status: null, limit: 200 }),
    ]).then(([nextFiles, nextFindings, nextPlans]) => {
      if (cancelled) return;
      setProjectId(project.id);
      setFiles(nextFiles);
      setFindings(nextFindings);
      setPlans(nextPlans);
      const finding = nextFindings.find((item) => item.id === params.get("finding"));
      if (finding) {
        setFindingId(finding.id);
        setFileId(finding.file_id ?? "");
        setTitle("Fix: " + finding.title);
        setNotice("Finding linked. Review the source and create a proposal; application requires explicit approval.");
      } else {
        setNotice("Project loaded. The requested finding is unavailable or no longer open.");
      }
    }).catch((value: unknown) => { if (!cancelled) setError(String(value)); })
      .finally(() => { if (!cancelled) setBusy(false); });
    return () => { cancelled = true; };
  }, [activeProjectId, linkedProjectPath]);

  async function loadProjectData(id: string, nextFilter: PlanFilter = planFilter) {
    const status = nextFilter === "all" ? null : nextFilter;
    const [nextFiles, nextFindings, nextPlans] = await Promise.all([
      invoke<SourceFileRecord[]>("list_project_files", { projectId: id, search: null, limit: 500 }),
      invoke<RepairFindingRecord[]>("list_repair_candidate_findings", { projectId: id, status: "open", limit: 200 }),
      invoke<RepairPlanRecord[]>("list_repair_plans", { projectId: id, status, limit: 200 }),
    ]);
    setFiles(nextFiles);
    setFindings(nextFindings);
    setPlans(nextPlans);

    if (selectedPlan) {
      const refreshed = nextPlans.find((plan) => plan.id === selectedPlan.id);
      if (refreshed) {
        setSelectedPlan(refreshed);
        await loadPlanDetails(refreshed.id);
      } else if (nextFilter !== "all") {
        setSelectedPlan(null);
        setChanges([]);
        setVerificationHistory([]);
        setSelectedVerification(null);
        setVerificationItems([]);
        setApplicationHistory([]);
      }
    }
  }

  async function loadPlanDetails(repairId: string) {
    const [nextChanges, nextHistory, nextApplications, nextQaEvidence] = await Promise.all([
      invoke<RepairChangeRecord[]>("list_repair_changes", { repairId, limit: 500 }),
      invoke<RepairVerificationRunRecord[]>("repair_verification_history", { repairId, limit: 100 }),
      invoke<RepairApplicationRunRecord[]>("repair_application_history", { repairId, limit: 100 }),
      invoke<RepairQaValidation[]>("list_repair_qa_validations", { repairId }),
    ]);
    setChanges(nextChanges);
    setVerificationHistory(nextHistory);
    setApplicationHistory(nextApplications);
    setQaEvidence(nextQaEvidence);
    if (selectedVerification) {
      const refreshed = nextHistory.find((run) => run.id === selectedVerification.id);
      if (!refreshed) {
        setSelectedVerification(null);
        setVerificationItems([]);
      }
    }
  }

  async function openProject() {
    if (!path.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const index = await invoke<IndexSummary>("index_project", { path: path.trim() });
      setProjectId(index.project_id);
      setSelectedPlan(null);
      setChanges([]);
      setVerificationHistory([]);
      setSelectedVerification(null);
      setVerificationItems([]);
      setApplicationHistory([]);
      setSource(null);
      setProposedContent("");
      await loadProjectData(index.project_id);
      setNotice("Project indexed. Repair proposals will be pinned to this indexed state.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function reindexProject() {
    if (!projectId || !path.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const index = await invoke<IndexSummary>("index_project", { path: path.trim() });
      if (index.project_id !== projectId) {
        throw new Error("Re-index resolved to a different project identity.");
      }
      await loadProjectData(projectId);
      setSource(null);
      setProposedContent("");
      setNotice("Project re-indexed. Verification can now compare the persisted state with approved proposal hashes.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function discoverRepairContext() {
    if (!projectId || !aiObjective.trim()) return;
    setBusy(true); setError(null); setAiConsent(false); setContextCandidates([]);
    try {
      const candidates = await invoke<RepairContextCandidate[]>("discover_ai_repair_context", {
        projectId, objective: aiObjective.trim(), findingId: findingId || null, seedFileIds: aiFiles,
      });
      setContextCandidates(candidates);
      setNotice("Ranked indexed metadata only. Select the files you explicitly allow the local model to read and propose changes to.");
    } catch (value) { setError(String(value)); } finally { setBusy(false); }
  }

  const selectableAiFiles = [...files.filter(f => f.is_active).map(f => ({ id: f.id, relative_path: f.relative_path, content_hash: f.content_hash, byte_size: f.byte_size })), ...contextCandidates.filter(c => !files.some(f => f.id === c.file_id)).map(c => ({ id: c.file_id, relative_path: c.relative_path, content_hash: c.content_hash, byte_size: c.byte_size }))];
  const scopeIds = [...aiFiles, ...referenceFiles];
  const reviewedWindows = Object.fromEntries(aiFiles.filter(id => editWindows[id]).map(id => [id, editWindows[id]]));
  const scopeFingerprint = JSON.stringify(scopeIds.map(id => [id, aiFiles.includes(id), selectableAiFiles.find(f => f.id === id)?.content_hash, reviewedWindows[id]]));
  useEffect(() => { setAiConsent(false); }, [scopeFingerprint, findingId]);
  const scopeValid = aiFiles.length > 0 && aiFiles.length <= 4 && referenceFiles.length <= 4 && new Set(scopeIds).size === scopeIds.length && scopeIds.every(id => selectableAiFiles.some(f => f.id === id)) && aiFiles.every(id => { const f = selectableAiFiles.find(file => file.id === id); const w = reviewedWindows[id]; return !!f && f.byte_size <= MAX_PROPOSED_BYTES && (w ? Number.isSafeInteger(w.start_line) && Number.isSafeInteger(w.end_line) && w.start_line >= 1 && w.end_line >= w.start_line : f.byte_size <= 8000); }) && aiFiles.filter(id => !reviewedWindows[id]).reduce((sum, id) => sum + (selectableAiFiles.find(f => f.id === id)?.byte_size ?? 8001), 0) <= 8000;

  async function generateAiDraft() {
    if (!projectId || !aiConsent || !aiObjective.trim() || !scopeValid) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    setAiConsent(false);
    try {
      const plan = await invoke<RepairPlanRecord>("generate_ai_repair_draft", {
        projectId, findingId: findingId || null, fileIds: aiFiles, referenceFileIds: referenceFiles,
        reviewedHashes: Object.fromEntries(selectableAiFiles.filter(f => scopeIds.includes(f.id)).map(f => [f.id, f.content_hash])),
        editWindows: reviewedWindows,
        objective: aiObjective.trim(), consent: true,
      });
      setPlanFilter("all");
      await loadProjectData(projectId, "all");
      await selectPlan(plan);
      setNotice("AI draft created. Review every proposed replacement; nothing has been applied or tested.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function createPlan() {
    if (!projectId || !title.trim() || !rationale.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const plan = await invoke<RepairPlanRecord>("create_repair_plan", {
        projectId,
        findingId: findingId || null,
        title: title.trim(),
        rationale: rationale.trim(),
      });
      setSelectedPlan(plan);
      setTitle("");
      setRationale("");
      setChanges([]);
      setVerificationHistory([]);
      setSelectedVerification(null);
      setVerificationItems([]);
      setApplicationHistory([]);
      await loadProjectData(projectId);
      setSelectedPlan(plan);
      setNotice("Draft repair plan created. Add at least one full-file replacement before approval.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function selectPlan(plan: RepairPlanRecord) {
    setBusy(true);
    setChanges([]);
    setApplicationHistory([]);
    setQaEvidence([]);
    setSelectedPlan(plan);
    setSource(null);
    setProposedContent("");
    setSelectedVerification(null);
    setVerificationItems([]);
    setError(null);
    try {
      await loadPlanDetails(plan.id);
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function loadSource() {
    if (!fileId) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const snapshot = await invoke<RepairSourceSnapshot>("read_repair_source", { fileId });
      if (projectId && snapshot.project_id !== projectId) {
        throw new Error("Selected file does not belong to the current project.");
      }
      setSource(snapshot);
      setProposedContent(snapshot.content);
      setNotice("Hash-verified source loaded. Edit the full file below; unchanged content cannot be saved as a repair change.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function saveReplacement() {
    if (!selectedPlan || !fileId || !source) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await invoke<RepairChangeRecord>("add_repair_file_replacement", {
        repairId: selectedPlan.id,
        fileId,
        proposedContent,
      });
      await loadPlanDetails(selectedPlan.id);
      setNotice("Replacement proposal persisted. The repository itself was not modified.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function loadApprovedQa() {
    if (!selectedPlan) return;
    setBusy(true); setError(null); setQaConsent(false); setRollbackConsent(false); setQaPlanId("");
    try {
      const plans = await invoke<RepairQaPlan[]>("list_qa_execution_plans", { projectId: selectedPlan.project_id, limit: 100 });
      setQaPlans(plans.filter(p => p.status === "approved" && !p.superseded_at && !p.command.uses_shell && p.approved_project_manifest && !p.blocking_reasons.length));
    } catch (value) { setError(String(value)); } finally { setBusy(false); }
  }

  async function validateRepair(applicationId: string) {
    if (!selectedPlan || !qaConsent || !qaPlanId) return;
    setBusy(true); setError(null); setNotice(null); setQaConsent(false);
    try {
      const receipt = await invoke<RepairQaValidation>("validate_applied_repair", { applicationId, qaPlanId, consent: true, rollbackOnNonpass: rollbackConsent });
      if (receipt.outcome === "passed") setNotice(receipt.detail);
      else setError(receipt.detail);
      await loadPlanDetails(selectedPlan.id);
      if (projectId) await loadProjectData(projectId, "all");
    } catch (value) { setError(String(value)); } finally { setBusy(false); setRollbackConsent(false); }
  }

  async function retryRepair(applicationId: string) {
    if (!selectedPlan || !projectId) return;
    if (!window.confirm("Allow the local model to read the original selected files and bounded sandbox build, lint or test failure evidence to propose another draft? The next patch still requires separate approval.")) return;
    setBusy(true); setError(null); setNotice(null);
    try {
      const plan = await invoke<RepairPlanRecord>("retry_failed_ai_repair", { applicationId, consent: true });
      setPlanFilter("all");
      await loadProjectData(projectId, "all");
      await selectPlan(plan);
      setNotice("Corrected draft generated. Review and approve it separately before applying.");
    } catch (value) { setError(String(value)); } finally { setBusy(false); }
  }

  async function reviewReplacement(change: RepairChangeRecord) {
    if (!selectedPlan || !change.file_id) return;
    setBusy(true);
    setError(null);
    setReviewed(false);
    try {
      const snapshot = await invoke<RepairSourceSnapshot>("read_repair_source", { fileId: change.file_id });
      if (snapshot.project_id !== selectedPlan.project_id || snapshot.content_hash !== change.base_content_hash || snapshot.relative_path !== change.relative_path) {
        throw new Error("Source no longer matches the proposed base. Re-index and generate a new repair.");
      }
      setReviewSources(old => ({ ...old, [change.id]: snapshot }));
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function approvePlan() {
    if (!selectedPlan || !reviewed || !allChangesReviewed) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const plan = await invoke<RepairPlanRecord>("approve_reviewed_repair_plan", { repairId: selectedPlan.id, reviewedChanges: changes });
      setSelectedPlan(plan);
      if (projectId) await loadProjectData(projectId);
      setSelectedPlan(plan);
      await loadPlanDetails(plan.id);
      setNotice("Plan approved after base-hash recheck. Use Apply approved repair to perform the hash-verified in-product application, then re-index before verification.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function rejectPlan() {
    if (!selectedPlan) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const plan = await invoke<RepairPlanRecord>("reject_repair_plan", { repairId: selectedPlan.id });
      setSelectedPlan(plan);
      if (projectId) await loadProjectData(projectId);
      setSelectedPlan(plan);
      await loadPlanDetails(plan.id);
      setNotice("Repair plan rejected. No repository bytes were changed by CodeTwin.");
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function applyPlan() {
    if (!selectedPlan || selectedPlan.status !== "approved") return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const run = await invoke<RepairApplicationRunRecord>("apply_repair_plan", { repairId: selectedPlan.id });
      if (projectId) await loadProjectData(projectId);
      await loadPlanDetails(selectedPlan.id);
      if (run.status === "applied") {
        setNotice("Approved repair applied with hash-verified backups. Re-index the repository before verification.");
      } else {
        setError(run.error_message ?? `Repair application ended with status ${run.status}.`);
      }
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function rollbackApplication(runId: string) {
    if (!selectedPlan) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const run = await invoke<RepairApplicationRunRecord>("rollback_repair_application", { runId });
      if (projectId) await loadProjectData(projectId);
      await loadPlanDetails(selectedPlan.id);
      if (run.status === "rolled_back") {
        setNotice("Repair rollback restored the verified backup bytes. Re-index before approving or verifying another repair state.");
      } else {
        setError(run.error_message ?? `Repair rollback ended with status ${run.status}.`);
      }
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function verifyPlan(refresh = false) {
    if (!selectedPlan) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      if (refresh) {
        if (!projectId || !path.trim()) throw new Error("A linked project path is required for fresh verification.");
        const index = await invoke<IndexSummary>("index_project", { path: path.trim() });
        if (index.project_id !== projectId || index.status !== "completed") throw new Error("Re-indexing did not complete for the selected project; verification stopped.");
        const scan = await invoke<{ status: AnalysisStatus; coverage_complete: boolean }>("run_security_analysis", { projectId });
        if (scan.status !== "completed" || !scan.coverage_complete) throw new Error("Static scan coverage is incomplete; verification stopped. Review the scan evidence.");
      }
      const run = await invoke<RepairVerificationRunRecord>("verify_repair_plan", { repairId: selectedPlan.id });
      setSelectedVerification(run);
      const items = await invoke<RepairVerificationItemRecord[]>("list_repair_verification_items", { runId: run.id, limit: 500 });
      setVerificationItems(items);
      if (projectId) {
        const nextPlans = await invoke<RepairPlanRecord[]>("list_repair_plans", { projectId, status: null, limit: 200 });
        setPlans(nextPlans);
        const refreshed = nextPlans.find((plan) => plan.id === selectedPlan.id);
        if (refreshed) setSelectedPlan(refreshed);
      }
      await loadPlanDetails(selectedPlan.id);
      setSelectedVerification(run);
      setVerificationItems(items);
      setNotice(`Verification recorded: ${run.status}. Verification compares the re-indexed repository with the approved proposal hashes.`);
    } catch (value) {
      setError(String(value));
    } finally {
      setBusy(false);
    }
  }

  async function selectVerification(run: RepairVerificationRunRecord) {
    setSelectedVerification(run);
    setError(null);
    try {
      setVerificationItems(await invoke<RepairVerificationItemRecord[]>("list_repair_verification_items", { runId: run.id, limit: 500 }));
    } catch (value) {
      setVerificationItems([]);
      setError(String(value));
    }
  }

  async function changePlanFilter(next: PlanFilter) {
    setPlanFilter(next);
    if (!projectId) return;
    setError(null);
    try {
      await loadProjectData(projectId, next);
    } catch (value) {
      setError(String(value));
    }
  }

  function changeFinding(nextFindingId: string) {
    setFindingId(nextFindingId);
    const finding = findings.find((item) => item.id === nextFindingId);
    if (finding?.file_id && files.some((file) => file.id === finding.file_id)) {
      setFileId(finding.file_id);
      setSource(null);
      setProposedContent("");
    }
  }

  const proposedBytes = new TextEncoder().encode(proposedContent).length;
  const patchPreview = source && proposedContent !== source.content
    ? buildPatchPreview(source.content, proposedContent)
    : "";
  const aiPlan = selectedPlan?.title.startsWith("AI-assisted repair (attempt") ?? false;
  const usedAiAttempt = aiPlan && applicationHistory.some(run => run.repair_id === selectedPlan?.id);
  const editable = selectedPlan?.status === "draft" && !usedAiAttempt;
  const qaPassed = qaEvidence.some(e => e.outcome === "passed" && applicationHistory.some(run => run.id === e.application_id && run.status === "applied"));
  const verifiable = aiPlan ? selectedPlan?.status === "applied" && qaPassed
    : selectedPlan?.status === "approved" || selectedPlan?.status === "applied";

  return (
    <main className="standalone-workspace repair-workspace">
      <header>
        <div>
          <p className="eyebrow">HASH-VERIFIED REPAIR LAB</p>
          <h1>Verified Repair</h1>
          <p>Create reviewable full-file replacement proposals pinned to indexed hashes, apply them through the hash-verified Apply & Rollback lifecycle, and verify the re-indexed result. Repair application never executes project commands.</p>
        </div>
      </header>

      {error && <p className="error banner" role="alert">{error}</p>}
      {notice && <p className="success banner" role="status">{notice}</p>}

      <section className="panel">
        <div className="section-heading">
          <div>
            <h2>Project state</h2>
            <p>Indexing establishes the source hashes used as repair preconditions and later verification evidence.</p>
          </div>
          {projectId && <button onClick={() => void reindexProject()} disabled={busy}>Re-index repository state</button>}
        </div>
        <div className="row">
          <input aria-label="Repository path" value={path} onChange={(event) => setPath(event.target.value)} placeholder="C:\\work\\project or /home/user/project" />
          <button onClick={() => void openProject()} disabled={busy || !path.trim()}>{busy && !projectId ? "Opening…" : "Open & index"}</button>
        </div>
        {projectId && <p className="mono workspace-project-id">Project {projectId}</p>}
      </section>

      {projectId && (
        <>
          <section className="repair-layout">
            <div className="twin-column">
              <section className="panel compact">
                <div className="section-heading">
                  <div><h2>Repair plans</h2><p>{plans.length} bounded result{plans.length === 1 ? "" : "s"}</p></div>
                  <select aria-label="Repair plan status" value={planFilter} onChange={(event) => void changePlanFilter(event.target.value as PlanFilter)}>
                    <option value="all">All</option>
                    <option value="draft">Draft</option>
                    <option value="approved">Approved</option>
                    <option value="applied">Applied / finding open</option>
                    <option value="verified">Verified</option>
                    <option value="rejected">Rejected</option>
                    <option value="superseded">Superseded</option>
                  </select>
                </div>
                <div className="result-list repair-scroll-list">
                  {plans.map((plan) => (
                    <button key={plan.id} className={`result-item ${selectedPlan?.id === plan.id ? "selected" : ""}`} disabled={busy} onClick={() => void selectPlan(plan)}>
                      <strong>{plan.title}</strong>
                      <span>{plan.status}{plan.finding_id ? " · finding-linked" : ""}</span>
                      <small>{plan.updated_at}</small>
                    </button>
                  ))}
                  {!plans.length && <p className="empty">No repair plans match this filter.</p>}
                </div>
              </section>

              <section className="panel compact">
                <h2>AI-assisted repair</h2>
                <p>Choose up to four editable files, using complete files or explicit inclusive line windows in files up to 1 MiB. The model receives at most 8 KB of editable source in total, plus up to four 1 KB reference excerpts. Only reviewed lines can change in window mode.</p>
                <label>Repair objective
                  <textarea rows={4} maxLength={2000} value={aiObjective} disabled={busy} onChange={(e) => { setAiObjective(e.target.value); setContextCandidates([]); setReferenceFiles([]); setAiConsent(false); }} />
                </label>
                <button disabled={busy || !aiObjective.trim()} onClick={() => void discoverRepairContext()}>Find relevant indexed files</button>
                {contextCandidates.length > 0 && <div className="result-list">
                  <p>Ranked path, symbol and dependency hints. Suggestions do not grant permission.</p>
                  {contextCandidates.map(candidate => <div key={candidate.file_id} className="result-item static-item">
                    <strong>{candidate.relative_path}</strong>
                    <small>{candidate.language ?? "unknown"} · {candidate.byte_size} bytes · score {candidate.score}</small>
                    <small>{candidate.reasons.join("; ")}</small>
                    <button disabled={busy || (!aiFiles.includes(candidate.file_id) && (referenceFiles.includes(candidate.file_id) || aiFiles.length >= 4 || candidate.byte_size > MAX_PROPOSED_BYTES))}
                      onClick={() => { setAiFiles(old => old.includes(candidate.file_id) ? old.filter(id => id !== candidate.file_id) : [...old, candidate.file_id]); setAiConsent(false); }}>
                      {aiFiles.includes(candidate.file_id) ? "Remove edit scope" : "Select for edit scope"}
                    </button>
                    <button disabled={busy || (!referenceFiles.includes(candidate.file_id) && (aiFiles.includes(candidate.file_id) || referenceFiles.length >= 4))} onClick={() => { setReferenceFiles(old => old.includes(candidate.file_id) ? old.filter(id => id !== candidate.file_id) : [...old, candidate.file_id]); setAiConsent(false); }}>{referenceFiles.includes(candidate.file_id) ? "Remove reference" : "Reference only"}</button>
                  </div>)}
                </div>}
                <label>Source files (Ctrl/Shift to select)
                  <select multiple size={5} value={aiFiles} disabled={busy} onChange={(e) => {
                    const ids = Array.from(e.target.selectedOptions, o => o.value);
                    setAiFiles(ids);
                    setReferenceFiles(old => old.filter(id => !ids.includes(id)));
                    setAiConsent(false);
                  }}>
                    {files.filter(f => f.is_active).map(f => <option key={f.id} value={f.id}>{f.relative_path}</option>)}
                    {contextCandidates.filter(c => !files.some(f => f.id === c.file_id)).map(c => <option key={c.file_id} value={c.file_id}>{c.relative_path}</option>)}
                  </select>
                </label>
                {aiFiles.map(id => {
                  const f = selectableAiFiles.find(file => file.id === id);
                  const window = reviewedWindows[id];
                  return <div key={id} className="result-item static-item">
                    <strong>{f?.relative_path ?? id}</strong>
                    <label><input type="checkbox" checked={!!window} disabled={busy} onChange={e => {
                      setEditWindows(old => { const next = {...old}; if (e.target.checked) next[id] = { start_line: 1, end_line: 1 }; else delete next[id]; return next; }); setAiConsent(false);
                    }} /> Edit a specific line window only</label>
                    {window && <div>
                      <label>First line (inclusive)<input type="number" min={1} value={window.start_line} disabled={busy} onChange={e => { setEditWindows(old => ({ ...old, [id]: { ...window, start_line: Number(e.target.value) } })); setAiConsent(false); }} /></label>
                      <label>Last line (inclusive)<input type="number" min={1} value={window.end_line} disabled={busy} onChange={e => { setEditWindows(old => ({ ...old, [id]: { ...window, end_line: Number(e.target.value) } })); setAiConsent(false); }} /></label>
                      <p>All bytes outside the selected complete lines remain unchanged. The backend enforces the actual byte budget before inference.</p>
                    </div>}
                    {!window && (f?.byte_size ?? 0) > 8000 && <p role="status">Large source: choose a bounded line window to continue.</p>}
                  </div>;
                })}
                <label>Reference-only files<select multiple size={5} value={referenceFiles} disabled={busy} onChange={e => { setReferenceFiles(Array.from(e.target.selectedOptions, o => o.value)); setAiConsent(false); }}>{selectableAiFiles.filter(f => !aiFiles.includes(f.id)).map(f => <option key={f.id} value={f.id}>{f.relative_path}</option>)}</select></label>
                <details open><summary>Review exact inference scope</summary>{scopeIds.map(id => { const f = selectableAiFiles.find(file => file.id === id); return <p key={id}>{f?.relative_path ?? "Missing indexed file"} · {aiFiles.includes(id) ? (reviewedWindows[id] ? "editable lines " + reviewedWindows[id].start_line + "–" + reviewedWindows[id].end_line : "editable full file") : "reference only"}<small className="mono"> {f?.content_hash}</small></p>; })}</details>
                <label><input type="checkbox" checked={aiConsent} disabled={busy || !scopeValid} onChange={e => setAiConsent(e.target.checked)} /> Allow these exact indexed source hashes and roles to be sent to the configured local model for a draft only.</label>
                <button disabled={busy || !aiConsent || !aiObjective.trim() || !scopeValid} onClick={() => void generateAiDraft()}>Generate AI repair draft</button>
              </section>

              <details className="ws-tool-disclosure panel compact">
                <summary>New draft</summary>
                <label>
                  Optional open finding
                  <select value={findingId} onChange={(event) => changeFinding(event.target.value)}>
                    <option value="">No finding link</option>
                    {findings.map((finding) => (
                      <option key={finding.id} value={finding.id}>{finding.severity} · {finding.title}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Title
                  <input value={title} maxLength={512} onChange={(event) => setTitle(event.target.value)} placeholder="Replace unsafe configuration path" />
                </label>
                <label>
                  Rationale
                  <textarea value={rationale} maxLength={16384} onChange={(event) => setRationale(event.target.value)} rows={5} placeholder="Why this replacement addresses the observed evidence and what remains to verify." />
                </label>
                <button onClick={() => void createPlan()} disabled={busy || !title.trim() || !rationale.trim()}>Create draft plan</button>
              </details>
            </div>

            <div className="twin-column">
              <section className="panel compact repair-detail-panel">
                <div className="section-heading">
                  <div>
                    <h2>{selectedPlan ? selectedPlan.title : "Plan detail"}</h2>
                    <p>{selectedPlan ? `${selectedPlan.status} · ${selectedPlan.id}` : "Select or create a plan."}</p>
                  </div>
                  {selectedPlan && <span className={`status-pill status-${selectedPlan.status}`}>{selectedPlan.status}</span>}
                </div>

                {selectedPlan ? (
                  <>
                    <p>{selectedPlan.rationale}</p>
                    {usedAiAttempt && <p>Applied AI attempts are sealed. Generate a new correction after a failed test and successful rollback; do not reapply the previous attempt.</p>}
                    {selectedPlan.finding_id && <p className="mono">Finding {selectedPlan.finding_id}</p>}
                    <div className="repair-actions">
                      {editable && changes.length > 0 && <label><input type="checkbox" checked={reviewed} disabled={busy || !allChangesReviewed} onChange={e => setReviewed(e.target.checked)} /> I reviewed every full proposed replacement below and approve these exact bytes.</label>}
                      <button onClick={() => void approvePlan()} disabled={busy || !editable || !reviewed || !allChangesReviewed}>Approve reviewed replacements</button>
                      {selectedPlan.status === "approved" && <button onClick={() => { if (window.confirm("Apply the approved file replacements to this project? Verified backups will be created.")) void applyPlan(); }} disabled={busy}>Apply approved repair</button>}
                      <button className="secondary" onClick={() => void rejectPlan()} disabled={busy || !["draft", "approved", "applied"].includes(selectedPlan.status)}>Reject</button>
                      <button onClick={() => void verifyPlan(true)} disabled={busy || !verifiable}>Re-index, scan & verify</button>
                      {!aiPlan && <button className="secondary" onClick={() => void verifyPlan()} disabled={busy || !verifiable}>Verify existing indexed state</button>}
                      {aiPlan && !qaPassed && <p>AI repairs require a passing sandbox result before verification.</p>}
                    </div>
                    {selectedPlan.status === "approved" && <p className="warning banner">Apply performs a base-hash recheck, writes verified backups, and swaps only the approved full-file replacements. Re-index after application before verification.</p>}
                    {selectedPlan.status === "applied" && <p className="warning banner">Repository bytes were applied by CodeTwin. Re-index before verification; use the application history below to roll back to verified backups if needed.</p>}
                  </>
                ) : <p className="empty">No plan selected.</p>}
              </section>

              {selectedPlan && editable && !aiPlan && (
                <section className="panel compact">
                  <h2>Full-file replacement</h2>
                  <p>Loading source is read-only and requires the current bytes to match the persisted index hash.</p>
                  <label>
                    Indexed file
                    <select value={fileId} onChange={(event) => { setFileId(event.target.value); setSource(null); setProposedContent(""); }}>
                      <option value="">Select a file</option>
                      {files.map((file) => <option key={file.id} value={file.id}>{file.relative_path}</option>)}
                    </select>
                  </label>
                  <button className="secondary" onClick={() => void loadSource()} disabled={busy || !fileId}>Load hash-verified source</button>
                  {source && (
                    <>
                      <div className="repair-source-meta">
                        <span>{source.relative_path}</span>
                        <span>{source.language ?? "unknown language"}</span>
                        <span>{source.byte_size} bytes</span>
                        <span className="mono" title={source.content_hash}>{source.content_hash.slice(0, 16)}…</span>
                      </div>
                      <label>
                        Proposed full file
                        <textarea className="repair-editor" value={proposedContent} onChange={(event) => setProposedContent(event.target.value)} spellCheck={false} />
                      </label>
                      <p className={proposedBytes > MAX_PROPOSED_BYTES ? "error" : "muted"}>{proposedBytes.toLocaleString()} / {MAX_PROPOSED_BYTES.toLocaleString()} UTF-8 bytes</p>
                      {patchPreview && (
                        <details className="repair-patch-preview" open>
                          <summary>Review patch before approval</summary>
                          <p>Plain-text preview only. The base SHA-256 is still rechecked before approval and again before application.</p>
                          <pre>{patchPreview}</pre>
                        </details>
                      )}
                      <button onClick={() => void saveReplacement()} disabled={busy || proposedBytes > MAX_PROPOSED_BYTES || proposedContent === source.content}>Save replacement proposal</button>
                    </>
                  )}
                </section>
              )}
            </div>
          </section>

          {selectedPlan && (
            <section className="repair-layout lower">
              <section className="panel compact">
                <h2>Proposed changes</h2>
                <div className="result-list repair-scroll-list">
                  {changes.map((change) => (
                    <article key={change.id} className="result-item static-item">
                      <strong>{change.relative_path}</strong>
                      <span>{change.proposed_byte_size.toLocaleString()} bytes</span>
                      <small className="mono">base {change.base_content_hash} → proposed {change.proposed_content_hash}</small>
                      {editable && <button className="secondary" disabled={busy || !change.file_id} onClick={() => void reviewReplacement(change)}>Load exact base &amp; compare</button>}
                      {reviewSources[change.id] && (
                        <details open><summary>Patch preview</summary>
                          <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{buildPatchPreview(reviewSources[change.id].content, change.proposed_content)}</pre>
                          <details><summary>Complete original source</summary><pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{reviewSources[change.id].content}</pre></details>
                        </details>
                      )}
                      <details><summary>Review complete proposed source</summary><pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{change.proposed_content}</pre></details>
                    </article>
                  ))}
                  {!changes.length && <p className="empty">No replacements have been proposed.</p>}
                </div>
              </section>

              <details className="ws-tool-disclosure panel compact">
                <summary>Apply & rollback history</summary>
                <div className="result-list repair-scroll-list">
                  {applicationHistory.map((run) => (
                    <article key={run.id} className="result-item static-item">
                      <strong>{run.status}</strong>
                      <span>{run.changes_applied} / {run.changes_total} applied{run.rollback_performed ? " · rollback performed" : ""}</span>
                      <small>{run.created_at}{run.completed_at ? ` → ${run.completed_at}` : ""}</small>
                      {run.error_message && <small>{run.error_message}</small>}
                      {run.status === "applied" && <button className="secondary" onClick={() => { if (window.confirm("Restore the exact verified original files? Changed files will not be overwritten.")) void rollbackApplication(run.id); }} disabled={busy}>Rollback verified backup</button>}
                      <CargoRepairChecks key={run.id} applicationId={run.id} repairId={run.repair_id} changedPaths={changes.map(change => change.relative_path)}
                        applied={run.status === "applied" && selectedPlan?.status === "applied"}
                        rolledBack={run.status === "rolled_back"} aiPlan={aiPlan} busy={busy}
                        onBusyChange={setBusy} onUpdated={async () => { await loadPlanDetails(run.repair_id); if (projectId) await loadProjectData(projectId, "all"); }}
                        onRetry={() => void retryRepair(run.id)} />
                      {run.status === "applied" && !qaEvidence.some(e => e.application_id === run.id) && (
                        <section>
                          <p>Create and approve a fresh sandbox test plan in Testing/QA after applying the repair.</p>
                          <button className="secondary" disabled={busy} onClick={() => void loadApprovedQa()}>Load approved QA plans</button>
                          <label>QA plan<select value={qaPlanId} disabled={busy} onChange={e => { setQaPlanId(e.target.value); setQaConsent(false); setRollbackConsent(false); }}>
                            <option value="">Select approved plan</option>
                            {qaPlans.map(p => <option key={p.id} value={p.id}>{p.command.program} · {p.id}</option>)}
                          </select></label>
                          {qaPlans.filter(p => p.id === qaPlanId).map(p => <div key={p.id}>
                            <pre>{JSON.stringify([p.command.program, ...p.command.args])}</pre>
                            <small>Approved manifest: {p.approved_project_manifest?.sha256}</small>
                          </div>)}
                          <label><input type="checkbox" checked={qaConsent} disabled={busy || !qaPlanId} onChange={e => setQaConsent(e.target.checked)} /> Permit execution of this approved sandbox test plan.</label>
                          <label><input type="checkbox" checked={rollbackConsent} disabled={busy || !qaPlanId} onChange={e => setRollbackConsent(e.target.checked)} /> Restore verified backups automatically if no passing verdict is obtained.</label>
                          <button disabled={busy || !qaConsent || !qaPlanId} onClick={() => void validateRepair(run.id)}>Validate applied repair</button>
                          <RepairValidationSequence key={run.id + ":" + qaPlanId} applicationId={run.id} qaPlanId={qaPlanId} busy={busy}
                            onBusyChange={setBusy} onUpdated={async () => { await loadPlanDetails(run.repair_id); if (projectId) await loadProjectData(projectId, "all"); }} />
                        </section>
                      )}
                      <RepairSequenceHistory applicationId={run.id} busy={busy} />
                      {qaEvidence.filter(e => e.application_id === run.id).map(e => <section key={e.application_id}>
                        <strong>Sandbox outcome: {e.outcome}</strong>
                        <p>{e.detail}</p><small>QA run: {e.qa_run_id ?? "none"} · Rollback: {e.rollback_status}</small>
                        {e.outcome === "inconclusive" && <p role="status">No trusted pass. If rollback is pending, use the explicit rollback action above; never verify an interrupted test.</p>}
                        <small className="mono">Manifest: {e.manifest_sha256}</small>
                        {e.outcome === "failed" && e.rollback_status === "rolled_back" && run.status === "rolled_back" && selectedPlan?.title.startsWith("AI-assisted repair") &&
                          <button disabled={busy} onClick={() => void retryRepair(run.id)}>Generate corrected draft (re-index after rollback first)</button>}
                      </section>)}
                    </article>
                  ))}
                  {!applicationHistory.length && <p className="empty">No application runs yet.</p>}
                </div>
              </details>

              <details className="ws-tool-disclosure panel compact">
                <summary>Verification history</summary>
                <div className="result-list repair-scroll-list">
                  {verificationHistory.map((run) => (
                    <button key={run.id} className={`result-item ${selectedVerification?.id === run.id ? "selected" : ""}`} onClick={() => void selectVerification(run)}>
                      <strong>{run.status}</strong>
                      <span>{run.matched_changes} matched · {run.mismatched_changes} mismatch · {run.missing_changes} missing</span>
                      <small>{run.created_at}{run.finding_status ? ` · finding ${run.finding_status}` : ""}</small>
                    </button>
                  ))}
                  {!verificationHistory.length && <p className="empty">No verification runs yet.</p>}
                </div>
              </details>

              <section className="panel compact">
                <h2>Verification evidence</h2>
                {selectedVerification ? (
                  <div className="result-list repair-scroll-list">
                    {verificationItems.map((item) => (
                      <article key={item.change_id} className="result-item static-item">
                        <strong>{item.state}</strong>
                        <span className="mono">expected {item.expected_hash.slice(0, 20)}…</span>
                        <small className="mono">observed {item.observed_hash ? `${item.observed_hash.slice(0, 20)}…` : "missing"}</small>
                      </article>
                    ))}
                    {!verificationItems.length && <p className="empty">No per-change verification evidence returned.</p>}
                  </div>
                ) : <p className="empty">Select a verification run.</p>}
              </section>
            </section>
          )}
        </>
      )}
    </main>
  );
}
