import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

import {
  chooseProjectFolder,
  importProjectPath,
  workspaceApi,
  type ImportStage,
} from "./api";
import { buildGuidedRequests, guidedConfigFor } from "./security/guidedSecurityModel";
import type {
  AppPreferences,
  GuidedSecuritySessionRecord,
  ProjectOverview,
  ProjectIndexProgress,
  SystemStatusEntry,
  WebsiteRecord,
  WorkspaceActivity,
  WorkspaceSummary,
} from "./types";

export type Operation = {
  kind: "project-import" | "security" | "testing";
  stage: string;
  importStage?: ImportStage | "persisting" | "completed";
  percent?: number | null;
  processed?: number;
  total?: number | null;
  discovered?: number;
  currentFile?: string | null;
} | null;
type Toast = { tone: "success" | "error" | "info"; message: string } | null;
export type TargetMode = "local" | "web";

/** False when the UI runs in a plain browser (e.g. the Vite dev server) instead of the Tauri window. */
export const DESKTOP_BACKEND = isTauri();

// Both keys predate the shell-level toggle (Start page choice and the workspace
// terminal source); keep writing both so either reader stays consistent.
const MODE_KEY = "codetwin.targetMode";
const SOURCE_WEB_KEY = "codetwin.workspace.sourceWeb";

function readTargetMode(): TargetMode {
  try {
    const sourceWeb = window.localStorage.getItem(SOURCE_WEB_KEY);
    if (sourceWeb !== null) return sourceWeb === "1" ? "web" : "local";
    return window.localStorage.getItem(MODE_KEY) === "web" ? "web" : "local";
  } catch {
    return "local";
  }
}

function writeTargetMode(mode: TargetMode) {
  try {
    window.localStorage.setItem(MODE_KEY, mode);
    window.localStorage.setItem(SOURCE_WEB_KEY, mode === "web" ? "1" : "0");
  } catch { /* storage unavailable */ }
}

type WorkspaceContextValue = {
  /** Local codebase vs. live web target; drives shell navigation and the workspace layout. */
  targetMode: TargetMode;
  setTargetMode: (mode: TargetMode) => void;
  projects: ProjectOverview[];
  websites: WebsiteRecord[];
  summary: WorkspaceSummary;
  activity: WorkspaceActivity[];
  systemStatus: SystemStatusEntry[];
  preferences: AppPreferences;
  activeProjectId: string | null;
  activeProject: ProjectOverview | null;
  loading: boolean;
  operation: Operation;
  toast: Toast;
  websiteComposerOpen: boolean;
  setWebsiteComposerOpen: (open: boolean) => void;
  setActiveProjectId: (id: string) => void;
  setToast: (toast: Toast) => void;
  refreshWorkspace: () => Promise<void>;
  pickAndImportProject: () => Promise<void>;
  /** Path chosen for import and awaiting the "skip folders" prompt, or null. */
  importExcludePrompt: string | null;
  /** Finish the pending import, skipping the given folder names. */
  confirmImportWithExcludes: (excludeDirs: string[]) => Promise<void>;
  /** Dismiss the pending import prompt without importing. */
  cancelImportPrompt: () => void;
  reindexProject: (project: ProjectOverview, fullRebuild?: boolean) => Promise<void>;
  removeProject: (project: ProjectOverview) => Promise<void>;
  addWebsite: (url: string, name: string, projectId: string | null) => Promise<WebsiteRecord>;
  checkWebsite: (website: WebsiteRecord) => Promise<void>;
  removeWebsite: (website: WebsiteRecord) => Promise<void>;
  runSecurity: (projectId?: string | null) => Promise<void>;
  runQaDiscovery: (projectId?: string | null) => Promise<void>;
  scanWebNow: (website: WebsiteRecord) => Promise<GuidedSecuritySessionRecord>;
  savePreferences: (preferences: AppPreferences) => Promise<void>;
};

const defaults: WorkspaceSummary = { project_count: 0, website_count: 0, active_agents: 0, security_scan_count: 0 };
const defaultPreferences: AppPreferences = {
  display_name: "Local User",
  theme: "system",
  auto_run_security_on_import: false,
  auto_discover_tests_on_import: false,
};

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);
const ACTIVE_PROJECT_KEY = "codetwin.workspace.activeProjectId";

function readActiveProjectId(): string | null {
  try {
    return window.localStorage.getItem(ACTIVE_PROJECT_KEY);
  } catch {
    return null;
  }
}

function writeActiveProjectId(id: string | null): void {
  try {
    if (id) window.localStorage.setItem(ACTIVE_PROJECT_KEY, id);
    else window.localStorage.removeItem(ACTIVE_PROJECT_KEY);
  } catch {
    // Local storage is a convenience cache; backend state remains authoritative.
  }
}

function stageLabel(stage: ImportStage): string {
  switch (stage) {
    case "selecting": return "Selecting project folder…";
    case "discovering": return "Validating and discovering project…";
    case "indexing": return "Building persistent source index…";
    case "security": return "Running configured static security analysis…";
    case "testing": return "Discovering test evidence…";
  }
}

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const [projects, setProjects] = useState<ProjectOverview[]>([]);
  const [websites, setWebsites] = useState<WebsiteRecord[]>([]);
  const [summary, setSummary] = useState<WorkspaceSummary>(defaults);
  const [activity, setActivity] = useState<WorkspaceActivity[]>([]);
  const [systemStatus, setSystemStatus] = useState<SystemStatusEntry[]>([]);
  const [preferences, setPreferences] = useState<AppPreferences>(defaultPreferences);
  const [activeProjectId, setActiveProjectIdState] = useState<string | null>(readActiveProjectId);
  const [loading, setLoading] = useState(true);
  const [operation, setOperation] = useState<Operation>(null);
  useEffect(() => {
    if (!DESKTOP_BACKEND) return;
    let disposed = false;
    let stop: (() => void) | null = null;
    void listen<ProjectIndexProgress>("project-index://progress", (event) => {
      const payload = event.payload;
      setOperation((current) => {
        if (!current || current.kind !== "project-import") return current;
        if (current.importStage === "security" || current.importStage === "testing") return current;
        const stage = payload.phase === "discovering"
          ? "Discovering eligible source files…"
          : payload.phase === "indexing"
            ? "Indexing source files…"
            : payload.phase === "persisting"
              ? "Saving persistent project index…"
              : "Project index saved";
        return {
          ...current, stage, importStage: payload.phase,
          percent: payload.percent,
          processed: payload.files_processed,
          discovered: payload.files_discovered,
          total: payload.files_total,
          currentFile: payload.current_file,
        };
      });
    }).then((unlisten) => {
      if (disposed) unlisten();
      else stop = unlisten;
    }).catch((error) => {
      // Indexing still runs if the display channel is unavailable.
      // Do not fabricate a percentage to compensate.
      console.warn("Project index progress stream unavailable", error);
    });
    return () => { disposed = true; stop?.(); };
  }, []);
  const [toast, setToastState] = useState<Toast>(null);
  // Outside the Tauri window every command fails with the same "reading 'invoke'"
  // TypeError; the preview notice explains it once instead of repeating raw errors.
  const setToast = useCallback((next: Toast) => {
    if (!DESKTOP_BACKEND && next?.tone === "error") return;
    setToastState(next);
  }, []);
  const [websiteComposerOpen, setWebsiteComposerOpen] = useState(false);
  const [targetMode, setTargetModeState] = useState<TargetMode>(readTargetMode);
  const setTargetMode = useCallback((mode: TargetMode) => {
    setTargetModeState(mode);
    writeTargetMode(mode);
  }, []);

  const refreshWorkspace = useCallback(async () => {
    const [nextProjects, nextWebsites, nextSummary, nextActivity, nextSystem, nextPreferences] = await Promise.all([
      workspaceApi.listProjects(),
      workspaceApi.listWebsites(),
      workspaceApi.summary(),
      workspaceApi.recentActivity(30),
      workspaceApi.systemStatus(),
      workspaceApi.preferences(),
    ]);
    // Keep the last in-memory project list during a transient backend refresh so
    // switching menus cannot render the workspace empty.
    setProjects((currentProjects) => nextProjects.length > 0 ? nextProjects : currentProjects);
    setWebsites(nextWebsites);
    setSummary(nextSummary);
    setActivity(nextActivity);
    setSystemStatus(nextSystem);
    setPreferences(nextPreferences);
    // The workspace opens clean every time: never auto-select a project on load.
    // A project becomes active only when the operator opens one (from the Projects
    // menu or the workspace's "Previous projects" list) or imports a new folder.
    // An already-active, still-valid project is kept across in-session refreshes.
    setActiveProjectIdState((current) => {
      const remembered = current ?? readActiveProjectId();
      if (remembered && (nextProjects.length === 0 || nextProjects.some((project) => project.id === remembered))) {
        writeActiveProjectId(remembered);
        return remembered;
      }
      return current;
    });
  }, []);

  useEffect(() => {
    if (!DESKTOP_BACKEND) {
      setToastState({ tone: "info", message: "Browser preview: the desktop backend is not connected. Start CodeTwin with npm run tauri:dev to load projects and run scans." });
      setLoading(false);
      return;
    }
    void refreshWorkspace()
      .catch((error) => setToast({ tone: "error", message: String(error) }))
      .finally(() => setLoading(false));
  }, [refreshWorkspace, setToast]);

  useEffect(() => {
    document.documentElement.dataset.theme = preferences.theme;
  }, [preferences.theme]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4600);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const activeProject = useMemo(
    () => projects.find((project) => project.id === activeProjectId) ?? null,
    [activeProjectId, projects],
  );

  const setActiveProjectId = useCallback((id: string) => {
    if (projects.some((project) => project.id === id)) {
      setActiveProjectIdState(id);
      writeActiveProjectId(id);
    }
  }, [projects]);

  // Import is two steps: pick the folder, then prompt for folders to skip (so a
  // Laravel `vendor` or a JS `node_modules` is never indexed). The actual import
  // runs in `confirmImportWithExcludes` once the operator confirms the prompt.
  const [importExcludePrompt, setImportExcludePrompt] = useState<string | null>(null);

  const pickAndImportProject = useCallback(async () => {
    const path = await chooseProjectFolder();
    if (!path) return;
    setImportExcludePrompt(path);
  }, []);

  const cancelImportPrompt = useCallback(() => setImportExcludePrompt(null), []);

  const confirmImportWithExcludes = useCallback(async (excludeDirs: string[]) => {
    const path = importExcludePrompt;
    if (!path) return;
    setImportExcludePrompt(null);
    setOperation({ kind: "project-import", stage: stageLabel("selecting"), importStage: "selecting", percent: null });
    try {
      const result = await importProjectPath(path, preferences, (stage) => {
        setOperation({ kind: "project-import", stage: stageLabel(stage), importStage: stage, percent: null });
      }, excludeDirs);
      await refreshWorkspace();
      setActiveProjectIdState(result.index.project_id);
      const { files_scanned, skipped_files, parse_errors } = result.index.delta;
      setToast(result.postImportErrors.length
        ? {
            tone: "error",
            message: "Project indexed, but configured post-import work did not complete: " + result.postImportErrors.join("; "),
          }
        : skipped_files > 0 || parse_errors > 0
          ? {
              tone: "info",
              message: `Project added: ${files_scanned.toLocaleString()} source files considered; ${skipped_files} skipped, ${parse_errors} parse errors. Inspect Index History for incomplete coverage.`,
            }
          : {
              tone: "success",
              message: `Project indexed successfully: ${files_scanned.toLocaleString()} eligible source files considered.`,
            });
    } catch (error) {
      setToast({ tone: "error", message: "Project import failed: " + String(error) });
    } finally {
      setOperation(null);
    }
  }, [importExcludePrompt, preferences, refreshWorkspace]);

  const reindexProject = useCallback(async (project: ProjectOverview, fullRebuild = false) => {
    setOperation({ kind: "project-import", stage: (fullRebuild ? "Rebuilding " : "Re-indexing ") + project.display_name + "…", importStage: "indexing", percent: null });
    try {
      const result = await workspaceApi.indexProject(project.root_path, fullRebuild);
      await refreshWorkspace();
      setToast({ tone: "success", message: `${fullRebuild ? "Full rebuild" : "Incremental index"} completed: ${result.delta.files_added} added, ${result.delta.files_modified} modified, ${result.delta.files_unchanged} unchanged, ${result.delta.files_deleted} deleted. ${result.delta.skipped_files} skipped; ${result.delta.parse_errors} parse errors.` });
    } catch (error) {
      setToast({ tone: "error", message: "Re-index failed: " + String(error) });
    } finally {
      setOperation(null);
    }
  }, [refreshWorkspace]);

  const removeProject = useCallback(async (project: ProjectOverview) => {
    await workspaceApi.removeProject(project.id);
    await refreshWorkspace();
    setToast({ tone: "success", message: "Removed " + project.display_name + " from CodeTwin." });
  }, [refreshWorkspace]);

  const addWebsite = useCallback(async (url: string, name: string, projectId: string | null) => {
    const website = await workspaceApi.addWebsite(url, name, projectId);
    await refreshWorkspace();
    setToast({ tone: "success", message: "Website added. Availability checks remain explicit." });
    return website;
  }, [refreshWorkspace]);

  const checkWebsite = useCallback(async (website: WebsiteRecord) => {
    try {
      await workspaceApi.checkWebsite(website.id);
      await refreshWorkspace();
      setToast({ tone: "success", message: "Availability refreshed for " + website.display_name + "." });
    } catch (error) {
      setToast({ tone: "error", message: "Website check failed: " + String(error) });
      throw error;
    }
  }, [refreshWorkspace]);

  const removeWebsite = useCallback(async (website: WebsiteRecord) => {
    await workspaceApi.removeWebsite(website.id);
    await refreshWorkspace();
    setToast({ tone: "success", message: "Website removed from CodeTwin." });
  }, [refreshWorkspace]);

  // Explicit local static scan; separate from the on-device AI review.
  const runSecurity = useCallback(async (projectId?: string | null) => {
    const id = projectId ?? activeProjectId;
    if (!id || operation) return;
    setOperation({ kind: "security", stage: "Running static security analysis…" });
    try {
      await workspaceApi.runSecurity(id);
      await refreshWorkspace();
      setToast({ tone: "success", message: "Static analysis finished. Review scan coverage and findings." });
    } catch (error) {
      setToast({ tone: "error", message: "Security analysis failed: " + String(error) });
    } finally {
      setOperation(null);
    }
  }, [activeProjectId, operation, refreshWorkspace, setToast]);

  const runQaDiscovery = useCallback(async (projectId?: string | null) => {
    const id = projectId ?? activeProjectId;
    if (!id) throw new Error("Choose a project before discovering test evidence.");
    setOperation({ kind: "testing", stage: "Discovering test evidence…" });
    try {
      await workspaceApi.runQaDiscovery(id);
      await refreshWorkspace();
      setToast({ tone: "success", message: "QA evidence discovery completed." });
    } catch (error) {
      setToast({ tone: "error", message: "QA discovery failed: " + String(error) });
    } finally {
      setOperation(null);
    }
  }, [activeProjectId, refreshWorkspace]);


  // One-click web scan: build a conservative authorized-production plan, prepare the
  // guided session, and approve it. Authorization is confirmed by the caller's popup.
  const scanWebNow = useCallback(async (website: WebsiteRecord) => {
    setOperation({ kind: "security", stage: "Preparing authorized web assessment…" });
    try {
      const config = guidedConfigFor(website.url, "authorized_production", "standard");
      config.scope.authorization_confirmed = true;
      const { prepare, execution } = buildGuidedRequests({
        websiteId: website.id,
        projectId: website.project_id,
        environment: "authorized_production",
        testingDepth: "standard",
        authMode: "none",
        config,
        primaryCookie: "", primaryBearer: "", primaryHeaders: "",
        secondaryCookie: "", secondaryBearer: "", secondaryHeaders: "",
      });
      let session = await workspaceApi.prepareGuidedSecurityTest(prepare);
      if (session.status === "awaiting_approval") {
        setOperation({ kind: "security", stage: "Approving authorized scope…" });
        session = await workspaceApi.approveGuidedSecurityPlan(session.id);
      }
      // Execute the approved plan. This creates the scan, links it to the guided session
      // (approved → running) and runs the checks in the background; activity events and
      // critical findings then stream into the unified workspace terminal. The backend's
      // assert_execution_allowed gate still enforces the approved, authorized scope.
      if (session.status === "approved") {
        setOperation({ kind: "security", stage: "Running authorized web checks…" });
        execution.guided_session_id = session.id;
        await workspaceApi.startWebSecurityScan(execution);
        session = (await workspaceApi.getGuidedSecuritySession(session.id)) ?? session;
      }
      await refreshWorkspace();
      setToast({ tone: "success", message: "Web assessment running — live progress streams in the workspace terminal." });
      return session;
    } catch (error) {
      setToast({ tone: "error", message: "Could not start web scan: " + String(error) });
      throw error;
    } finally {
      setOperation(null);
    }
  }, [refreshWorkspace]);

  const savePreferences = useCallback(async (next: AppPreferences) => {
    try {
      const saved = await workspaceApi.savePreferences(next);
      setPreferences(saved);
      setToast({ tone: "success", message: "Settings saved." });
    } catch (error) {
      setToast({ tone: "error", message: "Could not save settings: " + String(error) });
    }
  }, []);

  const value = useMemo<WorkspaceContextValue>(() => ({
    targetMode,
    setTargetMode,
    projects,
    websites,
    summary,
    activity,
    systemStatus,
    preferences,
    activeProjectId,
    activeProject,
    loading,
    operation,
    toast,
    websiteComposerOpen,
    setWebsiteComposerOpen,
    setActiveProjectId,
    setToast,
    refreshWorkspace,
    pickAndImportProject,
    importExcludePrompt,
    confirmImportWithExcludes,
    cancelImportPrompt,
    reindexProject,
    removeProject,
    addWebsite,
    checkWebsite,
    removeWebsite,
    runSecurity,
    runQaDiscovery,
    scanWebNow,
    savePreferences,
  }), [
    targetMode, setTargetMode, projects, websites, summary, activity, systemStatus, preferences, activeProjectId, activeProject,
    loading, operation, toast, websiteComposerOpen, setActiveProjectId, refreshWorkspace,
    pickAndImportProject, importExcludePrompt, confirmImportWithExcludes, cancelImportPrompt,
    reindexProject, removeProject, addWebsite, checkWebsite, removeWebsite,
    runSecurity, runQaDiscovery, scanWebNow, savePreferences,
  ]);

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useWorkspace(): WorkspaceContextValue {
  const value = useContext(WorkspaceContext);
  if (!value) throw new Error("useWorkspace must be used within WorkspaceProvider");
  return value;
}
