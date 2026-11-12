import { useEffect, useRef, useState } from "react";

import { workspaceApi } from "./api";
import type { DeepScanStatus } from "./types";

const TERMINAL = new Set(["verified", "partial", "failed", "cancelled"]);

/**
 * A full-inventory queue is not the same as full vulnerability verification.
 * The worker automatically assigns native SAST to every bounded chunk.
 * Unsupported, changed or unreadable files stay visible as coverage gaps.
 */
export function DeepScanPanel({ projectId }: { projectId: string }) {
  const [run, setRun] = useState<DeepScanStatus | null>(null);
  const [starting, setStarting] = useState(false);
  const [action, setAction] = useState<"pause" | "cancel" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const workerActive = useRef(false);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    setRun(null);
    setError(null);

    async function refresh() {
      try {
        const latest = await workspaceApi.deepScanStatus(projectId);
        if (!cancelled) {
          setRun(latest);
          setError(null);
        }
        if (!cancelled) {
          timer = setTimeout(() => void refresh(), latest?.status === "running" ||
            latest?.status === "finalizing" ? 650 : 2400);
        }
      } catch (cause) {
        if (!cancelled) {
          setError(String(cause));
          timer = setTimeout(() => void refresh(), 4000);
        }
      }
    }
    void refresh();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [projectId]);

  async function start() {
    if (workerActive.current || starting) return;
    workerActive.current = true;
    setStarting(true);
    setError(null);
    try {
      const planned = run && (run.status === "paused" || run.status === "planned")
        ? run : await workspaceApi.planDeepScan(projectId);
      setRun(planned);
      // Tauri executes in a dedicated worker while the view polls independently.
      setStarting(false);
      const completed = await workspaceApi.runDeepScan(planned.id);
      setRun(completed);
    } catch (cause) {
      setError(String(cause));
    } finally {
      workerActive.current = false;
      setStarting(false);
    }
  }

  async function control(type: "pause" | "cancel") {
    if (!run || action) return;
    setAction(type);
    setError(null);
    try {
      const updated = type === "pause"
        ? await workspaceApi.pauseDeepScan(run.id)
        : await workspaceApi.cancelDeepScan(run.id);
      setRun(updated);
    } catch (cause) {
      setError(String(cause));
    } finally {
      setAction(null);
    }
  }

  const done = run?.processed_files ?? 0;
  const total = run?.total_files ?? 0;
  const fraction = total > 0 ? Math.min(100, Math.floor((done / total) * 100)) : 0;
  const verified = run?.status === "verified";
  const active = run?.status === "running" || run?.status === "finalizing";
  const eligible = !run || TERMINAL.has(run.status) || run.status === "planned" ||
    run.status === "paused";

  return (
    <section className="ws-detail-section" aria-label="Full-project passive security scan">
      <h3>Full-project scan queue</h3>
      <p className="ws-form-help">
        Automatically assigns native SAST to every inventoried file in small, durable chunks.
        This checks source code without executing the project. AI-agent verification and
        unsupported languages are separate coverage dimensions.
      </p>
      {error && <p className="ws-warning-box" role="alert">{error}</p>}
      {run ? (
        <>
          <dl className="ws-detail-grid">
            <dt>Run state</dt>
            <dd><strong>{run.status === "verified" ? "Verified native SAST" :
              run.status === "partial" ? "Partial coverage" :
              run.status === "finalizing" ? "Persisting findings…" : run.status}</strong></dd>
            <dt>Native agent</dt><dd>Native SAST · {run.completed_chunks.toLocaleString()} / {run.total_chunks.toLocaleString()} chunks</dd>
            <dt>Files processed</dt><dd>{done.toLocaleString()} / {total.toLocaleString()}</dd>
            <dt>Analyzed</dt><dd>{run.analyzed_files.toLocaleString()}</dd>
            <dt>Unsupported</dt><dd>{run.unsupported_files.toLocaleString()}</dd>
            <dt>Oversized</dt><dd>{run.oversized_files.toLocaleString()}</dd>
            <dt>Stale</dt><dd>{run.stale_files.toLocaleString()}</dd>
            <dt>Errors</dt><dd>{run.error_files.toLocaleString()}</dd>
          </dl>
          <label htmlFor={"deep-scan-" + projectId}>File-processing progress: {fraction}%</label>
          <progress id={"deep-scan-" + projectId} value={done} max={Math.max(1, total)}
            style={{ width: "100%" }}/>
          <p className="ws-form-help" role="status">
            {verified ? "All pinned files received verified native SAST analysis." :
              run.status === "partial" ? "Some files could not be fully audited. Review the counters and re-index changed files." :
              run.status === "paused" ? "Scan paused. Completed file receipts will be reused when resumed." :
              active ? "Processing durable work items. You can pause or cancel without losing completed receipts." :
              run.message ?? "100% file processing is not 100% verified security coverage."}
          </p>
        </>
      ) : (
        <p className="ws-inline-empty">No deep-scan work has been assigned for this project yet.</p>
      )}
      <div className="ws-button-row">
        {eligible && <button type="button" className="ws-button ws-button-primary"
          disabled={starting || workerActive.current}
          onClick={() => void start()}>
          {starting ? "Preparing scan…" :
            run?.status === "paused" ? "Resume native scan" :
            run?.status === "planned" ? "Run assigned chunks" : "Start full-scope native scan"}
        </button>}
        {run?.status === "running" && (
          <button type="button" className="ws-button ws-button-secondary"
            disabled={action !== null} onClick={() => void control("pause")}>
            {action === "pause" ? "Pausing…" : "Pause"}
          </button>
        )}
        {run && (active || run.status === "planned" || run.status === "paused") && (
          <button type="button" className="ws-button ws-button-danger-ghost"
            disabled={action !== null || run.status === "finalizing"}
            onClick={() => void control("cancel")}>
            {action === "cancel" ? "Cancelling…" : "Cancel"}
          </button>
        )}
      </div>
      <p className="ws-form-help">
        The percentage measures actual file receipts only. Full scan verification requires
        successful native analysis of the complete scope; this status does not claim exhaustive
        AI reasoning, runtime testing or external-system monitoring.
      </p>
    </section>
  );
}
