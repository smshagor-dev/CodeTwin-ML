import { useEffect, useRef, useState } from "react";

import { workspaceApi } from "./api";
import type { DeepScanEvent, DeepScanStatus } from "./types";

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
  const [events, setEvents] = useState<DeepScanEvent[]>([]);
  const cursor = useRef(0);
  const lastRun = useRef<string | null>(null);
  const workerActive = useRef(false);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    setRun(null);
    setEvents([]);
    lastRun.current = null;
    cursor.current = 0;
    setError(null);

    async function refresh() {
      try {
        const latest = await workspaceApi.deepScanStatus(projectId);
        if (cancelled) return;
        setRun(latest);
        setError(null);
        let hasMoreEvents = false;
        if (latest) {
          if (lastRun.current !== latest.id) {
            lastRun.current = latest.id;
            cursor.current = 0;
            setEvents([]);
          }
          const page = await workspaceApi.deepScanEvents(latest.id, cursor.current);
          if (cancelled) return;
          if (page.length > 0) {
            cursor.current = page[page.length - 1].seq;
            setEvents(previous => previous.concat(page).slice(-100));
          }
          // Cursor catch-up must not be throttled by a short display log.
          hasMoreEvents = page.length >= 200;
        }
        timer = setTimeout(() => void refresh(),
          hasMoreEvents ? 0 : latest?.status === "running" ||
            latest?.status === "finalizing" ? 650 : 2400);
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
            <dd><strong>{run.status === "verified" ? "SAST + secrets + quality verified" :
              run.status === "partial" ? "Partial coverage" :
              run.status === "finalizing" ? "Running independent audit stages…" : run.status}</strong></dd>
            <dt>Native agent</dt><dd>Native SAST · {run.completed_chunks.toLocaleString()} / {run.total_chunks.toLocaleString()} chunks</dd>
            <dt>Files processed</dt><dd>{done.toLocaleString()} / {total.toLocaleString()}</dd>
            <dt>Analyzed</dt><dd>{run.analyzed_files.toLocaleString()}</dd>
            <dt>Unsupported</dt><dd>{run.unsupported_files.toLocaleString()}</dd>
            <dt>Oversized</dt><dd>{run.oversized_files.toLocaleString()}</dd>
            <dt>Stale</dt><dd>{run.stale_files.toLocaleString()}</dd>
            <dt>Errors</dt><dd>{run.error_files.toLocaleString()}</dd>
            <dt>Native SAST</dt><dd>{run.security_run_id ? "Run saved" : "Pending"}</dd>
            <dt>Secret scanning</dt><dd>{
              run.secret_coverage_complete === true ? "Eligible working-tree coverage verified" :
              run.secret_coverage_complete === false ? "Partial: review skipped/oversized sources" :
              "Pending"
            }</dd>
            <dt>Code quality</dt><dd>{
              run.quality_complete === true ? "Cross-file graph analyzed" :
              run.quality_complete === false ? "Failed or incomplete: " + (run.quality_note ?? "review errors") :
              "Pending"
            }</dd>
          </dl>
          <label htmlFor={"deep-scan-" + projectId}>File-processing progress: {fraction}%</label>
          <progress id={"deep-scan-" + projectId} value={done} max={Math.max(1, total)}
            style={{ width: "100%" }}/>
          <p className="ws-form-help" role="status">
            {verified ? "Native SAST, eligible-tree secret scanning and indexed graph quality all completed. Other AI, runtime and dependency checks remain separate." :
              run.status === "partial" ? "Some files could not be fully audited. Review the counters and re-index changed files." :
              run.status === "paused" ? "Scan paused. Completed file receipts will be reused when resumed." :
              active ? "Processing durable work items. You can pause or cancel without losing completed receipts." :
              run.message ?? "100% file processing is not 100% verified security coverage."}
          </p>
        </>
      ) : (
        <p className="ws-inline-empty">No deep-scan work has been assigned for this project yet.</p>
      )}
      {events.length > 0 && (
        <div className="ws-scan-log" role="log" aria-live="polite" aria-label="Native scan execution history">
          {events.slice(-12).map(event => (
            <p key={event.seq}>
              <strong>{event.kind.replaceAll("_", " ")}</strong>
              {event.message ? " · " + event.message : ""}
              <small> · {event.created_at}</small>
            </p>
          ))}
        </div>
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
        The percentage measures actual file receipts only. Full scan verification requires native SAST, eligible-source secrets and indexed graph-quality
        analysis within their documented scopes. This status does not certify exhaustive AI reasoning,
        runtime testing, dependency scanning, or external-system monitoring.
      </p>
    </section>
  );
}
