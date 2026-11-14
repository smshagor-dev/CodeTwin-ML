import { useEffect, useRef, useState } from "react";
import {
  appendEvents,
  emptyScanSnapshot,
  foldEvents,
  phaseLabel,
  scanProgressApi,
  type ScanProgressEvent,
} from "./scanProgressApi";
import { EmptyState, Panel } from "./ui";

/** How many recent events to render (bounded, newest last). */
const RENDER_TAIL = 200;

/**
 * Live, evidence-backed scanning view for a project's source-index run. Polls
 * the persisted progress events (cursor-based) and folds them into an honest
 * snapshot: real per-file counts, no fabricated percentage, reused files shown
 * as reused, and a terminal state that a failed/cancelled scan cannot fake.
 */
export function ScanProgressPanel({ projectId }: { projectId: string }) {
  const [runId, setRunId] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [events, setEvents] = useState<ScanProgressEvent[]>([]);
  const [snapshot, setSnapshot] = useState(emptyScanSnapshot);
  const activeRun = useRef<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const cursor = useRef(0);
  const mounted = useRef(false);
  // Terminal-style log: keep the newest line pinned to the bottom, but stop
  // auto-following once the operator scrolls up to read earlier output.
  const logRef = useRef<HTMLDivElement | null>(null);
  const follow = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Reset when the project changes.
  useEffect(() => {
    setRunId(null);
    setStatus(null);
    setEvents([]);
    setSnapshot(emptyScanSnapshot());
    activeRun.current = null;
    cursor.current = 0;
    follow.current = true;
  }, [projectId]);

  // Keep the log pinned to the newest line as events stream in (terminal style),
  // unless the operator has scrolled up.
  useEffect(() => {
    const el = logRef.current;
    if (el && follow.current) el.scrollTop = el.scrollHeight;
  }, [events]);

  // Discover the newest run, then poll its events incrementally until terminal.
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function tick() {
      let observedStatus: string | null = null;
      let hasMore = false;
      try {
        const latest = await scanProgressApi.latestRun(projectId);
        if (cancelled || !mounted.current) return;
        if (!latest) {
          timer = setTimeout(() => void tick(), 1500);
          return;
        }
        // A new run resets the cursor and the accumulated events.
        if (latest.run_id !== activeRun.current) {
          activeRun.current = latest.run_id;
          setRunId(latest.run_id);
          setEvents([]);
          setSnapshot(emptyScanSnapshot());
          cursor.current = 0;
        }
        observedStatus = latest.status;
        setStatus(latest.status);
        const page = await scanProgressApi.page(projectId, latest.run_id, cursor.current);
        if (cancelled || !mounted.current) return;
        hasMore = page.has_more;
        if (page.events.length) {
          cursor.current = page.next_cursor;
          setEvents((current) => appendEvents(current, page.events));
          setSnapshot((current) => foldEvents(current, page.events));
        }
        setError(null);
      } catch (e) {
        if (!cancelled && mounted.current) setError(String(e));
      }
      // Poll faster while a scan is active, slower once it is terminal.
      // The current page, not a stale render closure, controls catch-up pacing.
      // Polling keeps tracking source-index status after terminal event replay.
      const terminal = observedStatus === "completed" || observedStatus === "failed" || observedStatus === "cancelled";
      timer = setTimeout(() => void tick(), hasMore ? 0 : terminal ? 4000 : 700);
    }
    void tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
    // `events` intentionally excluded: polling owns its own cadence via cursor.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  if (!runId) {
    return (
      <Panel title="Live source indexing">
        <EmptyState title="No indexing run yet" description="Import this project to see indexed file progress and coverage gaps." />
      </Panel>
    );
  }

  const snap = snapshot;
  const tail = events.slice(Math.max(0, events.length - RENDER_TAIL));
  const stateLabel =
    snap.state === "failed" || status === "failed" || status === "interrupted"
      ? status === "interrupted" ? "Interrupted (resume available)" : "Failed"
      : snap.state === "completed" || status === "completed"
        ? snap.skipped > 0 || snap.unparsed > 0 || snap.enumerationErrors > 0
          ? "Indexed with coverage gaps (audit not verified)"
          : "Index completed (security audit not verified)"
        : status === "running"
          ? "Indexing…"
          : status ?? "Indexing…";

  return (
    <Panel title="Live source indexing">
      {error && <p className="ws-error">{error}</p>}
      <dl className="ws-scan-meta">
        <div><dt>State</dt><dd className={`ws-scan-state ws-scan-${snap.state}`}>{stateLabel}</dd></div>
        <div><dt>Phase</dt><dd>{snap.currentPhase ? phaseLabel(snap.currentPhase) : "—"}</dd></div>
        <div><dt>Current file</dt><dd className="mono">{snap.currentFile ?? "—"}</dd></div>
        <div><dt>Language</dt><dd>{snap.currentLanguage ?? "—"}</dd></div>
        {/* A source-index percentage is available only after the discovery denominator is known. */}
        <div><dt>Files processed</dt><dd>{snap.filesProcessed}{snap.indexFilesTotal !== null ? ` / ${snap.indexFilesTotal}` : ""}</dd></div>
        <div><dt>Source index progress</dt><dd>{snap.indexPercent === null ? "Discovering…" : `${snap.indexPercent}%`}</dd></div>
        <div><dt>Parsed</dt><dd>{snap.indexed}</dd></div>
        <div><dt>Unchanged (reused)</dt><dd>{snap.unchanged}</dd></div>
        <div><dt>No native parser</dt><dd>{snap.unparsed}</dd></div>
        <div><dt>Skipped</dt><dd>{snap.skipped}</dd></div>
        <div><dt>Routes found</dt><dd>{snap.routes}</dd></div>
        <div><dt>Enumeration errors</dt><dd>{snap.enumerationErrors}</dd></div>
      </dl>

      <div
        className="ws-scan-log"
        role="log"
        aria-live="polite"
        ref={logRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
      >
        {tail.map((event) => (
          <div key={event.seq} className={`ws-scan-line ws-scan-${event.phase}`}>
            <span className="ws-scan-phase">{phaseLabel(event.phase)}</span>
            {event.relative_path && <span className="mono">{event.relative_path}</span>}
            {event.language && <span className="ws-scan-lang">{event.language}</span>}
            {event.detail && <span className="ws-scan-detail">{event.detail}</span>}
          </div>
        ))}
      </div>
      <p className="ws-form-help">
        Counts include every persisted event page, even when the visible log shows only recent activity.
        Source indexing is not a full security scan; unsupported, skipped, stale or failed checks block verified coverage.
      </p>
    </Panel>
  );
}
