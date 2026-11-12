import { invoke } from "@tauri-apps/api/core";

/** One persisted scan progress event (mirrors Rust `ScanProgressEvent`). */
export interface ScanProgressEvent {
  seq: number;
  phase: string;
  relative_path: string | null;
  language: string | null;
  disposition: string | null;
  detail: string | null;
  symbols: number | null;
  routes: number | null;
  files_processed: number;
  bytes_processed: number;
  created_ms: number;
}

export interface ScanProgressPage {
  run_id: string;
  events: ScanProgressEvent[];
  next_cursor: number;
  has_more: boolean;
}

export interface LatestScanRun {
  run_id: string;
  status: string;
}

export const scanProgressApi = {
  /** The newest source-index run for a project (active or last), or null. */
  latestRun: (projectId: string) =>
    invoke<LatestScanRun | null>("latest_scan_run", { projectId }),
  /** A page of events with seq > afterSeq (cursor), run- and project-scoped. */
  page: (projectId: string, runId: string, afterSeq: number, limit = 500) =>
    invoke<ScanProgressPage>("scan_progress_page", { projectId, runId, afterSeq, limit }),
};

/** Orchestrator terminal phases. A scan is done only at one of these. */
export const TERMINAL_PHASES = new Set(["run_completed", "run_failed"]);

export function isTerminal(phase: string): boolean {
  return TERMINAL_PHASES.has(phase);
}

/** Human label for a phase string. */
export function phaseLabel(phase: string): string {
  const map: Record<string, string> = {
    discovery: "Discovering files",
    file_indexed: "Parsed",
    file_unchanged: "Unchanged (reused)",
    file_unparsed: "No native parser",
    file_skipped: "Skipped",
    enumeration_error: "Enumeration error",
    completed: "Walk complete",
    inventory_persisted: "Inventory persisted",
    ledger_persisted: "Line ledger persisted",
    route_snapshot_persisted: "Routes persisted",
    coverage_validated: "Coverage validated",
    run_completed: "Completed",
    run_failed: "Failed",
    stream_discovering: "Discovering source files",
    stream_indexing: "Indexing source files",
    stream_persisting: "Saving verified index",
    stream_interrupted: "Import interrupted (resumable)",
  };
  return map[phase] ?? phase;
}

export type ScanState = "idle" | "scanning" | "completed" | "failed";

/** A derived, honest snapshot of scan progress from the accumulated events. */
export interface ScanSnapshot {
  state: ScanState;
  /** Known total is not available mid-walk, so this is a count, not a percentage. */
  filesProcessed: number;
  indexed: number;
  unchanged: number;
  unparsed: number;
  skipped: number;
  enumerationErrors: number;
  routes: number;
  currentFile: string | null;
  currentLanguage: string | null;
  currentPhase: string | null;
  lastEventMs: number | null;
  /** Highest event sequence already folded; independent of the bounded log tail. */
  lastSeq: number;
  /** Percent of SOURCE INDEXING, never a security audit or agent review. */
  indexPercent: number | null;
  indexFilesTotal: number | null;
}

/**
 * Fold events into a snapshot. Counts come from real per-file dispositions; the
 * total is never invented, so callers must render a count (not a percentage)
 * until a terminal event. Reused (unchanged) files are tracked separately from
 * freshly indexed ones.
 */
export function emptyScanSnapshot(): ScanSnapshot {
  return {
    state: "idle",
    filesProcessed: 0,
    indexed: 0,
    unchanged: 0,
    unparsed: 0,
    skipped: 0,
    enumerationErrors: 0,
    routes: 0,
    currentFile: null,
    currentLanguage: null,
    currentPhase: null,
    lastEventMs: null,
    lastSeq: 0,
    indexPercent: null,
    indexFilesTotal: null,
  };
}

/**
 * Fold just the new page into durable counters. The caller may keep only a
 * short visual log: counts remain correct after any number of events/pages.
 * Page replay (e.g. after a retry) cannot double count observations.
 */
export function foldEvents(previous: ScanSnapshot, incoming: ScanProgressEvent[]): ScanSnapshot {
  const snap = { ...previous };
  for (const event of incoming) {
    if (event.seq <= snap.lastSeq) continue;
    snap.lastSeq = event.seq;
    snap.currentPhase = event.phase;
    snap.lastEventMs = event.created_ms;
    snap.filesProcessed = Math.max(snap.filesProcessed, event.files_processed);
    if (event.phase.startsWith("stream_") || event.phase === "run_completed") {
      // Streaming ingestion persists the exact discovery denominator in its
      // structured progress metadata. Never infer an audit percentage from this.
      try {
        const details: unknown = event.detail ? JSON.parse(event.detail) : null;
        if (details && typeof details === "object") {
          const info = details as Record<string, unknown>;
          if (typeof info.files_total === "number" && Number.isSafeInteger(info.files_total)
              && info.files_total >= 0) {
            snap.indexFilesTotal = info.files_total;
          }
          if (typeof info.current_file === "string" && info.current_file) {
            snap.currentFile = info.current_file;
          }
          if (typeof info.percent === "number" && Number.isInteger(info.percent)
              && info.percent >= 0 && info.percent <= 100) {
            snap.indexPercent = event.phase === "run_completed"
              ? 100 : Math.min(99, info.percent);
          }
        }
      } catch {
        // Old/simpler scan event detail is human-readable, not JSON.
      }
    }
    if (event.phase === "stream_interrupted") {
      snap.state = "failed";
      snap.indexPercent = null;
    }
    if (event.relative_path) snap.currentFile = event.relative_path;
    if (event.language) snap.currentLanguage = event.language;
    switch (event.phase) {
      case "file_indexed":
        snap.indexed += 1;
        snap.routes += event.routes ?? 0;
        break;
      case "file_unchanged":
        snap.unchanged += 1;
        break;
      case "file_unparsed":
        snap.unparsed += 1;
        break;
      case "file_skipped":
        snap.skipped += 1;
        break;
      case "enumeration_error":
        snap.enumerationErrors += 1;
        break;
      case "run_completed":
        snap.state = "completed";
        break;
      case "run_failed":
        snap.state = "failed";
        break;
      default:
        break;
    }
    if (snap.state === "idle" && !isTerminal(event.phase)) snap.state = "scanning";
  }
  return snap;
}

export function summarize(events: ScanProgressEvent[]): ScanSnapshot {
  return foldEvents(emptyScanSnapshot(), events);
}

/**
 * Append newer events to the current list, deduplicated by `seq` and bounded to
 * `cap` so a long scan cannot grow memory without limit. Returns the same array
 * instance when nothing new arrived (stable identity for React).
 */
export function appendEvents(
  current: ScanProgressEvent[],
  incoming: ScanProgressEvent[],
  cap = 5000,
): ScanProgressEvent[] {
  if (!incoming.length) return current;
  const lastSeq = current.length ? current[current.length - 1].seq : 0;
  const fresh = incoming.filter((e) => e.seq > lastSeq);
  if (!fresh.length) return current;
  const merged = current.concat(fresh);
  return merged.length > cap ? merged.slice(merged.length - cap) : merged;
}
