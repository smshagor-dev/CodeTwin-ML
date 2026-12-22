import { listen } from "@tauri-apps/api/event";
import { memo, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { workspaceApi } from "../api";
import { AnnotatedFileViewer, type FileFinding } from "../AnnotatedFileViewer";
import { Icon, type IconName } from "../Icon";
import { PerformanceControls } from "../PerformanceControls";
import { navigate } from "../routes";
import { GUIDED_AUTHORIZATION_STATEMENT } from "../security/guidedSecurityModel";
import { scanAuthApi, type ScanAuthChallenge, type ScanAuthStatus } from "../security/scanAuthApi";
import type { GuidedSecuritySessionRecord, WebsiteRecord } from "../types";
import { Modal } from "../ui";
import { useWorkspace } from "../WorkspaceContext";
import {
  assessmentApi, EMPTY_FILTER, formatClock, formatDuration, matches, maxSeq, mergeItems, SEVERITIES, toLogLine,
  VERIFICATION_LABEL, type AssessmentSummary, type FindingCard, type ReviewVerdict, type Severity, type StreamEvent,
  type StreamFilter, type StreamItem, type StreamPage, type Verification,
} from "../assessmentApi";
import { TERMINAL_RUN_STATES, workflowApi, type RunDetail, type WorkflowRun } from "../workflowApi";
import { isTerminal as isScanTerminal, phaseLabel, scanProgressApi, type ScanProgressEvent } from "../scanProgressApi";
import { WEB_ACTIVE_STATES, webSessionStream, webSessionSummary } from "../webStream";
import "../assessment.css";

const SCAN_SEQ_BASE = 2_000_000_000;
/** Convert one source-index progress event into a terminal StreamEvent row so the
 *  live scan shows in the Workspace terminal alongside the agent events. */
function scanEventToItem(runId: string, e: ScanProgressEvent): StreamItem {
  const path = e.relative_path ?? "";
  const bits: string[] = [phaseLabel(e.phase)];
  if (path) bits.push(path);
  if (e.language) bits.push(`[${e.language}]`);
  if (e.symbols != null) bits.push(`${e.symbols} symbols`);
  if (e.routes != null && e.routes > 0) bits.push(`${e.routes} routes`);
  if (e.detail) bits.push(e.detail);
  bits.push(`· ${e.files_processed} files`);
  const status = e.phase === "run_failed" ? "error" : e.phase === "run_completed" ? "ok" : "running";
  return {
    type: "event",
    key: `scan:${runId}:${e.seq}`,
    seq: SCAN_SEQ_BASE + e.seq,
    ts_ms: e.created_ms,
    run_id: runId,
    task_id: null,
    agent: "Source Index",
    tool: null,
    stage: "scan",
    status,
    target: path || null,
    message: bits.join(" "),
    duration_ms: null,
    correlation_id: `scan:${runId}`,
    finding_ids: [],
  };
}

const AGENT_SEQ_BASE = 3_000_000_000;
/** Build one AI-agent terminal row so the on-device LLM's live review streams
 *  into the Workspace terminal alongside the native scan. */
function agentEventItem(seq: number, message: string, status: string, target: string | null): StreamItem {
  return {
    type: "event",
    key: `agent:${seq}`,
    seq: AGENT_SEQ_BASE + seq,
    ts_ms: Date.now(),
    run_id: "ai-agent",
    task_id: null,
    agent: "AI Agent",
    tool: null,
    stage: "agent",
    status,
    target,
    message,
    duration_ms: null,
    correlation_id: "ai-agent",
    finding_ids: [],
  };
}

/** Terminal header metadata shared by local workflow runs and web guided sessions. */
type StreamMeta = { id: string; state: string; goal: string; outcome: string | null; live: boolean };
/** Live totals for the Workspace stats bar during an on-device AI review. */
type ReviewStats = { reviewed: number; total: number; lines: number; critical: number; high: number; medium: number; low: number; clean: number; issues: number };
const EMPTY_WEB_FILTER = { severity: null, category: null, confidence: null, endpoint: null, status: null };

const WEB_AUTH_KEY = "codetwin.webauth.";
function isWebAuthorized(id: string): boolean {
  try { return window.localStorage.getItem(WEB_AUTH_KEY + id) === "1"; } catch { return false; }
}
function rememberWebAuth(id: string) {
  try { window.localStorage.setItem(WEB_AUTH_KEY + id, "1"); } catch { /* storage unavailable */ }
}

const RENDER_STEP = 600;
const PANEL_KEY = "codetwin.workspace.contextPanel";
const SELECTED_RUN_KEY = "codetwin.workspace.selectedRun.";
const REVIEW_STATE_KEY = "codetwin.workspace.review.";
const TERMINAL_STATE_KEY = "codetwin.workspace.terminal.";

function readReviewState(projectId: string | null): { stats: ReviewStats | null; findings: Record<string, FileFinding[]>; path: string | null } {
  if (!projectId) return { stats: null, findings: {}, path: null };
  try {
    const raw = window.localStorage.getItem(REVIEW_STATE_KEY + projectId);
    return raw ? JSON.parse(raw) : { stats: null, findings: {}, path: null };
  } catch { return { stats: null, findings: {}, path: null }; }
}

function readTerminalState(projectId: string | null): StreamItem[] {
  if (!projectId) return [];
  try {
    const raw = window.localStorage.getItem(TERMINAL_STATE_KEY + projectId);
    return raw ? JSON.parse(raw) as StreamItem[] : [];
  } catch { return []; }
}

function readPref(key: string, fallback: boolean): boolean {
  try {
    const v = window.localStorage.getItem(key);
    return v === null ? fallback : v === "1";
  } catch {
    return fallback;
  }
}

function writePref(key: string, value: boolean) {
  try { window.localStorage.setItem(key, value ? "1" : "0"); } catch { /* storage unavailable */ }
}

function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

const ACTIVE = new Set(["running", "validating", "queued", "awaiting_approval", "paused", "planned"]);

/** Top-of-workspace coverage + severity totals for the on-device AI review.
 *  Severity/issue tiles are clickable and open a detail view of those findings. */
function ReviewStatsBar({ stats, running, onSelect }: { stats: ReviewStats; running: boolean; onSelect: (sel: ReviewSeverityFilter) => void }) {
  const pct = stats.total ? Math.round((stats.reviewed / stats.total) * 100) : 0;
  const tiles: Array<{ label: string; value: string | number; tone?: string; sel?: ReviewSeverityFilter; count?: number }> = [
    { label: "Pages scanned", value: `${stats.reviewed}/${stats.total}` },
    { label: "Lines of code", value: stats.lines.toLocaleString() },
    { label: "Issues", value: stats.issues, sel: "all", count: stats.issues },
    { label: "Critical", value: stats.critical, tone: "crit", sel: "critical", count: stats.critical },
    { label: "High", value: stats.high, tone: "high", sel: "high", count: stats.high },
    { label: "Medium", value: stats.medium, tone: "med", sel: "medium", count: stats.medium },
    { label: "Low", value: stats.low, tone: "low", sel: "low", count: stats.low },
    { label: "Clean", value: stats.clean, tone: "clean" },
  ];
  return (
    <div className="aw-statsbar" role="status" aria-label="AI review stats">
      <div className="aw-statsbar-head">
        <span className="aw-statsbar-title">{running ? "AI review running…" : "AI review complete"}</span>
        <span className="aw-statsbar-prog"><span style={{ width: `${pct}%` }} /></span>
        <span className="aw-statsbar-pct">{pct}%</span>
      </div>
      <div className="aw-statsbar-tiles">
        {tiles.map((t) => {
          const clickable = t.sel != null && (t.count ?? 0) > 0;
          const cls = "aw-stat" + (t.tone ? " aw-stat-" + t.tone : "") + (clickable ? " aw-stat-click" : "");
          return clickable ? (
            <button key={t.label} type="button" className={cls} onClick={() => onSelect(t.sel!)} title={`View ${t.label.toLowerCase()} findings`}>
              <strong>{t.value}</strong><small>{t.label} →</small>
            </button>
          ) : (
            <div key={t.label} className={cls}>
              <strong>{t.value}</strong><small>{t.label}</small>
            </div>
          );
        })}
      </div>
    </div>
  );
}

type ReviewSeverityFilter = "all" | "critical" | "high" | "medium" | "low";

/** Single-row, horizontally-scrolling (left↔right) chip strip for the line-by-line
 *  review. A review can cover hundreds of files, so it's virtualized: only the
 *  chips in (or near) the horizontal viewport are mounted. Uniform cell width keeps
 *  positions predictable; the container width is measured via ResizeObserver so the
 *  visible window stays correct on resize. */
function ReviewChips({ findings, selected, onSelect }: {
  findings: Record<string, FileFinding[]>; selected: string | null; onSelect: (path: string) => void;
}) {
  const items = useMemo(() => Object.entries(findings), [findings]);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [viewW, setViewW] = useState(0);
  const [scrollLeft, setScrollLeft] = useState(0);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const measure = () => setViewW(el.clientWidth);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const GAP = 8, CELL_W = 158, STEP = CELL_W + GAP, CELL_H = 28;
  const totalW = Math.max(0, items.length * STEP - GAP);
  const first = Math.max(0, Math.floor(scrollLeft / STEP) - 3);
  const last = Math.min(items.length, first + Math.ceil((viewW || 640) / STEP) + 6);

  const vis: ReactNode[] = [];
  for (let i = first; i < last; i++) {
    const [path, fs] = items[i];
    vis.push(
      <button
        key={path}
        type="button"
        className={"aw-chip" + (selected === path ? " on" : "")}
        style={{ position: "absolute", left: i * STEP, top: 0, width: CELL_W, height: CELL_H }}
        title={`${path} — ${fs.length} finding${fs.length === 1 ? "" : "s"}`}
        onClick={() => onSelect(path)}
      >
        {path.split("/").pop()} · {fs.length}
      </button>,
    );
  }

  return (
    <div
      className="aw-review-chips-v"
      ref={scrollRef}
      onScroll={(e) => setScrollLeft(e.currentTarget.scrollLeft)}
      role="listbox"
      aria-label="Reviewed files"
    >
      <div className="aw-review-chips-inner" style={{ width: totalW, height: CELL_H }}>{vis}</div>
    </div>
  );
}

/** Flattened issue row used by the findings detail modal. */
type ReviewIssue = FileFinding & { path: string };

/** Modal listing on-device-review findings (optionally filtered by severity).
 *  Each row jumps to the annotated source for that file and line. */
function ReviewFindingsModal({ open, onClose, severity, findings, onOpenFile }: {
  open: boolean; onClose: () => void; severity: ReviewSeverityFilter;
  findings: Record<string, FileFinding[]>; onOpenFile: (path: string) => void;
}) {
  const rows: ReviewIssue[] = Object.entries(findings)
    .flatMap(([path, list]) => list.map((f) => ({ ...f, path })))
    .filter((r) => severity === "all" || r.severity.toLowerCase() === severity)
    .sort((a, b) => a.path.localeCompare(b.path) || a.line_start - b.line_start);
  const title = severity === "all" ? `All issues (${rows.length})` : `${severity[0].toUpperCase()}${severity.slice(1)} issues (${rows.length})`;
  return (
    <Modal open={open} onClose={onClose} title={title} description="On-device AI review findings. Select one to open it in the annotated source.">
      <div className="aw-issues">
        {rows.length === 0 ? <p className="aw-placeholder">No issues in this category.</p> : rows.map((r, i) => (
          <button key={r.path + ":" + r.line_start + ":" + i} type="button" className={"aw-issue aw-sev-" + r.severity.toLowerCase()}
            onClick={() => { onOpenFile(r.path); onClose(); }}>
            <span className={"aw-badge aw-badge-sev-" + r.severity.toLowerCase()}>{r.severity}</span>
            <span className="aw-issue-main">
              <strong>{r.title}</strong>
              <small className="mono">{r.path}:{r.line_start}{r.category ? ` · ${r.category}` : ""}</small>
              {r.description && <small className="aw-issue-fix">{r.description}</small>}
            </span>
          </button>
        ))}
      </div>
    </Modal>
  );
}

/** Cycles short status words while the model is working, with animated dots,
 *  so the wait reads as active reasoning rather than a frozen panel. */
const THINKING_PHASES = ["Understanding", "Thinking", "Planning", "Analyzing", "Writing"];
function ChatThinking() {
  const [i, setI] = useState(0);
  useEffect(() => {
    const t = window.setInterval(() => setI((p) => (p + 1) % THINKING_PHASES.length), 1500);
    return () => window.clearInterval(t);
  }, []);
  return (
    <div className="aw-chat-msg aw-chat-assistant aw-chat-thinking" aria-live="polite">
      <span className="aw-chat-think-label">{THINKING_PHASES[i]}</span>
      <span className="aw-chat-think-dots" aria-hidden="true"><i/><i/><i/></span>
    </div>
  );
}

/** Inline **bold** and `code` for a single line of model output. */
function inlineRich(s: string): ReactNode {
  const parts: ReactNode[] = [];
  const re = /(\*\*([^*]+)\*\*|`([^`]+)`)/g;
  let last = 0, k = 0, m: RegExpExecArray | null;
  while ((m = re.exec(s))) {
    if (m.index > last) parts.push(s.slice(last, m.index));
    if (m[2] != null) parts.push(<strong key={k++}>{m[2]}</strong>);
    else parts.push(<code key={k++}>{m[3]}</code>);
    last = m.index + m[0].length;
  }
  if (last < s.length) parts.push(s.slice(last));
  return parts;
}

/** Minimal, dependency-free Markdown → React for assistant replies: headings,
 *  bullet lists, inline code and bold. Enough to make model output readable;
 *  anything unknown falls back to plain paragraphs. */
function renderRich(text: string): ReactNode {
  const out: ReactNode[] = [];
  let list: string[] = [];
  const flush = () => {
    if (list.length) {
      const items = list;
      out.push(<ul key={"ul" + out.length} className="aw-md-ul">{items.map((li, k) => <li key={k}>{inlineRich(li)}</li>)}</ul>);
      list = [];
    }
  };
  text.split(/\r?\n/).forEach((raw, idx) => {
    const line = raw.replace(/\s+$/, "");
    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    const bullet = /^\s*[-*]\s+(.*)$/.exec(line);
    if (h) { flush(); out.push(<p key={idx} className="aw-md-h">{inlineRich(h[2])}</p>); }
    else if (bullet) { list.push(bullet[1]); }
    else if (line.trim() === "") { flush(); }
    else { flush(); out.push(<p key={idx} className="aw-md-p">{inlineRich(line)}</p>); }
  });
  flush();
  return out;
}

/** Reveals an assistant reply with a smooth typewriter effect, then settles into
 *  formatted Markdown. Honors reduced-motion by showing the full text at once. */
function TypedReply({ text, onTick }: { text: string; onTick: () => void }) {
  const reduce = useRef(typeof window !== "undefined" && !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches).current;
  const [n, setN] = useState(reduce ? text.length : 0);
  useEffect(() => {
    if (reduce) { setN(text.length); return; }
    setN(0);
    let raf = 0, shown = 0, last = performance.now();
    const step = (now: number) => {
      const dt = now - last; last = now;
      shown = Math.min(text.length, shown + Math.max(1, Math.round(dt / 6)));
      setN(shown); onTick();
      if (shown < text.length) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [text, reduce, onTick]);
  return n >= text.length
    ? <div className="aw-md">{renderRich(text)}</div>
    : <span className="aw-chat-typed">{text.slice(0, n)}<span className="aw-chat-caret" aria-hidden="true"/></span>;
}

/** Condense the current on-device scan / AI-review results into a compact,
 *  bounded summary the chat model can read, so it can answer "what is the scan
 *  result?" from real findings instead of asking for more context. */
function buildScanContext(stats: ReviewStats | null, findings: Record<string, FileFinding[]>): string | undefined {
  const all = Object.entries(findings).flatMap(([path, list]) => list.map((f) => ({ ...f, path })));
  if (!stats && all.length === 0) return undefined;
  const lines: string[] = [];
  if (stats) {
    lines.push(`Files reviewed: ${stats.reviewed}/${stats.total} · Lines scanned: ${stats.lines.toLocaleString()}`);
    lines.push(`Issues: ${stats.issues} total — Critical ${stats.critical}, High ${stats.high}, Medium ${stats.medium}, Low ${stats.low} · Clean files: ${stats.clean}`);
  } else {
    lines.push(`Issues found: ${all.length}`);
  }
  if (all.length === 0) { lines.push("No issues were found in the reviewed files."); return lines.join("\n"); }
  const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  all.sort((a, b) => (order[a.severity.toLowerCase()] ?? 9) - (order[b.severity.toLowerCase()] ?? 9) || a.path.localeCompare(b.path) || a.line_start - b.line_start);
  lines.push("", "Findings:");
  for (const f of all.slice(0, 60)) {
    const desc = (f.description || "").replace(/\s+/g, " ").slice(0, 200);
    lines.push(`- [${f.severity}] ${f.title} — ${f.path}:${f.line_start}${f.category ? ` (${f.category})` : ""}${desc ? `: ${desc}` : ""}`);
  }
  if (all.length > 60) lines.push(`…and ${all.length - 60} more findings.`);
  return lines.join("\n");
}

/** Right-side chat with the on-device model, grounded on the active project and
 *  its latest scan / AI-review findings. */
function ProjectChatPanel({ projectId, projectName, reviewStats, reviewFindings }: {
  projectId: string; projectName: string;
  reviewStats: ReviewStats | null; reviewFindings: Record<string, FileFinding[]>;
}) {
  const [connected, setConnected] = useState(false);
  const [messages, setMessages] = useState<{ role: "user" | "assistant"; content: string }[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  // Index of the one assistant message that should play the typewriter reveal
  // (only the freshest reply animates; earlier ones render settled).
  const [animateIdx, setAnimateIdx] = useState<number | null>(null);
  const endRef = useRef<HTMLDivElement | null>(null);
  const scrollEnd = useCallback(() => endRef.current?.scrollIntoView({ block: "end" }), []);
  useEffect(() => {
    let cancelled = false;
    const poll = () => void workspaceApi.agentRuntimeStatus().then((s) => { if (!cancelled) setConnected(s.connected); }).catch(() => {});
    poll();
    const t = window.setInterval(poll, 5000);
    return () => { cancelled = true; window.clearInterval(t); };
  }, []);
  useEffect(() => { setMessages([]); setAnimateIdx(null); }, [projectId]);
  useEffect(() => { scrollEnd(); }, [messages, busy, scrollEnd]);
  async function send() {
    const text = input.trim();
    if (!text || busy) return;
    const next = [...messages, { role: "user" as const, content: text }];
    setMessages(next);
    setInput("");
    setBusy(true);
    try {
      const reply = await workspaceApi.agentChat(projectId, next, buildScanContext(reviewStats, reviewFindings));
      setMessages((cur) => { setAnimateIdx(cur.length); return [...cur, { role: "assistant", content: reply || "(no reply)" }]; });
    } catch (e) {
      setMessages((cur) => { setAnimateIdx(null); return [...cur, { role: "assistant", content: "⚠ " + String(e) }]; });
    } finally { setBusy(false); }
  }
  return (
    <div className="aw-chat">
      <div className="aw-chat-head">
        <strong>AI Agent · {projectName}</strong>
        <span className={"aw-chat-dot" + (connected ? " on" : "")} title={connected ? "On-device model connected" : "Model not connected"} aria-hidden="true" />
      </div>
      <div className="aw-chat-log">
        {messages.length === 0 && (
          <p className="aw-chat-empty">{connected
            ? "Ask about this project — its code, security, structure or tests. Runs on your connected on-device model."
            : "Connect a model in Account → Setup Agent to chat about this project."}</p>
        )}
        {messages.map((m, i) => (
          <div key={i} className={"aw-chat-msg aw-chat-" + m.role}>
            {m.role === "assistant"
              ? (i === animateIdx
                  ? <TypedReply text={m.content} onTick={scrollEnd} />
                  : <div className="aw-md">{renderRich(m.content)}</div>)
              : m.content}
          </div>
        ))}
        {busy && <ChatThinking />}
        <div ref={endRef} />
      </div>
      <div className="aw-chat-input">
        <textarea rows={2} aria-label="Message the project AI agent" placeholder={connected ? "Ask the agent… (Enter to send)" : "Model not connected"} value={input} disabled={!connected || busy}
          onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void send(); } }} />
        <button type="button" className="aw-btn aw-btn-primary" disabled={!connected || busy || !input.trim()} onClick={() => void send()}>{busy ? "…" : "Send"}</button>
      </div>
    </div>
  );
}

export function AssessmentWorkspace() {
  const {
    projects, websites, activeProjectId, setActiveProjectId, setToast, scanWebNow,
    pickAndImportProject, setWebsiteComposerOpen, targetMode: source,
  } = useWorkspace();
  // Clean on open: only a project the operator explicitly opened is active here —
  // never silently fall back to the first project.
  const projectId = activeProjectId;
  const project = projects.find((p) => p.id === projectId) ?? null;
  const onError = useCallback((e: unknown) => setToast({ tone: "error", message: String(e) }), [setToast]);

  // Both targets — a local codebase (workflow runs) and a web target (guided
  // sessions) — render in this one terminal; the shell's Local/Web toggle picks `source`.

  const [runs, setRuns] = useState<WorkflowRun[]>([]);
  const [runId, setRunId] = useState<string | null>(null);
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [webSessions, setWebSessions] = useState<GuidedSecuritySessionRecord[]>([]);
  const [webSessionId, setWebSessionId] = useState<string | null>(null);
  const [webSession, setWebSession] = useState<GuidedSecuritySessionRecord | null>(null);
  const [items, setItems] = useState<StreamItem[]>([]);
  const [scanItems, setScanItems] = useState<StreamItem[]>([]);
  const [agentItems, setAgentItems] = useState<StreamItem[]>(() => readTerminalState(activeProjectId));
  const [agentRunning, setAgentRunning] = useState(false);
  const [reviewStats, setReviewStats] = useState<ReviewStats | null>(() => readReviewState(activeProjectId).stats);
  // Per-file AI findings, so the Workspace can show each reviewed page line-by-line.
  const [reviewFindings, setReviewFindings] = useState<Record<string, FileFinding[]>>(() => readReviewState(activeProjectId).findings);
  const [selectedReviewPath, setSelectedReviewPath] = useState<string | null>(() => readReviewState(activeProjectId).path);
  const agentSeq = useRef(0);
  const agentCancel = useRef(false);
  const [summary, setSummary] = useState<AssessmentSummary | null>(null);
  const [filter, setFilter] = useState<StreamFilter>(EMPTY_FILTER);
  const [composing, setComposing] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [agentConnected, setAgentConnected] = useState(false);
  const [model, setModel] = useState<string>("Local analyzers");
  const [panelOpen, setPanelOpen] = useState(() => readPref(PANEL_KEY, true));
  const [now, setNow] = useState(() => Date.now());
  const [importing, setImporting] = useState(false);
  const [websiteId, setWebsiteId] = useState<string | null>(null);
  const [webStarting, setWebStarting] = useState(false);
  // Web authorization popup — asked once per target, then remembered.
  const [authTarget, setAuthTarget] = useState<WebsiteRecord | null>(null);
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [webAuthChallenge, setWebAuthChallenge] = useState<ScanAuthChallenge | null>(null);
  const [webAuthStatus, setWebAuthStatus] = useState<ScanAuthStatus | "idle">("idle");

  // The scan control reflects the native llama.cpp health check, not a stale
  // workflow result. This also lets the startup auto-connect finish before a
  // local scan can be started.
  useEffect(() => {
    let cancelled = false;
    const pollAgent = () => void workspaceApi.agentRuntimeStatus()
      .then((status) => { if (!cancelled) setAgentConnected(status.connected); })
      .catch(() => { if (!cancelled) setAgentConnected(false); });
    pollAgent();
    const timer = window.setInterval(pollAgent, 2000);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, []);
  const [webAuthBusy, setWebAuthBusy] = useState(false);
  const [webAuthMsg, setWebAuthMsg] = useState<string | null>(null);
  // Severity/issue drill-down modal opened from the review stats cards.
  const [issueModal, setIssueModal] = useState<ReviewSeverityFilter | null>(null);
  const reviewSectionRef = useRef<HTMLDivElement | null>(null);
  const website = websites.find((w) => w.id === websiteId) ?? websites[0] ?? null;
  const cursor = useRef(0);

  useEffect(() => {
    if (!projectId) return;
    try { window.localStorage.setItem(REVIEW_STATE_KEY + projectId, JSON.stringify({ stats: reviewStats, findings: reviewFindings, path: selectedReviewPath })); } catch { /* local cache is optional */ }
  }, [projectId, reviewStats, reviewFindings, selectedReviewPath]);

  useEffect(() => {
    if (!projectId) return;
    const saved = readReviewState(projectId);
    if (Object.keys(reviewFindings).length === 0 && Object.keys(saved.findings).length) setReviewFindings(saved.findings);
    if (!reviewStats && saved.stats) setReviewStats(saved.stats);
    if (!selectedReviewPath && saved.path) setSelectedReviewPath(saved.path);
  }, [projectId]);

  useEffect(() => {
    if (!projectId || !agentItems.length) return;
    try {
      // Keep the terminal useful after navigation without allowing a large scan
      // log to consume the browser storage quota.
      window.localStorage.setItem(TERMINAL_STATE_KEY + projectId, JSON.stringify(agentItems.slice(-1500)));
    } catch { /* terminal cache is optional */ }
  }, [projectId, agentItems]);

  useEffect(() => {
    if (!projectId) return;
    const saved = readTerminalState(projectId);
    if (!agentItems.length && saved.length) setAgentItems(saved);
  }, [projectId]);

  // Open a file's line-by-line annotated review and scroll it into view. Used by
  // both the clickable terminal finding lines and the issue drill-down modal.
  const openFileReview = useCallback((path: string) => {
    setSelectedReviewPath(path);
    requestAnimationFrame(() => reviewSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
  }, []);

  const loadRuns = useCallback(async () => {
    if (!projectId) return;
    try {
      const list = await workflowApi.listRuns(projectId);
      setRuns(list);
      // Keep the selected assessment when the operator visits another menu and
      // returns. The workspace is a durable working surface, not a fresh page.
      const remembered = window.localStorage.getItem(SELECTED_RUN_KEY + projectId);
      setRunId((current) => {
        // A menu transition can briefly return an empty page while the desktop
        // backend is refreshing. Never erase the durable selection on that
        // transient response; the next refresh will hydrate it again.
        if (list.length === 0) return current ?? remembered ?? null;
        const next = current && list.some((r) => r.id === current)
          ? current
          : remembered && list.some((r) => r.id === remembered)
            ? remembered
            : list[0]?.id ?? null;
        if (next) window.localStorage.setItem(SELECTED_RUN_KEY + projectId, next);
        return next;
      });
    } catch (e) { onError(e); }
  }, [projectId, onError]);

  useEffect(() => {
    if (projectId && runId) window.localStorage.setItem(SELECTED_RUN_KEY + projectId, runId);
  }, [projectId, runId]);

  const loadWebSessions = useCallback(async () => {
    try {
      const list = await workspaceApi.listGuidedSecuritySessions(null, 100);
      setWebSessions(list);
      setWebSessionId((current) => (current && list.some((s) => s.id === current) ? current : list[0]?.id ?? null));
    } catch (e) { onError(e); }
  }, [onError]);

  useEffect(() => { if (source === "local") void loadRuns(); else void loadWebSessions(); }, [source, loadRuns, loadWebSessions]);
  useEffect(() => {
    workflowApi.cloudStatus()
      .then((s) => setModel(s.settings.enabled && s.token_stored ? `OpenMindAI · ${s.settings.role_models.default_cloud ?? "openmindai-lite"}` : "Local analyzers · cloud off"))
      .catch(() => setModel("Local analyzers"));
  }, []);

  /** Replay from the durable cursor until caught up (initial load and reconnect). */
  const catchUp = useCallback(async (id: string, from: number) => {
    let next = from;
    for (let guard = 0; guard < 200; guard++) {
      const page: StreamPage = await assessmentApi.page(id, next, 250);
      setItems((cur) => mergeItems(cur, page.items));
      next = Math.max(next, page.next_cursor);
      if (!page.has_more) break;
    }
    cursor.current = Math.max(cursor.current, next);
  }, []);

  const refresh = useCallback(async (id: string) => {
    try {
      const [d, s] = await Promise.all([workflowApi.detail(id), assessmentApi.summary(id)]);
      setDetail(d);
      setSummary(s);
      await catchUp(id, cursor.current);
    } catch (e) { onError(e); }
  }, [catchUp, onError]);

  // Web session has no durable cursor stream; re-read the whole activity+findings
  // set each tick and adapt it into the shared terminal model.
  const refreshWeb = useCallback(async (id: string) => {
    try {
      const s = await workspaceApi.getGuidedSecuritySession(id);
      setWebSession(s);
      if (!s) { setItems([]); setSummary(null); return; }
      const activities = await workspaceApi.listGuidedSecurityActivity(id, 1000);
      const findings = s.scan_id ? await workspaceApi.listWebSecurityFindings(s.scan_id, EMPTY_WEB_FILTER, 500) : [];
      setItems(webSessionStream(s, activities, findings));
      setSummary(webSessionSummary(findings));
    } catch (e) { onError(e); }
  }, [onError]);

  useEffect(() => {
    if (source !== "local") return;
    cursor.current = 0;
    setItems([]);
    setDetail(null);
    setSummary(null);
    if (runId) void refresh(runId);
  }, [source, runId, refresh]);

  useEffect(() => {
    if (source !== "web") return;
    setItems([]);
    setWebSession(null);
    setSummary(null);
    if (webSessionId) void refreshWeb(webSessionId);
  }, [source, webSessionId, refreshWeb]);

  // Push channel from the backend watcher (local only); dedup handles replay overlap.
  useEffect(() => {
    if (source !== "local") return;
    const off = listen<{ run_id: string; page: StreamPage }>("assessment://items", (e) => {
      if (e.payload.run_id !== runId) return;
      setItems((cur) => mergeItems(cur, e.payload.page.items));
      cursor.current = Math.max(cursor.current, e.payload.page.next_cursor);
    });
    const settled = listen<{ run_id: string }>("workflow://settled", (e) => {
      if (e.payload.run_id === runId) { void refresh(e.payload.run_id); void loadRuns(); }
    });
    return () => { void off.then((f) => f()); void settled.then((f) => f()); };
  }, [source, runId, refresh, loadRuns]);

  // Live source-index scan progress, streamed into THIS Workspace terminal so a
  // scan from the Workspace shows here — not only on the Code Analysis page.
  // Keyed by project; a new scan run resets the feed.
  const scanCursor = useRef(0);
  const scanRunId = useRef<string | null>(null);
  useEffect(() => {
    if (source !== "local" || !projectId) {
      setScanItems([]); scanCursor.current = 0; scanRunId.current = null; return;
    }
    const pid = projectId;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function tick() {
      try {
        const latest = await scanProgressApi.latestRun(pid);
        if (cancelled) return;
        if (!latest) { timer = setTimeout(() => void tick(), 5000); return; }
        if (latest.run_id !== scanRunId.current) {
          scanRunId.current = latest.run_id; scanCursor.current = 0; setScanItems([]);
        }
        const page = await scanProgressApi.page(pid, latest.run_id, scanCursor.current);
        if (cancelled) return;
        if (page.events.length) {
          scanCursor.current = page.next_cursor;
          setScanItems((cur) => {
            const have = new Set(cur.map((i) => i.key));
            const add = page.events
              .map((e) => scanEventToItem(latest.run_id, e))
              .filter((i) => !have.has(i.key));
            return add.length ? cur.concat(add) : cur;
          });
        }
        const last = page.events[page.events.length - 1];
        const done = last ? isScanTerminal(last.phase) : false;
        timer = setTimeout(() => void tick(), done ? 4000 : 800);
      } catch { timer = setTimeout(() => void tick(), 2000); }
    }
    void tick();
    return () => { cancelled = true; if (timer) clearTimeout(timer); };
  }, [source, projectId]);

  // Cancel + clear any running AI-agent review when the project or target changes.
  useEffect(() => {
    agentCancel.current = true;
    setAgentItems(readTerminalState(projectId));
    // Review findings are cached per project so changing menus does not erase
    // the completed line-by-line result. A new scan explicitly replaces them.
    agentSeq.current = 0;
  }, [projectId, source]);

  // Terminal view = agent/assessment events + live scan rows + on-device AI-agent
  // review rows, ordered by time.
  const displayItems = useMemo(
    () => {
      if (!scanItems.length && !agentItems.length) return items;
      // Agent-only review: agentItems are already time-ordered, so skip the sort.
      // (Sorting thousands of streamed line rows on every batch would stall the UI.)
      if (!items.length && !scanItems.length) return agentItems;
      return [...items, ...scanItems, ...agentItems].sort((a, b) => a.ts_ms - b.ts_ms || a.seq - b.seq);
    },
    [items, scanItems, agentItems],
  );

  const localLive = source === "local" && !!detail && ACTIVE.has(detail.run.state);
  const webLive = source === "web" && !!webSession && WEB_ACTIVE_STATES.includes(webSession.status);
  const live = localLive || webLive;
  // Fallback poll recovers anything missed (local push gaps, web with no push channel).
  useEffect(() => {
    if (source === "local") {
      if (!runId || !localLive) return;
      const t = window.setInterval(() => { void refresh(runId); }, 2000);
      return () => window.clearInterval(t);
    }
    if (!webSessionId || !webLive) return;
    const t = window.setInterval(() => { void refreshWeb(webSessionId); }, 2000);
    return () => window.clearInterval(t);
  }, [source, runId, webSessionId, localLive, webLive, refresh, refreshWeb]);
  useEffect(() => {
    if (!live) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [live]);

  async function control(fn: () => Promise<unknown>) {
    try { await fn(); if (runId) await refresh(runId); await loadRuns(); } catch (e) { onError(e); }
  }

  const pushAgent = useCallback((message: string, status: string, target: string | null = null) => {
    const seq = ++agentSeq.current;
    setAgentItems((cur) => cur.concat(agentEventItem(seq, message, status, target)));
  }, []);

  // Drive the on-device LLM agent from the Workspace: ensure the local model is
  // running, then stream a live file-by-file review of the project's source
  // files into this terminal. Agent-only — there is no static scan step.
  const runAgentReview = useCallback(async (id: string) => {
    agentCancel.current = false;
    setAgentItems([]);
    agentSeq.current = 0;
    setAgentRunning(true);
    try {
      pushAgent("AI agent: starting on-device model review…", "running");
      let st = await workspaceApi.agentRuntimeStatus();
      if (!st.connected) {
        let file = "";
        try {
          const rows = JSON.parse(await workspaceApi.agentModelsStatus()) as Array<{ file: string; downloading: boolean }>;
          file = rows.find((r) => !r.downloading && r.file.endsWith(".gguf"))?.file ?? "";
        } catch { /* model status unavailable */ }
        if (!file) {
          pushAgent("No local model downloaded — open Account → Setup Agent to download one, then scan again.", "error");
          return;
        }
        pushAgent(`Starting local model ${file} (loading weights can take a few seconds)…`, "running");
        try { st = await workspaceApi.agentConnect(file); }
        catch (e) { pushAgent("Could not start the on-device model: " + String(e), "error"); return; }
      }
      pushAgent(`Model online at 127.0.0.1:${st.port}. Collecting project source files…`, "running");
      if (agentCancel.current) { pushAgent("AI review cancelled.", "ok"); return; }
      // Review EVERY indexed source file (no 25/500 cap): page through the whole
      // project with the keyset cursor. Collecting paths is cheap; the real work
      // is the per-file model inference in the loop below, which the operator can
      // cancel at any time. A high sanity ceiling guards against a runaway index.
      const targets: { relative_path: string }[] = [];
      let cursor: import("../types").FilePageCursor | null = null;
      do {
        if (agentCancel.current) break;
        const page = await workspaceApi.listIndexedFilePage(id, null, cursor, 500);
        for (const f of page.files) targets.push({ relative_path: f.relative_path });
        cursor = page.next_cursor;
      } while (cursor && targets.length < 20000);
      if (!targets.length) {
        pushAgent("No source files indexed for this project yet — import or re-open the project, then scan again.", "ok");
        return;
      }
      pushAgent(`Reviewing ${targets.length} source file(s) with the on-device model…`, "running");
      const stats: ReviewStats = { reviewed: 0, total: targets.length, lines: 0, critical: 0, high: 0, medium: 0, low: 0, clean: 0, issues: 0 };
      setReviewStats({ ...stats });
      setReviewFindings({});
      setSelectedReviewPath(null);
      for (let i = 0; i < targets.length; i++) {
        if (agentCancel.current) { pushAgent("AI review cancelled.", "ok"); break; }
        const f = targets[i];
        const path = f.relative_path;
        // Announce the file BEFORE the (slow) model inference so the terminal
        // shows steady progress instead of appearing frozen on the first file.
        pushAgent(`▸ [${i + 1}/${targets.length}] ${path} — reviewing with the model…`, "running", path);
        let thinkingTicks = 0;
        const thinkingTimer = window.setInterval(() => {
          thinkingTicks++;
          pushAgent(`   ${path} — model thinking… ${thinkingTicks * 5}s`, "running", path);
        }, 5000);
        try {
          // Read the source and the agent's findings together.
          const [src, review] = await Promise.all([
            workspaceApi.readSourceFile(id, path).catch(() => null),
            workspaceApi.agentReviewFile(id, path),
          ]);
          window.clearInterval(thinkingTimer);
          stats.reviewed++;
          stats.lines += review.line_count;
          // Map each line number to its finding for inline marking while scanning.
          const byLine = new Map<number, (typeof review.findings)[number]>();
          for (const fd of review.findings) if (!byLine.has(fd.line)) byLine.set(fd.line, fd);

          pushAgent(`   ${path} — ${review.line_count.toLocaleString()} line(s), ${review.findings.length} finding(s)`, review.findings.length ? "running" : "ok", path);

          // Stream EVERY line into the terminal, numbered, so the scan is visible
          // page-by-page, line-by-line (1,2,3,4…). A line with a finding is marked
          // inline. Rows are pushed in batches with a yield so the UI stays smooth.
          if (src) {
            const srcLines = src.text.split(/\r?\n/);
            const BATCH = 50;
            for (let start = 0; start < srcLines.length; start += BATCH) {
              if (agentCancel.current) break;
              const batch: StreamItem[] = [];
              for (let j = start; j < Math.min(start + BATCH, srcLines.length); j++) {
                const ln = j + 1;
                const raw = srcLines[j];
                const text = raw.length > 200 ? raw.slice(0, 200) + "…" : raw;
                const fd = byLine.get(ln);
                const sev = fd?.severity.toLowerCase();
                const num = String(ln).padStart(4, " ");
                const msg = fd
                  ? `${num} │ ${text}   ⚠ ${fd.severity.toUpperCase()}${fd.cwe ? ` ${fd.cwe}` : ""} · ${fd.title}`
                  : `${num} │ ${text}`;
                batch.push(agentEventItem(++agentSeq.current, msg, fd ? (sev === "critical" || sev === "high" ? "error" : "running") : "line", path));
              }
              // Bound memory for very large scans — keep the most recent rows live.
              setAgentItems((cur) => (cur.length + batch.length > 4000 ? [...cur, ...batch].slice(-4000) : [...cur, ...batch]));
              await new Promise((r) => setTimeout(r, 10));
            }
          }

          // Tally severities and keep per-file findings for the line-by-line viewer.
          for (const fd of review.findings) {
            stats.issues++;
            const sev = fd.severity.toLowerCase();
            if (sev === "critical") stats.critical++; else if (sev === "high") stats.high++; else if (sev === "medium") stats.medium++; else stats.low++;
          }
          if (!review.findings.length) stats.clean++;
          if (review.findings.length) {
            const ff: FileFinding[] = review.findings.map((fd) => ({
              line_start: fd.line, line_end: fd.line, severity: fd.severity,
              category: fd.cwe || "security", title: fd.title, description: fd.fix,
              cwe: fd.cwe || null, status: "open",
            }));
            setReviewFindings((cur) => ({ ...cur, [path]: ff }));
            setSelectedReviewPath((cur) => cur ?? path);
          }
          pushAgent(`  ${review.findings.length ? "⚠" : "✓"} ${path}: ${review.findings.length} issue(s) across ${review.line_count.toLocaleString()} line(s)`, review.findings.length ? "running" : "ok", path);
        } catch (e) {
          window.clearInterval(thinkingTimer);
          pushAgent(`  review failed for ${path}: ${String(e)}`, "error", path);
        }
        setReviewStats({ ...stats });
      }
      pushAgent(`AI agent done — surfaced ${stats.issues} issue(s) across ${stats.reviewed} reviewed file(s) · ${stats.lines.toLocaleString()} lines.`, "ok");
    } finally {
      setAgentRunning(false);
    }
  }, [pushAgent]);

  async function runScanNow() {
    if (!projectId) return;
    if (!agentConnected) {
      setToast({ tone: "error", message: "AI agent is still connecting. Scan will be enabled when the model is active." });
      return;
    }
    setScanning(true);
    try {
      // Scanning requires an ACTIVE on-device agent. If none is connected, send the
      // operator to Setup Agent to download & connect a model and security datasets
      // first — agent + dataset setup is the prerequisite for the AI review.
      const st = await workspaceApi.agentRuntimeStatus().catch(() => null);
      if (!st?.connected) {
        setToast({ tone: "error", message: "No active AI agent. Open Account → Setup Agent to download & connect a model and security datasets, then scan." });
        navigate("setup-agent");
        return;
      }
      // Agent-only scan: stream the on-device AI review of the project's source
      // files into this terminal. No static source-index rebuild, no workflow run.
      setRunId(null);
      setComposing(false);
      await runAgentReview(projectId);
    }
    catch { /* toast already shown */ } finally { setScanning(false); }
  }

  async function importProject() {
    setImporting(true);
    try { await pickAndImportProject(); } finally { setImporting(false); }
  }

  async function runWebScan(target: WebsiteRecord) {
    setWebStarting(true);
    try {
      const session = await scanWebNow(target);
      await loadWebSessions();
      setWebSessionId(session.id);
    } catch { /* toast already shown */ } finally {
      setWebStarting(false);
    }
  }

  function startWebScan(target: WebsiteRecord) {
    if (isWebAuthorized(target.id)) { void runWebScan(target); return; }
    setAuthConfirmed(false);
    setAuthTarget(target);
    // Open a .well-known proof-of-control challenge for this host so the operator
    // can download the verification file and prove ownership before scanning.
    setWebAuthChallenge(null);
    setWebAuthStatus("idle");
    setWebAuthMsg(null);
    void scanAuthApi.create(target.normalized_url)
      .then((c) => { setWebAuthChallenge(c); setWebAuthStatus(c.status); })
      .catch((e) => setWebAuthMsg(String(e)));
  }

  async function downloadWebAuthFile() {
    if (!webAuthChallenge) return;
    setWebAuthMsg(null);
    try {
      const path = await scanAuthApi.pickSavePath(webAuthChallenge.file_name);
      if (!path) return;
      const bytes = await scanAuthApi.saveFile(webAuthChallenge.id, path);
      setWebAuthMsg(`Saved ${bytes} bytes. Upload it to ${webAuthChallenge.well_known_url}, then Verify.`);
    } catch (e) { setWebAuthMsg(String(e)); }
  }

  async function verifyWebAuth() {
    if (!webAuthChallenge) return;
    setWebAuthBusy(true); setWebAuthMsg(null);
    try {
      const r = await scanAuthApi.verify(webAuthChallenge.id);
      setWebAuthStatus(r.status);
      setWebAuthMsg(`${r.host}: ${r.status} — ${r.detail}`);
    } catch (e) { setWebAuthMsg(String(e)); } finally { setWebAuthBusy(false); }
  }

  function confirmWebAuth() {
    if (!authTarget || !authConfirmed || webAuthStatus !== "verified") return;
    rememberWebAuth(authTarget.id);
    const target = authTarget;
    setAuthTarget(null);
    void runWebScan(target);
  }

  const run = detail?.run ?? null;
  const elapsed = run?.started_ms ? (run.finished_ms ?? now) - run.started_ms : null;
  const pendingApprovals = detail?.approvals.filter((a) => a.status === "pending") ?? [];

  // When an agent-only "Scan now" is active there is no workflow run; synthesize a
  // terminal header so the on-device AI review streams into the terminal.
  const agentMeta: StreamMeta | null = (agentRunning || agentItems.length)
    ? { id: "agent-review", state: agentRunning ? "running" : "completed", goal: "On-device AI agent review", outcome: agentRunning ? null : "completed", live: agentRunning }
    : null;
  const meta: StreamMeta | null = source === "local"
    // A previous workflow run may still be present in `detail` while the
    // on-device Agent review is running. The live Agent state must take
    // precedence, otherwise the terminal incorrectly shows `completed`.
    ? (agentMeta ?? (run ? { id: run.id, state: run.state, goal: run.goal, outcome: run.outcome, live: localLive } : null))
    : (webSession ? { id: webSession.id, state: webSession.status, goal: "Authorized web assessment · " + webSession.target_url, outcome: ["completed", "failed", "cancelled"].includes(webSession.status) ? webSession.status : null, live: webLive } : null);
  const target = source === "local" ? (project?.display_name ?? "project") : (webSession ? webSession.target_url.replace(/^https?:\/\//, "") : "web target");

  if (source === "local" && !projectId) {
    return (
      <div className="aw aw-empty">
        <h1>Workspace</h1>
        <p>Open a previous project to load its workspace, or import a new repository folder. Assessments run against an authorized scope.</p>
        {projects.length > 0 && (
          <div className="aw-recent" aria-label="Previous projects">
            <h2 className="aw-recent-title">Previous projects</h2>
            <div className="aw-recent-list">
              {projects.map((p) => (
                <button key={p.id} type="button" className="aw-recent-item" onClick={() => setActiveProjectId(p.id)} title={`Open ${p.display_name}`}>
                  <span className="aw-recent-main">
                    <strong>{p.display_name}</strong>
                    <small>{p.file_count.toLocaleString()} files · {p.symbol_count.toLocaleString()} symbols · {p.language_count} languages</small>
                  </span>
                  <span className="aw-recent-open">Open →</span>
                </button>
              ))}
            </div>
          </div>
        )}
        <div className="aw-import-card">
          <span className="aw-import-icon"><Icon name="folder" size={24}/></span>
          <div className="aw-import-text">
            <strong>Import a repository folder</strong>
            <small>Pick a local project folder to index and review. Nothing leaves your machine.</small>
          </div>
          <button type="button" className="aw-btn aw-btn-primary" disabled={importing} onClick={() => void importProject()}><Icon name="plus"/>{importing ? "Selecting folder…" : "Import project folder"}</button>
        </div>
      </div>
    );
  }

  return (
    <div className={"aw aw-mode-" + source + (panelOpen ? " aw-with-panel" : "")}>
      <header className="aw-header">
        <div className="aw-heading">
          <div className="aw-selectors">
            {source === "local" ? <>
              <label className="aw-select-field"><span>Target</span>
                <select aria-label="Project" value={projectId ?? ""} onChange={(e) => setActiveProjectId(e.target.value)}>
                  {projects.map((p) => <option key={p.id} value={p.id}>{p.display_name}</option>)}
                </select>
              </label>
              <label className="aw-select-field aw-select-wide"><span>Assessment</span>
                <select aria-label="Assessment" value={runId ?? ""} onChange={(e) => { setRunId(e.target.value || null); setComposing(false); }}>
                  {!runs.length && <option value="">No assessments yet</option>}
                  {runs.map((r) => <option key={r.id} value={r.id}>{r.goal.slice(0, 80)}</option>)}
                </select>
              </label>
            </> : <>
              <label className="aw-select-field"><span>Target</span>
                <select aria-label="Website" value={website?.id ?? ""} onChange={(e) => setWebsiteId(e.target.value || null)}>
                  {!websites.length && <option value="">No websites yet</option>}
                  {websites.map((w) => <option key={w.id} value={w.id}>{w.display_name}</option>)}
                </select>
              </label>
              <label className="aw-select-field aw-select-wide"><span>Web scan</span>
                <select aria-label="Web scan" value={webSessionId ?? ""} onChange={(e) => setWebSessionId(e.target.value || null)}>
                  {!webSessions.length && <option value="">No web scans yet</option>}
                  {webSessions.map((s) => <option key={s.id} value={s.id}>{s.target_url.replace(/^https?:\/\//, "")} · {s.status}</option>)}
                </select>
              </label>
            </>}
          </div>
          <div className="aw-meta">
            {meta && <span className={"aw-state aw-state-" + meta.state} role="status"><i aria-hidden="true"/>{meta.state.replaceAll("_", " ")}</span>}
            {source === "local" && elapsed != null && <span className="aw-mono aw-timer" aria-label="Elapsed time">{formatDuration(elapsed)}</span>}
            {meta?.outcome && <span className={"aw-outcome aw-outcome-" + meta.outcome}>outcome: {meta.outcome}</span>}
            <span className="aw-model" title="Model / provider used by cloud-enabled tasks">{model}</span>
          </div>
        </div>
        <div className="aw-run-controls">
          {source === "local" && <>
            <button type="button" className="aw-btn aw-btn-primary" disabled={scanning || !projectId || !agentConnected} title={agentConnected ? "Start on-device AI review" : "Waiting for the local AI model to connect"} onClick={() => void runScanNow()}>{scanning ? "Starting…" : agentConnected ? "Scan now" : "Connecting agent…"}</button>
            {run?.state === "queued" && <button type="button" className="aw-btn" onClick={() => void control(() => workflowApi.start(run.id))}>Start</button>}
            {(run?.state === "running" || run?.state === "queued") && <button type="button" className="aw-btn" onClick={() => void control(() => workflowApi.pause(run.id))}>Pause</button>}
            {(run?.state === "paused" || run?.state === "blocked") && <button type="button" className="aw-btn" onClick={() => void control(() => workflowApi.resume(run.id))}>Resume</button>}
            {run && !TERMINAL_RUN_STATES.includes(run.state) && <button type="button" className="aw-btn aw-btn-danger" onClick={() => void control(() => workflowApi.cancel(run.id))}>Stop</button>}
            <button type="button" className={"aw-btn" + (composing ? "" : "")} onClick={() => setComposing((c) => !c)}>{composing ? "Cancel" : "+ New"}</button>
            <button type="button" className="aw-btn" disabled={importing} onClick={() => void importProject()}>{importing ? "Selecting…" : "Import folder"}</button>
          </>}
          {source === "web" && <>
            <button type="button" className="aw-btn aw-btn-primary" disabled={!website || webStarting} onClick={() => { if (website) startWebScan(website); }}>{webStarting ? "Starting…" : "Scan now"}</button>
            <button type="button" className="aw-btn" onClick={() => setWebsiteComposerOpen(true)}>+ Add website</button>
            <button type="button" className="aw-btn" disabled={!webSessionId} onClick={() => { if (webSessionId) void refreshWeb(webSessionId); }}>Refresh</button>
          </>}
          <PerformanceControls variant="compact" />
          <button type="button" className="aw-btn aw-icon" aria-pressed={panelOpen} aria-label={panelOpen ? "Hide context panel" : "Show context panel"} title={panelOpen ? "Hide context panel" : "Show context panel"} onClick={() => { setPanelOpen(!panelOpen); writePref(PANEL_KEY, !panelOpen); }}>{panelOpen ? "⇥" : "⇤"}</button>
        </div>
      </header>

      {source === "local" && reviewStats && <ReviewStatsBar stats={reviewStats} running={agentRunning} onSelect={setIssueModal}/>}

      {source === "local" && composing && <Composer projectId={projectId!} onCreated={(r) => { setComposing(false); void loadRuns().then(() => setRunId(r.id)); }} onError={onError}/>}

      {summary && <SummaryBar summary={summary} filter={filter} setFilter={setFilter}/>}

      <div className="aw-body">
        <section className="aw-stream-col" aria-label="Live execution stream">
          {meta ? (
            <LiveStream items={displayItems} filter={filter} setFilter={setFilter} meta={meta} agentRunning={source === "local" && agentRunning} canExportReport={source === "local" && run != null} projectId={source === "local" ? (projectId ?? "") : (webSession?.project_id ?? "")} target={target}
              onPickFile={source === "local" ? openFileReview : undefined}
              onChanged={() => { if (source === "local" && runId) { cursor.current = 0; void refresh(runId); } else if (webSessionId) void refreshWeb(webSessionId); }} onError={onError}/>
          ) : (
            <div className="aw-placeholder">{source === "local" ? <>No assessment selected. Press <strong>Scan now</strong> to start the on-device AI agent review.</> : <>No web scan selected. Pick a target and press <strong>Scan now</strong>, or <strong>+ Add website</strong> first.</>}</div>
          )}
        </section>
        {source === "local" && panelOpen && projectId && (
          <aside className="aw-right-col" aria-label="Project AI agent">
            <ProjectChatPanel projectId={projectId} projectName={project?.display_name ?? "project"} reviewStats={reviewStats} reviewFindings={reviewFindings}/>
            {detail && (
              <ContextPanel detail={detail} summary={summary} items={items} target={project?.display_name ?? ""}
                approvals={pendingApprovals} onDecide={(id, digest, ok) => void control(() => workflowApi.decide(id, ok, digest, null))}
                onAgent={(agent) => setFilter({ ...filter, agent: filter.agent === agent ? null : agent })} activeAgent={filter.agent}/>
            )}
          </aside>
        )}
        {source === "web" && panelOpen && webSession && (
          <WebContextPanel session={webSession} summary={summary} items={items}
            elapsed={webSession.started_at ? (webSession.finished_at ? Date.parse(webSession.finished_at) : now) - Date.parse(webSession.started_at) : null}/>
        )}
      </div>

      {source === "local" && projectId && Object.keys(reviewFindings).length > 0 && (
        <>
          <section className="aw-review-tabs" aria-label="Reviewed files" ref={reviewSectionRef}>
            <div className="aw-review-head">
              <span className="aw-review-label">Line-by-line review</span>
              <span className="aw-review-sub">{Object.keys(reviewFindings).length} file{Object.keys(reviewFindings).length === 1 ? "" : "s"} · scroll ←→ to browse</span>
            </div>
            <ReviewChips findings={reviewFindings} selected={selectedReviewPath} onSelect={setSelectedReviewPath}/>
          </section>
          <section className="aw-review-viewer" aria-label="Annotated source">
            {selectedReviewPath ? (
              <AnnotatedFileViewer projectId={projectId} relativePath={selectedReviewPath} findings={reviewFindings[selectedReviewPath] ?? []}/>
            ) : (
              <div className="aw-review-empty">
                <Icon name="code" size={18}/>
                <span>Select a file tab above to open its annotated source with inline findings.</span>
              </div>
            )}
          </section>
        </>
      )}

      {source === "local" && (
        <ReviewFindingsModal
          open={issueModal !== null}
          onClose={() => setIssueModal(null)}
          severity={issueModal ?? "all"}
          findings={reviewFindings}
          onOpenFile={openFileReview}
        />
      )}

      <Modal
        open={!!authTarget}
        onClose={() => setAuthTarget(null)}
        title="Confirm authorization"
        description={authTarget ? `Before CodeTwin tests ${authTarget.display_name} (${authTarget.normalized_url}), confirm you are allowed to.` : ""}
        footer={<>
          <button className="ws-button ws-button-secondary" onClick={() => setAuthTarget(null)}>Cancel</button>
          <button className="ws-button ws-button-primary" onClick={confirmWebAuth} disabled={!authConfirmed || webAuthStatus !== "verified"}>
            <Icon name="security"/>Authorize &amp; scan
          </button>
        </>}
      >
        <label className="ws-field" style={{ flexDirection: "row", alignItems: "flex-start", gap: 10 }}>
          <input type="checkbox" checked={authConfirmed} onChange={(e) => setAuthConfirmed(e.target.checked)} style={{ width: "auto", marginTop: 3 }}/>
          <span>{GUIDED_AUTHORIZATION_STATEMENT}</span>
        </label>
        <p className="ws-form-help">This confirmation is recorded and remembered for this target. CodeTwin runs a bounded, authorized-production assessment — no destructive or state-changing actions.</p>
        <div style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid var(--ws-border)" }}>
          <strong>Prove ownership{webAuthChallenge ? ` of ${webAuthChallenge.host}` : ""}</strong>
          <p className="ws-form-help">Download the verification page and publish it at your site root (<code>{webAuthChallenge?.file_name ?? "codetwin-verification.html"}</code>), then Verify. You cannot authorize &amp; scan until this passes.</p>
          {webAuthChallenge ? <>
            <p className="ws-form-help" style={{ wordBreak: "break-all" }}>Publish at: {webAuthChallenge.well_known_url}</p>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginTop: 6 }}>
              <button className="ws-button ws-button-primary" onClick={() => void downloadWebAuthFile()}>Download HTML file</button>
              <button className="ws-button ws-button-secondary" disabled={webAuthBusy} onClick={() => void verifyWebAuth()}>{webAuthBusy ? "Verifying…" : "Verify"}</button>
              <span className={"ws-status ws-status-" + (webAuthStatus === "verified" ? "active" : webAuthStatus === "failed" ? "offline" : "configured")}>{webAuthStatus}</span>
            </div>
            {webAuthStatus === "failed" && (
              <p className="ws-form-help" style={{ marginTop: 8 }}>
                Verification failed here.{" "}
                <button className="ws-text-button" onClick={() => { setAuthTarget(null); navigate("websites"); }}>
                  Authorize on the website page →
                </button>
              </p>
            )}
          </> : <p className="ws-form-help" role="status">Preparing verification challenge…</p>}
          {webAuthMsg && <p className="ws-form-help" role="status">{webAuthMsg}</p>}
        </div>
      </Modal>
    </div>
  );
}

function Composer({ projectId, onCreated, onError }: { projectId: string; onCreated: (r: WorkflowRun) => void; onError: (e: unknown) => void }) {
  const [goal, setGoal] = useState("");
  const [cloud, setCloud] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <form className="aw-composer" onSubmit={(e) => {
      e.preventDefault();
      setBusy(true);
      workflowApi.createInvestigation(projectId, goal, [], cloud, 3).then(({ run }) => onCreated(run)).catch(onError).finally(() => setBusy(false));
    }}>
      <label htmlFor="aw-goal">Assessment goal</label>
      <textarea id="aw-goal" rows={2} maxLength={4000} value={goal} onChange={(e) => setGoal(e.target.value)} placeholder="e.g. Review authentication and secret handling in the API layer"/>
      <div className="aw-composer-row">
        <label><input type="checkbox" checked={cloud} onChange={(e) => setCloud(e.target.checked)}/> Include OpenMindAI review of redacted summaries (requires project consent)</label>
        <button type="submit" className="aw-btn aw-btn-primary" disabled={busy || !goal.trim()}>{busy ? "Planning…" : "Create plan"}</button>
      </div>
      <p className="aw-hint">Creating a plan executes nothing. Scope approval appears in the context panel; passive analyzers only — no active scanning without the separate authorized web-security workflow.</p>
    </form>
  );
}

const STAT_CARDS: Array<{ key: keyof AssessmentSummary; label: string; tone: string; icon: IconName; severity?: Severity }> = [
  { key: "total", label: "All Findings", tone: "total", icon: "scan" },
  { key: "critical", label: "Critical", tone: "critical", icon: "security", severity: "critical" },
  { key: "high", label: "High", tone: "high", icon: "activity", severity: "high" },
  { key: "medium", label: "Medium", tone: "medium", icon: "activity", severity: "medium" },
  { key: "low", label: "Low", tone: "low", icon: "activity", severity: "low" },
  { key: "info", label: "Informational", tone: "info", icon: "folder", severity: "info" },
  { key: "passed", label: "Passed", tone: "passed", icon: "check" },
];

// One row of stat cards (All Findings / severity breakdown / Passed) shared by the
// local and web terminals; clicking a card filters the stream by that severity.
function SummaryBar({ summary, filter, setFilter }: { summary: AssessmentSummary; filter: StreamFilter; setFilter: (f: StreamFilter) => void }) {
  return (
    <>
    <div className="aw-stats" role="group" aria-label="Finding summary">
      {STAT_CARDS.map((c) => {
        const active = (c.severity && filter.severity === c.severity)
          || (c.key === "total" && filter.kinds === "findings" && !filter.severity && !filter.verification);
        return (
          <button key={c.key} type="button" aria-pressed={!!active} className={"aw-stat aw-stat-" + c.tone + (active ? " active" : "")}
            onClick={() => {
              if (c.key === "passed") return;
              if (active) return setFilter({ ...filter, severity: null, verification: null, kinds: "all" });
              if (c.severity) setFilter({ ...filter, severity: c.severity, verification: null, kinds: "all" });
              else setFilter({ ...filter, kinds: "findings", severity: null, verification: null });
            }}>
            <span className="aw-stat-ico" aria-hidden="true"><Icon name={c.icon} size={16}/></span>
            <span className="aw-stat-label">{c.label}</span>
            <strong className="aw-mono aw-stat-num">{summary[c.key]}</strong>
          </button>
        );
      })}
      </div>
      <p className="aw-coverage" role="status">
        Coverage: {summary.checks_completed}/{summary.checks_total} checks run
        {summary.failed ? ` · ${summary.failed} failed` : ""}
        {summary.blocked ? ` · ${summary.blocked} blocked` : ""}
        {summary.skipped ? ` · ${summary.skipped} skipped` : ""}
        {summary.not_tested ? ` · ${summary.not_tested} not tested (policy/unsupported)` : ""}
      </p>
    </>
  );
}

const REPLAY_SPEEDS = [0.5, 1, 2, 4, 8];
// Base per-line delay in ms; divided by the chosen speed. At 1x each line
// appears about every quarter second so it reads like live `ping` output.
const REPLAY_BASE_MS = 260;

function LiveStream({ items, filter, setFilter, meta, agentRunning, canExportReport, projectId, target, onChanged, onError, onPickFile }: {
  items: StreamItem[]; filter: StreamFilter; setFilter: (f: StreamFilter) => void; meta: StreamMeta | null;
  agentRunning?: boolean; canExportReport: boolean; projectId: string; target: string; onChanged: () => void; onError: (e: unknown) => void;
  onPickFile?: (path: string) => void;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [follow, setFollow] = useState(true);
  const [frozen, setFrozen] = useState<StreamItem[] | null>(null);
  const [limit, setLimit] = useState(RENDER_STEP);
  // Replay re-plays the real recorded items one by one; it never invents output.
  const [replay, setReplay] = useState<number | null>(null);
  const [speed, setSpeed] = useState(1);
  // The terminal is "live" while the native run is active OR the on-device AI
  // agent is still streaming its review.
  const live = (meta?.live ?? false) || !!agentRunning;
  useEffect(() => {
    if (replay === null || replay >= items.length) return;
    const t = window.setTimeout(() => setReplay((r) => (r === null ? r : r + 1)), Math.max(30, REPLAY_BASE_MS / speed));
    return () => window.clearTimeout(t);
  }, [replay, speed, items.length]);
  // Rows newer than what was on screen at load animate in like terminal output.
  const baseline = useRef<number | null>(null);
  useEffect(() => {
    if (baseline.current !== null || !items.length) return;
    const t = window.setTimeout(() => { baseline.current = maxSeq(items); }, 1200);
    return () => window.clearTimeout(t);
  }, [items]);
  const isFresh = (seq: number) => replay !== null || (baseline.current !== null && seq > baseline.current);
  const source = replay !== null ? items.slice(0, replay) : frozen ?? items;
  const filtered = useMemo(() => source.filter((i) => matches(i, filter)), [source, filter]);
  const shown = filtered.length > limit ? filtered.slice(filtered.length - limit) : filtered;
  const agents = useMemo(() => [...new Set(items.map((i) => i.agent).filter(Boolean) as string[])].sort(), [items]);
  const newSinceFreeze = frozen ? Math.max(0, maxSeq(items) - maxSeq(frozen)) : 0;
  const filtering = filter.query !== "" || filter.kinds !== "all" || !!filter.agent || !!filter.severity || !!filter.verification;

  const programmatic = useRef(false);
  useEffect(() => {
    const el = scroller.current;
    if (!el || !follow) return;
    // Lazily rendered rows can change scrollHeight after layout; pin twice.
    const pin = () => { programmatic.current = true; el.scrollTop = el.scrollHeight; };
    pin();
    const frame = requestAnimationFrame(() => { pin(); requestAnimationFrame(pin); });
    return () => cancelAnimationFrame(frame);
  }, [shown, follow]);

  return (
    <>
      <div className="aw-filters">
        <input
          className="aw-search"
          type="search"
          placeholder="Search events, agents, tools, findings, CWE, files…"
          aria-label="Search execution stream"
          value={filter.query}
          onChange={(e) => setFilter({ ...filter, query: e.target.value })}
        />
        <div className="aw-seg" role="group" aria-label="Event kinds">
          {(["all", "findings", "errors", "tools", "agents"] as const).map((k) => (
            <button key={k} type="button" aria-pressed={filter.kinds === k} className={filter.kinds === k ? "active" : ""} onClick={() => setFilter({ ...filter, kinds: k })}>{k}</button>
          ))}
        </div>
        <select className="aw-agent-select" aria-label="Filter by agent" value={filter.agent ?? ""} onChange={(e) => setFilter({ ...filter, agent: e.target.value || null })}>
          <option value="">All agents</option>
          {agents.map((a) => <option key={a} value={a}>{a.replaceAll("_", " ")}</option>)}
        </select>
        {filtering && <button type="button" className="aw-btn aw-btn-ghost" onClick={() => setFilter(EMPTY_FILTER)}>Clear</button>}
        <span className="aw-spacer"/>
        <button type="button" className="aw-btn aw-btn-ghost" aria-pressed={!!frozen} onClick={() => setFrozen(frozen ? null : items)}>
          {frozen ? `Resume view${newSinceFreeze ? ` (+${newSinceFreeze})` : ""}` : "Freeze view"}
        </button>
        <details className="aw-menu">
          <summary className="aw-btn aw-btn-ghost">Export</summary>
          <div className="aw-menu-list">
            <button type="button" onClick={() => void navigator.clipboard.writeText(filtered.map(toLogLine).join("\n"))}>Copy visible lines</button>
            <button type="button" onClick={() => download(`assessment-${meta?.id ?? "log"}.log`, source.map(toLogLine).join("\n"), "text/plain")}>Download .log</button>
            <button type="button" onClick={() => download(`assessment-${meta?.id ?? "log"}.json`, JSON.stringify(source, null, 2), "application/json")}>Download JSON</button>
            {canExportReport && meta && <>
              <button type="button" onClick={() => void assessmentApi.exportReport(meta.id, "sarif").then((t) => download(`assessment-${meta.id}.sarif.json`, t, "application/sarif+json")).catch(onError)}>Download SARIF report</button>
              <button type="button" onClick={() => void assessmentApi.exportReport(meta.id, "html").then((t) => download(`assessment-${meta.id}.html`, t, "text/html")).catch(onError)}>Download HTML report</button>
            </>}
          </div>
        </details>
      </div>
      <div className="aw-term">
      <div className="aw-term-bar">
        <span className="aw-dots" aria-hidden="true"><i/><i/><i/></span>
        <span className="aw-term-title">codetwin@{target}: ~/assessments/{meta?.id.slice(4, 12) ?? ""}</span>
        <span className="aw-spacer"/>
        {replay !== null
          ? <span className="aw-term-badge aw-term-replay">REPLAY {Math.min(replay, items.length)}/{items.length}</span>
          : live ? <span className="aw-term-badge aw-term-live"><i aria-hidden="true"/>LIVE</span>
          : <span className="aw-term-badge">{meta?.state === "awaiting_approval" ? "WAITING" : "DONE"}</span>}
        <span className="aw-term-count">{items.length} events</span>
        {replay === null ? (
          <button type="button" className="aw-term-btn" disabled={!items.length || live} title={live ? "Replay is available after the run settles" : "Replay the recorded events line by line"}
            onClick={() => { setFrozen(null); setFollow(true); setReplay(0); }}>Replay</button>
        ) : (
          <>
            <select className="aw-term-speed" aria-label="Replay speed" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
              {REPLAY_SPEEDS.map((x) => <option key={x} value={x}>{x}x</option>)}
            </select>
            <button type="button" className="aw-term-btn" onClick={() => setReplay(null)}>Stop replay</button>
          </>
        )}
      </div>
      <div className="aw-stream" ref={scroller} role="log" aria-live="polite" aria-relevant="additions"
        onScroll={(e) => {
          if (programmatic.current) { programmatic.current = false; return; }
          const el = e.currentTarget;
          setFollow(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
        }}>
        {filtered.length > shown.length && (
          <button type="button" className="aw-earlier" onClick={() => setLimit((l) => l + RENDER_STEP)}>Show {Math.min(RENDER_STEP, filtered.length - shown.length)} earlier of {filtered.length - shown.length} hidden</button>
        )}
        <div className="aw-prompt"><span className="aw-ps1">$</span> codetwin assess --target "{target}" --goal "{meta?.goal.slice(0, 120) ?? ""}"</div>
        {shown.length === 0 && <div className="aw-placeholder">{items.length ? "No events match the current filters." : "Waiting for events. Approve the plan and start the assessment."}</div>}
        {shown.map((item) => item.type === "event"
          ? <EventRow key={item.key} event={item} fresh={isFresh(item.seq)} onPickFile={onPickFile}/>
          : <FindingCardView key={item.key} card={item} projectId={projectId} onChanged={onChanged} onError={onError}/>)}
        {(live || (replay !== null && replay < items.length)) && (
          <div className="aw-cursor-line"><span className="aw-ps1">&gt;</span> {replay !== null ? "replaying recorded events" : agentRunning ? "AI agent reviewing flagged files" : "agents working"}<span className="aw-blink" aria-hidden="true">_</span></div>
        )}
        {!live && meta?.outcome && (replay === null || replay >= items.length) && (
          <div className="aw-exit">[process exited] state={meta.state} outcome={meta.outcome} events={items.length}</div>
        )}
      </div>
      </div>
      {!follow && <button type="button" className="aw-jump" onClick={() => setFollow(true)}>Jump to latest ↓</button>}
    </>
  );
}

const EventRow = memo(function EventRow({ event, fresh, onPickFile }: { event: StreamEvent; fresh: boolean; onPickFile?: (path: string) => void }) {
  const [open, setOpen] = useState(false);
  // A "finding line" is a review/scan row that flagged an issue on a file. It
  // carries the file path in `target`; clicking it opens that file's annotated
  // source so the operator can read the issue in context (one click → issue).
  const isFinding = !!event.target && (event.status === "error" || event.message.includes("⚠"));
  const canJump = isFinding && !!onPickFile && !!event.target;
  return (
    <div className={"aw-line aw-stage-" + event.stage.toLowerCase() + (fresh ? " aw-fresh" : "") + (canJump ? " aw-line-finding" : "")}>
      <button type="button" className="aw-line-main" aria-expanded={!canJump ? open : undefined}
        title={canJump ? `Open ${event.target} in annotated source` : undefined}
        onClick={() => { if (canJump) onPickFile!(event.target!); else setOpen(!open); }}>
        <span className="aw-line-meta">
          <span className="aw-ts">{formatClock(event.ts_ms)}</span>
          <span className="aw-tag">{event.stage}</span>
          {event.agent && <span className="aw-agent">{event.agent.replaceAll("_", " ")}</span>}
        </span>
        <span className="aw-msg">{event.message}</span>
        {canJump && <span className="aw-line-view" aria-hidden="true">view issue →</span>}
        {event.duration_ms != null && <span className="aw-dur">{formatDuration(event.duration_ms)}</span>}
      </button>
      {open && !canJump && (
        <dl className="aw-line-detail">
          <div><dt>seq</dt><dd>{event.seq}</dd></div>
          <div><dt>assessment</dt><dd>{event.run_id}</dd></div>
          {event.task_id && <div><dt>task</dt><dd>{event.task_id}</dd></div>}
          {event.tool && <div><dt>tool</dt><dd>{event.tool}</dd></div>}
          <div><dt>status</dt><dd>{event.status}</dd></div>
          {event.target && <div><dt>target</dt><dd>{event.target}</dd></div>}
          <div><dt>correlation</dt><dd>{event.correlation_id}</dd></div>
          {event.finding_ids.length > 0 && <div><dt>findings</dt><dd>{event.finding_ids.join(", ")}</dd></div>}
        </dl>
      )}
    </div>
  );
});

const FindingCardView = memo(function FindingCardView({ card, projectId, onChanged, onError }: {
  card: FindingCard; projectId: string; onChanged: () => void; onError: (e: unknown) => void;
}) {
  const [open, setOpen] = useState(card.severity === "critical");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  async function review(verdict: ReviewVerdict) {
    if (!note.trim()) return onError("Add a short review note explaining the evidence for this decision.");
    setBusy(true);
    try { await assessmentApi.review(card, verdict, note.trim(), projectId); setNote(""); onChanged(); } catch (e) { onError(e); } finally { setBusy(false); }
  }
  async function retest() {
    setBusy(true);
    try { await assessmentApi.retestAppSec(projectId); onChanged(); } catch (e) { onError(e); } finally { setBusy(false); }
  }
  const markdown = [
    `### ${card.title} (${card.finding_id})`, `Severity: ${card.severity} · Verification: ${VERIFICATION_LABEL[card.verification]}`,
    `Location: ${card.location ?? card.target}`, card.cwe ? `Weakness: ${card.cwe}` : "", "", card.description, "", `Impact: ${card.impact}`,
    "", "Remediation:", ...card.remediation.map((r) => `- ${r}`), "", "Limitations:", ...card.limitations.map((l) => `- ${l}`),
  ].join("\n");
  return (
    <article className={`aw-finding aw-sev-${card.severity}`} aria-label={`${card.severity} finding: ${card.title}`}>
      <button type="button" className="aw-finding-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="aw-ts">{formatClock(card.ts_ms)}</span>
        <span className={"aw-badge aw-badge-sev-" + card.severity}>{card.severity}</span>
        <span className={"aw-badge aw-badge-ver-" + card.verification}>{VERIFICATION_LABEL[card.verification]}</span>
        <strong className="aw-finding-title">{card.title}</strong>
        <span className="aw-loc aw-mono">{card.location ?? card.target}</span>
        <span className="aw-caret" aria-hidden="true">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="aw-finding-body">
          <dl className="aw-facts">
            <div><dt>Finding ID</dt><dd className="aw-mono">{card.finding_id}</dd></div>
            <div><dt>Source</dt><dd>{card.source} · {card.agent.replaceAll("_", " ")}</dd></div>
            <div><dt>Rule</dt><dd className="aw-mono">{card.rule_id}</dd></div>
            <div><dt>Target</dt><dd>{card.target}</dd></div>
            {card.cwe && <div><dt>CWE</dt><dd>{card.cwe}{card.owasp ? ` · ${card.owasp}` : ""}</dd></div>}
            {card.cve.length > 0 && <div><dt>CVE</dt><dd>{card.cve.join(", ")}</dd></div>}
            {card.cvss != null && <div><dt>CVSS</dt><dd>{card.cvss.toFixed(1)}</dd></div>}
            {card.confidence != null && <div><dt>Confidence</dt><dd>{Math.round(card.confidence * 100)}%</dd></div>}
            {card.first_seen && <div><dt>First detected</dt><dd>{card.first_seen}</dd></div>}
          </dl>
          {card.description && <section><h4>Description</h4><p>{card.description}</p></section>}
          <section><h4>Evidence</h4>
            {card.evidence.length ? <ul className="aw-evidence">{card.evidence.map((e, i) => <li key={i}><span className="aw-mono">{e.kind}{e.location ? ` · ${e.location}` : ""}</span><pre>{e.summary}</pre></li>)}</ul>
              : <p className="aw-hint">No stored evidence excerpt for this finding.</p>}
          </section>
          <section><h4>Impact</h4><p>{card.impact}</p></section>
          <section><h4>Remediation</h4><ol>{card.remediation.map((r, i) => <li key={i}>{r}</li>)}</ol><p className="aw-hint">Basis: {card.remediation_basis}</p></section>
          <section><h4>Verification limits</h4><ul>{card.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul></section>
          {card.review && <p className="aw-review">Last review: <strong>{card.review.verdict.replace("_", " ")}</strong> — {card.review.note} <span className="aw-hint">({card.review.created_at})</span></p>}
          <div className="aw-actions">
            {card.reviewable && <>
              <input aria-label="Review note" placeholder="Review note (required for a verdict)" value={note} onChange={(e) => setNote(e.target.value)} maxLength={1900}/>
              <button type="button" className="aw-btn" disabled={busy} onClick={() => void review("confirmed")}>Confirm (evidence reviewed)</button>
              <button type="button" className="aw-btn" disabled={busy} onClick={() => void review("needs_review")}>Needs validation</button>
              <button type="button" className="aw-btn" disabled={busy} onClick={() => void review("false_positive")}>False positive</button>
            </>}
            {card.reviewable && card.source === "appsec" && <button type="button" className="aw-btn" disabled={busy} onClick={() => void retest()}>Retest (re-run AppSec)</button>}
            <button type="button" className="aw-btn" onClick={() => navigate("security")}>Create fix task</button>
            <button type="button" className="aw-btn" onClick={() => void navigator.clipboard.writeText(markdown)}>Copy finding</button>
            <button type="button" className="aw-btn" onClick={() => download(`finding-${card.finding_id}.json`, JSON.stringify(card, null, 2), "application/json")}>Export evidence</button>
            <button type="button" className="aw-btn" disabled title="Risk acceptance is not supported by the local finding store yet">Accept risk</button>
            <button type="button" className="aw-btn" disabled title="Assignment requires multi-user collaboration, which is not implemented">Assign</button>
          </div>
        </div>
      )}
    </article>
  );
});

const WEB_STATUS_PCT: Record<string, number> = { preparing: 10, awaiting_approval: 25, approved: 40, running: 70, completed: 100, failed: 100, cancelled: 100 };
const WEB_PHASES = ["init", "preflight", "mapping", "testing", "reporting"];

// Right-hand context for a web session — the same panel the local run shows, filled
// from the guided session + its streamed activity (Target / Progress / Recent Findings).
function WebContextPanel({ session, summary, items, elapsed }: {
  session: GuidedSecuritySessionRecord; summary: AssessmentSummary | null; items: StreamItem[]; elapsed: number | null;
}) {
  const findings = items.filter((i): i is FindingCard => i.type === "finding");
  const recent = [...findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)).slice(0, 6);
  const seen = new Set(items.filter((i): i is StreamEvent => i.type === "event").map((e) => e.agent).filter(Boolean) as string[]);
  const pct = WEB_STATUS_PCT[session.status] ?? 0;
  const host = session.target_url.replace(/^https?:\/\//, "").replace(/\/$/, "");
  return (
    <aside className="aw-context" aria-label="Assessment context">
      <section>
        <h3>Target</h3>
        <dl className="aw-target">
          <div><dt>URL</dt><dd className="aw-mono">{session.target_url}</dd></div>
          <div><dt>Scope</dt><dd>{host}</dd></div>
          <div><dt>Type</dt><dd>Web Application</dd></div>
          <div><dt>Environment</dt><dd>{session.environment.replaceAll("_", " ")}</dd></div>
          {session.started_at && <div><dt>Start Time</dt><dd>{new Date(session.started_at).toLocaleString()}</dd></div>}
          {elapsed != null && <div><dt>Duration</dt><dd className="aw-mono">{formatDuration(elapsed)}</dd></div>}
          <div><dt>Status</dt><dd><span className={"aw-state aw-state-" + session.status}><i aria-hidden="true"/>{session.status.replaceAll("_", " ")}</span></dd></div>
        </dl>
      </section>
      <section>
        <h3>Assessment Progress</h3>
        <div className="aw-progress" role="progressbar" aria-label="Assessment progress" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}><span style={{ width: pct + "%" }}/></div>
        <p className="aw-hint">{pct}% · {session.mapping_requests} mapping request{session.mapping_requests === 1 ? "" : "s"}{summary ? ` · ${summary.total} finding${summary.total === 1 ? "" : "s"}` : ""}</p>
        <ul className="aw-phases">
          {WEB_PHASES.map((p) => (
            <li key={p} className={seen.has(p) ? "done" : ""}>
              <span className={"aw-dot aw-dot-" + (seen.has(p) ? "completed" : "pending")} aria-hidden="true"/>
              <span className="aw-phase-name">{p}</span>
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h3>Recent Findings</h3>
        {recent.length ? <ul className="aw-recent">{recent.map((f) => (
          <li key={f.key}><span className={"aw-badge aw-badge-sev-" + f.severity}>{f.severity}</span> <span>{f.title}</span></li>
        ))}</ul> : <p className="aw-hint">No findings in the loaded stream yet.</p>}
      </section>
    </aside>
  );
}

function ContextPanel({ detail, summary, items, target, approvals, onDecide, onAgent, activeAgent }: {
  detail: RunDetail; summary: AssessmentSummary | null; items: StreamItem[]; target: string;
  approvals: RunDetail["approvals"]; onDecide: (id: string, digest: string, approve: boolean) => void;
  onAgent: (agent: string) => void; activeAgent: string | null;
}) {
  const { run, tasks, tool_invocations: tools, attempts } = detail;
  const current = tasks.filter((t) => t.reason_code !== "superseded_by_replan");
  const done = current.filter((t) => ["completed", "failed", "cancelled", "blocked"].includes(t.state)).length;
  const pct = current.length ? Math.round((done / current.length) * 100) : 0;
  const runningTool = (taskId: string) => tools.filter((t) => t.task_id === taskId && t.status === "started").at(-1)?.tool_id;
  const findings = items.filter((i): i is FindingCard => i.type === "finding");
  const recent = [...findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)).slice(0, 5);
  const errors = attempts.filter((a) => a.error_category).length;
  return (
    <aside className="aw-context" aria-label="Assessment context">
      <section>
        <h3>Target</h3>
        <p><strong>{target}</strong></p>
        <p className="aw-hint">Approved capabilities: {run.approved_capabilities.length ? run.approved_capabilities.join(", ") : "none yet"}</p>
        <p className="aw-hint">{run.cloud_consented ? "Cloud disclosure consented (redacted summaries only)" : "Offline only"}</p>
      </section>
      {approvals.length > 0 && (
        <section className="aw-approvals">
          <h3>Waiting for approval</h3>
          {approvals.map((a) => (
            <div key={a.id} className="aw-approval">
              <p>{a.summary}</p>
              <p className="aw-hint aw-mono">scope {a.scope_digest.slice(0, 16)} · expires {new Date(a.expires_ms).toLocaleString()}</p>
              <div className="aw-actions">
                <button type="button" className="aw-btn aw-btn-primary" onClick={() => onDecide(a.id, a.scope_digest, true)}>Approve exact scope</button>
                <button type="button" className="aw-btn" onClick={() => onDecide(a.id, a.scope_digest, false)}>Reject</button>
              </div>
            </div>
          ))}
        </section>
      )}
      <section>
        <h3>Assessment Progress</h3>
        <div className="aw-progress" role="progressbar" aria-label="Tasks settled" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${pct}%` }}/></div>
        <p className="aw-hint">{done}/{current.length} tasks settled · run {run.state.replaceAll("_", " ")}{run.outcome ? ` · outcome ${run.outcome}` : ""}</p>
        {summary && <p className="aw-hint">{summary.passed} check(s) passed · {errors} attempt error(s) · {run.credits_used}/{run.budgets.max_credits} credits</p>}
      </section>
      <section>
        <h3>Active Agents</h3>
        <ul className="aw-agents">
          {current.map((t) => (
            <li key={t.id}>
              <button type="button" aria-pressed={activeAgent === t.role} className={activeAgent === t.role ? "active" : ""} onClick={() => onAgent(t.role)} title="Filter the stream to this agent">
                <span className={"aw-dot aw-dot-" + t.state}/>
                <span className="aw-agent-name">{t.role.replaceAll("_", " ")}</span>
                <span className="aw-hint">{t.state.replaceAll("_", " ")}{t.attempt_count > 1 ? ` · try ${t.attempt_count}` : ""}</span>
                {runningTool(t.id) && <span className="aw-mono aw-hint">⚙ {runningTool(t.id)}</span>}
                {t.started_ms && t.finished_ms && <span className="aw-mono aw-hint">{formatDuration(t.finished_ms - t.started_ms)}</span>}
              </button>
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h3>Recent Findings</h3>
        {recent.length ? <ul className="aw-recent">{recent.map((f) => (
          <li key={f.key}><span className={"aw-badge aw-badge-sev-" + f.severity}>{f.severity}</span> <span>{f.title}</span></li>
        ))}</ul> : <p className="aw-hint">No findings in the loaded stream.</p>}
      </section>
      <section>
        <h3>Resources</h3>
        <p className="aw-hint">Parallel workers: {run.budgets.max_parallel} · runtime budget {Math.round(run.budgets.max_runtime_ms / 60000)} min. CPU/memory usage is not measured by the orchestrator.</p>
      </section>
    </aside>
  );
}
