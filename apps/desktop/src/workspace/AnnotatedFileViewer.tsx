import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

import { workspaceApi } from "./api";
import { Panel } from "./ui";

type FileContent = {
  relative_path: string;
  text: string;
  line_count: number;
  byte_size: number;
  truncated: boolean;
};

export type FileFinding = {
  line_start: number;
  line_end: number;
  severity: string;
  category: string;
  title: string;
  description: string;
  cwe: string | null;
  status: string;
};

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const sevKey = (s: string | null | undefined) => (s ?? "info").toLowerCase();

/**
 * Line-by-line annotated view of one source file: every line is shown and
 * numbered, and lines inside any finding's [line_start, line_end] are highlighted
 * by severity with the finding rendered inline on that line. Source and findings
 * are fetched fresh via read-only commands; findings are matched to the file by
 * its relative path (findings often carry no file_id, only an evidence path).
 */
export function AnnotatedFileViewer({ projectId, relativePath, findings: providedFindings }: { projectId: string; relativePath: string; findings?: FileFinding[] }) {
  const [content, setContent] = useState<FileContent | null>(null);
  const [findings, setFindings] = useState<FileFinding[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [repairOpen, setRepairOpen] = useState(false);
  const [repairBusy, setRepairBusy] = useState(false);
  const [repairConsent, setRepairConsent] = useState(false);
  const [repairReviewed, setRepairReviewed] = useState(false);
  const [repairNotice, setRepairNotice] = useState<string | null>(null);
  const [repairError, setRepairError] = useState<string | null>(null);
  const [repairPlan, setRepairPlan] = useState<{ id: string; status: string } | null>(null);
  const [repairChange, setRepairChange] = useState<{ id: string; file_id: string; relative_path: string; base_content_hash: string; proposed_content_hash: string; proposed_content: string } | null>(null);

  useEffect(() => {
    let cancelled = false;
    setContent(null);
    setFindings([]);
    setError(null);
    setLoading(true);
    // When findings are supplied (e.g. the on-device AI agent's per-line results),
    // use them directly; otherwise read persisted findings for this file.
    const findingsFor = providedFindings !== undefined
      ? Promise.resolve(providedFindings)
      : workspaceApi.listFileFindings(projectId, relativePath).catch(() => [] as FileFinding[]);
    Promise.all([
      workspaceApi.readSourceFile(projectId, relativePath),
      findingsFor,
    ])
      .then(([c, f]) => { if (!cancelled) { setContent(c); setFindings(f); } })
      .catch((e) => { if (!cancelled) setError(String(e)); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [projectId, relativePath, providedFindings]);

  // Map each 1-based line number to the findings that cover it.
  const byLine = useMemo(() => {
    const map = new Map<number, FileFinding[]>();
    for (const f of findings) {
      const start = f.line_start > 0 ? f.line_start : 0;
      if (!start) continue;
      const end = Math.max(start, f.line_end || start);
      for (let ln = start; ln <= end; ln++) {
        const arr = map.get(ln);
        if (arr) arr.push(f); else map.set(ln, [f]);
      }
    }
    return map;
  }, [findings]);

  const lines = content ? content.text.split(/\r?\n/) : [];
  const openRepair = () => {
    setRepairOpen(true); setRepairNotice(null); setRepairError(null);
  };

  async function generateInlineDraft() {
    if (!content || !repairConsent || !findings[0]) return;
    setRepairBusy(true); setRepairError(null); setRepairNotice(null); setRepairConsent(false);
    try {
      const files = await workspaceApi.listFiles(projectId, relativePath, 20);
      const file = files.find((item) => item.relative_path === relativePath);
      if (!file) throw new Error("The scanned source file is no longer indexed. Re-scan before repairing.");
      const snapshot = await workspaceApi.readRepairSource(file.id);
      // Keep the local model response bounded: inline repair only needs the
      // finding's nearby lines, not a complete replacement for a large file.
      const finding = findings[0];
      const startLine = Math.max(1, (finding.line_start ?? 1) - 1);
      // Rust's `str::lines()` does not count a trailing empty line, so use the
      // same effective line count here to keep the edit window in bounds.
      const sourceLineCount = Math.max(1, snapshot.content.split(/\r?\n/).filter((line, index, all) => index < all.length - 1 || line.length > 0).length);
      const endLine = Math.min(sourceLineCount, (finding.line_end ?? finding.line_start ?? 1) + 1);
      const plan = await invoke<{ id: string; status: string }>("generate_ai_repair_draft", {
        projectId, findingId: null, fileIds: [file.id], referenceFileIds: [],
        reviewedHashes: { [file.id]: snapshot.content_hash },
        editWindows: { [file.id]: { start_line: startLine, end_line: endLine } },
        objective: `Repair: ${findings[0].title} in ${relativePath}`, consent: true,
      });
      const changes = await invoke<Array<{ id: string; file_id: string; relative_path: string; base_content_hash: string; proposed_content_hash: string; proposed_content: string }>>("list_repair_changes", { repairId: plan.id, limit: 500 });
      setRepairPlan(plan); setRepairChange(changes[0] ?? null);
      setRepairNotice("Draft generated by the local model. Review the complete replacement before approval.");
    } catch (e) { setRepairError(String(e)); } finally { setRepairBusy(false); }
  }

  async function approveInlineDraft() {
    if (!repairPlan || !repairChange || !repairReviewed) return;
    setRepairBusy(true); setRepairError(null);
    try {
      const plan = await invoke<{ id: string; status: string }>("approve_reviewed_repair_plan", { repairId: repairPlan.id, reviewedChanges: [repairChange] });
      setRepairPlan(plan); setRepairNotice("Approved. Apply is still a separate action and will run hash verification.");
    } catch (e) { setRepairError(String(e)); } finally { setRepairBusy(false); }
  }

  async function applyInlineDraft() {
    if (!repairPlan || repairPlan.status !== "approved") return;
    setRepairBusy(true); setRepairError(null);
    try {
      const run = await invoke<{ status: string; error_message?: string | null }>("apply_repair_plan", { repairId: repairPlan.id });
      if (run.status === "applied") setRepairNotice("Repair applied with hash-verified backup. Re-scan to verify the result.");
      else setRepairError(run.error_message ?? `Repair application ended with status ${run.status}.`);
    } catch (e) { setRepairError(String(e)); } finally { setRepairBusy(false); }
  }

  return (
    <Panel
      title={`Line-by-line · ${relativePath}`}
      action={<div className="afv-panel-action"><span className="ws-count">{findings.length} finding{findings.length === 1 ? "" : "s"} on this file</span>{findings.length > 0 && <button type="button" className="ws-button ws-button-secondary afv-repair-button" onClick={openRepair}>Repair with Agent</button>}</div>}
    >
      <style>{AFV_CSS}</style>
      {loading && <p className="ws-inline-empty">Loading source…</p>}
      {error && <p className="ws-error">{error}</p>}
      {content && (
        <>
          <div className="afv-meta">
            {content.line_count.toLocaleString()} lines · {content.byte_size.toLocaleString()} bytes
            {content.truncated ? " · truncated for view" : ""} · {findings.length} finding{findings.length === 1 ? "" : "s"}
          </div>
          <div className="afv-code" role="region" aria-label={`Source of ${relativePath}`}>
            {lines.map((text, i) => {
              const ln = i + 1;
              const hits = byLine.get(ln);
              const sev = hits
                ? hits.map((h) => sevKey(h.severity)).sort((a, b) => (SEV_RANK[a] ?? 9) - (SEV_RANK[b] ?? 9))[0]
                : null;
              return (
                <div key={ln} className={`afv-row${hits ? ` afv-flag afv-sev-${sev}` : ""}`}>
                  <span className="afv-ln">{ln}</span>
                  <code className="afv-src">{text.length ? text : " "}</code>
                  {hits && (
                    <div className="afv-finds">
                      {hits.map((h, k) => (
                        <span key={k} className={`afv-badge afv-sev-${sevKey(h.severity)}`} title={h.description}>
                          {sevKey(h.severity).toUpperCase()} · {h.title}
                          {h.cwe ? ` (${h.cwe})` : ""}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          {repairOpen && <div className="afv-repair-box">
            <div className="afv-repair-head"><strong>Repair with Agent</strong><button type="button" className="ws-button ws-button-secondary" onClick={() => setRepairOpen(false)}>Close</button></div>
            <p className="ws-inline-empty">Selected finding: {findings[0]?.title}. The repair stays in this panel; no navigation occurs.</p>
            {!repairPlan && <label className="afv-consent"><input type="checkbox" checked={repairConsent} onChange={(e) => setRepairConsent(e.target.checked)} /> I consent to send this reviewed source file to the configured local model for a repair draft.</label>}
            {!repairPlan && <button type="button" className="ws-button afv-repair-action" disabled={!repairConsent || repairBusy} onClick={generateInlineDraft}>{repairBusy ? "Repairing…" : "Repair with your agent"}</button>}
            {repairChange && <pre className="afv-diff" aria-label="Proposed repair">{repairChange.proposed_content}</pre>}
            {repairChange && repairPlan?.status === "draft" && <><label className="afv-consent"><input type="checkbox" checked={repairReviewed} onChange={(e) => setRepairReviewed(e.target.checked)} /> I reviewed the complete proposed replacement and approve this plan.</label><button type="button" className="ws-button afv-repair-action" disabled={!repairReviewed || repairBusy} onClick={approveInlineDraft}>{repairBusy ? "Approving…" : "Approve repair plan"}</button></>}
            {repairPlan?.status === "approved" && <button type="button" className="ws-button" disabled={repairBusy} onClick={applyInlineDraft}>Apply approved repair</button>}
            {repairNotice && <p className="ws-success">{repairNotice}</p>}{repairError && <p className="ws-error">{repairError}</p>}
          </div>}
        </>
      )}
    </Panel>
  );
}

const AFV_CSS = `
.afv-panel-action{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.afv-repair-button{font-size:11px;padding:4px 9px}.afv-repair-action{background:#18b8d1!important;color:#07141a!important;border:1px solid #43d5e8!important;font-weight:700;box-shadow:0 4px 14px rgba(24,184,209,.25)}.afv-repair-action:hover:not(:disabled){background:#35c9df!important}.afv-repair-action:disabled{background:#3a4248!important;color:#929ba1!important;border-color:#4b555c!important;box-shadow:none}
.afv-repair-box{margin:12px 0;padding:12px;max-height:min(72vh,760px);overflow-y:auto;overscroll-behavior:contain;border:1px solid rgba(45,190,210,.35);border-radius:8px;background:rgba(45,190,210,.06)}
.afv-repair-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}.afv-consent{display:flex;gap:8px;align-items:flex-start;margin:10px 0;font-size:12px}.afv-diff{max-height:260px;overflow:auto;padding:10px;margin:10px 0;border-radius:6px;background:rgba(0,0,0,.25);white-space:pre-wrap;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.afv-meta{font-size:12px;opacity:.7;margin:0 0 8px}
.afv-code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.5;
  max-height:60vh;overflow:auto;border:1px solid rgba(128,128,128,.25);border-radius:8px;background:rgba(128,128,128,.04)}
.afv-row{display:grid;grid-template-columns:52px 1fr;align-items:start;column-gap:12px;padding:0 10px}
.afv-ln{color:rgba(128,128,128,.7);text-align:right;user-select:none;padding-top:1px}
.afv-src{white-space:pre;overflow-wrap:normal;color:inherit}
.afv-finds{grid-column:2;display:flex;flex-wrap:wrap;gap:6px;margin:3px 0 5px}
.afv-badge{display:inline-block;font-size:11px;padding:1px 7px;border-radius:999px;border:1px solid transparent}
.afv-flag .afv-src{background:linear-gradient(90deg,rgba(255,170,0,.14),transparent)}
.afv-sev-critical.afv-flag .afv-src,.afv-sev-high.afv-flag .afv-src{background:linear-gradient(90deg,rgba(255,80,80,.18),transparent)}
.afv-sev-medium.afv-flag .afv-src{background:linear-gradient(90deg,rgba(255,170,0,.16),transparent)}
.afv-sev-low.afv-flag .afv-src,.afv-sev-info.afv-flag .afv-src{background:linear-gradient(90deg,rgba(90,150,255,.14),transparent)}
.afv-badge.afv-sev-critical,.afv-badge.afv-sev-high{background:rgba(255,80,80,.16);border-color:rgba(255,80,80,.45);color:#ff6b6b}
.afv-badge.afv-sev-medium{background:rgba(255,170,0,.16);border-color:rgba(255,170,0,.45);color:#f0a500}
.afv-badge.afv-sev-low,.afv-badge.afv-sev-info{background:rgba(90,150,255,.16);border-color:rgba(90,150,255,.45);color:#6ea8ff}
`;
