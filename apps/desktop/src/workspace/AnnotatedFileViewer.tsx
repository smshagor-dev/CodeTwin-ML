import { useEffect, useMemo, useState } from "react";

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
  const openRepair = (finding?: FileFinding) => {
    const params = new URLSearchParams({ project: projectId, file: relativePath });
    if (finding?.title) params.set("objective", `Repair: ${finding.title} in ${relativePath}`);
    window.location.hash = `#/repair?${params.toString()}`;
  };

  return (
    <Panel
      title={`Line-by-line · ${relativePath}`}
      action={<div className="afv-panel-action"><span className="ws-count">{findings.length} finding{findings.length === 1 ? "" : "s"} on this file</span>{findings.length > 0 && <button type="button" className="ws-button ws-button-secondary afv-repair-button" onClick={() => openRepair(findings[0])}>Repair with Agent</button>}</div>}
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
        </>
      )}
    </Panel>
  );
}

const AFV_CSS = `
.afv-panel-action{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.afv-repair-button{font-size:11px;padding:4px 9px}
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
