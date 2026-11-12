import { useEffect, useMemo, useRef, useState } from "react";
import {
  CATEGORIES,
  CATEGORY_LABELS,
  categoryColor,
  defaultFilters,
  filtersToQuery,
  isUnresolved,
  layoutGraph,
  nodeSeverity,
  rungLabel,
  securityGraphApi,
  type GraphEdge,
  type GraphFilters,
  type GraphNode,
  type GraphRun,
  type SecurityGraph,
} from "./securityGraphApi";
import { EmptyState, LoadingState, Panel, formatDate, shortPath } from "./ui";
import "./security-graph.css";

const WIDTH = 820;
const HEIGHT = 520;

interface ViewTransform {
  x: number;
  y: number;
  scale: number;
}

type Selection =
  | { kind: "node"; node: GraphNode }
  | { kind: "edge"; edge: GraphEdge }
  | null;

/**
 * The Security Graph: a read-only, bounded visualization of the persisted
 * cross-boundary relationships (FFI / REST / gRPC / IPC / taint) and
 * authorization findings for a project at a chosen run (historical snapshot).
 */
export function SecurityGraphPanel({ projectId }: { projectId: string }) {
  const [runs, setRuns] = useState<GraphRun[]>([]);
  const [runId, setRunId] = useState<string | null>(null);
  const [graph, setGraph] = useState<SecurityGraph | null>(null);
  const [filters, setFilters] = useState<GraphFilters>(defaultFilters);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selection, setSelection] = useState<Selection>(null);
  const [view, setView] = useState<ViewTransform>({ x: 0, y: 0, scale: 1 });
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);
  const mounted = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Load available graph-bearing runs for snapshot selection.
  useEffect(() => {
    let cancelled = false;
    securityGraphApi
      .runs(projectId)
      .then((list) => {
        if (cancelled || !mounted.current) return;
        setRuns(list);
      })
      .catch((reason) => !cancelled && setError(String(reason)));
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  // (Re)build the graph when the project, run, or filters change.
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    securityGraphApi
      .graph(projectId, filtersToQuery(filters, runId))
      .then((result) => {
        if (cancelled || !mounted.current) return;
        setGraph(result);
        setSelection(null);
      })
      .catch((reason) => !cancelled && mounted.current && setError(String(reason)))
      .finally(() => !cancelled && mounted.current && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [projectId, runId, filters]);

  const layout = useMemo(
    () => (graph ? layoutGraph(graph, { width: WIDTH, height: HEIGHT }) : new Map()),
    [graph],
  );

  function toggleCategory(category: string) {
    setFilters((prev) => {
      const next = new Set(prev.categories);
      if (next.has(category)) next.delete(category);
      else next.add(category);
      return { ...prev, categories: next };
    });
  }

  function onWheel(event: React.WheelEvent) {
    event.preventDefault();
    setView((v) => {
      const scale = Math.min(4, Math.max(0.25, v.scale * (event.deltaY < 0 ? 1.1 : 0.9)));
      return { ...v, scale };
    });
  }
  function onMouseDown(event: React.MouseEvent) {
    drag.current = { x: event.clientX, y: event.clientY, vx: view.x, vy: view.y };
  }
  function onMouseMove(event: React.MouseEvent) {
    if (!drag.current) return;
    setView((v) => ({
      ...v,
      x: drag.current!.vx + (event.clientX - drag.current!.x),
      y: drag.current!.vy + (event.clientY - drag.current!.y),
    }));
  }
  function endDrag() {
    drag.current = null;
  }
  function resetView() {
    setView({ x: 0, y: 0, scale: 1 });
  }

  const summary = graph?.summary;

  return (
    <Panel
      title="Security Graph"
      action={
        <div className="ws-sg-runbar">
          <label className="ws-field ws-sg-runselect">
            <span>Snapshot</span>
            <select
              aria-label="Run snapshot"
              value={runId ?? ""}
              onChange={(e) => setRunId(e.target.value || null)}
            >
              <option value="">Latest scan</option>
              {runs.map((run) => (
                <option key={run.run_id} value={run.run_id}>
                  {formatDate(run.started_at)} · {run.ffi_edges + run.service_edges} edges,{" "}
                  {run.taint_flows} flows, {run.authz_findings} authz
                </option>
              ))}
            </select>
          </label>
          <button className="ws-button ws-button-secondary" onClick={resetView}>
            Reset view
          </button>
        </div>
      }
    >
      <p className="ws-sg-intro">
        Persisted cross-boundary relationships and findings for the selected run. Read-only,
        bounded, and historical — switching the snapshot shows exactly what that scan found.
      </p>

      <div className="ws-sg-filters">
        {CATEGORIES.map((category) => (
          <label key={category} className="ws-sg-chip" style={{ borderColor: categoryColor(category) }}>
            <input
              type="checkbox"
              checked={filters.categories.has(category)}
              onChange={() => toggleCategory(category)}
            />
            <span className="ws-sg-dot" style={{ background: categoryColor(category) }} />
            {CATEGORY_LABELS[category]}
          </label>
        ))}
        <label className="ws-field ws-sg-search">
          <span>Search</span>
          <input
            value={filters.search}
            placeholder="path or label…"
            onChange={(e) => setFilters((p) => ({ ...p, search: e.target.value }))}
          />
        </label>
        <label className="ws-sg-toggle">
          <input
            type="checkbox"
            checked={filters.resolvedOnly}
            onChange={(e) => setFilters((p) => ({ ...p, resolvedOnly: e.target.checked }))}
          />
          Resolved only
        </label>
        <label className="ws-field ws-sg-rung">
          <span>Min rung</span>
          <select
            aria-label="Minimum evidence rung"
            value={filters.minRung}
            onChange={(e) => setFilters((p) => ({ ...p, minRung: Number(e.target.value) }))}
          >
            {[1, 2, 3, 4, 5].map((r) => (
              <option key={r} value={r}>
                {r} — {rungLabel(r)}
              </option>
            ))}
          </select>
        </label>
      </div>

      {summary && (
        <div className="ws-sg-summary" role="status">
          <Badge label="Nodes" value={summary.node_count} />
          <Badge label="Edges" value={summary.edge_count} />
          <Badge label="FFI" value={summary.ffi_edges} color={categoryColor("ffi")} />
          <Badge label="REST" value={summary.rest_edges} color={categoryColor("rest")} />
          <Badge label="gRPC" value={summary.grpc_edges} color={categoryColor("grpc")} />
          <Badge label="IPC" value={summary.ipc_edges} color={categoryColor("ipc")} />
          <Badge label="Taint" value={summary.taint_edges} color={categoryColor("taint")} />
          <Badge label="Authz" value={summary.authz_findings} color={categoryColor("authz")} />
          <Badge label="Resolved" value={summary.resolved_edges} />
          <Badge label="Unresolved" value={summary.unresolved_edges} />
        </div>
      )}

      {graph?.truncated && (
        <p className="ws-sg-warn">
          Graph bounded to {graph.edges.length} edges — narrow the filters to see the rest.
        </p>
      )}

      {error && <EmptyState title="Could not build the graph" description={error} />}
      {loading && !graph && <LoadingState label="Building graph…" />}

      {graph && !error && (
        <div className="ws-sg-stage">
          <svg
            className="ws-sg-svg"
            viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
            role="img"
            aria-label="security relationship graph"
            onWheel={onWheel}
            onMouseDown={onMouseDown}
            onMouseMove={onMouseMove}
            onMouseUp={endDrag}
            onMouseLeave={endDrag}
          >
            <g transform={`translate(${view.x} ${view.y}) scale(${view.scale})`}>
              {graph.edges.map((edge) => {
                const a = layout.get(edge.source);
                const b = layout.get(edge.target);
                if (!a || !b) return null;
                const selected = selection?.kind === "edge" && selection.edge.id === edge.id;
                return (
                  <line
                    key={edge.id}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke={categoryColor(edge.category)}
                    strokeWidth={selected ? 3 : 1.4}
                    strokeOpacity={edge.sanitized ? 0.35 : 0.8}
                    strokeDasharray={isUnresolved(edge) ? "5 4" : undefined}
                    className="ws-sg-edge"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelection({ kind: "edge", edge });
                    }}
                  />
                );
              })}
              {graph.nodes.map((node) => {
                const p = layout.get(node.id);
                if (!p) return null;
                const severity = nodeSeverity(node);
                const radius = 6 + Math.min(10, node.finding_count * 2) + (node.kind === "external" ? 0 : 2);
                const color = node.categories.length ? categoryColor(node.categories[0]) : "#9aa4b2";
                const selected = selection?.kind === "node" && selection.node.id === node.id;
                return (
                  <g
                    key={node.id}
                    transform={`translate(${p.x} ${p.y})`}
                    className={`ws-sg-node ws-sg-sev-${severity}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelection({ kind: "node", node });
                    }}
                  >
                    <circle
                      r={radius}
                      fill={node.kind === "external" ? "transparent" : color}
                      stroke={color}
                      strokeWidth={node.kind === "external" ? 1.6 : selected ? 3 : 1}
                      strokeDasharray={node.kind === "external" ? "3 3" : undefined}
                    />
                    {node.finding_count > 0 && (
                      <circle r={3} cx={radius - 2} cy={-radius + 2} fill="#ff5c77" />
                    )}
                    <text y={radius + 11} textAnchor="middle" className="ws-sg-label">
                      {shortPath(node.label, 24)}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          <aside className="ws-sg-detail">
            {!selection && (
              <p className="ws-sg-hint">
                Click a node or edge for its evidence. Scroll to zoom, drag to pan.
              </p>
            )}
            {selection?.kind === "edge" && <EdgeDetail edge={selection.edge} />}
            {selection?.kind === "node" && <NodeDetail node={selection.node} />}
          </aside>
        </div>
      )}

      {graph && !loading && graph.nodes.length === 0 && !error && (
        <EmptyState
          title="No relationships for this run"
          description="This snapshot has no cross-boundary edges or authorization findings. Run a scan, or widen the filters."
        />
      )}
    </Panel>
  );
}

function Badge({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <span className="ws-sg-badge">
      {color && <span className="ws-sg-dot" style={{ background: color }} />}
      <strong>{value}</strong> {label}
    </span>
  );
}

function EdgeDetail({ edge }: { edge: GraphEdge }) {
  return (
    <div className="ws-sg-card">
      <h4>
        <span className="ws-sg-dot" style={{ background: categoryColor(edge.category) }} />
        {CATEGORY_LABELS[edge.category] ?? edge.category}
        {edge.sanitized && <span className="ws-sg-tag">sanitized</span>}
      </h4>
      <dl>
        <Row k="From" v={`${edge.source_path}${edge.source_line ? `:${edge.source_line}` : ""}`} />
        <Row
          k="To"
          v={edge.target_path ? `${edge.target_path}${edge.target_line ? `:${edge.target_line}` : ""}` : "(external / unresolved)"}
        />
        <Row k="Relationship" v={edge.subtype || edge.label} />
        {edge.resolution_state && <Row k="Resolution" v={edge.resolution_state} />}
        {edge.evidence_rung != null && <Row k="Evidence" v={`rung ${edge.evidence_rung} — ${rungLabel(edge.evidence_rung)}`} />}
        {edge.cwe && <Row k="CWE" v={edge.cwe} />}
        {edge.confidence != null && <Row k="Confidence" v={edge.confidence.toFixed(2)} />}
      </dl>
      <p className="ws-sg-evidence">{edge.detail}</p>
    </div>
  );
}

function NodeDetail({ node }: { node: GraphNode }) {
  return (
    <div className="ws-sg-card">
      <h4>
        {node.kind === "external" ? "External endpoint" : "File"}
        {node.language && <span className="ws-sg-tag">{node.language}</span>}
      </h4>
      <dl>
        <Row k="Node" v={node.label} />
        {node.categories.length > 0 && <Row k="Boundaries" v={node.categories.map((c) => CATEGORY_LABELS[c] ?? c).join(", ")} />}
        {node.finding_count > 0 && <Row k="Findings" v={String(node.finding_count)} />}
      </dl>
      {node.findings.map((finding, i) => (
        <div key={i} className="ws-sg-finding">
          <div className="ws-sg-finding-head">
            <strong>{finding.class.replaceAll("_", " ")}</strong>
            {finding.cwe && <span className="ws-sg-tag">{finding.cwe}</span>}
            <span className="ws-sg-tag">rung {finding.rung} · {rungLabel(finding.rung)}</span>
          </div>
          <code className="ws-sg-loc">
            {finding.file}
            {finding.line ? `:${finding.line}` : ""}
          </code>
          <p className="ws-sg-evidence">{finding.evidence}</p>
          {finding.guard_state && <p className="ws-sg-sub">guard: {finding.guard_state}</p>}
        </div>
      ))}
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="ws-sg-row">
      <dt>{k}</dt>
      <dd>{v}</dd>
    </div>
  );
}
