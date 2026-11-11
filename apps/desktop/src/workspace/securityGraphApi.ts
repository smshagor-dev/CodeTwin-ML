import { invoke } from "@tauri-apps/api/core";

/** Mirrors Rust `codetwin_core::security_graph` types. */
export interface GraphFinding {
  kind: string;
  class: string;
  cwe: string | null;
  rung: number;
  file: string;
  line: number | null;
  evidence: string;
  detail: string | null;
  guard_state: string | null;
  sensitive_operation: string | null;
}

export interface GraphNode {
  id: string;
  kind: string; // "file" | "external"
  label: string;
  language: string | null;
  finding_count: number;
  max_finding_rung: number | null;
  categories: string[];
  findings: GraphFinding[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  category: string; // ffi | rest | grpc | ipc | taint
  subtype: string;
  resolution_state: string | null;
  evidence_rung: number | null;
  confidence: number | null;
  cwe: string | null;
  sanitized: boolean;
  label: string;
  detail: string;
  source_path: string;
  source_line: number | null;
  target_path: string | null;
  target_line: number | null;
}

export interface GraphSummary {
  node_count: number;
  edge_count: number;
  ffi_edges: number;
  rest_edges: number;
  grpc_edges: number;
  ipc_edges: number;
  taint_edges: number;
  authz_findings: number;
  resolved_edges: number;
  unresolved_edges: number;
}

export interface SecurityGraph {
  project_id: string;
  run_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  summary: GraphSummary;
  truncated: boolean;
}

export interface GraphRun {
  run_id: string;
  status: string | null;
  started_at: string | null;
  finished_at: string | null;
  ffi_edges: number;
  service_edges: number;
  taint_flows: number;
  authz_findings: number;
}

export interface GraphQueryParams {
  runId?: string | null;
  categories?: string[] | null;
  resolutionStates?: string[] | null;
  minRung?: number | null;
  search?: string | null;
  includeSanitized?: boolean;
  maxEdges?: number;
  maxFindings?: number;
}

export const securityGraphApi = {
  graph: (projectId: string, params: GraphQueryParams = {}) =>
    invoke<SecurityGraph>("security_graph", {
      projectId,
      runId: params.runId ?? null,
      categories: params.categories ?? null,
      resolutionStates: params.resolutionStates ?? null,
      minRung: params.minRung ?? null,
      search: params.search ?? null,
      includeSanitized: params.includeSanitized ?? false,
      maxEdges: params.maxEdges ?? null,
      maxFindings: params.maxFindings ?? null,
    }),
  runs: (projectId: string) => invoke<GraphRun[]>("security_graph_runs", { projectId }),
};

/** All edge categories, in presentation order. */
export const CATEGORIES = ["ffi", "rest", "grpc", "ipc", "taint", "authz"] as const;
export type Category = (typeof CATEGORIES)[number];

export const CATEGORY_LABELS: Record<string, string> = {
  ffi: "FFI / native",
  rest: "REST",
  grpc: "gRPC",
  ipc: "IPC",
  taint: "Taint flow",
  authz: "Authorization",
};

/** A stable, legible color per category (keep in sync with CSS tokens). */
export function categoryColor(category: string): string {
  switch (category) {
    case "ffi":
      return "#b07cff";
    case "rest":
      return "#4ea1ff";
    case "grpc":
      return "#3ad0c0";
    case "ipc":
      return "#f5a742";
    case "taint":
      return "#ff5c77";
    case "authz":
      return "#ffd24a";
    default:
      return "#9aa4b2";
  }
}

/** Evidence-rung → short human label (mirrors the backend ladder). */
export function rungLabel(rung: number | null | undefined): string {
  switch (rung) {
    case 1:
      return "structural";
    case 2:
      return "heuristic";
    case 3:
      return "potential";
    case 4:
      return "verified dataflow";
    case 5:
      return "confirmed";
    default:
      return "—";
  }
}

/** An edge is rendered dashed when its target is not resolved. */
export function isUnresolved(edge: GraphEdge): boolean {
  return edge.resolution_state !== null && edge.resolution_state !== "resolved";
}

/** A node's severity bucket for coloring: driven by anchored findings + taint. */
export function nodeSeverity(node: GraphNode): "none" | "low" | "medium" | "high" {
  if (node.max_finding_rung != null && node.max_finding_rung >= 4) return "high";
  if (node.finding_count > 0) return "medium";
  if (node.categories.includes("taint")) return "medium";
  if (node.categories.length > 0) return "low";
  return "none";
}

export interface Point {
  x: number;
  y: number;
}
export type Layout = Map<string, Point>;

export interface LayoutOptions {
  width: number;
  height: number;
  iterations?: number;
  /** Above this node count, use a cheap grid instead of the O(n^2) force pass. */
  forceLimit?: number;
}

/** Deterministic hash → [0,1) so initial positions are stable across renders. */
function hash01(id: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < id.length; i += 1) {
    h = Math.imul(h ^ id.charCodeAt(i), 16777619) >>> 0;
  }
  return (h >>> 0) / 4294967296;
}

/** A cheap deterministic grid layout for large graphs (virtualization). */
export function gridLayout(nodes: GraphNode[], opts: LayoutOptions): Layout {
  const layout: Layout = new Map();
  const n = Math.max(1, nodes.length);
  const cols = Math.max(1, Math.ceil(Math.sqrt(n)));
  const rows = Math.max(1, Math.ceil(n / cols));
  const padX = opts.width / (cols + 1);
  const padY = opts.height / (rows + 1);
  nodes.forEach((node, i) => {
    const col = i % cols;
    const row = Math.floor(i / cols);
    layout.set(node.id, { x: padX * (col + 1), y: padY * (row + 1) });
  });
  return layout;
}

/**
 * A small fixed-iteration force layout (repulsion + edge attraction), seeded
 * deterministically so the same graph always lays out the same way. Falls back
 * to a grid for large graphs so layout stays bounded (never O(n^2) at scale).
 */
export function layoutGraph(graph: SecurityGraph, opts: LayoutOptions): Layout {
  const { nodes, edges } = graph;
  const forceLimit = opts.forceLimit ?? 300;
  if (nodes.length > forceLimit || nodes.length === 0) {
    return gridLayout(nodes, opts);
  }
  const { width, height } = opts;
  const iterations = opts.iterations ?? 120;
  const pos: Layout = new Map();
  nodes.forEach((node) => {
    pos.set(node.id, {
      x: hash01(node.id) * width,
      y: hash01(`${node.id}:y`) * height,
    });
  });
  const index = new Map(nodes.map((n, i) => [n.id, i] as const));
  const k = Math.sqrt((width * height) / Math.max(1, nodes.length));
  for (let iter = 0; iter < iterations; iter += 1) {
    const disp = nodes.map(() => ({ x: 0, y: 0 }));
    // Repulsion (bounded: only runs when nodes.length <= forceLimit).
    for (let i = 0; i < nodes.length; i += 1) {
      const pi = pos.get(nodes[i].id)!;
      for (let j = i + 1; j < nodes.length; j += 1) {
        const pj = pos.get(nodes[j].id)!;
        let dx = pi.x - pj.x;
        let dy = pi.y - pj.y;
        let dist = Math.hypot(dx, dy) || 0.01;
        const force = (k * k) / dist;
        dx = (dx / dist) * force;
        dy = (dy / dist) * force;
        disp[i].x += dx;
        disp[i].y += dy;
        disp[j].x -= dx;
        disp[j].y -= dy;
      }
    }
    // Attraction along edges.
    for (const edge of edges) {
      const a = index.get(edge.source);
      const b = index.get(edge.target);
      if (a === undefined || b === undefined) continue;
      const pa = pos.get(edge.source)!;
      const pb = pos.get(edge.target)!;
      let dx = pa.x - pb.x;
      let dy = pa.y - pb.y;
      const dist = Math.hypot(dx, dy) || 0.01;
      const force = (dist * dist) / k;
      dx = (dx / dist) * force;
      dy = (dy / dist) * force;
      disp[a].x -= dx;
      disp[a].y -= dy;
      disp[b].x += dx;
      disp[b].y += dy;
    }
    const temp = (1 - iter / iterations) * (k * 0.8);
    nodes.forEach((node, i) => {
      const p = pos.get(node.id)!;
      const d = Math.hypot(disp[i].x, disp[i].y) || 0.01;
      p.x += (disp[i].x / d) * Math.min(d, temp);
      p.y += (disp[i].y / d) * Math.min(d, temp);
      p.x = Math.max(16, Math.min(width - 16, p.x));
      p.y = Math.max(16, Math.min(height - 16, p.y));
    });
  }
  return pos;
}

/** Client-side view model: which categories are active + a search string. */
export interface GraphFilters {
  categories: Set<string>;
  search: string;
  resolvedOnly: boolean;
  minRung: number;
}

export function defaultFilters(): GraphFilters {
  return { categories: new Set(CATEGORIES), search: "", resolvedOnly: false, minRung: 1 };
}

/**
 * Convert UI filters to backend query params. Category filtering, search, and
 * rung thresholds are applied server-side (bounded), so this never fetches an
 * unbounded result then trims it in the client.
 */
export function filtersToQuery(filters: GraphFilters, runId: string | null): GraphQueryParams {
  const categories =
    filters.categories.size === CATEGORIES.length ? null : [...filters.categories];
  return {
    runId,
    categories,
    resolutionStates: filters.resolvedOnly ? ["resolved"] : null,
    minRung: filters.minRung > 1 ? filters.minRung : null,
    search: filters.search.trim() ? filters.search.trim() : null,
  };
}
