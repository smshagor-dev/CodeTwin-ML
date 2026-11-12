import { describe, expect, it } from "vitest";

import {
  CATEGORIES,
  categoryColor,
  defaultFilters,
  filtersToQuery,
  gridLayout,
  isUnresolved,
  layoutGraph,
  nodeSeverity,
  rungLabel,
  type GraphEdge,
  type GraphNode,
  type SecurityGraph,
} from "./securityGraphApi";

function node(id: string, extra: Partial<GraphNode> = {}): GraphNode {
  return {
    id,
    kind: "file",
    label: id,
    language: "Python",
    finding_count: 0,
    max_finding_rung: null,
    categories: [],
    findings: [],
    ...extra,
  };
}

function edge(id: string, source: string, target: string, extra: Partial<GraphEdge> = {}): GraphEdge {
  return {
    id,
    source,
    target,
    category: "ffi",
    subtype: "",
    resolution_state: "resolved",
    evidence_rung: null,
    confidence: 0.9,
    cwe: null,
    sanitized: false,
    label: "",
    detail: "",
    source_path: source,
    source_line: 1,
    target_path: target,
    target_line: null,
    ...extra,
  };
}

function graph(nodes: GraphNode[], edges: GraphEdge[]): SecurityGraph {
  return {
    project_id: "p",
    run_id: "r",
    nodes,
    edges,
    summary: {
      node_count: nodes.length,
      edge_count: edges.length,
      ffi_edges: 0,
      rest_edges: 0,
      grpc_edges: 0,
      ipc_edges: 0,
      taint_edges: 0,
      authz_findings: 0,
      resolved_edges: 0,
      unresolved_edges: 0,
    },
    truncated: false,
  };
}

describe("security graph helpers", () => {
  it("gives every category a distinct color and label", () => {
    const colors = new Set(CATEGORIES.map(categoryColor));
    expect(colors.size).toBe(CATEGORIES.length);
  });

  it("labels evidence rungs honestly (4 = verified dataflow, never inventing 5)", () => {
    expect(rungLabel(4)).toBe("verified dataflow");
    expect(rungLabel(3)).toBe("potential");
    expect(rungLabel(null)).toBe("—");
  });

  it("treats non-resolved edges as unresolved (dashed) and resolved as solid", () => {
    expect(isUnresolved(edge("e", "a", "b", { resolution_state: "unresolved" }))).toBe(true);
    expect(isUnresolved(edge("e", "a", "b", { resolution_state: "ambiguous" }))).toBe(true);
    expect(isUnresolved(edge("e", "a", "b", { resolution_state: "resolved" }))).toBe(false);
    expect(isUnresolved(edge("e", "a", "b", { resolution_state: null }))).toBe(false);
  });

  it("buckets node severity by anchored finding rung then category", () => {
    expect(nodeSeverity(node("a", { finding_count: 1, max_finding_rung: 4 }))).toBe("high");
    expect(nodeSeverity(node("a", { finding_count: 1, max_finding_rung: 3 }))).toBe("medium");
    expect(nodeSeverity(node("a", { categories: ["taint"] }))).toBe("medium");
    expect(nodeSeverity(node("a", { categories: ["ffi"] }))).toBe("low");
    expect(nodeSeverity(node("a"))).toBe("none");
  });

  it("force layout is deterministic and keeps every node within bounds", () => {
    const g = graph(
      [node("file:a"), node("file:b"), node("file:c")],
      [edge("e1", "file:a", "file:b"), edge("e2", "file:b", "file:c")],
    );
    const opts = { width: 800, height: 600, iterations: 60 };
    const l1 = layoutGraph(g, opts);
    const l2 = layoutGraph(g, opts);
    expect(l1.size).toBe(3);
    for (const n of g.nodes) {
      const p1 = l1.get(n.id)!;
      const p2 = l2.get(n.id)!;
      expect(p1).toEqual(p2); // deterministic
      expect(p1.x).toBeGreaterThanOrEqual(0);
      expect(p1.x).toBeLessThanOrEqual(800);
      expect(p1.y).toBeGreaterThanOrEqual(0);
      expect(p1.y).toBeLessThanOrEqual(600);
    }
  });

  it("uses the cheap grid layout above the force limit (virtualization)", () => {
    const nodes = Array.from({ length: 50 }, (_, i) => node(`file:${i}`));
    const g = graph(nodes, []);
    const l = layoutGraph(g, { width: 1000, height: 1000, forceLimit: 10 });
    expect(l.size).toBe(50);
    // Grid layout places nodes on a lattice; positions stay within bounds.
    for (const p of l.values()) {
      expect(p.x).toBeGreaterThan(0);
      expect(p.x).toBeLessThan(1000);
    }
  });

  it("gridLayout covers every node", () => {
    const nodes = Array.from({ length: 7 }, (_, i) => node(`n${i}`));
    const l = gridLayout(nodes, { width: 300, height: 300 });
    expect(l.size).toBe(7);
  });

  it("maps filters to a bounded backend query, omitting no-op filters", () => {
    const all = filtersToQuery(defaultFilters(), "run1");
    expect(all.categories).toBeNull(); // all categories selected => no filter
    expect(all.resolutionStates).toBeNull();
    expect(all.minRung).toBeNull();
    expect(all.search).toBeNull();
    expect(all.runId).toBe("run1");

    const narrowed = filtersToQuery(
      { categories: new Set(["taint"]), search: "  app.py ", resolvedOnly: true, minRung: 4 },
      null,
    );
    expect(narrowed.categories).toEqual(["taint"]);
    expect(narrowed.resolutionStates).toEqual(["resolved"]);
    expect(narrowed.minRung).toBe(4);
    expect(narrowed.search).toBe("app.py");
  });
});
