import { invoke } from "@tauri-apps/api/core";
import type { Contract } from "./adversarialApi";

/** P2.4 runtime-to-source investigation payloads. Malformed data is rejected, never guessed. */
export class P24ShapeError extends Error {
  constructor(where: string, problem: string) {
    super(`Malformed P2.4 data at ${where}: ${problem}`);
    this.name = "P24ShapeError";
  }
}

const kind = (v: unknown) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
function obj(v: unknown, where: string): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v))
    throw new P24ShapeError(where, `expected an object, received ${kind(v)}`);
  return v as Record<string, unknown>;
}
function list<T>(v: unknown, where: string, item: (x: unknown, at: string) => T): T[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new P24ShapeError(where, `expected a list, received ${kind(v)}`);
  return v.map((x, i) => item(x, `${where}[${i}]`));
}
function str(v: unknown, where: string): string {
  if (typeof v === "string") return v;
  throw new P24ShapeError(where, `expected text, received ${kind(v)}`);
}
const optStr = (v: unknown, where: string) => (v === undefined || v === null ? null : str(v, where));
const strings = (v: unknown, where: string) => list(v, where, (x, at) => str(x, at));
function num(v: unknown, where: string): number {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  throw new P24ShapeError(where, `expected a number, received ${kind(v)}`);
}
function bool(v: unknown, where: string): boolean {
  if (typeof v === "boolean") return v;
  throw new P24ShapeError(where, `expected boolean, received ${kind(v)}`);
}
function oneOf<T extends string>(v: unknown, where: string, allowed: readonly T[]): T {
  if (allowed.includes(v as T)) return v as T;
  throw new P24ShapeError(where, `unexpected value ${JSON.stringify(v)}`);
}
/** Confidence is a probability; anything else is malformed. */
function confidence(v: unknown, where: string): number {
  const n = num(v, where);
  if (n < 0 || n > 1) throw new P24ShapeError(where, "confidence must be between 0 and 1");
  return n;
}

export const EDGE_STATUSES = ["resolved", "candidate", "unresolved"] as const;
export const MATRIX_STATUSES = [
  "Confirmed",
  "Potential",
  "Passed",
  "Skipped",
  "Inconclusive",
  "Unsupported",
] as const;
export const CAUSE_STATUSES = ["candidate_root_cause", "no_matching_source_gap", "route_not_traced"] as const;

export type TraceNode = {
  symbol_id: string;
  label: string;
  layer: string;
  location: string;
  depth: number;
  path_confidence: number;
  via_candidate: boolean;
  call_path: string[];
};
export type CallEdge = {
  id: string;
  caller: string;
  callee: string | null;
  callee_label: string;
  path: string;
  line: number;
  status: (typeof EDGE_STATUSES)[number];
  resolution: string;
  confidence: number;
  candidates: string[];
  evidence: string;
};
export type DataOperation = {
  id: string;
  function: string;
  operation: string;
  table: string | null;
  table_basis: string;
  label: string;
  location: string;
  evidence: string;
  provenance: string;
  confidence: number;
  status: "candidate";
  mutating: boolean;
  financial: boolean;
  tenant_predicate: boolean;
  owner_predicate: boolean;
  schema_location: string | null;
  call_path: string[];
};
export type SecurityCheck = { kind: string; function: string; location: string; evidence: string };
export type Hypothesis = {
  id: string;
  kind: string;
  severity: string;
  status: "potential";
  title: string;
  explanation: string;
  decision_point: string;
  decision_function: string;
  sink: string | null;
  call_path: string[];
  evidence: string[];
  missing: string[];
  confidence: number;
  via_candidate: boolean;
};
export type Middleware = { label: string; kind: string; location: string };
export type RouteTrace = {
  route: { id: string; method: string; path_template: string; framework: string; location: string; handler: string | null };
  middleware: Middleware[];
  nodes: TraceNode[];
  edges: CallEdge[];
  data_operations: DataOperation[];
  checks: SecurityCheck[];
  hypotheses: Hypothesis[];
  limitations: string[];
  truncated: boolean;
};
export type RootCause = {
  finding_id: string;
  rule: string;
  runtime_status: "confirmed";
  status: (typeof CAUSE_STATUSES)[number];
  route: string | null;
  hypothesis: Hypothesis | null;
  explanation: string;
  recommendation: string;
  additional_verification: string[];
  unresolved_calls: string[];
};
export type Requirement = { requirement: string; basis: string[]; enforcement: string[]; status: "proposed" };
export type AuthorizationRow = {
  method: string;
  path: string;
  handler: string | null;
  requirements: Requirement[];
  data_effects: string[];
  source_gaps: string[];
  status: (typeof MATRIX_STATUSES)[number];
  basis: string;
};
export type TraceRun = {
  id: string;
  status: string;
  started_ms: number;
  finished_ms: number | null;
  stats: Record<string, unknown>;
  diagnostics: string[];
};
export type GraphStats = { functions: number; resolved: number; candidate: number; unresolved: number; external: number };
export type Investigation = {
  project_id: string | null;
  generated_ms: number;
  run: TraceRun | null;
  graph: GraphStats | null;
  traces: RouteTrace[];
  root_causes: RootCause[];
  authorization: AuthorizationRow[];
  limitations: string[];
};
export type RemediationPlan = {
  project_id: string;
  project_root: string;
  finding_id: string;
  rule: string;
  hypothesis_kind: string | null;
  files: { path: string; role: string; symbol: string; location: string; sha256: string | null }[];
  affected_symbols: string[];
  call_path: string[];
  regression_tests: { path: string; references: string[] }[];
  suggested_test_commands: string[][];
  recommendation: string;
  acceptance: string[];
  limitations: string[];
};
export type AuditEvent = {
  event: string;
  actor: string | null;
  file_path: string | null;
  before_sha256: string | null;
  after_sha256: string | null;
  detail: string | null;
  created_ms: number;
};

function hypothesis(v: unknown, at: string): Hypothesis {
  const h = obj(v, at);
  return {
    id: str(h.id, `${at}.id`),
    kind: str(h.kind, `${at}.kind`),
    severity: str(h.severity, `${at}.severity`),
    // Source analysis may never claim more than "potential".
    status: oneOf(h.status, `${at}.status`, ["potential"] as const),
    title: str(h.title, `${at}.title`),
    explanation: str(h.explanation, `${at}.explanation`),
    decision_point: str(h.decision_point, `${at}.decision_point`),
    decision_function: str(h.decision_function, `${at}.decision_function`),
    sink: optStr(h.sink, `${at}.sink`),
    call_path: strings(h.call_path, `${at}.call_path`),
    evidence: strings(h.evidence, `${at}.evidence`),
    missing: strings(h.missing, `${at}.missing`),
    confidence: confidence(h.confidence, `${at}.confidence`),
    via_candidate: bool(h.via_candidate, `${at}.via_candidate`),
  };
}

export function normalizeTrace(v: unknown, at = "trace"): RouteTrace {
  const t = obj(v, at);
  const r = obj(t.route, `${at}.route`);
  return {
    route: {
      id: str(r.id, `${at}.route.id`),
      method: str(r.method, `${at}.route.method`),
      path_template: str(r.path_template, `${at}.route.path_template`),
      framework: str(r.framework, `${at}.route.framework`),
      location: str(r.location, `${at}.route.location`),
      handler: optStr(r.handler, `${at}.route.handler`),
    },
    middleware: list(t.middleware, `${at}.middleware`, (x, w) => {
      const m = obj(x, w);
      return { label: str(m.label, `${w}.label`), kind: str(m.kind, `${w}.kind`), location: str(m.location, `${w}.location`) };
    }),
    nodes: list(t.nodes, `${at}.nodes`, (x, w) => {
      const n = obj(x, w);
      return {
        symbol_id: str(n.symbol_id, `${w}.symbol_id`),
        label: str(n.label, `${w}.label`),
        layer: str(n.layer, `${w}.layer`),
        location: str(n.location, `${w}.location`),
        depth: num(n.depth, `${w}.depth`),
        path_confidence: confidence(n.path_confidence, `${w}.path_confidence`),
        via_candidate: bool(n.via_candidate, `${w}.via_candidate`),
        call_path: strings(n.call_path, `${w}.call_path`),
      };
    }),
    edges: list(t.edges, `${at}.edges`, (x, w) => {
      const e = obj(x, w);
      const status = oneOf(e.status, `${w}.status`, EDGE_STATUSES);
      const callee = optStr(e.callee, `${w}.callee`);
      // An unresolved edge never points at a definition; a resolved one always does.
      if ((status === "unresolved") !== (callee === null))
        throw new P24ShapeError(`${w}.callee`, `inconsistent with status ${status}`);
      return {
        id: str(e.id, `${w}.id`),
        caller: str(e.caller, `${w}.caller`),
        callee,
        callee_label: str(e.callee_label, `${w}.callee_label`),
        path: str(e.path, `${w}.path`),
        line: num(e.line, `${w}.line`),
        status,
        resolution: str(e.resolution, `${w}.resolution`),
        confidence: confidence(e.confidence, `${w}.confidence`),
        candidates: strings(e.candidates, `${w}.candidates`),
        evidence: str(e.evidence, `${w}.evidence`),
      };
    }),
    data_operations: list(t.data_operations, `${at}.data_operations`, (x, w) => {
      const o = obj(x, w);
      return {
        id: str(o.id, `${w}.id`),
        function: str(o.function, `${w}.function`),
        operation: str(o.operation, `${w}.operation`),
        table: optStr(o.table, `${w}.table`),
        table_basis: str(o.table_basis, `${w}.table_basis`),
        label: str(o.label, `${w}.label`),
        location: str(o.location, `${w}.location`),
        evidence: str(o.evidence, `${w}.evidence`),
        provenance: str(o.provenance, `${w}.provenance`),
        confidence: confidence(o.confidence, `${w}.confidence`),
        // Statically recognised operations are candidates, never observed facts.
        status: oneOf(o.status, `${w}.status`, ["candidate"] as const),
        mutating: bool(o.mutating, `${w}.mutating`),
        financial: bool(o.financial, `${w}.financial`),
        tenant_predicate: bool(o.tenant_predicate, `${w}.tenant_predicate`),
        owner_predicate: bool(o.owner_predicate, `${w}.owner_predicate`),
        schema_location: optStr(o.schema_location, `${w}.schema_location`),
        call_path: strings(o.call_path, `${w}.call_path`),
      };
    }),
    checks: list(t.checks, `${at}.checks`, (x, w) => {
      const c = obj(x, w);
      return {
        kind: str(c.kind, `${w}.kind`),
        function: str(c.function, `${w}.function`),
        location: str(c.location, `${w}.location`),
        evidence: str(c.evidence, `${w}.evidence`),
      };
    }),
    hypotheses: list(t.hypotheses, `${at}.hypotheses`, hypothesis),
    limitations: strings(t.limitations, `${at}.limitations`),
    truncated: bool(t.truncated, `${at}.truncated`),
  };
}

function run(v: unknown, at: string): TraceRun | null {
  if (v === undefined || v === null) return null;
  const r = obj(v, at);
  return {
    id: str(r.id, `${at}.id`),
    status: str(r.status, `${at}.status`),
    started_ms: num(r.started_ms, `${at}.started_ms`),
    finished_ms: r.finished_ms === null || r.finished_ms === undefined ? null : num(r.finished_ms, `${at}.finished_ms`),
    stats: r.stats && typeof r.stats === "object" && !Array.isArray(r.stats) ? (r.stats as Record<string, unknown>) : {},
    diagnostics: strings(r.diagnostics, `${at}.diagnostics`),
  };
}

export function normalizeInvestigation(raw: unknown): Investigation {
  const i = obj(raw, "investigation");
  const g = i.graph === null || i.graph === undefined ? null : obj(i.graph, "investigation.graph");
  return {
    project_id: optStr(i.project_id, "investigation.project_id"),
    generated_ms: num(i.generated_ms, "investigation.generated_ms"),
    run: run(i.run, "investigation.run"),
    graph: g && {
      functions: num(g.functions, "graph.functions"),
      resolved: num(g.resolved, "graph.resolved"),
      candidate: num(g.candidate, "graph.candidate"),
      unresolved: num(g.unresolved, "graph.unresolved"),
      external: num(g.external, "graph.external"),
    },
    traces: list(i.traces, "investigation.traces", normalizeTrace),
    root_causes: list(i.root_causes, "investigation.root_causes", (x, at) => {
      const c = obj(x, at);
      const status = oneOf(c.status, `${at}.status`, CAUSE_STATUSES);
      const h = c.hypothesis === null || c.hypothesis === undefined ? null : hypothesis(c.hypothesis, `${at}.hypothesis`);
      if ((status === "candidate_root_cause") !== (h !== null))
        throw new P24ShapeError(`${at}.hypothesis`, `inconsistent with status ${status}`);
      return {
        finding_id: str(c.finding_id, `${at}.finding_id`),
        rule: str(c.rule, `${at}.rule`),
        runtime_status: oneOf(c.runtime_status, `${at}.runtime_status`, ["confirmed"] as const),
        status,
        route: optStr(c.route, `${at}.route`),
        hypothesis: h,
        explanation: str(c.explanation, `${at}.explanation`),
        recommendation: str(c.recommendation, `${at}.recommendation`),
        additional_verification: strings(c.additional_verification, `${at}.additional_verification`),
        unresolved_calls: strings(c.unresolved_calls, `${at}.unresolved_calls`),
      };
    }),
    authorization: list(i.authorization, "investigation.authorization", (x, at) => {
      const r = obj(x, at);
      return {
        method: str(r.method, `${at}.method`),
        path: str(r.path, `${at}.path`),
        handler: optStr(r.handler, `${at}.handler`),
        requirements: list(r.requirements, `${at}.requirements`, (y, w) => {
          const q = obj(y, w);
          return {
            requirement: str(q.requirement, `${w}.requirement`),
            basis: strings(q.basis, `${w}.basis`),
            enforcement: strings(q.enforcement, `${w}.enforcement`),
            status: oneOf(q.status, `${w}.status`, ["proposed"] as const),
          };
        }),
        data_effects: strings(r.data_effects, `${at}.data_effects`),
        source_gaps: strings(r.source_gaps, `${at}.source_gaps`),
        status: oneOf(r.status, `${at}.status`, MATRIX_STATUSES),
        basis: str(r.basis, `${at}.basis`),
      };
    }),
    limitations: strings(i.limitations, "investigation.limitations"),
  };
}

export function normalizeRemediationPlan(raw: unknown): RemediationPlan {
  const p = obj(raw, "plan");
  return {
    project_id: str(p.project_id, "plan.project_id"),
    project_root: str(p.project_root, "plan.project_root"),
    finding_id: str(p.finding_id, "plan.finding_id"),
    rule: str(p.rule, "plan.rule"),
    hypothesis_kind: optStr(p.hypothesis_kind, "plan.hypothesis_kind"),
    files: list(p.files, "plan.files", (x, at) => {
      const f = obj(x, at);
      return {
        path: str(f.path, `${at}.path`),
        role: str(f.role, `${at}.role`),
        symbol: str(f.symbol, `${at}.symbol`),
        location: str(f.location, `${at}.location`),
        sha256: optStr(f.sha256, `${at}.sha256`),
      };
    }),
    affected_symbols: strings(p.affected_symbols, "plan.affected_symbols"),
    call_path: strings(p.call_path, "plan.call_path"),
    regression_tests: list(p.regression_tests, "plan.regression_tests", (x, at) => {
      const t = obj(x, at);
      return { path: str(t.path, `${at}.path`), references: strings(t.references, `${at}.references`) };
    }),
    suggested_test_commands: list(p.suggested_test_commands, "plan.suggested_test_commands", (x, at) => strings(x, at)),
    recommendation: str(p.recommendation, "plan.recommendation"),
    acceptance: strings(p.acceptance, "plan.acceptance"),
    limitations: strings(p.limitations, "plan.limitations"),
  };
}

export function normalizeAudit(raw: unknown): AuditEvent[] {
  return list(raw, "audit", (x, at) => {
    const e = obj(x, at);
    return {
      event: str(e.event, `${at}.event`),
      actor: optStr(e.actor, `${at}.actor`),
      file_path: optStr(e.file_path, `${at}.file_path`),
      before_sha256: optStr(e.before_sha256, `${at}.before_sha256`),
      after_sha256: optStr(e.after_sha256, `${at}.after_sha256`),
      detail: optStr(e.detail, `${at}.detail`),
      created_ms: num(e.created_ms, `${at}.created_ms`),
    };
  });
}

export const investigationApi = {
  refreshTrace: (projectId: string) =>
    invoke<unknown>("p24_trace_refresh", { projectId }).then((r) => run(r, "run") as TraceRun),
  cancelTrace: (projectId: string) => invoke<void>("p24_trace_cancel", { projectId }),
  investigate: (id: string, assessment: Contract) =>
    invoke<unknown>("p24_investigate", { id, assessment }).then(normalizeInvestigation),
  remediationPlan: (id: string, assessment: Contract, findingId: string) =>
    invoke<unknown>("p24_remediation_plan", { id, assessment, findingId }).then(normalizeRemediationPlan),
  audit: (id: string, patchId: string) =>
    invoke<unknown>("p24_remediation_audit", { id, patchId }).then(normalizeAudit),
};
