import { invoke } from "@tauri-apps/api/core";
import type { Contract } from "./adversarialApi";

/** P2.4 runtime-to-source investigation payloads. Malformed data is rejected, never guessed. */
export class P24ShapeError extends Error {
  constructor(where: string, problem: string) {
    super(`Malformed P2.4 data at ${where}: ${problem}`);
    this.name = "P24ShapeError";
  }
}

const kind = (v: unknown) =>
  v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
function obj(v: unknown, where: string): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v))
    throw new P24ShapeError(where, `expected an object, received ${kind(v)}`);
  return v as Record<string, unknown>;
}
function list<T>(
  v: unknown,
  where: string,
  item: (x: unknown, at: string) => T,
): T[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v))
    throw new P24ShapeError(where, `expected a list, received ${kind(v)}`);
  return v.map((x, i) => item(x, `${where}[${i}]`));
}
function str(v: unknown, where: string): string {
  if (typeof v === "string") return v;
  throw new P24ShapeError(where, `expected text, received ${kind(v)}`);
}
const optStr = (v: unknown, where: string) =>
  v === undefined || v === null ? null : str(v, where);
const strings = (v: unknown, where: string) =>
  list(v, where, (x, at) => str(x, at));
function num(v: unknown, where: string): number {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  throw new P24ShapeError(where, `expected a number, received ${kind(v)}`);
}
function bool(v: unknown, where: string): boolean {
  if (typeof v === "boolean") return v;
  throw new P24ShapeError(where, `expected boolean, received ${kind(v)}`);
}
function oneOf<T extends string>(
  v: unknown,
  where: string,
  allowed: readonly T[],
): T {
  if (allowed.includes(v as T)) return v as T;
  throw new P24ShapeError(where, `unexpected value ${JSON.stringify(v)}`);
}
/** Confidence is a probability; anything else is malformed. */
function confidence(v: unknown, where: string): number {
  const n = num(v, where);
  if (n < 0 || n > 1)
    throw new P24ShapeError(where, "confidence must be between 0 and 1");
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
export const CAUSE_STATUSES = [
  "candidate_root_cause",
  "no_matching_source_gap",
  "route_not_traced",
] as const;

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
export const CHECK_CONTROLS = [
  "early_exit",
  "guard_call",
  "encloses",
  "predicate",
  "unknown",
] as const;
export type SecurityCheck = {
  kind: string;
  function: string;
  location: string;
  evidence: string;
  /** How the check governs later code; `encloses` covers only its branch. */
  control: (typeof CHECK_CONTROLS)[number];
  qualifier: string | null;
};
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
export const MIDDLEWARE_SCOPES = ["route", "group", "global"] as const;
export type Middleware = {
  label: string;
  kind: string;
  location: string;
  scope: (typeof MIDDLEWARE_SCOPES)[number];
  resolved: string | null;
};
export type RouteTrace = {
  route: {
    id: string;
    method: string;
    path_template: string;
    framework: string;
    location: string;
    handler: string | null;
  };
  middleware: Middleware[];
  nodes: TraceNode[];
  edges: CallEdge[];
  data_operations: DataOperation[];
  checks: SecurityCheck[];
  hypotheses: Hypothesis[];
  limitations: string[];
  truncated: boolean;
  path_verdicts: PathVerdict[];
};
/** Static path-sensitive classes; "runtime verified" is only ever derived in the UI from a
 * correlated runtime finding, never accepted from source analysis. */
export const PATH_STATUSES = [
  "statically_protected",
  "potentially_unprotected",
  "ambiguous",
  "unsupported",
] as const;
export type PathVerdict = {
  route_operation: string;
  requirement: string;
  status: (typeof PATH_STATUSES)[number];
  sink: string;
  sink_location: string;
  decided_in: string | null;
  call_chain: string[];
  paths: number;
  unguarded_paths: number;
  pruned_paths: number;
  dominating_guards: string[];
  guard_sites: string[];
  unguarded_path: string[];
  input_hints: string[];
  non_controlling: string[];
  reason: string;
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
export type Requirement = {
  requirement: string;
  basis: string[];
  enforcement: string[];
  status: "proposed";
};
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
export type GraphStats = {
  functions: number;
  resolved: number;
  candidate: number;
  unresolved: number;
  external: number;
};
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
  files: {
    path: string;
    role: string;
    symbol: string;
    location: string;
    sha256: string | null;
  }[];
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
      return {
        label: str(m.label, `${w}.label`),
        kind: str(m.kind, `${w}.kind`),
        location: str(m.location, `${w}.location`),
        // P2.4 payloads predate framework scopes: their middleware is route-declared.
        scope:
          m.scope === undefined
            ? "route"
            : oneOf(m.scope, `${w}.scope`, MIDDLEWARE_SCOPES),
        resolved: optStr(m.resolved, `${w}.resolved`),
      };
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
        throw new P24ShapeError(
          `${w}.callee`,
          `inconsistent with status ${status}`,
        );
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
    data_operations: list(
      t.data_operations,
      `${at}.data_operations`,
      (x, w) => {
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
      },
    ),
    checks: list(t.checks, `${at}.checks`, (x, w) => {
      const c = obj(x, w);
      return {
        kind: str(c.kind, `${w}.kind`),
        function: str(c.function, `${w}.function`),
        location: str(c.location, `${w}.location`),
        evidence: str(c.evidence, `${w}.evidence`),
        control:
          c.control === undefined
            ? "unknown"
            : oneOf(c.control, `${w}.control`, CHECK_CONTROLS),
        qualifier: optStr(c.qualifier, `${w}.qualifier`),
      };
    }),
    hypotheses: list(t.hypotheses, `${at}.hypotheses`, hypothesis),
    limitations: strings(t.limitations, `${at}.limitations`),
    truncated: bool(t.truncated, `${at}.truncated`),
    // Traces from before P2.6 have no path verdicts.
    path_verdicts:
      t.path_verdicts === undefined || t.path_verdicts === null
        ? []
        : list(t.path_verdicts, `${at}.path_verdicts`, pathVerdict),
  };
}

function pathVerdict(x: unknown, at: string): PathVerdict {
  const v = obj(x, at);
  const verdict: PathVerdict = {
    route_operation: str(v.route_operation, `${at}.route_operation`),
    requirement: str(v.requirement, `${at}.requirement`),
    status: oneOf(v.status, `${at}.status`, PATH_STATUSES),
    sink: str(v.sink, `${at}.sink`),
    sink_location: str(v.sink_location, `${at}.sink_location`),
    decided_in: optStr(v.decided_in, `${at}.decided_in`),
    call_chain: strings(v.call_chain, `${at}.call_chain`),
    paths: num(v.paths, `${at}.paths`),
    unguarded_paths: num(v.unguarded_paths, `${at}.unguarded_paths`),
    pruned_paths: num(v.pruned_paths, `${at}.pruned_paths`),
    dominating_guards: strings(v.dominating_guards, `${at}.dominating_guards`),
    guard_sites: strings(v.guard_sites, `${at}.guard_sites`),
    unguarded_path: strings(v.unguarded_path, `${at}.unguarded_path`),
    input_hints: strings(v.input_hints, `${at}.input_hints`),
    non_controlling: strings(v.non_controlling, `${at}.non_controlling`),
    reason: str(v.reason, `${at}.reason`),
  };
  if (verdict.unguarded_paths > verdict.paths)
    throw new P24ShapeError(at, "more unguarded paths than paths");
  // "Protected" must not hide an unguarded path the analysis itself reported.
  if (
    verdict.status === "statically_protected" &&
    verdict.unguarded_paths > 0 &&
    verdict.decided_in !== "route middleware"
  )
    throw new P24ShapeError(`${at}.status`, "protected with unguarded paths");
  return verdict;
}

function run(v: unknown, at: string): TraceRun | null {
  if (v === undefined || v === null) return null;
  const r = obj(v, at);
  return {
    id: str(r.id, `${at}.id`),
    status: str(r.status, `${at}.status`),
    started_ms: num(r.started_ms, `${at}.started_ms`),
    finished_ms:
      r.finished_ms === null || r.finished_ms === undefined
        ? null
        : num(r.finished_ms, `${at}.finished_ms`),
    stats:
      r.stats && typeof r.stats === "object" && !Array.isArray(r.stats)
        ? (r.stats as Record<string, unknown>)
        : {},
    diagnostics: strings(r.diagnostics, `${at}.diagnostics`),
  };
}

export function normalizeInvestigation(raw: unknown): Investigation {
  const i = obj(raw, "investigation");
  const g =
    i.graph === null || i.graph === undefined
      ? null
      : obj(i.graph, "investigation.graph");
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
      const h =
        c.hypothesis === null || c.hypothesis === undefined
          ? null
          : hypothesis(c.hypothesis, `${at}.hypothesis`);
      if ((status === "candidate_root_cause") !== (h !== null))
        throw new P24ShapeError(
          `${at}.hypothesis`,
          `inconsistent with status ${status}`,
        );
      return {
        finding_id: str(c.finding_id, `${at}.finding_id`),
        rule: str(c.rule, `${at}.rule`),
        runtime_status: oneOf(c.runtime_status, `${at}.runtime_status`, [
          "confirmed",
        ] as const),
        status,
        route: optStr(c.route, `${at}.route`),
        hypothesis: h,
        explanation: str(c.explanation, `${at}.explanation`),
        recommendation: str(c.recommendation, `${at}.recommendation`),
        additional_verification: strings(
          c.additional_verification,
          `${at}.additional_verification`,
        ),
        unresolved_calls: strings(c.unresolved_calls, `${at}.unresolved_calls`),
      };
    }),
    authorization: list(
      i.authorization,
      "investigation.authorization",
      (x, at) => {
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
      },
    ),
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
    regression_tests: list(
      p.regression_tests,
      "plan.regression_tests",
      (x, at) => {
        const t = obj(x, at);
        return {
          path: str(t.path, `${at}.path`),
          references: strings(t.references, `${at}.references`),
        };
      },
    ),
    suggested_test_commands: list(
      p.suggested_test_commands,
      "plan.suggested_test_commands",
      (x, at) => strings(x, at),
    ),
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

/** P2.5 assurance: coverage ledger plus optional runtime correlation. */
export const LEDGER_STATES = [
  "tested",
  "inconclusive",
  "skipped",
  "discovered_only",
  "out_of_scope",
] as const;
export const EVIDENCE_CLASSES = [
  "runtime_observed",
  "statically_resolved",
  "candidate",
  "ambiguous",
  "unresolved",
] as const;
export const OBSERVED_EDGE_STATUSES = [
  "static_and_runtime",
  "runtime_resolved",
  "runtime_only",
] as const;
export type LedgerRoute = {
  method: string;
  path: string;
  sources: string[];
  state: (typeof LEDGER_STATES)[number];
  reason: string | null;
  identities_tested: string[];
  roles_tested: string[];
  cases: Record<string, number>;
  confirmed: string[];
  potential: string[];
  runtime_requests: number;
  inconclusive_reasons: string[];
  gap_class: (typeof GAP_CLASSES)[number] | null;
  authorization: LedgerAuthzCell[];
  path_verdicts: Record<string, number>;
};
export const GAP_CLASSES = [
  "out_of_scope",
  "test_instrumentation",
  "insufficient_evidence",
  "unsafe_state_change_not_approved",
  "planned_not_executed",
  "missing_expected_policy",
  "skipped",
] as const;
export const RELATIONS = [
  "owner",
  "delegate",
  "same_tenant_non_owner",
  "other_tenant",
  "tenant_admin",
  "global_admin",
  "anonymous",
  "expired_session",
] as const;
export const CELL_STATUSES = [
  "passed",
  "failed",
  "inconclusive",
  "skipped",
  "planned",
] as const;
export type LedgerAuthzCell = {
  test_id: string;
  kind: string;
  identity: string;
  role: string;
  relation: (typeof RELATIONS)[number] | null;
  resource: string | null;
  owner: string | null;
  transition: string | null;
  expected: "allow" | "deny";
  status: (typeof CELL_STATUSES)[number];
  response_status: number | null;
  object_prepared: boolean;
};
export type LedgerRelation = {
  relation: (typeof RELATIONS)[number];
  cases: number;
  definitive: number;
  failed: number;
};
export type LedgerMetric = { covered: number; total: number; basis: string };
export type LedgerWorkflow = {
  id: string;
  transitions: { id: string; kinds: Record<string, string> }[];
  invariants: { id: string; evaluated: number; violated: number }[];
  inconclusive: number;
};
export type RuntimeRoute = {
  method: string;
  path_template: string;
  requests: number;
  handler_confirmed: boolean | null;
  middleware_observed: string[];
  middleware_not_in_source_trace: string[];
  edges: {
    caller: string;
    callee: string;
    call_site: string;
    status: (typeof OBSERVED_EDGE_STATUSES)[number];
    static_status: string;
    requests: number;
  }[];
  operations: {
    operation: string;
    table: string;
    function: string | null;
    site: string | null;
    static_location: string | null;
    requests: number;
  }[];
  edge_evidence: {
    caller: string;
    callee: string;
    location: string;
    class: (typeof EVIDENCE_CLASSES)[number];
  }[];
  source_hashes: Record<string, string>;
  limitations: string[];
};
export type Assurance = {
  ledger: {
    version: string;
    generated_ms: number;
    routes: LedgerRoute[];
    workflows: LedgerWorkflow[];
    metrics: Record<string, LedgerMetric>;
    not_measured: string[];
    gaps: string[];
    recommendations: string[];
    relations: LedgerRelation[];
  };
  runtime: {
    records: number;
    routes: RuntimeRoute[];
    unmatched_requests: string[];
    diagnostics: string[];
  } | null;
  runtime_diagnostics: string[];
  limitations: string[];
};

function record<T>(
  v: unknown,
  where: string,
  item: (x: unknown, at: string) => T,
): Record<string, T> {
  if (v === undefined || v === null) return {};
  return Object.fromEntries(
    Object.entries(obj(v, where)).map(([k, x]) => [
      k,
      item(x, `${where}.${k}`),
    ]),
  );
}

function ledgerRoute(x: unknown, at: string): LedgerRoute {
  const r = obj(x, at);
  const route: LedgerRoute = {
    method: str(r.method, `${at}.method`),
    path: str(r.path, `${at}.path`),
    sources: strings(r.sources, `${at}.sources`),
    state: oneOf(r.state, `${at}.state`, LEDGER_STATES),
    reason: optStr(r.reason, `${at}.reason`),
    identities_tested: strings(r.identities_tested, `${at}.identities_tested`),
    roles_tested: strings(r.roles_tested, `${at}.roles_tested`),
    cases: record(r.cases, `${at}.cases`, num),
    confirmed: strings(r.confirmed, `${at}.confirmed`),
    potential: strings(r.potential, `${at}.potential`),
    runtime_requests: num(r.runtime_requests, `${at}.runtime_requests`),
    inconclusive_reasons: strings(
      r.inconclusive_reasons,
      `${at}.inconclusive_reasons`,
    ),
    gap_class:
      r.gap_class === undefined || r.gap_class === null
        ? null
        : oneOf(r.gap_class, `${at}.gap_class`, GAP_CLASSES),
    authorization:
      r.authorization === undefined || r.authorization === null
        ? []
        : list(r.authorization, `${at}.authorization`, authzCell),
    path_verdicts: record(r.path_verdicts, `${at}.path_verdicts`, num),
  };
  if (route.state === "tested" && route.gap_class !== null)
    throw new P24ShapeError(`${at}.gap_class`, "a tested route has no gap");
  // "Tested" must rest on executed cases with definitive results.
  if (
    route.state === "tested" &&
    (route.cases.passed ?? 0) + (route.cases.failed ?? 0) === 0
  )
    throw new P24ShapeError(
      `${at}.state`,
      "tested without a passed or failed case",
    );
  return route;
}

function authzCell(x: unknown, at: string): LedgerAuthzCell {
  const c = obj(x, at);
  return {
    test_id: str(c.test_id, `${at}.test_id`),
    kind: str(c.kind, `${at}.kind`),
    identity: str(c.identity, `${at}.identity`),
    role: str(c.role, `${at}.role`),
    relation:
      c.relation === undefined || c.relation === null
        ? null
        : oneOf(c.relation, `${at}.relation`, RELATIONS),
    resource: optStr(c.resource, `${at}.resource`),
    owner: optStr(c.owner, `${at}.owner`),
    transition: optStr(c.transition, `${at}.transition`),
    expected: oneOf(c.expected, `${at}.expected`, ["allow", "deny"] as const),
    status: oneOf(c.status, `${at}.status`, CELL_STATUSES),
    response_status:
      c.response_status === undefined || c.response_status === null
        ? null
        : num(c.response_status, `${at}.response_status`),
    object_prepared: bool(c.object_prepared, `${at}.object_prepared`),
  };
}

function runtimeRoute(x: unknown, at: string): RuntimeRoute {
  const r = obj(x, at);
  return {
    method: str(r.method, `${at}.method`),
    path_template: str(r.path_template, `${at}.path_template`),
    requests: num(r.requests, `${at}.requests`),
    handler_confirmed:
      r.handler_confirmed === null || r.handler_confirmed === undefined
        ? null
        : bool(r.handler_confirmed, `${at}.handler_confirmed`),
    middleware_observed: strings(
      r.middleware_observed,
      `${at}.middleware_observed`,
    ),
    middleware_not_in_source_trace: strings(
      r.middleware_not_in_source_trace,
      `${at}.middleware_not_in_source_trace`,
    ),
    edges: list(r.edges, `${at}.edges`, (y, e) => {
      const o = obj(y, e);
      return {
        caller: str(o.caller, `${e}.caller`),
        callee: str(o.callee, `${e}.callee`),
        call_site: str(o.call_site, `${e}.call_site`),
        status: oneOf(o.status, `${e}.status`, OBSERVED_EDGE_STATUSES),
        static_status: str(o.static_status, `${e}.static_status`),
        requests: num(o.requests, `${e}.requests`),
      };
    }),
    operations: list(r.operations, `${at}.operations`, (y, e) => {
      const o = obj(y, e);
      return {
        operation: str(o.operation, `${e}.operation`),
        table: str(o.table, `${e}.table`),
        function: optStr(o.function, `${e}.function`),
        site: optStr(o.site, `${e}.site`),
        static_location: optStr(o.static_location, `${e}.static_location`),
        requests: num(o.requests, `${e}.requests`),
      };
    }),
    edge_evidence: list(r.edge_evidence, `${at}.edge_evidence`, (y, e) => {
      const o = obj(y, e);
      return {
        caller: str(o.caller, `${e}.caller`),
        callee: str(o.callee, `${e}.callee`),
        location: str(o.location, `${e}.location`),
        class: oneOf(o.class, `${e}.class`, EVIDENCE_CLASSES),
      };
    }),
    source_hashes: record(r.source_hashes, `${at}.source_hashes`, str),
    limitations: strings(r.limitations, `${at}.limitations`),
  };
}

export function normalizeAssurance(raw: unknown): Assurance {
  const a = obj(raw, "assurance");
  const l = obj(a.ledger, "assurance.ledger");
  const metrics = record(l.metrics, "ledger.metrics", (v, at) => {
    const m = obj(v, at);
    const covered = num(m.covered, `${at}.covered`);
    const total = num(m.total, `${at}.total`);
    if (covered < 0 || covered > total)
      throw new P24ShapeError(at, "covered must be between 0 and total");
    return { covered, total, basis: str(m.basis, `${at}.basis`) };
  });
  const rt =
    a.runtime === null || a.runtime === undefined
      ? null
      : obj(a.runtime, "assurance.runtime");
  return {
    ledger: {
      version: str(l.version, "ledger.version"),
      generated_ms: num(l.generated_ms, "ledger.generated_ms"),
      routes: list(l.routes, "ledger.routes", ledgerRoute),
      workflows: list(l.workflows, "ledger.workflows", (x, at) => {
        const w = obj(x, at);
        return {
          id: str(w.id, `${at}.id`),
          transitions: list(w.transitions, `${at}.transitions`, (y, t) => {
            const tr = obj(y, t);
            return {
              id: str(tr.id, `${t}.id`),
              kinds: record(tr.kinds, `${t}.kinds`, str),
            };
          }),
          invariants: list(w.invariants, `${at}.invariants`, (y, t) => {
            const i = obj(y, t);
            return {
              id: str(i.id, `${t}.id`),
              evaluated: num(i.evaluated, `${t}.evaluated`),
              violated: num(i.violated, `${t}.violated`),
            };
          }),
          inconclusive: num(w.inconclusive, `${at}.inconclusive`),
        };
      }),
      metrics,
      not_measured: strings(l.not_measured, "ledger.not_measured"),
      gaps: strings(l.gaps, "ledger.gaps"),
      recommendations: strings(l.recommendations, "ledger.recommendations"),
      relations:
        l.relations === undefined || l.relations === null
          ? []
          : list(l.relations, "ledger.relations", (x, at) => {
              const r = obj(x, at);
              const relation: LedgerRelation = {
                relation: oneOf(r.relation, `${at}.relation`, RELATIONS),
                cases: num(r.cases, `${at}.cases`),
                definitive: num(r.definitive, `${at}.definitive`),
                failed: num(r.failed, `${at}.failed`),
              };
              if (
                relation.failed > relation.definitive ||
                relation.definitive > relation.cases
              )
                throw new P24ShapeError(at, "inconsistent relation counts");
              return relation;
            }),
    },
    runtime: rt && {
      records: num(rt.records, "runtime.records"),
      routes: list(rt.routes, "runtime.routes", runtimeRoute),
      unmatched_requests: strings(
        rt.unmatched_requests,
        "runtime.unmatched_requests",
      ),
      diagnostics: strings(rt.diagnostics, "runtime.diagnostics"),
    },
    runtime_diagnostics: strings(
      a.runtime_diagnostics,
      "assurance.runtime_diagnostics",
    ),
    limitations: strings(a.limitations, "assurance.limitations"),
  };
}

export const investigationApi = {
  refreshTrace: (projectId: string) =>
    invoke<unknown>("p24_trace_refresh", { projectId }).then(
      (r) => run(r, "run") as TraceRun,
    ),
  cancelTrace: (projectId: string) =>
    invoke<void>("p24_trace_cancel", { projectId }),
  investigate: (id: string, assessment: Contract) =>
    invoke<unknown>("p24_investigate", { id, assessment }).then(
      normalizeInvestigation,
    ),
  remediationPlan: (id: string, assessment: Contract, findingId: string) =>
    invoke<unknown>("p24_remediation_plan", { id, assessment, findingId }).then(
      normalizeRemediationPlan,
    ),
  assurance: (id: string, assessment: Contract, runtimeTrace: string | null) =>
    invoke<unknown>("p25_assurance", { id, assessment, runtimeTrace }).then(
      normalizeAssurance,
    ),
  audit: (id: string, patchId: string) =>
    invoke<unknown>("p24_remediation_audit", { id, patchId }).then(
      normalizeAudit,
    ),
};
